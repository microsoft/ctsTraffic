#Requires -Version 7.5
#Requires -Modules @{ ModuleName = 'Pester'; RequiredVersion = '6.2.0' }
<#
Purpose:
    Independent offline and local Pester 6.2.0 contract tests for Step 4
    (`src\G1bLiveSeriesAdapter.ps1`, plus Step 4 opt-in updates in
    `src\PilotSuspendedLaunch.ps1` and `support\PilotConnectedGuardian.ps1`).
    Covers:
    - CtsReliability.psm1 export boundary (exact pinned 76-name export list incl. Get-CtsTestAddressPlan, 0 G1bLive* exports)
      and zero D: references in src\G1bLiveSeriesAdapter.ps1.
    - Opt-in CreateNewProcessGroup + StdoutPath/StderrPath redirection and
      graceful CTRL_BREAK_EVENT shutdown over real NamedPipe
      PilotConnectedGuardian.ps1 using a PS 5.1-compiled console worker
      (LinkCount == 1), verifying exit 0, guardian continuity, parsed
      Get-CtsTrafficTcpSummary, closed parent stdout/stderr handles before
      Shutdown, and fail-closed rejection of invalid/outside/duplicate/unpaired
      StdoutPath/StderrPath arguments in Start-CtsPilotSuspendedSession.
    - New-CtsG1bLiveClock monotonic GetElapsedMs, periodic OnWaitTick callback
      invocation, -IntervalJitterToleranceMs 1000 vs default 0 tolerance, and
      overrun > 1000 ms -> IntervalOverrun in Invoke-CtsG1bIdleNoiseSchedule.
    - Signed v2 approval & plan gate (New-CtsG1bLiveApproval /
      Test-CtsG1bLiveApproval): Channel='Direct', RequireMachineScope=$true,
      ScenarioVersion=3, WatchdogMs=6000000, exact serverArguments and
      clientSlots; rejects WinRM, wrong args, tampered signatures, and D: paths.
    - Collectors & provenance / fail-closed contracts:
      Get-CtsG1bLiveSnapshotBundle (Complete 6-category bundle),
      Get-CtsG1bHostResourceTelemetry (host RAM/CPU + VM Dynamic Memory),
      Test-CtsG1bLiveHealth (fail-closed on null/timed-out probe, reboot/crash, PSSerializer ArrayList dumps unwrap),
      Get-CtsG1bLiveClientSample ('Missing' on failure, never zero-fills),
      Copy-CtsG1bGuestFileVerified (file copy into staged dir -> verified file, not dir, temp dir removed),
      Invoke-CtsG1bLiveCaptureSnapshot (PostCooldown passes ServerPid=0),
      G1B-01 machine-scope enforcement (PilotG1bLiveMachineScopeRequired across approval/adapters/series without -AllowOfflineTestScope),
      StartUnknown admission block on uncertain StartServer failure/timeout + New-CtsG1bLiveAdapters refusal + Invoke-CtsG1bLiveCloseoutServerForAbort,
      Invoke-CtsG1bLiveSeries provenance gate (validForCalibration=$true +
      LivePowerShellDirect iff clean + reconciled; $false with disqualifiers including null missingSampleCount, null CheckRebootOrCrash, LiveArtifactCopyOrParseFailed, serverExitCode=0 missing CSV or NetworkErrors>0, and serverExitCode=48 10054/10053/ErrorNotAllDataTransferred reset provenance
      (including -TimeLimit-corroborated 10053, pre-cutoff -0.5s/-3000ms tightening,
      +18.9s 10054 teardown tail attribution, bracketed IPv6, bounded-read limits,
      caller-level oversized server-stdout.txt / server-connection.csv lines,
      $protoAddrSet unrelated-address noise filtering, and CSV MaxResets streaming cap)
      vs UnexpectedServerNetworkOrProtocolErrors),
      Invoke-CtsG1bLiveFinalizeServerExitArtifacts error recording on copy/summary failures,
      Invoke-CtsG1bLiveStartClient per-slot client-$SlotIndex-{connection,status}.csv paths,
      Invoke-CtsG1bLiveCloseoutClientSlot cumulative CSV accumulation and $State.errors recording,
      -TreatAbsentTagInCompleteSnapshotAsZero transient tag calibration & Partial guard,
      CtsReliability.G1bCpuTimeProbe::MeasureCpuPercent dual-edition compilation and [0..100] output,
      and Invoke-CtsG1bLiveFailureCleanupRehearsal (abort -> cleanup ->
      Blocked restart denial -> signed reconciliation -> Idle, plus TIME_WAIT State=11 tolerance).

Preconditions:
    - Windows PowerShell 5.1 or PowerShell 7+ on Windows with Pester 6.2.0.
    - Unelevated session (IsAdmin=False) using HKCU:\Software\ctsReliability-Test\...
    - Windows PowerShell 5.1 available for compiling the console test worker.
    - Strictly offline: zero D: drive usage, zero HKLM writes, zero real VMs.

Post-conditions:
    - Leaves zero leftover HKCU:\Software\ctsReliability-Test\... keys,
      zero test-created user CNG keys, zero scratch directories under
      C:\cts-step4-adapter-scratch, and zero surviving child/guardian processes.
#>

Describe 'G1bLiveSeriesAdapter Step 4 contracts' -Tag 'G1bLiveSeriesAdapter' {
BeforeAll {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        throw 'Fixture unavailable: Windows is required.'
    }
    if ((Get-Module Pester).Version -ne [version]'6.2.0') {
        throw 'Fixture requires Pester exactly 6.2.0.'
    }

    $script:ReliabilityRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..')).TrimEnd('\')
    $script:ModulePath = Join-Path $script:ReliabilityRoot 'CtsReliability.psm1'
    $script:SrcRoot = Join-Path $script:ReliabilityRoot 'src'
    $script:SupportRoot = Join-Path $script:ReliabilityRoot 'support'
    $script:AdapterPath = Join-Path $script:SrcRoot 'G1bLiveSeriesAdapter.ps1'
    $script:ScenarioPath = Join-Path $script:ReliabilityRoot 'scenarios\g1b-clean-baseline.v3.json'

    $script:ProductModule = Import-Module $script:ModulePath -PassThru -Force -ErrorAction Stop

    foreach ($dep in @(
        'Transport.ps1',
        'Snapshot.ps1',
        'CanonicalJson.ps1',
        'Lab.ps1',
        'G1bWatchdog.ps1',
        'TestNetwork.ps1',
        'ScenarioPlan.ps1',
        'PilotRunner.ps1',
        'PilotCustodyNative.ps1',
        'PilotOriginalProcessHandle.ps1',
        'PilotFiniteFence.ps1',
        'PilotHostAdmissionStore.ps1',
        'PilotHostAdmissionWrapper.ps1',
        'PilotGuestReservation.ps1',
        'PilotSuspendedLaunch.ps1',
        'PilotTransportAuth.ps1',
        'PilotConnectedLaunch.ps1',
        'G1bLiveSeriesAdapter.ps1'
    )) {
        . (Join-Path $script:SrcRoot $dep)
    }

    Initialize-CtsPilotCustodyNative
    Initialize-CtsPilotOriginalProcessHandleType
    Initialize-CtsPilotHostAdmissionAuthority
    Initialize-CtsPilotHostAdmissionEngine
    Initialize-CtsPilotGuestReservationType
    Initialize-CtsPilotSuspendedLaunchType
    Initialize-CtsPilotTransportAuthType
    Initialize-CtsPilotConnectedLaunchType

    if (-not ('TestStep4LinkCheck' -as [type])) {
        Add-Type -Language CSharp -ErrorAction Stop -TypeDefinition @'
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class TestStep4LinkCheck
{
    [StructLayout(LayoutKind.Sequential)]
    private struct BY_HANDLE_FILE_INFORMATION
    {
        public uint FileAttributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastAccessTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastWriteTime;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle hFile, out BY_HANDLE_FILE_INFORMATION lpFileInformation);

    public static uint GetLinkCount(string path)
    {
        using (var fs = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
        {
            BY_HANDLE_FILE_INFORMATION info;
            if (!GetFileInformationByHandle(fs.SafeFileHandle, out info))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }
            return info.NumberOfLinks;
        }
    }
}
'@
    }

    if (-not ('TestStep4MockJob' -as [type])) {
        Add-Type -Language CSharp -ErrorAction Stop -TypeDefinition @'
using System;
using System.Management.Automation;

public sealed class TestStep4MockJob : Job
{
    private readonly PowerShell ps;
    public TestStep4MockJob(PowerShell ps, string command) : base(command)
    {
        this.ps = ps;
        this.SetJobState(JobState.Running);
        ps.BeginInvoke<object, PSObject>(null, this.Output, null, ar =>
        {
            try
            {
                ps.EndInvoke(ar);
                if (ps.HadErrors && ps.Streams.Error.Count > 0)
                {
                    foreach (var err in ps.Streams.Error) this.Error.Add(err);
                    this.SetJobState(JobState.Failed);
                }
                else
                {
                    this.SetJobState(JobState.Completed);
                }
            }
            catch (Exception ex)
            {
                this.Error.Add(new ErrorRecord(ex, "TestStep4MockJobFailed", ErrorCategory.NotSpecified, null));
                this.SetJobState(JobState.Failed);
            }
            finally
            {
                try { ps.Dispose(); } catch { }
            }
        }, null);
    }
    public override bool HasMoreData { get { return this.Output.Count > 0 || this.Error.Count > 0; } }
    public override string Location { get { return "local"; } }
    public override string StatusMessage { get { return this.JobStateInfo.State.ToString(); } }
    public override void StopJob() { try { ps.Stop(); } catch { } }
    protected override void Dispose(bool disposing)
    {
        if (disposing) { try { ps.Dispose(); } catch { } }
        base.Dispose(disposing);
    }
}
'@
    }

    $script:CurrentUserSid = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $script:SystemSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    $script:AdminSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')

    $script:Ps51Exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $script:CurrentEditionExe = if ($PSVersionTable.PSEdition -eq 'Desktop') {
        $script:Ps51Exe
    } else {
        Join-Path $PSHOME 'pwsh.exe'
    }

    $script:ScratchBase = 'C:\cts-step4-adapter-scratch'
    $script:RunToken = 'run-' + [guid]::NewGuid().ToString('N').Substring(0, 16)
    $script:SuiteRoot = Join-Path $script:ScratchBase $script:RunToken
    $script:BinDir = Join-Path $script:SuiteRoot 'bin'
    $script:CreatedScratchBase = -not [IO.Directory]::Exists($script:ScratchBase)

    $script:TestRootRegKey = 'HKCU:\Software\ctsReliability-Test'
    $script:TestAnchorRegKey = 'HKCU:\Software\ctsReliability-Test\Anchor'
    $script:TestHostRegContainer = 'HKCU:\Software\ctsReliability-Test\HostEnrollment'
    $script:HadTestRootRegKey = Test-Path -LiteralPath $script:TestRootRegKey
    $script:HadTestAnchorRegKey = Test-Path -LiteralPath $script:TestAnchorRegKey
    $script:HadTestHostRegContainer = Test-Path -LiteralPath $script:TestHostRegContainer

    if ($null -eq (Get-Command Get-VM -ErrorAction SilentlyContinue)) {
        function script:Get-VM {
            param([string[]]$Name)
            throw "Offline test stub Get-VM invoked unexpectedly for '$($Name -join ',')'."
        }
        $script:CreatedGetVmStub = $true
    } else {
        $script:CreatedGetVmStub = $false
    }

    function Set-TestProtectedDirAcl {
        param([Parameter(Mandatory)][string]$Path)
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($principal in @($script:CurrentUserSid, $script:SystemSid, $script:AdminSid)) {
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                $principal, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
        }
        $di = [IO.DirectoryInfo]::new($Path)
        if ('System.IO.FileSystemAclExtensions' -as [type]) {
            [IO.FileSystemAclExtensions]::SetAccessControl($di, $acl)
        } else {
            $di.SetAccessControl($acl)
        }
    }

    function Set-TestHkcuRegistryAcl {
        param(
            [Parameter(Mandatory)][string]$FullPath,
            [Parameter(Mandatory)][System.Security.AccessControl.RegistrySecurity]$Acl
        )
        $subKey = $FullPath -replace '^HKCU:\\', ''
        $rights = [System.Security.AccessControl.RegistryRights]::ReadPermissions -bor
            [System.Security.AccessControl.RegistryRights]::ChangePermissions
        $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($subKey, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, $rights)
        if ($null -eq $k) { return }
        try { $k.SetAccessControl($Acl) } finally { $k.Dispose() }
    }

    if ($script:CreatedScratchBase) {
        $null = [IO.Directory]::CreateDirectory($script:ScratchBase)
        Set-TestProtectedDirAcl -Path $script:ScratchBase
    }
    elseif (-not (Get-Acl -LiteralPath $script:ScratchBase).AreAccessRulesProtected) {
        Set-TestProtectedDirAcl -Path $script:ScratchBase
    }
    $null = [IO.Directory]::CreateDirectory($script:SuiteRoot)
    Set-TestProtectedDirAcl -Path $script:SuiteRoot
    $null = [IO.Directory]::CreateDirectory($script:BinDir)
    Set-TestProtectedDirAcl -Path $script:BinDir

    # Compile standalone PS 5.1 C# console worker once in BeforeAll (LinkCount == 1)
    # Supports CTRL_BREAK_EVENT via Console.CancelKeyPress, prints valid Historic Connection Statistics banner, exits 0.
    $rawWorkerPath = Join-Path $script:SuiteRoot 'raw-step4-worker.exe'
    $workerCs = @'
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

public static class Step4ConsoleWorker
{
    private static volatile bool ctrlBreakSeen = false;

    public static int Main(string[] args)
    {
        int exitCode = 0;
        int sleepMs = 0;
        string markerPath = null;
        bool printBanner = false;
        bool ignoreCtrlBreak = false;
        string listenIp = null;
        int listenPort = 0;

        for (int i = 0; i < args.Length; i++)
        {
            string a = args[i];
            if (a == "--exit0") { exitCode = 0; }
            else if (a == "--exit-code" && i + 1 < args.Length) { exitCode = int.Parse(args[++i]); }
            else if (a == "--sleep-ms" && i + 1 < args.Length) { sleepMs = int.Parse(args[++i]); }
            else if (a == "--marker" && i + 1 < args.Length) { markerPath = args[++i]; }
            else if (a == "--banner") { printBanner = true; }
            else if (a == "--ignore-ctrl-break") { ignoreCtrlBreak = true; }
            else if (a == "--listen" && i + 2 < args.Length)
            {
                listenIp = args[++i];
                listenPort = int.Parse(args[++i]);
            }
        }

        Console.CancelKeyPress += delegate(object sender, ConsoleCancelEventArgs e)
        {
            if (ignoreCtrlBreak)
            {
                e.Cancel = true;
            }
            else
            {
                ctrlBreakSeen = true;
                e.Cancel = true;
            }
        };

        TcpListener listener = null;
        try
        {
            if (!string.IsNullOrEmpty(listenIp) && listenPort > 0)
            {
                listener = new TcpListener(IPAddress.Parse(listenIp), listenPort);
                listener.Start();
            }
            if (!string.IsNullOrEmpty(markerPath))
            {
                File.WriteAllText(markerPath, "started:" + System.Diagnostics.Process.GetCurrentProcess().Id.ToString(), Encoding.UTF8);
            }

            if (sleepMs > 0)
            {
                int waited = 0;
                while (waited < sleepMs)
                {
                    if (ctrlBreakSeen) break;
                    if (listener != null && listener.Pending())
                    {
                        try { using (TcpClient accepted = listener.AcceptTcpClient()) { } } catch { }
                    }
                    int step = Math.Min(25, sleepMs - waited);
                    Thread.Sleep(step);
                    waited += step;
                }
            }

            if (printBanner)
            {
                Console.WriteLine("ctsTraffic step4 test banner start");
                Console.WriteLine("Historic Connection Statistics (all connections over the complete lifetime)");
                Console.WriteLine("SuccessfulConnections [8] NetworkErrors [0] ProtocolErrors [0]");
                Console.WriteLine("Total Bytes Recv : 1024");
                Console.WriteLine("Total Bytes Sent : 1024");
                Console.WriteLine("Total Time : 100 ms.");
                Console.Out.Flush();
                Console.Error.WriteLine("step4-stderr-line");
                Console.Error.Flush();
            }
        }
        finally
        {
            if (listener != null) { try { listener.Stop(); } catch { } }
        }
        return exitCode;
    }
}
'@
    $compileScript = @"
`$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
$workerCs
'@ -OutputType ConsoleApplication -OutputAssembly '$($rawWorkerPath.Replace("'", "''"))' -ErrorAction Stop
"@
    $compileEnc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($compileScript))
    $compileOut = & $script:Ps51Exe -NoLogo -NoProfile -NonInteractive -EncodedCommand $compileEnc 2>&1
    if ($LASTEXITCODE -ne 0 -or -not [IO.File]::Exists($rawWorkerPath)) {
        throw "Failed to compile Step4ConsoleWorker.exe (exit $LASTEXITCODE): $($compileOut | Out-String)"
    }

    $script:WorkerExePath = Join-Path $script:BinDir 'Step4ConsoleWorker.exe'
    $workerBytes = [IO.File]::ReadAllBytes($rawWorkerPath)
    [IO.File]::Delete($rawWorkerPath)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $script:WorkerSha256 = ([BitConverter]::ToString($sha.ComputeHash($workerBytes))).Replace('-', '').ToUpperInvariant()
    }
    finally { $sha.Dispose() }

    $mutableWorker = New-CtsPilotProtectedMutableFile -TrustedRoot $script:BinDir -FilePath $script:WorkerExePath -RequireAdminOwner:$false
    try {
        $ws = $mutableWorker.BorrowStream()
        $ws.Write($workerBytes, 0, $workerBytes.Length)
        $ws.Flush($true)
        $wid = $mutableWorker.IdentityReceipt
        $script:WorkerReceipt = @{
            VolumeGuid      = [string]$wid.VolumeGuid
            DirectoryFileId = [string]$wid.DirectoryFileId
            FileId          = [string]$wid.FileId
            ByteLength      = [long]$workerBytes.Length
            Sha256          = $script:WorkerSha256
        }
    }
    finally { $mutableWorker.Dispose() }

    if ([TestStep4LinkCheck]::GetLinkCount($script:WorkerExePath) -ne 1) {
        throw 'Worker executable LinkCount must be 1.'
    }

    function New-Step4V2SnapshotFixture {
        param([string]$LabRoot = 'C:\ctsReliability')
        $def = @{
            labId      = 'ctsrel-v1'
            namePrefix = 'ctsRel'
            management = @{ switchName = 'ctsRel-Mgmt'; subnet = '192.168.250.0/24'; hostAddress = '192.168.250.254' }
            test       = @{ ipv4Prefix = 24; ipv6Prefix = 64 }
        }
        $topo = Get-CtsLabTopology -Definition $def -VmCount 2
        $abId = '10000000-0000-4000-8000-000000000001'
        $mgmtId = '10000000-0000-4000-8000-000000000002'
        $hostVms = @(
            foreach ($vm in $topo.Vms) {
                [ordered]@{
                    name            = $vm.Name
                    id              = ('20000000-0000-4000-8000-00000000000{0}' -f $vm.Number)
                    state           = 'Running'
                    networkAdapters = @(
                        [ordered]@{ name = $vm.MgmtNic.Name; macAddress = $vm.MgmtNic.MacAddress; switchName = $vm.MgmtNic.SwitchName; switchId = $mgmtId; vlanMode = 'Untagged'; accessVlanId = 0 }
                        [ordered]@{ name = $vm.TestNics[0].Name; macAddress = $vm.TestNics[0].MacAddress; switchName = $vm.TestNics[0].SwitchName; switchId = $abId; vlanMode = 'Untagged'; accessVlanId = 0 }
                    )
                }
            }
        )
        $invSec = {
            param($d)
            [ordered]@{ status = 'ok'; source = 'fixture'; capturedUtc = '2026-12-23T00:00:01Z'; data = $d }
        }
        $devices = @(
            [ordered]@{
                deviceId = 'STEP4-HOST'; role = 'host'; vmName = $null; channel = 'local'; status = 'complete'; reason = $null
                inventory = @{
                    sections = @{
                        hyperV = (& $invSec ([ordered]@{
                            switches     = @(
                                [ordered]@{ name = $topo.Management.SwitchName; id = $mgmtId; switchType = 'Internal'; netAdapterInterfaceDescription = ''; physicalAdapterBound = $false }
                                [ordered]@{ name = $topo.Links[0].SwitchName; id = $abId; switchType = 'Private'; netAdapterInterfaceDescription = $null; physicalAdapterBound = $false }
                            )
                            hostVnics    = @(@{ name = 'Management'; switchName = $topo.Management.SwitchName; macAddress = '00155DCE00FE' })
                            vms          = $hostVms
                            missingVms   = @()
                            otherVmNames = @()
                        }))
                    }
                }
            }
        )
        foreach ($vm in $topo.Vms) {
            $nic = $vm.TestNics[0]
            $devices += [ordered]@{
                deviceId = $vm.ComputerName; role = 'guest'; vmName = $vm.Name; channel = 'Direct'; status = 'complete'; reason = $null
                inventory = @{
                    sections = [ordered]@{
                        identity    = (& $invSec @{
                            computerName = $vm.ComputerName; osCaption = 'Microsoft Windows 11 Pro'; osBuild = '26300'
                            processorArchitecture = 'AMD64'; osArchitecture = '64-bit'; editionId = 'Professional'
                        })
                        adapters    = (& $invSec @(
                            [ordered]@{ name = 'Ethernet'; macAddress = ($vm.MgmtNic.MacAddress -replace '(..)(?!$)', '$1-'); ifIndex = 4 }
                            [ordered]@{ name = 'Ethernet 2'; macAddress = ($nic.MacAddress -replace '(..)(?!$)', '$1-'); ifIndex = 5 }
                        ))
                        ipAddresses = (& $invSec @(
                            [ordered]@{ interfaceAlias = 'Ethernet'; addressFamily = 'IPv4'; ipAddress = $vm.MgmtNic.IPv4Address; prefixLength = $vm.MgmtNic.IPv4Prefix; addressState = 'Preferred' }
                            [ordered]@{ interfaceAlias = 'Ethernet 2'; addressFamily = 'IPv4'; ipAddress = $nic.IPv4Address; prefixLength = $nic.IPv4Prefix; addressState = 'Preferred' }
                        ))
                        verifier    = (& $invSec ([ordered]@{
                            applicationVerifierScanComplete = $true
                            applicationVerifierImages       = @()
                            driverVerifierDrivers           = $null
                            driverVerifierLevel             = $null
                            driverVerifierSettings          = @('Verifier Flags: 0x00000000', '', 'No drivers are currently verified.')
                            driverVerifierActive            = @('No drivers are currently verified.')
                        }))
                    }
                }
            }
        }
        $snap = [ordered]@{
            schemaVersion   = 1
            snapshotId      = 'snap-20261223T000000Z-STEP4-HOST'
            labId           = $topo.LabId
            captureStartUtc = '2026-12-23T00:00:00Z'
            captureEndUtc   = '2026-12-23T00:00:02Z'
            hostOnly        = $false
            complete        = $true
            topology        = $topo
            devices         = $devices
            errors          = @()
        }
        $bytes = [Text.Encoding]::UTF8.GetBytes(($snap | ConvertTo-Json -Depth 30))
        $defObj = [pscustomobject]@{
            schemaVersion = 1
            labId         = 'ctsrel-v1'
            namePrefix    = 'ctsRel'
            labRoot       = $LabRoot
            management    = [pscustomobject]$def.management
            test          = [pscustomobject]@{ ipv4Prefix = 24; ipv6Prefix = 64; ctsTrafficPort = 4444 }
            guest         = [pscustomobject]@{ rootPath = 'C:\ctsReliability' }
        }
        return [pscustomobject]@{
            Definition    = $defObj
            SnapshotBytes = $bytes
            Topology      = $topo
        }
    }

    function New-TestSnapshotPairLocal {
        param(
            [Parameter(Mandatory)][string]$PointName,
            [Parameter(Mandatory)][long]$ElapsedMs,
            $Quiescence = $null,
            [string]$ServerBootId = 'boot-server-1',
            [string]$ClientBootId = 'boot-client-1',
            [long]$ServerPid = 5150,
            [int]$WorkIndex = 0
        )
        $isS = $PointName -cmatch '\AS[0-5]\z'
        $commonTags = @(
            @{
                Tag = 'TcpE'; PagedAllocs = 100; PagedFrees = 90; PagedDiff = 10; PagedUsed = 4096
                NonPagedAllocs = 200; NonPagedFrees = 180; NonPagedDiff = 20; NonPagedUsed = 8192
            }
        )
        $srvArgs = @{
            CapturePoint  = $PointName; DeviceId = 'CTSREL-A'; Role = 'server'; ElapsedMs = $ElapsedMs; BootId = $ServerBootId
            PoolTags      = $commonTags
            PoolTotals    = @{ pagedBytes = 104857600L; nonPagedBytes = 52428800L }
            SystemMemory  = @{ committedBytes = 536870912L; availableBytes = 2147483648L }
            SystemObjects = @{ handleCount = 24000L; processCount = 75L; threadCount = 850L }
            ServerProcess = @{ pid = $ServerPid; privateBytes = 12582912L; workingSetBytes = 16777216L; handleCount = 110L; threadCount = 10L }
            NetworkState  = @{ tcpStates = @{ Listen = 1L; Established = 0L }; residualNonListenerTestPortCount = 0L }
        }
        $cliArgs = @{
            CapturePoint  = $PointName; DeviceId = 'CTSREL-B'; Role = 'client'; ElapsedMs = $ElapsedMs; BootId = $ClientBootId
            PoolTags      = $commonTags
            PoolTotals    = @{ pagedBytes = 94371840L; nonPagedBytes = 41943040L }
            SystemMemory  = @{ committedBytes = 402653184L; availableBytes = 2684354560L }
            SystemObjects = @{ handleCount = 21000L; processCount = 65L; threadCount = 720L }
            NetworkState  = @{ tcpStates = @{ Established = 0L }; residualNonListenerTestPortCount = 0L }
        }
        if ($isS) {
            $work = @{
                completedConnections = 1000L + ($WorkIndex * 1000L)
                bytesSent            = 536870912L + ($WorkIndex * 536870912L)
                bytesRecv            = 536870912L + ($WorkIndex * 536870912L)
            }
            $srvArgs['Quiescence'] = $Quiescence
            $cliArgs['Quiescence'] = $Quiescence
            $srvArgs['CumulativeWork'] = $work
            $cliArgs['CumulativeWork'] = $work
        }
        return @{
            server = (New-CtsG1bSnapshotBundle @srvArgs)
            client = (New-CtsG1bSnapshotBundle @cliArgs)
        }
    }

    function Assert-TestProcessNotRunning {
        param([Parameter(Mandatory)][uint32]$ProcessId)
        $p = $null
        try { $p = [Diagnostics.Process]::GetProcessById([int]$ProcessId) }
        catch [ArgumentException] { return }
        try {
            if (-not $p.HasExited) {
                throw "Surviving test process PID $ProcessId did not exit."
            }
        }
        finally { $p.Dispose() }
    }
}

BeforeEach {
    $caseToken = 'case-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
    $case = @{
        Token       = $caseToken
        Work        = Join-Path $script:SuiteRoot $caseToken
        Singleton   = "$($script:TestHostRegContainer)\$caseToken"
        Singletons  = [Collections.Generic.List[string]]::new()
        AnchorPaths = [Collections.Generic.List[string]]::new()
        KeyNames    = [Collections.Generic.List[string]]::new()
        Disposables = [Collections.Generic.List[object]]::new()
        Runspaces   = [Collections.Generic.List[System.Management.Automation.Runspaces.Runspace]]::new()
        Procs       = [Collections.Generic.List[Diagnostics.Process]]::new()
        Pids        = [Collections.Generic.List[uint32]]::new()
    }
    $null = [IO.Directory]::CreateDirectory($case.Work)
    Set-TestProtectedDirAcl -Path $case.Work
}

AfterEach {
    # S15 tests capture into a global; remove it here so a failing test does not leak it.
    Remove-Variable -Name S15Cap -Scope Global -ErrorAction Ignore
    if ($null -eq $case) { return }
    try {
        foreach ($p in $case.Procs) {
            try {
                if ($null -ne $p -and -not $p.HasExited) {
                    $null = $p.WaitForExit(3000)
                    if (-not $p.HasExited) { $p.Kill(); $null = $p.WaitForExit(5000) }
                }
            }
            catch { }
            try { if ($null -ne $p) { $p.Dispose() } } catch { }
        }
        for ($i = $case.Disposables.Count - 1; $i -ge 0; $i--) {
            try { if ($null -ne $case.Disposables[$i]) { $case.Disposables[$i].Dispose() } } catch { }
        }
        foreach ($rs in $case.Runspaces) {
            try { $rs.Close(); $rs.Dispose() } catch { }
        }
        [GC]::Collect()
        [GC]::WaitForPendingFinalizers()
        [GC]::Collect()
        foreach ($procId in $case.Pids) {
            try {
                $cp = [Diagnostics.Process]::GetProcessById([int]$procId)
                if (-not $cp.HasExited) { $cp.Kill(); $null = $cp.WaitForExit(3000) }
                $cp.Dispose()
            } catch { }
            Assert-TestProcessNotRunning -ProcessId $procId
        }
    }
    finally {
        try {
            foreach ($sPath in $case.Singletons) {
                if (Test-Path -LiteralPath $sPath) {
                    $acl = New-Object System.Security.AccessControl.RegistrySecurity
                    $acl.SetAccessRuleProtection($true, $false)
                    $acl.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule(
                        $script:CurrentUserSid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
                    Set-TestHkcuRegistryAcl -FullPath $sPath -Acl $acl
                    Remove-Item -LiteralPath $sPath -Recurse -Force -ErrorAction Stop
                }
                (Test-Path -LiteralPath $sPath) | Should -BeFalse
            }
        }
        finally {
            try {
                foreach ($aPath in $case.AnchorPaths) {
                    if ($aPath -cnotmatch '\AHKCU:\\Software\\ctsReliability-Test\\Anchor\\[0-9a-f]{32}\z') {
                        throw "Refusing anchor cleanup outside test grammar: $aPath"
                    }
                    if (Test-Path -LiteralPath $aPath) {
                        $acl = New-Object System.Security.AccessControl.RegistrySecurity
                        $acl.SetAccessRuleProtection($true, $false)
                        $acl.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule(
                            $script:CurrentUserSid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
                        Set-TestHkcuRegistryAcl -FullPath $aPath -Acl $acl
                        Remove-Item -LiteralPath $aPath -Recurse -Force -ErrorAction Stop
                    }
                    (Test-Path -LiteralPath $aPath) | Should -BeFalse
                }
            }
            finally {
                try {
                    foreach ($kn in $case.KeyNames) {
                        if ([Security.Cryptography.CngKey]::Exists(
                                $kn,
                                [Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider,
                                [Security.Cryptography.CngKeyOpenOptions]::None)) {
                            Remove-CtsPilotPersistedAuthoritySigner -KeyName $kn -RequireMachineScope:$false
                        }
                        [Security.Cryptography.CngKey]::Exists(
                            $kn,
                            [Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider,
                            [Security.Cryptography.CngKeyOpenOptions]::None) | Should -BeFalse
                    }
                }
                finally {
                    [GC]::Collect()
                    [GC]::WaitForPendingFinalizers()
                    if ([IO.Directory]::Exists($case.Work)) {
                        [IO.Directory]::Delete($case.Work, $true)
                    }
                    [IO.Directory]::Exists($case.Work) | Should -BeFalse
                }
            }
        }
    }
}

AfterAll {
    try {
        if ($script:CreatedGetVmStub) {
            Remove-Item Function:\script:Get-VM -ErrorAction SilentlyContinue
        }
        if (-not $script:HadTestHostRegContainer -and (Test-Path -LiteralPath $script:TestHostRegContainer)) {
            if (@(Get-ChildItem -LiteralPath $script:TestHostRegContainer -ErrorAction SilentlyContinue).Count -eq 0) {
                Remove-Item -LiteralPath $script:TestHostRegContainer -Force -ErrorAction SilentlyContinue
            }
        }
        if (-not $script:HadTestAnchorRegKey -and (Test-Path -LiteralPath $script:TestAnchorRegKey)) {
            if (@(Get-ChildItem -LiteralPath $script:TestAnchorRegKey -ErrorAction SilentlyContinue).Count -eq 0) {
                Remove-Item -LiteralPath $script:TestAnchorRegKey -Force -ErrorAction SilentlyContinue
            }
        }
        if (-not $script:HadTestRootRegKey -and (Test-Path -LiteralPath $script:TestRootRegKey)) {
            if (@(Get-ChildItem -LiteralPath $script:TestRootRegKey -ErrorAction SilentlyContinue).Count -eq 0) {
                Remove-Item -LiteralPath $script:TestRootRegKey -Force -ErrorAction SilentlyContinue
            }
        }
    }
    finally {
        # Nested so that a failing cleanup or reimport cannot skip the other.
        try {
            [GC]::Collect()
            [GC]::WaitForPendingFinalizers()
            if ($null -ne $script:SuiteRoot -and [IO.Directory]::Exists($script:SuiteRoot)) {
                [IO.Directory]::Delete($script:SuiteRoot, $true)
            }
            if ($script:CreatedScratchBase -and [IO.Directory]::Exists($script:ScratchBase)) {
                if (@([IO.Directory]::GetFileSystemEntries($script:ScratchBase)).Count -eq 0) {
                    [IO.Directory]::Delete($script:ScratchBase, $false)
                }
            }
        }
        finally {
            # BeforeAll dot-sources src\*.ps1, which redefines the module's PowerShell classes with methods
            # bound to this Pester scope; that scope is discarded, so later files that reuse the loaded
            # module would fail to resolve module functions from those classes. Reimport restores them.
            Import-Module $script:ModulePath -Force -ErrorAction Stop
        }
    }
}

Context 'Module & Legacy Invariants' {
    It 'pins the exact 76-name export list of CtsReliability.psm1 (including Get-CtsTestAddressPlan) with 0 G1bLive* exports' {
        $expectedExports = @(
            'Compare-CtsPoolTagSnapshot', 'Compare-CtsSnapshot', 'Compare-CtsVersion',
            'ConvertTo-CtsGuestFirewallPortSpec', 'ConvertTo-CtsSnapshotReport', 'Copy-CtsFromGuest',
            'Copy-CtsToGuest', 'Get-CtsDebuggerCacheEntry', 'Get-CtsDebuggerPackageScript',
            'Get-CtsDeviceInventory', 'Get-CtsDeviceInventoryScript',
            'Get-CtsG1bLeakSeriesAnalysis', 'Get-CtsGuestBcdDebugState', 'Get-CtsGuestClockPlan',
            'Get-CtsGuestConfigScript', 'Get-CtsGuestConfiguration', 'Get-CtsGuestFirewallRules',
            'Get-CtsGuestFirewallStaleRuleNames', 'Get-CtsGuestNicAddresses', 'Get-CtsHostArchitecture',
            'Get-CtsHyperVInventory', 'Get-CtsHyperVState', 'Get-CtsIsoCacheEntry',
            'Get-CtsLabDefinition', 'Get-CtsLabTopology', 'Get-CtsMsiProperty',
            'Get-CtsOwnershipJournal', 'Get-CtsPilotGuestSample', 'Get-CtsPilotLiveBinary',
            'Get-CtsPoolTagSnapshot', 'Get-CtsProvisionPlan', 'Get-CtsSettingsEvidenceFindings',
            'Get-CtsStoredCredential', 'Get-CtsTestAddressPlan', 'Get-CtsTestNetworkPlan',
            'Get-CtsTrafficTcpConnectionResults', 'Get-CtsTrafficTcpStatus', 'Get-CtsTrafficTcpSummary',
            'Get-CtsWindowsIso', 'Install-CtsDebuggerPackage', 'Invoke-CtsBugcheckCaptureTest',
            'Invoke-CtsG1bIdleNoiseSchedule', 'Invoke-CtsG1bOfflineSeries', 'Invoke-CtsGuestCommand',
            'Invoke-CtsGuestConfiguration', 'Invoke-CtsLabProvision', 'New-CtsG1bSnapshotBundle',
            'New-CtsGoldenImage', 'New-CtsGuestSession', 'New-CtsSnapshot',
            'New-CtsUnattendXml', 'Remove-CtsStoredCredential', 'Resolve-CtsScenarioPlan',
            'Resolve-CtsTestEndpoint', 'Save-CtsGuestClockPlan', 'Save-CtsTestNetworkPlan',
            'Set-CtsGuestClock', 'Set-CtsLocalConfig', 'Set-CtsStoredCredential',
            'Set-CtsTestNetwork', 'Test-CtsElevated', 'Test-CtsExternalIsolation',
            'Test-CtsG1bQuiescence', 'Test-CtsGuestClock', 'Test-CtsGuestFirewallPortSpec',
            'Test-CtsGuestIsHyperVHost', 'Test-CtsOwnedFirewallRuleName', 'Test-CtsPilotGuestSample',
            'Test-CtsPilotPreflight', 'Test-CtsPilotRunReview', 'Test-CtsScenario',
            'Test-CtsSnapshot', 'Test-CtsSubnetOverlap', 'Test-CtsTestNetwork',
            'Update-CtsDebuggerCache', 'Write-CtsLogEntry'
        )
        $expectedExports.Count | Should -Be 76
        $script:ProductModule.ExportedCommands.Count | Should -Be 76
        $diff = @(Compare-Object -ReferenceObject $expectedExports -DifferenceObject @($script:ProductModule.ExportedCommands.Keys) -CaseSensitive)
        ($diff | ForEach-Object { '{0}{1}' -f $_.SideIndicator, $_.InputObject }) -join ',' | Should -BeNullOrEmpty -Because 'any added, removed or renamed export must be a deliberate change to this pinned list'
        $script:ProductModule.ExportedCommands.ContainsKey('Get-CtsTestAddressPlan') | Should -BeTrue
        @($script:ProductModule.ExportedCommands.Keys | Where-Object { $_ -like '*G1bLive*' }).Count | Should -Be 0
        @($script:ProductModule.ExportedCommands.Keys | Where-Object { $_ -like '*PilotConnected*' }).Count | Should -Be 0
    }

    It 'has zero D: occurrences in src\G1bLiveSeriesAdapter.ps1 and defines internal functions without I/O on dot-source' {
        $raw = Get-Content -LiteralPath $script:AdapterPath -Raw -Encoding UTF8
        [regex]::Matches($raw, '(?i)(?<![A-Za-z0-9_])D:').Count | Should -Be 0

        foreach ($fn in @(
            'New-CtsG1bLiveClock',
            'ConvertTo-CtsG1bLiveCanonicalApproval',
            'New-CtsG1bLiveApproval',
            'Test-CtsG1bLiveApproval',
            'Invoke-CtsG1bDirectJob',
            'Get-CtsG1bHostResourceTelemetry',
            'Get-CtsG1bLiveSnapshotBundle',
            'Get-CtsG1bLiveClientSample',
            'Test-CtsG1bLiveQuiescence',
            'Test-CtsG1bLiveHealth',
            'Copy-CtsG1bGuestFileVerified',
            'New-CtsG1bLiveAdapters',
            'Invoke-CtsG1bLiveSeries',
            'Invoke-CtsG1bLiveFailureCleanupRehearsal'
        )) {
            (Get-Command -Name $fn -ErrorAction SilentlyContinue) | Should -Not -BeNullOrEmpty
        }
    }
}

Context 'Opt-in CreateNewProcessGroup + StdoutPath/StderrPath & Graceful CTRL_BREAK_EVENT' {
    It 'delivers CTRL_BREAK_EVENT cleanly via NamedPipe PilotConnectedGuardian without interrupting Guardian, parses summary, and releases stdout/stderr handles' {
        $guestDir = Join-Path $case.Work 'guest-ctrlbreak'
        $workDir = Join-Path $case.Work 'work-ctrlbreak'
        $null = [IO.Directory]::CreateDirectory($guestDir)
        Set-TestProtectedDirAcl -Path $guestDir
        $null = [IO.Directory]::CreateDirectory($workDir)
        Set-TestProtectedDirAcl -Path $workDir

        $markerPath = Join-Path $workDir 'child-ready.marker'
        $stdoutPath = Join-Path $workDir 'server-stdout.txt'
        $stderrPath = Join-Path $workDir 'server-stderr.txt'
        $childArgs = @('--marker', $markerPath, '--sleep-ms', '60000', '--banner', '--exit0')
        $childEnv = [hashtable]::new([StringComparer]::OrdinalIgnoreCase)
        $childEnv['SystemRoot'] = 'C:\Windows'
        $childEnv['WINDIR'] = 'C:\Windows'
        $childEnv['SystemDrive'] = 'C:'
        $childEnv['PATH'] = 'C:\Windows\System32;C:\Windows'

        $specPlain = New-CtsPilotLaunchSpec -ApplicationPath $script:WorkerExePath -Arguments ($childArgs -join ' ') -WorkingDirectory $workDir -EnvironmentVariables $childEnv
        $specOptIn = New-CtsPilotLaunchSpec -ApplicationPath $script:WorkerExePath -Arguments ($childArgs -join ' ') -WorkingDirectory $workDir -EnvironmentVariables $childEnv
        $specOptIn.SpecSha256 | Should -BeExactly $specPlain.SpecSha256

        $runId = [guid]::NewGuid()
        $attemptId = [guid]::NewGuid()
        $vmId = [guid]::NewGuid()
        $bootId = [guid]::NewGuid()
        $guardianPin = [guid]::NewGuid()
        $reservationId = [guid]::NewGuid()
        $hostInstallId = [guid]::NewGuid()
        $guestInstallId = [guid]::NewGuid()

        $manifest = Get-CtsPilotConnectedDependencyManifest
        $secObj = New-CtsPilotGuardianSecret -VmId $vmId -GuardianPin $guardianPin
        $case.Disposables.Add($secObj)
        $secBytes = $secObj.Secret
        try { $secB64 = [Convert]::ToBase64String($secBytes) } finally { [Array]::Clear($secBytes, 0, $secBytes.Length) }

        $pipeName = 'ctsPilotGuardian-' + ([guid]::NewGuid().ToString('N'))
        $roleBinding = @{
            HostInstallation  = $hostInstallId.ToString('D')
            GuestInstallation = $guestInstallId.ToString('D')
            Run               = $runId.ToString('D')
            Attempt           = $attemptId.ToString('D')
            Epoch             = 1L
            Role              = 'Server'
            Vm                = $vmId.ToString('D')
            Boot              = $bootId.ToString('D')
            SpecHash          = $specOptIn.SpecSha256
            ExecutableHash    = $script:WorkerSha256
            GuardianPin       = $guardianPin.ToString('D')
            Reservation       = $reservationId.ToString('D')
        }
        $specTemplate = @{
            version                = 1
            role                   = 'Server'
            runId                  = $runId.ToString('D')
            attemptId              = $attemptId.ToString('D')
            epoch                  = 1L
            vmId                   = $vmId.ToString('D')
            bootId                 = $bootId.ToString('D')
            guardianPin            = $guardianPin.ToString('D')
            reservationId          = $reservationId.ToString('D')
            hostInstallation       = $hostInstallId.ToString('D')
            guestInstallation      = $guestInstallId.ToString('D')
            specHash               = $specOptIn.SpecSha256
            executableHash         = $script:WorkerSha256
            executablePath         = $script:WorkerExePath
            workingDirectory       = $workDir
            arguments              = $childArgs
            environmentVariables   = $childEnv
            createNewProcessGroup  = $true
            stdoutPath             = $stdoutPath
            stderrPath             = $stderrPath
            scriptHashes           = $manifest.Hashes
            requireAdminOwner      = $false
            strictVolumeRootAcl    = $false
            pipeMode               = 'NamedPipe'
            pipeName               = $pipeName
            minimumFreeMemoryBytes = 104857600L
            minimumFreeDiskBytes   = 1073741824L
            gracefulStopTimeoutMs  = 5000
            maxLeaseMs             = 60000L
            maxListenerAgeMs       = 15000L
        }

        $staged = & $script:CtsPilotConnectedGuestStageScript `
            $guestDir $manifest.Base64Files $manifest.Hashes $secB64 $secObj.SecretSha256 `
            $specTemplate $roleBinding $false $false $script:WorkerExePath $script:WorkerSha256

        $hostSec = $secObj.Secret
        try {
            $hostAuth = New-CtsPilotPeerAuthSession -SharedSecret $hostSec -Role 'Host' -Direction 'Server' `
                -RunId $runId -AttemptId $attemptId -Epoch 1L -VmId $vmId -BootId $bootId -GuardianPin $guardianPin
        }
        finally { [Array]::Clear($hostSec, 0, $hostSec.Length) }
        $case.Disposables.Add($hostAuth)

        $psi = [Diagnostics.ProcessStartInfo]::new()
        $psi.FileName = $script:CurrentEditionExe
        $psi.Arguments = "-NoLogo -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File `"$($staged.GuardianScriptPath)`" -SpecPath `"$($staged.SpecPath)`""
        $psi.WorkingDirectory = $staged.BundleDirectory
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true

        $proc = [Diagnostics.Process]::Start($psi)
        $case.Procs.Add($proc)
        $case.Pids.Add([uint32]$proc.Id)

        $pipeClient = [System.IO.Pipes.NamedPipeClientStream]::new('.', $pipeName, [System.IO.Pipes.PipeDirection]::InOut, [System.IO.Pipes.PipeOptions]::None)
        $case.Disposables.Add($pipeClient)
        $pipeClient.Connect(30000)

        $utf8NoBom = [Text.UTF8Encoding]::new($false)
        $writer = [IO.StreamWriter]::new($pipeClient, $utf8NoBom, 65536, $true)
        $reader = [IO.StreamReader]::new($pipeClient, $utf8NoBom, $false, 65536, $true)
        $case.Disposables.Add($writer)
        $case.Disposables.Add($reader)
        $localConn = @{ Writer = $writer; Reader = $reader }

        $null = Invoke-CtsPilotConnectedAuthHandshake -HostAuthSession $hostAuth -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $localConn

        $useRec = @{
            Disposition          = 'Recorded'
            Kind                 = 'Use'
            RecordId             = ([guid]::NewGuid()).ToString('D')
            StoreId              = ([guid]::NewGuid()).ToString('D')
            HostInstallation     = $hostInstallId.ToString('D')
            SupervisorPin        = ([guid]::NewGuid()).ToString('D')
            Sequence             = [long]3
            TailHash             = ('A' * 64)
            AuthorityModel       = 'CallerSuppliedOfflineContract'
            AntiRollbackBoundary = 'LocalCrashAndJournalTruncationOnly'
            Binding              = @{ Binding = $roleBinding; Start = $null }
        }
        $useRec.Binding.Start = $useRec.RecordId

        $null = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $hostAuth -FrameType 'Claim' `
            -Body @{ hostUseReceipt = $useRec; leaseDurationMs = 30000 } -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $localConn

        $launchResp = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $hostAuth -FrameType 'SpendAndLaunch' `
            -Body @{ startId = $useRec.RecordId; childPin = ([guid]::NewGuid()).ToString('D'); hostUseReceipt = $useRec } `
            -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $localConn
        $childPid = [uint32]$launchResp.Body.childProcessId
        $case.Pids.Add($childPid)

        $sw = [Diagnostics.Stopwatch]::StartNew()
        while (-not [IO.File]::Exists($markerPath) -and $sw.ElapsedMilliseconds -lt 5000) {
            Start-Sleep -Milliseconds 20
        }
        [IO.File]::Exists($markerPath) | Should -BeTrue

        $stopResp = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $hostAuth -FrameType 'StopChild' `
            -Body @{ mode = 'Graceful'; reason = 'StopRequested' } -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $localConn
        $stopResp.FrameType | Should -BeExactly 'StopCompleted'
        $stopResp.Body.stopRequested | Should -BeTrue
        $stopResp.Body.stopDelivered | Should -BeTrue
        $stopResp.Body.childExitCode | Should -Be 0
        $proc.HasExited | Should -BeFalse

        # Prove parent stdout/stderr handles are closed before Guardian Shutdown
        $exclusiveOut = [IO.File]::Open($stdoutPath, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
        $exclusiveOut.Dispose()
        $exclusiveErr = [IO.File]::Open($stderrPath, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
        $exclusiveErr.Dispose()

        $summary = Get-CtsTrafficTcpSummary -Path $stdoutPath
        $summary.Found | Should -BeTrue
        $summary.Complete | Should -BeTrue
        $summary.Issue | Should -BeNullOrEmpty
        (Get-Content -LiteralPath $stderrPath -Raw) | Should -Match 'step4-stderr-line'

        $finalResp = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $hostAuth -FrameType 'Shutdown' `
            -Body @{} -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $localConn
        $finalResp.FrameType | Should -BeExactly 'FinalResult'
        $finalResp.Body.ChildExitCode | Should -Be 0
        $finalResp.Body.StopRequested | Should -BeTrue
        $finalResp.Body.StopDelivered | Should -BeTrue

        $proc.WaitForExit(10000) | Should -BeTrue
        Assert-TestProcessNotRunning -ProcessId $childPid
        Assert-TestProcessNotRunning -ProcessId ([uint32]$proc.Id)
    }

    It 'rejects StdoutPath/StderrPath outside WorkingDirectory, duplicate paths, and missing pair fail-closed' {
        $workDir = Join-Path $case.Work 'work-reject'
        $outsideDir = Join-Path $case.Work 'outside'
        $null = [IO.Directory]::CreateDirectory($workDir)
        Set-TestProtectedDirAcl -Path $workDir
        $null = [IO.Directory]::CreateDirectory($outsideDir)
        Set-TestProtectedDirAcl -Path $outsideDir

        $childEnv = [hashtable]::new([StringComparer]::OrdinalIgnoreCase)
        $childEnv['SystemRoot'] = 'C:\Windows'
        $launchSpec = New-CtsPilotLaunchSpec -ApplicationPath $script:WorkerExePath -Arguments '--exit0' -WorkingDirectory $workDir -EnvironmentVariables $childEnv
        $custody = Open-CtsPilotVerifiedExecutable -TrustedRoot $script:BinDir -FilePath $script:WorkerExePath -Receipt $script:WorkerReceipt -RequireAdminOwner:$false
        $case.Disposables.Add($custody)

        $newBinding = {
            $b = [CtsFiniteBinding]::new()
            $b.Run = [guid]::NewGuid(); $b.Attempt = [guid]::NewGuid(); $b.Epoch = 1L
            $b.Role = [CtsFiniteRole]::Server; $b.Vm = [guid]::NewGuid(); $b.Boot = [guid]::NewGuid()
            $b.SpecHash = $launchSpec.SpecSha256; $b.ExecutableHash = $script:WorkerSha256
            $b.GuardianPin = [guid]::NewGuid(); $b.Reservation = [guid]::NewGuid()
            $b
        }

        # Outside WorkingDirectory (StdoutPath)
        {
            Start-CtsPilotSuspendedSession -Custody $custody -LaunchSpec $launchSpec -RoleBinding (& $newBinding) `
                -StartId ([guid]::NewGuid()) -ChildPin ([guid]::NewGuid()) `
                -StdoutPath (Join-Path $outsideDir 'out.txt') -StderrPath (Join-Path $workDir 'err.txt')
        } | Should -Throw -ErrorId 'PilotSuspendedLaunchInvalidArgument*'

        # Outside WorkingDirectory (StderrPath)
        {
            Start-CtsPilotSuspendedSession -Custody $custody -LaunchSpec $launchSpec -RoleBinding (& $newBinding) `
                -StartId ([guid]::NewGuid()) -ChildPin ([guid]::NewGuid()) `
                -StdoutPath (Join-Path $workDir 'out.txt') -StderrPath (Join-Path $outsideDir 'err.txt')
        } | Should -Throw -ErrorId 'PilotSuspendedLaunchInvalidArgument*'

        # Duplicate StdoutPath == StderrPath
        {
            Start-CtsPilotSuspendedSession -Custody $custody -LaunchSpec $launchSpec -RoleBinding (& $newBinding) `
                -StartId ([guid]::NewGuid()) -ChildPin ([guid]::NewGuid()) `
                -StdoutPath (Join-Path $workDir 'same.txt') -StderrPath (Join-Path $workDir 'SAME.txt')
        } | Should -Throw -ErrorId 'PilotSuspendedLaunchInvalidArgument*'

        # Missing pair (only StdoutPath or only StderrPath)
        {
            Start-CtsPilotSuspendedSession -Custody $custody -LaunchSpec $launchSpec -RoleBinding (& $newBinding) `
                -StartId ([guid]::NewGuid()) -ChildPin ([guid]::NewGuid()) `
                -StdoutPath (Join-Path $workDir 'only-out.txt')
        } | Should -Throw -ErrorId 'PilotSuspendedLaunchInvalidArgument*'
        {
            Start-CtsPilotSuspendedSession -Custody $custody -LaunchSpec $launchSpec -RoleBinding (& $newBinding) `
                -StartId ([guid]::NewGuid()) -ChildPin ([guid]::NewGuid()) `
                -StderrPath (Join-Path $workDir 'only-err.txt')
        } | Should -Throw -ErrorId 'PilotSuspendedLaunchInvalidArgument*'

        # Verify custody slot was released cleanly by performing a valid suspended launch & dispose
        $sess = Start-CtsPilotSuspendedSession -Custody $custody -LaunchSpec $launchSpec -RoleBinding (& $newBinding) `
            -StartId ([guid]::NewGuid()) -ChildPin ([guid]::NewGuid()) `
            -CreateNewProcessGroup -StdoutPath (Join-Path $workDir 'ok-out.txt') -StderrPath (Join-Path $workDir 'ok-err.txt')
        $sess.Dispose()
    }
}

Context 'Live Clock & IdleNoise Timing (New-CtsG1bLiveClock)' {
    It 'keeps GetElapsedMs monotonic, invokes OnWaitTick periodically during WaitMs, and lands cleanly without IntervalOverrun in Invoke-CtsG1bIdleNoiseSchedule' {
        $ticks = [Collections.Generic.List[object]]::new()
        $clock = New-CtsG1bLiveClock -TickIntervalMs 1000L -GuardTailMs 1000L -OnWaitTick {
            param($nowMs, $remainingMs)
            $ticks.Add([pscustomobject]@{ nowMs = $nowMs; remainingMs = $remainingMs })
        }

        $t0 = & $clock.GetElapsedMs
        & $clock.WaitMs 2600L
        $t1 = & $clock.GetElapsedMs
        $t1 | Should -BeGreaterOrEqual ($t0 + 2600L)
        $ticks.Count | Should -BeGreaterOrEqual 1
        foreach ($tk in $ticks) {
            $tk.remainingMs | Should -BeGreaterOrEqual 1000L
        }

        $ticks.Clear()
        $noiseClock = New-CtsG1bLiveClock -TickIntervalMs 1000L -GuardTailMs 1000L -OnWaitTick {
            param($nowMs, $remainingMs)
            $ticks.Add([pscustomobject]@{ nowMs = $nowMs; remainingMs = $remainingMs })
        }
        $captureCb = {
            param($idx, $pointName, $capStartMs, $capDeadlineMs)
            Start-Sleep -Milliseconds 10
            return @{
                server = (New-TestSnapshotPairLocal -PointName $pointName -ElapsedMs $capStartMs).server
                client = (New-TestSnapshotPairLocal -PointName $pointName -ElapsedMs $capStartMs).client
            }
        }
        $res = Invoke-CtsG1bIdleNoiseSchedule `
            -CaptureCallback $captureCb `
            -GetElapsedMs $noiseClock.GetElapsedMs `
            -WaitMs $noiseClock.WaitMs `
            -SnapshotCount 3 `
            -IntervalMs 2400L `
            -MaxCaptureMs 5000L `
            -IntervalJitterToleranceMs 1000L

        $res.outcome | Should -BeExactly 'Completed' -Because "errors=$($res.errors -join '; ')"
        $res.intervalOverrun | Should -BeFalse
        $res.fixedIntervalValid | Should -BeTrue
        $res.complete | Should -BeTrue
        $ticks.Count | Should -BeGreaterOrEqual 2

        $newJitterClock = {
            param([long]$WakeOvershootMs)
            $s = @{ ms = 0L }
            [pscustomobject]@{
                GetElapsedMs = { $s.ms }.GetNewClosure()
                WaitMs       = { param([long]$d) $s.ms += $d + $WakeOvershootMs }.GetNewClosure()
            }
        }
        $jitterCapture = {
            param($idx, $pointName, $capStartMs, $capDeadlineMs)
            return @{
                server = (New-TestSnapshotPairLocal -PointName $pointName -ElapsedMs $capStartMs).server
                client = (New-TestSnapshotPairLocal -PointName $pointName -ElapsedMs $capStartMs).client
            }
        }

        # Default tolerance (0 ms) fails on a 25 ms wakeup overshoot
        $clk25Default = & $newJitterClock 25L
        $resDefaultFail = Invoke-CtsG1bIdleNoiseSchedule `
            -CaptureCallback $jitterCapture `
            -GetElapsedMs $clk25Default.GetElapsedMs `
            -WaitMs $clk25Default.WaitMs `
            -SnapshotCount 3 `
            -IntervalMs 2400L `
            -MaxCaptureMs 5000L
        $resDefaultFail.outcome | Should -BeExactly 'IntervalOverrun'
        $resDefaultFail.intervalOverrun | Should -BeTrue
        $resDefaultFail.overrunMs | Should -Be 25L
        $resDefaultFail.fixedIntervalValid | Should -BeFalse
        $resDefaultFail.complete | Should -BeFalse

        # 1000 ms tolerance absorbs the 25 ms wakeup overshoot
        $clk25Tol = & $newJitterClock 25L
        $resTolPass = Invoke-CtsG1bIdleNoiseSchedule `
            -CaptureCallback $jitterCapture `
            -GetElapsedMs $clk25Tol.GetElapsedMs `
            -WaitMs $clk25Tol.WaitMs `
            -SnapshotCount 3 `
            -IntervalMs 2400L `
            -MaxCaptureMs 5000L `
            -IntervalJitterToleranceMs 1000L
        $resTolPass.outcome | Should -BeExactly 'Completed' -Because "errors=$($resTolPass.errors -join '; ')"
        $resTolPass.intervalOverrun | Should -BeFalse
        $resTolPass.fixedIntervalValid | Should -BeTrue
        $resTolPass.complete | Should -BeTrue

        # Overrun > 1000 ms (1001 ms) fails with IntervalOverrun even with 1000 ms tolerance
        $clk1001Tol = & $newJitterClock 1001L
        $resTolFail = Invoke-CtsG1bIdleNoiseSchedule `
            -CaptureCallback $jitterCapture `
            -GetElapsedMs $clk1001Tol.GetElapsedMs `
            -WaitMs $clk1001Tol.WaitMs `
            -SnapshotCount 3 `
            -IntervalMs 2400L `
            -MaxCaptureMs 5000L `
            -IntervalJitterToleranceMs 1000L
        $resTolFail.outcome | Should -BeExactly 'IntervalOverrun'
        $resTolFail.intervalOverrun | Should -BeTrue
        $resTolFail.overrunMs | Should -Be 1001L
        $resTolFail.fixedIntervalValid | Should -BeFalse
        $resTolFail.complete | Should -BeFalse
    }
}

Context 'Signed v2 Approval & Plan Gate (New-CtsG1bLiveApproval / Test-CtsG1bLiveApproval)' {
    It 'signs and validates v2 Direct approval and rejects WinRM, wrong args, tampered signature, and D: paths' {
        $fx = New-Step4V2SnapshotFixture -LabRoot $case.Work
        $signer = New-CtsPilotAuthoritySigner
        $case.Disposables.Add($signer)
        $otherSigner = New-CtsPilotAuthoritySigner
        $case.Disposables.Add($otherSigner)

        $runId = [guid]::NewGuid()
        $attemptId = [guid]::NewGuid()
        $binHash = 'A' * 64

        $approval = New-CtsG1bLiveApproval `
            -Signer $signer `
            -Definition $fx.Definition `
            -SnapshotBytes $fx.SnapshotBytes `
            -RunId $runId `
            -AttemptId $attemptId `
            -Epoch 1L `
            -BinarySha256 $binHash `
            -ScenarioPath $script:ScenarioPath `
            -Channel 'Direct' `
            -RequireMachineScope $true

        $approval['channel'] | Should -BeExactly 'Direct'
        $approval['requireMachineScope'] | Should -BeTrue
        $approval['scenarioVersion'] | Should -Be 3
        $approval['watchdogMs'] | Should -Be 6000000L
        $approval['serverArguments'] | Should -Contain '-Transfer:1073741824'
        $approval['serverArguments'] | Should -Contain '-Verify:data'
        $approval['serverArguments'] | Should -Contain '-StatusUpdate:5000'
        $approval['clientSlots'].Count | Should -Be 6
        foreach ($slotVec in $approval['clientSlots']) {
            $slotVec | Should -Contain '-Connections:8'
            $slotVec | Should -Contain '-Transfer:1073741824'
            $slotVec | Should -Contain '-Verify:data'
            $slotVec | Should -Contain '-StatusUpdate:5000'
        }

        (Test-CtsG1bLiveApproval `
            -Approval $approval `
            -ExpectedPublicKeySha256 $signer.PublicKeySha256 `
            -ExpectedRequireMachineScope $true `
            -ExpectedRunId $runId `
            -ExpectedAttemptId $attemptId `
            -Definition $fx.Definition `
            -SnapshotBytes $fx.SnapshotBytes `
            -ScenarioPath $script:ScenarioPath) | Should -BeTrue

        # Reject WinRM channel in New-CtsG1bLiveApproval and Test-CtsG1bLiveApproval
        {
            New-CtsG1bLiveApproval -Signer $signer -Definition $fx.Definition -SnapshotBytes $fx.SnapshotBytes `
                -RunId $runId -AttemptId $attemptId -BinarySha256 $binHash -Channel 'WinRM'
        } | Should -Throw

        $winrmApproval = @{} + $approval
        $winrmApproval['channel'] = 'WinRM'
        {
            Test-CtsG1bLiveApproval -Approval $winrmApproval -ExpectedPublicKeySha256 $signer.PublicKeySha256 -Definition $fx.Definition
        } | Should -Throw '*Direct*'

        # Reject tampered signature / wrong authority key
        $tampered = @{} + $approval
        $tampered['signatureBase64'] = ('A' * 64)
        {
            Test-CtsG1bLiveApproval -Approval $tampered -ExpectedPublicKeySha256 $signer.PublicKeySha256 -Definition $fx.Definition
        } | Should -Throw '*signature*'
        {
            Test-CtsG1bLiveApproval -Approval $approval -ExpectedPublicKeySha256 $otherSigner.PublicKeySha256 -Definition $fx.Definition
        } | Should -Throw '*publicKeySha256*'

        # Reject wrong args / wrong scenarioVersion / wrong watchdogMs
        $badArgs = @{} + $approval
        $badArgs['clientSlots'] = @($approval['clientSlots'] | ForEach-Object { ,($_ -replace '-Connections:8', '-Connections:4') })
        {
            Test-CtsG1bLiveApproval -Approval $badArgs -ExpectedPublicKeySha256 $signer.PublicKeySha256 -Definition $fx.Definition
        } | Should -Throw '*clientSlots*'

        $badVer = @{} + $approval
        $badVer['scenarioVersion'] = 1
        {
            Test-CtsG1bLiveApproval -Approval $badVer -ExpectedPublicKeySha256 $signer.PublicKeySha256 -Definition $fx.Definition
        } | Should -Throw '*scenarioVersion*'

        # Reject D: paths
        $dDef = [pscustomobject]@{ labId = 'ctsrel-v1'; labRoot = 'D:\ctsReliability'; guest = [pscustomobject]@{ rootPath = 'C:\ctsReliability' } }
        {
            New-CtsG1bLiveApproval -Signer $signer -Definition $dDef -SnapshotBytes $fx.SnapshotBytes `
                -RunId $runId -AttemptId $attemptId -BinarySha256 $binHash
        } | Should -Throw

        $dHostApp = @{} + $approval
        $dHostApp['hostLabRoot'] = 'D:\ctsReliability'
        $dHostApp['hostRunDirectory'] = "D:\ctsReliability\runs\baseline-$($runId.ToString('D'))"
        {
            Test-CtsG1bLiveApproval -Approval $dHostApp -ExpectedPublicKeySha256 $signer.PublicKeySha256 -Definition $fx.Definition
        } | Should -Throw

        $dGuestApp = @{} + $approval
        $dGuestApp['guestRunDirectory'] = "D:\ctsReliability\runs\baseline-$($runId.ToString('D'))"
        $dGuestApp['executable'] = 'D:\ctsReliability\tools\ctsTraffic.exe'
        {
            Test-CtsG1bLiveApproval -Approval $dGuestApp -ExpectedPublicKeySha256 $signer.PublicKeySha256
        } | Should -Throw
    }
}

Context 'Collectors & Provenance / Fail-Closed Contracts' {
    It 'collects Complete 6-category snapshot bundle (plus cumulativeWork on S0..S5) via Get-CtsG1bLiveSnapshotBundle' {
        $connCsv = Join-Path $case.Work 'server-connection.csv'
        @(
            'TimeSlice,LocalAddress,RemoteAddress,SendBytes,SendBps,RecvBytes,RecvBps,TimeMs,Result,ConnectionId'
            '5.0,192.168.1.1:4444,192.168.1.2:50000,1048576,1000,1048576,1000,1000,0,1'
        ) | Set-Content -LiteralPath $connCsv -Encoding UTF8

        Mock Get-CtsPoolTagSnapshot {
            @(
                [pscustomobject]@{
                    Tag = 'TcpE'; PagedAllocs = 100L; PagedFrees = 90L; PagedDiff = 10L; PagedUsed = 4096L
                    NonPagedAllocs = 200L; NonPagedFrees = 180L; NonPagedDiff = 20L; NonPagedUsed = 8192L
                }
            )
        }
        Mock Invoke-CtsG1bDirectJob {
            [pscustomobject]@{
                computerName    = 'CTSREL-A'
                machineGuid     = '11111111-1111-1111-1111-111111111111'
                bootUtc         = '2026-12-23T00:00:00.0000000Z'
                poolTotals      = @{ pagedBytes = 104857600L; nonPagedBytes = 52428800L }
                systemMemory    = @{ committedBytes = 536870912L; availableBytes = 2147483648L }
                systemObjects   = @{ handleCount = 24000L; processCount = 75L; threadCount = 850L }
                serverProcess   = @{ pid = 5150L; privateBytes = 12582912L; workingSetBytes = 16777216L; handleCount = 110L; threadCount = 10L }
                networkState    = @{ tcpStates = @{ Listen = 1L; Established = 0L }; residualNonListenerTestPortCount = 0L }
                serverWork      = @{ completedConnections = 1L; bytesSent = 1048576L; bytesRecv = 1048576L }
                serverWorkError = $null
            }
        }

        $gs = [pscustomobject]@{ Channel = 'Direct'; Target = 'ctsRel-A'; Session = [pscustomobject]@{ Id = 1 }; LogPath = '' }
        $bundle = Get-CtsG1bLiveSnapshotBundle `
            -GuestSession $gs `
            -CapturePoint 'S0' `
            -DeviceId 'CTSREL-A' `
            -Role 'server' `
            -ElapsedMs 5000L `
            -VmId ([guid]::NewGuid()) `
            -EvidenceDirectory (Join-Path $case.Work 'evidence') `
            -ServerPid 5150 `
            -TestPort 4444 `
            -Quiescence @{ quiescent = $true; status = 'Quiescent'; elapsedMs = 60000L } `
            -ServerConnectionCsvPath $connCsv

        $bundle.status | Should -BeExactly 'Complete'
        $bundle.leakAnalysisEligible | Should -BeTrue
        $bundle.categoryStatus.poolTags | Should -BeExactly 'Complete'
        $bundle.categoryStatus.poolTotals | Should -BeExactly 'Complete'
        $bundle.categoryStatus.systemMemory | Should -BeExactly 'Complete'
        $bundle.categoryStatus.systemObjects | Should -BeExactly 'Complete'
        $bundle.categoryStatus.serverProcess | Should -BeExactly 'Complete'
        $bundle.categoryStatus.networkState | Should -BeExactly 'Complete'
        $bundle.categoryStatus.cumulativeWork | Should -BeExactly 'Complete'
        $bundle.cumulativeWork.completedConnections | Should -Be 1L
        $bundle.cumulativeWork.bytesSent | Should -Be 1048576L
    }

    It 'captures host RAM/CPU and VM Dynamic Memory telemetry via Get-CtsG1bHostResourceTelemetry' {
        $vmA = [guid]::NewGuid()
        $vmB = [guid]::NewGuid()
        Mock Get-VM {
            param([string[]]$Name)
            @(
                [pscustomobject]@{
                    Name = 'ctsRel-A'; Id = $vmA; State = 'Running'; DynamicMemoryEnabled = $true
                    MemoryAssigned = 4294967296L; MemoryStartup = 4294967296L
                    MemoryMinimum = 4294967296L; MemoryMaximum = 8589934592L
                    MemoryDemand = 3221225472L; MemoryStatus = 'OK'
                }
                [pscustomobject]@{
                    Name = 'ctsRel-B'; Id = $vmB; State = 'Running'; DynamicMemoryEnabled = $true
                    MemoryAssigned = 4294967296L; MemoryStartup = 4294967296L
                    MemoryMinimum = 4294967296L; MemoryMaximum = 8589934592L
                    MemoryDemand = 3000000000L; MemoryStatus = 'OK'
                }
            )
        }

        $tel = Get-CtsG1bHostResourceTelemetry -ServerVMName 'ctsRel-A' -ClientVMName 'ctsRel-B' -CapturePoint 'S0' -ElapsedMs 1234L
        $tel.capturePoint | Should -BeExactly 'S0'
        $tel.elapsedMs | Should -Be 1234L
        $tel.hostAvailableMemoryBytes | Should -BeGreaterThan 0L
        $tel.hostTotalMemoryBytes | Should -BeGreaterThan 0L
        $tel.hostCpuPercent | Should -BeGreaterOrEqual 0.0
        $tel.vms.Count | Should -Be 2
        $tel.vms[0].dynamicMemoryEnabled | Should -BeTrue
        $tel.vms[0].memoryAssignedBytes | Should -Be 4294967296L
        $tel.vms[0].memoryDemandBytes | Should -Be 3221225472L
        $tel.vms[0].memoryStatus | Should -BeExactly 'OK'
        $tel.errors.Count | Should -Be 0
    }

    It 'fails closed in Test-CtsG1bLiveHealth on null/timed-out probe and emits Missing without zero-fill in Get-CtsG1bLiveClientSample' {
        $srvGs = [pscustomobject]@{ Channel = 'Direct'; Target = 'ctsRel-A'; Session = [pscustomobject]@{ Role = 'Server' }; LogPath = '' }
        $cliGs = [pscustomobject]@{ Channel = 'Direct'; Target = 'ctsRel-B'; Session = [pscustomobject]@{ Role = 'Client' }; LogPath = '' }

        Mock Invoke-CtsG1bDirectJob { return $null }
        $nullHealth = Test-CtsG1bLiveHealth -ServerSession $srvGs -ClientSession $cliGs -ServerVmId ([guid]::NewGuid()) -ClientVmId ([guid]::NewGuid())
        $nullHealth.healthProbeFailed | Should -BeTrue
        $nullHealth.crashed | Should -BeTrue

        $nullSample = Get-CtsG1bLiveClientSample -GuestSession $cliGs -ClientPid 4242 -ElapsedMs 5000L
        $nullSample.status | Should -BeExactly 'Missing'
        ($null -eq $nullSample.PSObject.Properties['clientProcess']) | Should -BeTrue

        Mock Invoke-CtsG1bDirectJob { throw 'LiveGuestProbe timed out after 10 seconds.' }
        $timeoutHealth = Test-CtsG1bLiveHealth -ServerSession $srvGs -ClientSession $cliGs -ServerVmId ([guid]::NewGuid()) -ClientVmId ([guid]::NewGuid())
        $timeoutHealth.healthProbeFailed | Should -BeTrue
        $timeoutHealth.crashed | Should -BeTrue

        $timeoutSample = Get-CtsG1bLiveClientSample -GuestSession $cliGs -ClientPid 4242 -ElapsedMs 10000L
        $timeoutSample.status | Should -BeExactly 'Missing'
        ($null -eq $timeoutSample.PSObject.Properties['clientProcess']) | Should -BeTrue
    }

    It 'blocks host admission on StartUnknown when StartServer fails uncertainly until signed reconciliation' {
        $fx = New-Step4V2SnapshotFixture -LabRoot $case.Work
        $runsOut = Join-Path $case.Work 'runs'
        $null = [IO.Directory]::CreateDirectory($runsOut)
        Set-TestProtectedDirAcl -Path $runsOut

        InModuleScope CtsReliability -Parameters @{
            Case         = $case
            Fx           = $fx
            RunsOut      = $runsOut
            WorkerSha256 = $script:WorkerSha256
        } {
            param($Case, $Fx, $RunsOut, $WorkerSha256)

            $storeDir = Join-Path $Case.Work 'host-store-startunknown'
            $kn = 'ctsPilotAuth-' + [guid]::NewGuid().ToString('N')
            $Case.KeyNames.Add($kn)
            $Case.Singletons.Add($Case.Singleton)
            $reg = Register-CtsPilotConnectedHost -HostStoreDirectory $storeDir -RequireMachineScope $false `
                -EnrollmentRegistryPath $Case.Singleton -AuthorityKeyName $kn
            $Case.AnchorPaths.Add($reg.RegistryAnchorPath)
            $Case.Disposables.Add($reg.Signer)

            $runId = [guid]::NewGuid()
            $attemptId = [guid]::NewGuid()
            $approval = New-CtsG1bLiveApproval -Signer $reg.Signer -Definition $Fx.Definition -SnapshotBytes $Fx.SnapshotBytes `
                -RunId $runId -AttemptId $attemptId -BinarySha256 $WorkerSha256 -RequireMachineScope $false -AllowOfflineTestScope

            $cred = [pscredential]::new('offline', (ConvertTo-SecureString 'offline' -AsPlainText -Force))
            $hostRunDir = Join-Path $RunsOut "baseline-$($runId.ToString('D'))"

            # Explicit G1B-01 refusal check on New-CtsG1bLiveAdapters with RequireMachineScope=$false
            {
                $null = New-CtsG1bLiveAdapters `
                    -Approval $approval `
                    -Credential $cred `
                    -Definition $Fx.Definition `
                    -SnapshotBytes $Fx.SnapshotBytes `
                    -RunId $runId `
                    -HostRunDirectory $hostRunDir `
                    -Clock (New-CtsG1bLiveClock) `
                    -RequireMachineScope $false `
                    -EnrollmentRegistryPath $Case.Singleton
            } | Should -Throw '*PilotG1bLiveMachineScopeRequired*'

            $vmA = [guid]::NewGuid()
            $vmB = [guid]::NewGuid()
            $mgA = [guid]::NewGuid().ToString('D')
            $mgB = [guid]::NewGuid().ToString('D')
            Mock Get-VM {
                param([string[]]$Name)
                $n = @($Name)[0]
                if ($n -ceq $approval['serverVMName']) { [pscustomobject]@{ Name = $n; Id = $vmA } }
                else { [pscustomobject]@{ Name = $n; Id = $vmB } }
            }
            Mock New-CtsGuestSession {
                param($VMName, $Channel, $Credential, $LogPath)
                $r = if ($VMName -ceq $approval['serverVMName']) { 'Server' } else { 'Client' }
                [pscustomobject]@{ Channel = $Channel; VMName = $VMName; Target = $VMName; LogPath = $LogPath; Session = [pscustomobject]@{ Role = $r } }
            }
            Mock Remove-PSSession -RemoveParameterType Session { }
            Mock Get-CtsPilotLiveBinary { [pscustomobject]@{ WorkloadAuthorized = $false } }
            Mock Assert-CtsPilotServerPortFree { }
            Mock Test-CtsG1bLiveHealth {
                [pscustomobject]@{
                    rebooted = $false; crashed = $false; healthProbeFailed = $false; detail = $null
                    bootIds = @{
                        server     = 'A' * 64
                        client     = 'B' * 64
                        server_raw = [pscustomobject]@{ machineGuid = $mgA; bootUtc = '2026-12-23T00:00:00Z'; dumps = @(); systemDump = $null }
                        client_raw = [pscustomobject]@{ machineGuid = $mgB; bootUtc = '2026-12-23T00:00:00Z'; dumps = @(); systemDump = $null }
                    }
                }
            }
            # Simulate uncertain failure after Start/Reserve during StageServerGuardian
            Mock Invoke-CtsG1bDirectJob { throw 'Simulated uncertain Direct timeout during StageServerGuardian.' }
            $simClockState = @{ ms = 0L }
            $offlineClock = [pscustomobject]@{
                Stopwatch    = $null
                GetElapsedMs = { $simClockState.ms }.GetNewClosure()
                WaitMs       = { param([long]$d) $simClockState.ms += [Math]::Max(1L, $d) }.GetNewClosure()
            }
            Mock New-CtsG1bLiveClock { $offlineClock }.GetNewClosure()

            $authorityBinding = (Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $Case.Singleton).AuthorityBinding
            $childEnv = [hashtable]::new([StringComparer]::OrdinalIgnoreCase)
            $childEnv['SystemRoot'] = 'C:\Windows'
            $childEnv['WINDIR'] = 'C:\Windows'
            $childEnv['SystemDrive'] = 'C:'
            $childEnv['PATH'] = 'C:\Windows\System32;C:\Windows'
            $guestRunDir = [string]$approval['guestRunDirectory']
            $offlineState = @{
                approval               = $approval
                credential             = $cred
                definition             = $Fx.Definition
                clock                  = $offlineClock
                requireMachineScope    = $false
                enrollmentRegistryPath = $Case.Singleton
                authorityBinding       = $authorityBinding
                hostInstallId          = [guid]$authorityBinding.StoreEnrollment.HostInstallation
                runId                  = $runId
                attemptId              = $attemptId
                epoch                  = [long]$approval['epoch']
                serverPort             = 4444
                serverVmName           = [string]$approval['serverVMName']
                clientVmName           = [string]$approval['clientVMName']
                serverDeviceId         = ([string]$approval['serverVMName']).ToUpperInvariant()
                clientDeviceId         = ([string]$approval['clientVMName']).ToUpperInvariant()
                serverAddress          = [string]$approval['serverAddress']
                clientAddress          = [string]$approval['clientAddress']
                executable             = [string]$approval['executable']
                binarySha256           = [string]$approval['binarySha256']
                guestRunDir            = $guestRunDir
                hostRunDir             = $hostRunDir
                evidenceDir            = (Join-Path $hostRunDir 'evidence')
                slotsRootDir           = (Join-Path $hostRunDir 'slots')
                childEnv               = $childEnv
                depManifest            = (Get-CtsPilotConnectedDependencyManifest)
                ticksPerMs             = 10000L
                serverLeaseMs          = 60000
                serverMaxLeaseMs       = 6500000L
                maxListenerAgeMs       = 15000L
                gracefulStopTimeoutMs  = 30000
                powerShellPath         = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
                renewIntervalMs        = 20000
                sessions               = @{}
                vmIds                  = @{}
                bootGuids              = @{}
                bootAnchors            = @{}
                guestInstallIds        = @{}
                baselineHealth         = $null
                bootstrapFailed        = $false
                healthProbeFailed      = $false
                healthChecked          = $false
                serverAttemptStarted   = $false
                serverAttemptSession   = $null
                serverUseObserved      = $false
                serverChildBound       = $false
                serverPreLaunchAborted = $false
                serverPositiveExit     = $false
                serverLossLatched      = $false
                serverGuardianStopped  = $false
                serverRoleBinding      = $null
                serverGuardianPin      = [guid]::NewGuid()
                serverReservationId    = [guid]::NewGuid()
                serverStartId          = [guid]::NewGuid()
                serverChildPin         = [guid]::NewGuid()
                serverSecret           = $null
                serverHostAuth         = $null
                serverGuardian         = $null
                serverBundle           = $null
                serverLaunched         = $null
                serverStartedBinding   = $null
                serverPid              = 0
                serverRenewTimer       = $null
                serverLastProbe        = $null
                serverExited           = $false
                serverExitCode         = $null
                serverSummary          = $null
                serverStdoutGuest      = "$guestRunDir\server-stdout.txt"
                serverStderrGuest      = "$guestRunDir\server-stderr.txt"
                serverConnCsvGuest     = "$guestRunDir\server-connection.csv"
                serverStatusCsvGuest   = "$guestRunDir\server-status.csv"
                activeClient           = $null
                slotResults            = @{}
                clientWorkCumulative   = @{ completedConnections = 0L; bytesSent = 0L; bytesRecv = 0L }
                hostTelemetry          = [Collections.Generic.List[object]]::new()
                disposed               = $false
            }
            $mod = $ExecutionContext.SessionState.Module
            $offlineBundle = [pscustomobject]@{
                Adapters = @{
                    StartServer        = { param([long]$n, [long]$d) & $mod { param($s, $n2, $d2) Invoke-CtsG1bLiveStartServer -State $s -NowMs $n2 -DeadlineMs $d2 } $offlineState $n $d }.GetNewClosure()
                    CheckListener      = { param([long]$n) & $mod { param($s, $n2) Invoke-CtsG1bLiveCheckListener -State $s -NowMs $n2 } $offlineState $n }.GetNewClosure()
                    StartClient        = { param([int]$i, [string]$sn, [long]$n, [long]$d) & $mod { param($s, $i2, $sn2, $n2, $d2) Invoke-CtsG1bLiveStartClient -State $s -SlotIndex $i2 -SlotName $sn2 -NowMs $n2 -DeadlineMs $d2 } $offlineState $i $sn $n $d }.GetNewClosure()
                    SampleIteration    = { param([int]$i, [string]$sn, [long]$n) & $mod { param($s, $i2, $sn2, $n2) Invoke-CtsG1bLiveSampleIteration -State $s -SlotIndex $i2 -SlotName $sn2 -NowMs $n2 } $offlineState $i $sn $n }.GetNewClosure()
                    PollClient         = { param([int]$i, [string]$sn, [long]$n) & $mod { param($s, $i2, $sn2, $n2) Invoke-CtsG1bLivePollClient -State $s -SlotIndex $i2 -SlotName $sn2 -NowMs $n2 } $offlineState $i $sn $n }.GetNewClosure()
                    StopClient         = { param([int]$i, [string]$sn, [long]$n, [string]$r = '') & $mod { param($s, $i2, $sn2, $n2, $r2) Invoke-CtsG1bLiveStopClient -State $s -SlotIndex $i2 -SlotName $sn2 -NowMs $n2 -Reason $r2 } $offlineState $i $sn $n $r }.GetNewClosure()
                    ProbeQuiescence    = { param([int]$i, [string]$sn, [long]$e, [long]$d) & $mod { param($s, $i2, $sn2, $e2, $d2) Invoke-CtsG1bLiveProbeQuiescence -State $s -SlotIndex $i2 -SlotName $sn2 -ElapsedMs $e2 -DeadlineMs $d2 } $offlineState $i $sn $e $d }.GetNewClosure()
                    CaptureSnapshot    = { param([string]$p, [long]$c, $q = $null) & $mod { param($s, $p2, $c2, $q2) Invoke-CtsG1bLiveCaptureSnapshot -State $s -PointName $p2 -CapStartMs $c2 -Quiescence $q2 } $offlineState $p $c $q }.GetNewClosure()
                    DispatchStop       = { param($in, [long]$n) & $mod { param($s, $in2, $n2) Invoke-CtsG1bLiveDispatchStop -State $s -Intent $in2 -NowMs $n2 } $offlineState $in $n }.GetNewClosure()
                    PollServerExit     = { param([long]$n) & $mod { param($s, $n2) Invoke-CtsG1bLivePollServerExit -State $s -NowMs $n2 } $offlineState $n }.GetNewClosure()
                    CheckRebootOrCrash = { param([long]$a) & $mod { param($s, $a2) Invoke-CtsG1bLiveCheckRebootOrCrash -State $s -AtMs $a2 } $offlineState $a }.GetNewClosure()
                }
                State            = $offlineState
                RenewServerLease = { param([switch]$Force) & $mod { param($s, $f) Invoke-CtsG1bLiveRenewServerLease -State $s -Force:$f } $offlineState ([bool]$Force) }.GetNewClosure()
                Cleanup          = { & $mod { param($s) Invoke-CtsG1bLiveCleanup -State $s } $offlineState }.GetNewClosure()
            }

            $res = Invoke-CtsG1bLiveSeries `
                -Approval $approval `
                -Credential $cred `
                -Definition $Fx.Definition `
                -OutputDirectory $RunsOut `
                -RequireMachineScope $false `
                -EnrollmentRegistryPath $Case.Singleton `
                -ReconcileSigner $reg.Signer `
                -AdaptersOverride $offlineBundle `
                -AllowOfflineTestScope `
                -Apply

            $res.seriesOutcome | Should -BeExactly 'StartUnknown'
            $res.validForCalibration | Should -BeFalse
            $res.hostReconciled | Should -BeFalse
            $offlineState.bootstrapFailed | Should -BeTrue
            $offlineState.serverLossLatched | Should -BeTrue

            $blockedState = Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $Case.Singleton
            $blockedState.Disposition | Should -BeExactly 'Blocked' -Because "outcome=$($res.seriesOutcome) disq=$($res.disqualifiers -join '; ') errors=$($res.seriesResult.errors -join '; ')"

            {
                $null = Invoke-CtsPilotAnchoredAdmission -Binding $blockedState.AuthorityBinding -Operation Start -Data @{
                    Run = [guid]::NewGuid(); Attempt = [guid]::NewGuid(); Epoch = 1L
                    ExpectedRoles = @($offlineState.serverRoleBinding)
                }
            } | Should -Throw -Because 'restart must be denied while Blocked'

            $rec = Invoke-CtsPilotConnectedReconciliation -Signer $reg.Signer -RequireMachineScope $false -EnrollmentRegistryPath $Case.Singleton
            $rec.Status | Should -BeExactly 'Reconciled'
            (Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $Case.Singleton).Disposition | Should -BeExactly 'Idle'

            # Direct Invoke-CtsG1bLiveCloseoutServerForAbort check with serverUseObserved=$true and no verified child exit
            $abortRunId = [guid]::NewGuid()
            $abortAttemptId = [guid]::NewGuid()
            $abortStartId = [guid]::NewGuid()
            $abortResId = [guid]::NewGuid()
            $abortPin = [guid]::NewGuid()
            $abortExpectedRole = @{
                Role              = 'Server'
                Vm                = $vmA.ToString('D')
                Boot              = ([guid]::NewGuid()).ToString('D')
                GuestInstallation = $mgA
                SpecHash          = 'E' * 64
                ExecutableHash    = $WorkerSha256
                GuardianPin       = $abortPin.ToString('D')
            }
            $abortStart = Invoke-CtsPilotAnchoredAdmission -Binding $authorityBinding -Operation Start -Data @{
                Run = $abortRunId; Attempt = $abortAttemptId; Epoch = 1L; ExpectedRoles = @($abortExpectedRole)
            }
            $abortRoleBinding = @{
                HostInstallation  = ([guid]$authorityBinding.StoreEnrollment.HostInstallation).ToString('D')
                GuestInstallation = $mgA
                Run               = $abortRunId.ToString('D')
                Attempt           = $abortAttemptId.ToString('D')
                Epoch             = 1L
                Role              = 'Server'
                Vm                = $abortExpectedRole.Vm
                Boot              = $abortExpectedRole.Boot
                SpecHash          = $abortExpectedRole.SpecHash
                ExecutableHash    = $WorkerSha256
                GuardianPin       = $abortExpectedRole.GuardianPin
                Reservation       = $abortResId.ToString('D')
            }
            $null = Invoke-CtsPilotAnchoredAdmission -Binding $authorityBinding -Operation Reserve -Data $abortRoleBinding -AttemptSession $abortStart.AttemptSession
            $null = Invoke-CtsPilotAnchoredAdmission -Binding $authorityBinding -Operation Use -Data @{ Binding = $abortRoleBinding; Start = $abortStartId } -AttemptSession $abortStart.AttemptSession
            $abortSecret = New-CtsPilotGuardianSecret -VmId $vmA -GuardianPin $abortPin
            $Case.Disposables.Add($abortSecret)
            $abortState = @{
                authorityBinding       = $authorityBinding
                runId                  = $abortRunId
                attemptId              = $abortAttemptId
                epoch                  = 1L
                binarySha256           = $WorkerSha256
                serverAttemptStarted   = $true
                serverGuardian         = $null
                serverGuardianStopped  = $true
                serverHostAuth         = $null
                serverExited           = $false
                serverExitCode         = $null
                serverStartedBinding   = $null
                serverUseObserved      = $true
                serverPositiveExit     = $false
                serverPreLaunchAborted = $false
                serverChildBound       = $false
                serverBundle           = [pscustomobject]@{ BundleDirectory = 'C:\ctsReliability\runs\abort-check\server' }
                serverSecret           = $abortSecret
                serverStartId          = $abortStartId
                serverChildPin         = [guid]::NewGuid()
                serverReservationId    = $abortResId
                serverLaunched         = $null
                serverLossLatched      = $false
                sessions               = @{ Server = [pscustomobject]@{ Channel = 'Direct'; Target = $approval['serverVMName']; Session = [pscustomobject]@{ Role = 'Server' }; LogPath = '' } }
            }
            Mock Get-CtsG1bVerifiedGuardianResult {
                [pscustomobject]@{
                    Result          = @{}
                    IsLaunched      = $false
                    CanonicalDigest = ('B' * 64)
                }
            }
            Invoke-CtsG1bLiveCloseoutServerForAbort -State $abortState -Reason 'WatchdogLost'
            $abortState.serverPreLaunchAborted | Should -BeTrue
            $abortState.serverLossLatched | Should -BeTrue
            (Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $Case.Singleton).Disposition | Should -BeExactly 'Blocked'
            $rec2 = Invoke-CtsPilotConnectedReconciliation -Signer $reg.Signer -RequireMachineScope $false -EnrollmentRegistryPath $Case.Singleton
            $rec2.Status | Should -BeExactly 'Reconciled'
            (Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $Case.Singleton).Disposition | Should -BeExactly 'Idle'
        }
    }

    It 'enforces Invoke-CtsG1bLiveSeries provenance gate (validForCalibration=$true iff all live criteria + reconciliation pass)' {
        $fx = New-Step4V2SnapshotFixture -LabRoot $case.Work
        $runsOut = Join-Path $case.Work 'runs-prov'
        $null = [IO.Directory]::CreateDirectory($runsOut)
        Set-TestProtectedDirAcl -Path $runsOut
        $newSnapPair = ${function:New-TestSnapshotPairLocal}

        InModuleScope CtsReliability -Parameters @{
            Case         = $case
            Fx           = $fx
            RunsOut      = $runsOut
            WorkerSha256 = $script:WorkerSha256
            NewSnapPair  = $newSnapPair
        } {
            param($Case, $Fx, $RunsOut, $WorkerSha256, $NewSnapPair)

            $invokeAnchored = ${function:Invoke-CtsPilotAnchoredAdmission}
            $storeDir = Join-Path $Case.Work 'host-store-prov'
            $kn = 'ctsPilotAuth-' + [guid]::NewGuid().ToString('N')
            $Case.KeyNames.Add($kn)
            $Case.Singletons.Add($Case.Singleton)
            $reg = Register-CtsPilotConnectedHost -HostStoreDirectory $storeDir -RequireMachineScope $false `
                -EnrollmentRegistryPath $Case.Singleton -AuthorityKeyName $kn
            $Case.AnchorPaths.Add($reg.RegistryAnchorPath)
            $Case.Disposables.Add($reg.Signer)

            $cred = [pscredential]::new('offline', (ConvertTo-SecureString 'offline' -AsPlainText -Force))

            $validSummary = @(
                'Historic Connection Statistics (all connections over the complete lifetime)'
                'SuccessfulConnections [8] NetworkErrors [0] ProtocolErrors [0]'
                'Total Bytes Recv : 1024'
                'Total Bytes Sent : 1024'
                'Total Time : 100 ms.'
            ) -join "`r`n"

            $invokeScenario = {
                param(
                    [switch]$MissingSample,
                    [switch]$MissingSummary,
                    [int]$ClientExitCode = 0,
                    [object]$ReconcileSignerObj = $null
                )
                $localInvokeAnchored = $invokeAnchored
                $localNewSnapPair = $NewSnapPair
                $localWorkerSha256 = $WorkerSha256
                $localValidSummary = $validSummary
                $rId = [guid]::NewGuid()
                $aId = [guid]::NewGuid()
                $app = New-CtsG1bLiveApproval -Signer $reg.Signer -Definition $Fx.Definition -SnapshotBytes $Fx.SnapshotBytes `
                    -RunId $rId -AttemptId $aId -BinarySha256 $WorkerSha256 -RequireMachineScope $false -AllowOfflineTestScope

                $evDir = Join-Path $Case.Work ("prov-ev-" + $rId.ToString('N'))
                $null = [IO.Directory]::CreateDirectory($evDir)
                $srvValidSummary = @(
                    'Historic Connection Statistics (all connections over the complete lifetime)'
                    'SuccessfulConnections [16] NetworkErrors [0] ProtocolErrors [0]'
                    'Total Bytes Recv : 4096'
                    'Total Bytes Sent : 4096'
                    'Total Time : 500 ms.'
                ) -join "`r`n"
                $localSrvValidSummary = $srvValidSummary
                [IO.File]::WriteAllText((Join-Path $evDir 'server-stdout.txt'), $srvValidSummary, [Text.Encoding]::UTF8)
                $srvCsvLines = [Collections.Generic.List[string]]::new()
                $srvCsvLines.Add('TimeSlice,LocalAddress,RemoteAddress,SendBytes,SendBps,RecvBytes,RecvBps,TimeMs,Result,ConnectionId')
                for ($k = 1; $k -le 16; $k++) {
                    $srvCsvLines.Add("5.0,192.168.1.1:4444,192.168.1.2:$(50000 + $k),256,50,256,50,1000,Succeeded,$k")
                }
                [IO.File]::WriteAllLines((Join-Path $evDir 'server-connection.csv'), $srvCsvLines.ToArray(), [Text.Encoding]::UTF8)

                $sim = @{
                    ms               = 0L
                    slotPolls        = @{}
                    sampleCount      = @{}
                    serverStopped    = $false
                    authorityBinding = (Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $Case.Singleton).AuthorityBinding
                    attemptStarted   = $false
                    reservationId    = [guid]::NewGuid()
                    startId          = [guid]::NewGuid()
                    childPin         = [guid]::NewGuid()
                    specHash         = 'C' * 64
                    roleBinding      = $null
                }
                $simClock = [pscustomobject]@{
                    Stopwatch    = $null
                    GetElapsedMs = { $sim.ms }.GetNewClosure()
                    WaitMs       = { param([long]$d) $sim.ms += $d }.GetNewClosure()
                }
                $simAdapters = @{
                    StartServer = {
                        param($nowMs, $dl)
                        $srvVm = ([guid]::NewGuid()).ToString('D')
                        $srvBoot = ([guid]::NewGuid()).ToString('D')
                        $srvGuest = ([guid]::NewGuid()).ToString('D')
                        $srvPin = ([guid]::NewGuid()).ToString('D')
                        $expectedRole = @{
                            Role = 'Server'; Vm = $srvVm; Boot = $srvBoot
                            GuestInstallation = $srvGuest; SpecHash = $sim.specHash
                            ExecutableHash = $localWorkerSha256; GuardianPin = $srvPin
                        }
                        $adm = & $localInvokeAnchored -Binding $sim.authorityBinding -Operation Start -Data @{
                            Run = $rId; Attempt = $aId; Epoch = 1L
                            ExpectedRoles = @($expectedRole)
                        }
                        $rb = @{
                            HostInstallation  = ([guid]$sim.authorityBinding.StoreEnrollment.HostInstallation).ToString('D')
                            GuestInstallation = $srvGuest
                            Run               = $rId.ToString('D')
                            Attempt           = $aId.ToString('D')
                            Epoch             = 1L
                            Role              = 'Server'
                            Vm                = $srvVm
                            Boot              = $srvBoot
                            SpecHash          = $sim.specHash
                            ExecutableHash    = $localWorkerSha256
                            GuardianPin       = $srvPin
                            Reservation       = $sim.reservationId.ToString('D')
                        }
                        $sim.roleBinding = $rb
                        $null = & $localInvokeAnchored -Binding $sim.authorityBinding -Operation Reserve `
                            -Data $rb -AttemptSession $adm.AttemptSession
                        $null = & $localInvokeAnchored -Binding $sim.authorityBinding -Operation Use `
                            -Data @{ Binding = $rb; Start = $sim.startId } -AttemptSession $adm.AttemptSession
                        $null = & $localInvokeAnchored -Binding $sim.authorityBinding -Operation Observe -Data @{
                            Kind = 'ChildBound'; ObservationId = [guid]::NewGuid(); Run = $rId; Attempt = $aId; Epoch = 1L
                            Reservation = $sim.reservationId; Start = $sim.startId; ChildPin = $sim.childPin
                            Created = 1000L; ExitCode = $null; PositiveExitProof = $false; EvidenceDigest = $sim.specHash
                        }
                        $sim.attemptStarted = $true
                        $sim.ms += 500L
                        @{ started = $true; pid = 5150; bootIds = @{ server = 'boot-server-1'; client = 'boot-client-1' } }
                    }.GetNewClosure()
                    CheckListener = { param($nowMs) @{ listening = $true; pid = 5150 } }.GetNewClosure()
                    StartClient = {
                        param($idx, $slotName, $nowMs, $dl)
                        $sim.slotPolls[$slotName] = 0
                        $sim.sampleCount[$slotName] = 0
                        $sim.ms += 500L
                        @{ started = $true; pid = (6000 + $idx) }
                    }.GetNewClosure()
                    SampleIteration = {
                        param($idx, $slotName, $nowMs)
                        $sim.sampleCount[$slotName] = [int]$sim.sampleCount[$slotName] + 1
                        if ($MissingSample -and $idx -eq 1 -and $sim.sampleCount[$slotName] -eq 2) {
                            return @{ elapsedMs = $nowMs; status = 'Missing'; error = 'Simulated missing client sample' }
                        }
                        @{ elapsedMs = $nowMs; status = 'Present'; clientProcess = @{ pid = (6000 + $idx); privateBytes = 8388608L; handleCount = 45L; threadCount = 6L } }
                    }.GetNewClosure()
                    PollClient = {
                        param($idx, $slotName, $nowMs)
                        $sim.slotPolls[$slotName] = [int]$sim.slotPolls[$slotName] + 1
                        if ($sim.slotPolls[$slotName] -ge 6) {
                            $sumVal = if ($MissingSummary -and $idx -eq 2) { $null } else { $localValidSummary }
                            $ecVal = if ($idx -eq 3) { $ClientExitCode } else { 0 }
                            return @{ exited = $true; exitCode = $ecVal; summary = $sumVal; rebooted = $false; crashed = $false }
                        }
                        return @{ exited = $false; exitCode = $null; summary = $null; rebooted = $false; crashed = $false }
                    }.GetNewClosure()
                    StopClient = { param($idx, $slotName, $nowMs, $reason) @{ exitProven = $true } }.GetNewClosure()
                    ProbeQuiescence = { param($idx, $slotName, $nowMs, $dl) @{ clientsExited = $true; clientExitCode = 0; residualNonListenerTestPortCount = 0L; cpuPercent = 1.0 } }.GetNewClosure()
                    CaptureSnapshot = {
                        param($pt, $nowMs, $q)
                        $sim.ms += 1000L
                        $w = if ($pt -cmatch '\AS([0-5])\z') { [int]$Matches[1] } else { 0 }
                        & $localNewSnapPair -PointName $pt -ElapsedMs $sim.ms -Quiescence $q -WorkIndex $w
                    }.GetNewClosure()
                    DispatchStop = {
                        param($intent, $nowMs)
                        $sim.serverStopped = $true
                        $null = & $localInvokeAnchored -Binding $sim.authorityBinding -Operation Observe -Data @{
                            Kind = 'PositiveExit'; ObservationId = [guid]::NewGuid(); Run = $rId; Attempt = $aId; Epoch = 1L
                            Reservation = $sim.reservationId; Start = $sim.startId; ChildPin = $sim.childPin
                            Created = 1000L; ExitCode = 0; PositiveExitProof = $true; EvidenceDigest = $sim.specHash
                        }
                        @{ acknowledged = $true; exitProven = $true; exitCode = 0; summary = $localSrvValidSummary; identityLost = $false }
                    }.GetNewClosure()
                    PollServerExit = { param($nowMs) @{ exitProven = $true; exitCode = 0; summary = $localSrvValidSummary; identityLost = $false } }.GetNewClosure()
                    CheckRebootOrCrash = { param($nowMs) @{ rebooted = $false; crashed = $false; bootIds = @{ server = 'boot-server-1'; client = 'boot-client-1' } } }.GetNewClosure()
                }
                $simBundle = [pscustomobject]@{
                    Adapters         = $simAdapters
                    RenewServerLease = { }
                    Cleanup          = { }
                    State            = @{
                        serverAttemptStarted = $true
                        authorityBinding     = $sim.authorityBinding
                        runId                = $rId
                        attemptId            = $aId
                        epoch                = 1L
                        binarySha256         = $WorkerSha256
                        evidenceDir          = $evDir
                        errors               = [Collections.Generic.List[string]]::new()
                        serverExited         = $true
                        serverLossLatched    = $false
                        healthProbeFailed    = $false
                        bootstrapFailed      = $false
                        hostTelemetry        = [Collections.Generic.List[object]]::new()
                    }
                }
                Mock New-CtsG1bLiveClock { $simClock }.GetNewClosure()

                return Invoke-CtsG1bLiveSeries `
                    -Approval $app -Credential $cred -Definition $Fx.Definition `
                    -OutputDirectory $RunsOut -RequireMachineScope $false -EnrollmentRegistryPath $Case.Singleton `
                    -ReconcileSigner $ReconcileSignerObj -AdaptersOverride $simBundle -AllowOfflineTestScope -Apply
            }

            # 1) All criteria pass + signed reconciliation -> validForCalibration = $true
            $cleanRes = & $invokeScenario -ReconcileSignerObj $reg.Signer
            $cleanRes.evidenceProvenance | Should -BeExactly 'LivePowerShellDirect'
            $cleanRes.offlineSimulationOnly | Should -BeFalse
            $cleanRes.hostReconciled | Should -BeTrue -Because "disq=$($cleanRes.disqualifiers -join '; ') errors=$($cleanRes.seriesResult.errors -join '; ')"
            $cleanRes.validForCalibration | Should -BeTrue
            $cleanRes.disqualifiers.Count | Should -Be 0
            [IO.File]::Exists((Join-Path $cleanRes.runDirectory 'live-series-result.json')) | Should -BeTrue
            [IO.File]::Exists((Join-Path $cleanRes.runDirectory 'host-telemetry.json')) | Should -BeTrue

            # 2) HostReconciled = $false -> validForCalibration = $false with HostReconciliationNotExecuted
            $noRecRes = & $invokeScenario -ReconcileSignerObj $null
            $noRecRes.validForCalibration | Should -BeFalse
            $noRecRes.hostReconciled | Should -BeFalse
            $noRecRes.disqualifiers | Should -Contain 'HostReconciliationNotExecuted'
            $null = Invoke-CtsPilotConnectedReconciliation -Signer $reg.Signer -RequireMachineScope $false -EnrollmentRegistryPath $Case.Singleton

            # 3) Missing client sample -> validForCalibration = $false
            $missSampRes = & $invokeScenario -MissingSample -ReconcileSignerObj $reg.Signer
            $missSampRes.validForCalibration | Should -BeFalse
            @($missSampRes.disqualifiers | Where-Object { $_ -like 'MissingClientSamples:*' }).Count | Should -Be 1
            $null = Invoke-CtsPilotConnectedReconciliation -Signer $reg.Signer -RequireMachineScope $false -EnrollmentRegistryPath $Case.Singleton

            # 4) Missing measured summary -> validForCalibration = $false
            $missSumRes = & $invokeScenario -MissingSummary -ReconcileSignerObj $reg.Signer
            $missSumRes.validForCalibration | Should -BeFalse
            $missSumRes.disqualifiers | Should -Contain 'MissingMeasuredClientSummariesOrNonZeroExit'
            $null = Invoke-CtsPilotConnectedReconciliation -Signer $reg.Signer -RequireMachineScope $false -EnrollmentRegistryPath $Case.Singleton

            # 5) Non-zero client exit -> validForCalibration = $false
            $nzRes = & $invokeScenario -ClientExitCode 7 -ReconcileSignerObj $reg.Signer
            $nzRes.validForCalibration | Should -BeFalse
            $nzRes.disqualifiers | Should -Contain 'MissingMeasuredClientSummariesOrNonZeroExit'
            $null = Invoke-CtsPilotConnectedReconciliation -Signer $reg.Signer -RequireMachineScope $false -EnrollmentRegistryPath $Case.Singleton
        }
    }

    It 'Invoke-CtsG1bLiveFailureCleanupRehearsal gives the client about 60 s from its own start after a slow server start' {
        InModuleScope CtsReliability -Parameters @{ Case = $case } {
            param($Case)

            # The clock is already running when the server start is requested.
            $seen = @{ nowMs = 5000L; serverAllowedMs = $null; clientStartAtMs = $null; clientDeadlineMs = $null }
            $mockClock = [pscustomobject]@{
                Stopwatch    = $null
                GetElapsedMs = { $seen.nowMs }.GetNewClosure()
                WaitMs       = { param([long]$d) }
            }
            # The client start reports failure so the rehearsal ends right after the call under test.
            $mockBundle = [pscustomobject]@{
                Adapters = @{
                    StartServer = {
                        param($nowMs, $dl)
                        $seen.serverAllowedMs = [long]$dl - $seen.nowMs
                        $seen.nowMs += 25000L
                        @{ started = $true; pid = 5150 }
                    }.GetNewClosure()
                    StartClient = {
                        param($idx, $slotName, $nowMs, $dl)
                        $seen.clientStartAtMs = $seen.nowMs
                        $seen.clientDeadlineMs = [long]$dl
                        @{ started = $false; detail = 'CTS-TEST-STOP-AFTER-CLIENT-START' }
                    }.GetNewClosure()
                }
                Cleanup  = { }
                State    = @{}
            }
            Mock New-CtsG1bLiveClock { $mockClock }.GetNewClosure()
            Mock New-CtsG1bLiveAdapters { $mockBundle }.GetNewClosure()

            $res = Invoke-CtsG1bLiveFailureCleanupRehearsal `
                -Approval @{ runId = [guid]::NewGuid(); attemptId = [guid]::NewGuid() } `
                -Credential ([pscredential]::new('offline', (ConvertTo-SecureString 'offline' -AsPlainText -Force))) `
                -Definition ([pscustomobject]@{ labRoot = $Case.Work }) `
                -SnapshotBytes ([byte[]]@(0x7b)) `
                -RunId ([guid]::NewGuid()) `
                -ReconcileSigner ([object]::new()) `
                -OutputDirectory (Join-Path $Case.Work 'runs-rehearsal-deadline') `
                -RequireMachineScope $false `
                -Mode 'WarmupAndAbort'

            ($res.errors -join '; ') | Should -Match 'CTS-TEST-STOP-AFTER-CLIENT-START'
            $seen.serverAllowedMs | Should -Be 30000
            $seen.clientStartAtMs | Should -Be 30000
            ($seen.clientDeadlineMs - $seen.clientStartAtMs) | Should -BeGreaterOrEqual 59000
            ($seen.clientDeadlineMs - $seen.clientStartAtMs) | Should -BeLessOrEqual 60000
        }
    }

    It 'executes Invoke-CtsG1bLiveFailureCleanupRehearsal (abort -> cleanup -> Blocked restart denial -> signed reconciliation -> Idle) (<name>)' -ForEach @(
        @{ name = 'client exit proven'; clientExitProven = $true; stopThrows = $false; restartError = $null; mode = 'WarmupAndAbort' }
        @{ name = 'client exit not proven'; clientExitProven = $false; stopThrows = $false; restartError = $null; mode = 'WarmupAndAbort' }
        @{ name = 'client stop fails'; clientExitProven = $true; stopThrows = $true; restartError = $null; mode = 'WarmupAndAbort' }
        @{ name = 'restart fails for another reason'; clientExitProven = $true; stopThrows = $false; restartError = 'simulated unrelated failure'; mode = 'WarmupAndAbort' }
        @{ name = 'forced stop starts no client'; clientExitProven = $true; stopThrows = $false; restartError = $null; mode = 'ForcedStopAbort' }
    ) {
        $fx = New-Step4V2SnapshotFixture -LabRoot $case.Work
        $runsOut = Join-Path $case.Work 'runs-rehearsal'
        $null = [IO.Directory]::CreateDirectory($runsOut)
        Set-TestProtectedDirAcl -Path $runsOut

        InModuleScope CtsReliability -Parameters @{
            Case         = $case
            Fx           = $fx
            RunsOut      = $runsOut
            WorkerSha256 = $script:WorkerSha256
            ExitProven   = $clientExitProven
            StopThrows   = $stopThrows
            RestartError = $restartError
            Mode         = $mode
        } {
            param($Case, $Fx, $RunsOut, $WorkerSha256, $ExitProven, $StopThrows, $RestartError, $Mode)

            $invokeAnchored = ${function:Invoke-CtsPilotAnchoredAdmission}
            $storeDir = Join-Path $Case.Work 'host-store-rehearsal'
            $kn = 'ctsPilotAuth-' + [guid]::NewGuid().ToString('N')
            $Case.KeyNames.Add($kn)
            $Case.Singletons.Add($Case.Singleton)
            $reg = Register-CtsPilotConnectedHost -HostStoreDirectory $storeDir -RequireMachineScope $false `
                -EnrollmentRegistryPath $Case.Singleton -AuthorityKeyName $kn
            $Case.AnchorPaths.Add($reg.RegistryAnchorPath)
            $Case.Disposables.Add($reg.Signer)

            $runId = [guid]::NewGuid()
            $attemptId = [guid]::NewGuid()
            $app = New-CtsG1bLiveApproval -Signer $reg.Signer -Definition $Fx.Definition -SnapshotBytes $Fx.SnapshotBytes `
                -RunId $runId -AttemptId $attemptId -BinarySha256 $WorkerSha256 -RequireMachineScope $false -AllowOfflineTestScope

            $cred = [pscredential]::new('offline', (ConvertTo-SecureString 'offline' -AsPlainText -Force))

            $rehearsalState = @{
                authorityBinding = (Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $Case.Singleton).AuthorityBinding
                roleBinding      = $null
                serverStopped    = $false
                clientStopped    = $false
                bundleState      = $null
            }
            $mockClock = [pscustomobject]@{
                Stopwatch    = $null
                GetElapsedMs = { 100L }
                WaitMs       = { param([long]$d) }
            }
            $mockAdapters = @{
                StartServer = {
                    param($nowMs, $dl)
                    $srvGuest = ([guid]::NewGuid()).ToString('D')
                    $srvVm = ([guid]::NewGuid()).ToString('D')
                    $srvBoot = ([guid]::NewGuid()).ToString('D')
                    $srvPin = ([guid]::NewGuid()).ToString('D')
                    $expectedRole = @{
                        Role              = 'Server'
                        Vm                = $srvVm
                        Boot              = $srvBoot
                        GuestInstallation = $srvGuest
                        SpecHash          = 'D' * 64
                        ExecutableHash    = $WorkerSha256
                        GuardianPin       = $srvPin
                    }
                    $rb = @{
                        HostInstallation  = ([guid]$rehearsalState.authorityBinding.StoreEnrollment.HostInstallation).ToString('D')
                        GuestInstallation = $srvGuest
                        Run               = $runId.ToString('D')
                        Attempt           = $attemptId.ToString('D')
                        Epoch             = 1L
                        Role              = 'Server'
                        Vm                = $srvVm
                        Boot              = $srvBoot
                        SpecHash          = 'D' * 64
                        ExecutableHash    = $WorkerSha256
                        GuardianPin       = $srvPin
                        Reservation       = ([guid]::NewGuid()).ToString('D')
                    }
                    $rehearsalState.roleBinding = $rb
                    if ($null -ne $rehearsalState.bundleState) {
                        $rehearsalState.bundleState.serverRoleBinding = $rb
                    }
                    $null = & $invokeAnchored -Binding $rehearsalState.authorityBinding -Operation Start -Data @{
                        Run = $runId; Attempt = $attemptId; Epoch = 1L; ExpectedRoles = @($expectedRole)
                    }
                    @{ started = $true; pid = 5150 }
                }.GetNewClosure()
                StartClient = { param($idx, $slotName, $nowMs, $dl) @{ started = $true; pid = 6160 } }.GetNewClosure()
                StopClient  = { param($idx, $slotName, $nowMs, $reason) $rehearsalState.clientStopped = $true; if ($StopThrows) { throw 'simulated client stop failure' }; @{ exitProven = $ExitProven } }.GetNewClosure()
                DispatchStop = { param($intent, $nowMs) $rehearsalState.serverStopped = $true; @{ acknowledged = $true; exitProven = $true; exitCode = 1 } }.GetNewClosure()
            }
            $mockBundle = [pscustomobject]@{
                Adapters = $mockAdapters
                Cleanup  = { }
                State    = @{
                    authorityBinding = $rehearsalState.authorityBinding
                    runId            = $runId
                    attemptId        = $attemptId
                    epoch            = 1L
                    binarySha256     = $WorkerSha256
                    serverRoleBinding = $null
                    serverPort       = 4444
                    sessions         = @{
                        Server = [pscustomobject]@{ Channel = 'Direct'; Target = 'ctsRel-A'; Session = [pscustomobject]@{ Role = 'Server' }; LogPath = '' }
                        Client = [pscustomobject]@{ Channel = 'Direct'; Target = 'ctsRel-B'; Session = [pscustomobject]@{ Role = 'Client' }; LogPath = '' }
                    }
                }
            }
            $rehearsalState.bundleState = $mockBundle.State
            Mock New-CtsG1bLiveClock { $mockClock }.GetNewClosure()
            Mock New-CtsG1bLiveAdapters { $mockBundle }.GetNewClosure()
            Mock Invoke-CtsG1bDirectJob { [pscustomobject]@{ procCount = 0; portCount = 0 } }
            if ($RestartError) {
                Mock Invoke-CtsPilotAnchoredAdmission { & $invokeAnchored @PesterBoundParameters }
                Mock Invoke-CtsPilotAnchoredAdmission { throw $RestartError } -ParameterFilter { $Operation -eq 'Start' }
            }

            $res = Invoke-CtsG1bLiveFailureCleanupRehearsal `
                -Approval $app `
                -Credential $cred `
                -Definition $Fx.Definition `
                -SnapshotBytes $Fx.SnapshotBytes `
                -RunId $runId `
                -ReconcileSigner $reg.Signer `
                -OutputDirectory $RunsOut `
                -RequireMachineScope $false `
                -EnrollmentRegistryPath $Case.Singleton `
                -Mode $Mode

            $clientProven = ($Mode -ceq 'ForcedStopAbort') -or ($ExitProven -and -not $StopThrows)
            $res.rehearsalPassed | Should -Be ($clientProven -and -not $RestartError) -Because "errors=$($res.errors -join '; ')"
            $res.clientStopped | Should -Be $clientProven
            $rehearsalState.clientStopped | Should -Be ($Mode -ceq 'WarmupAndAbort')
            if ($StopThrows) {
                ($res.errors -join '; ') | Should -Match 'simulated client stop failure'
                return
            }
            $res.serverStopped | Should -BeTrue
            $res.survivingProcessCount | Should -Be 0 -Because "errors=$($res.errors -join '; ')"
            $res.port4444ListenerCount | Should -Be 0
            $res.blockedRestartDenied | Should -Be (-not $RestartError)
            $res.reconciledToIdle | Should -BeTrue
            $res.labRetainedReady | Should -BeTrue
            if ($RestartError) { ($res.errors -join '; ') | Should -Match 'unexpected error: simulated unrelated failure' }
            else { $res.errors.Count | Should -Be 0 }
        }
    }
}

Context 'Step 4 R5 Regression Fixes (#1-#6)' {
    It 'Fix #1: Copy-CtsG1bGuestFileVerified copies via staging dir into a verified file (not directory) and removes staging dir' {
        $destDir = Join-Path $case.Work 'verified-copy-dest'
        $hostDestPath = Join-Path $destDir 'server-stdout.txt'
        $guestPath = 'C:\ctsReliability\runs\baseline-test\server-stdout.txt'
        $payloadBytes = [Text.Encoding]::UTF8.GetBytes("ctsTraffic step4 fix1 verified copy payload`r`n")
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            $expectedSha = ([BitConverter]::ToString($sha.ComputeHash($payloadBytes))).Replace('-', '').ToUpperInvariant()
        }
        finally { $sha.Dispose() }

        $script:Fix1TestBytes = $payloadBytes
        $script:Fix1ExpectedBytes = [int64]$payloadBytes.Length
        $script:Fix1ExpectedSha = $expectedSha
        $script:Fix1CopyDestSeen = $null

        Mock Invoke-CtsG1bDirectJob {
            [pscustomobject]@{
                exists = $true
                bytes  = $script:Fix1ExpectedBytes
                sha256 = $script:Fix1ExpectedSha
            }
        }
        Mock Copy-CtsFromGuest {
            param($GuestSession, $Path, $Destination)
            $script:Fix1CopyDestSeen = $Destination
            if (-not [IO.Directory]::Exists($Destination)) {
                throw "Expected staging directory '$Destination' to exist before Copy-CtsFromGuest."
            }
            $leaf = [IO.Path]::GetFileName($Path)
            [IO.File]::WriteAllBytes((Join-Path $Destination $leaf), $script:Fix1TestBytes)
        }

        $gs = [pscustomobject]@{ Channel = 'Direct'; Target = 'ctsRel-A'; Session = [pscustomobject]@{ Id = 1 }; LogPath = '' }
        $res = Copy-CtsG1bGuestFileVerified -GuestSession $gs -GuestPath $guestPath -HostDestinationPath $hostDestPath

        $res.copied | Should -BeTrue
        $res.path | Should -BeExactly $hostDestPath
        $res.bytes | Should -Be $payloadBytes.Length
        $res.sha256 | Should -BeExactly $expectedSha
        $script:Fix1CopyDestSeen | Should -Not -BeExactly $hostDestPath
        [IO.File]::Exists($hostDestPath) | Should -BeTrue
        [IO.Directory]::Exists($hostDestPath) | Should -BeFalse
        @([IO.Directory]::GetDirectories($destDir, '.copy-*')).Count | Should -Be 0

        $actualBytes = [IO.File]::ReadAllBytes($hostDestPath)
        $shaCheck = [Security.Cryptography.SHA256]::Create()
        try {
            $actualSha = ([BitConverter]::ToString($shaCheck.ComputeHash($actualBytes))).Replace('-', '').ToUpperInvariant()
        }
        finally { $shaCheck.Dispose() }
        $actualSha | Should -BeExactly $expectedSha
    }

    It 'Fix #2: Invoke-CtsG1bLiveCaptureSnapshot passes ServerPid=0 on PostCooldown and when serverExited is true' {
        $evidenceDir = Join-Path $case.Work 'capture-evidence'
        $slotsDir = Join-Path $case.Work 'capture-slots'
        $script:Fix2Calls = [Collections.Generic.List[object]]::new()

        Mock Get-CtsG1bHostResourceTelemetry {
            param($ServerVMName, $ClientVMName, $CapturePoint, $ElapsedMs)
            [pscustomobject]@{
                capturedUtc = '2026-12-23T00:00:00Z'
                capturePoint = $CapturePoint
                elapsedMs = $ElapsedMs
                errors = @()
            }
        }
        Mock Get-CtsG1bLiveSnapshotBundle {
            param($GuestSession, $CapturePoint, $DeviceId, $Role, $ElapsedMs, $VmId, $EvidenceDirectory, $ServerPid, $TestPort, $Quiescence, $ServerConnectionCsvPath, $ClientCumulativeWork, $TimeoutSeconds)
            $script:Fix2Calls.Add([pscustomobject]@{
                CapturePoint = $CapturePoint
                Role         = $Role
                ServerPid    = $ServerPid
            })
            [pscustomobject]@{ capturePoint = $CapturePoint; role = $Role; status = 'Complete' }
        }

        $snapState = @{
            evidenceDir          = $evidenceDir
            slotsRootDir         = $slotsDir
            requireMachineScope  = $false
            serverExited         = $false
            serverPid            = 5150
            serverGuardian       = $null
            serverHostAuth       = $null
            serverVmName         = 'ctsRel-A'
            clientVmName         = 'ctsRel-B'
            serverDeviceId       = 'CTSREL-A'
            clientDeviceId       = 'CTSREL-B'
            vmIds                = @{ Server = [guid]::NewGuid(); Client = [guid]::NewGuid() }
            serverPort           = 4444
            serverConnCsvGuest   = 'C:\ctsReliability\runs\baseline-test\server-connection.csv'
            hostTelemetry        = [Collections.Generic.List[object]]::new()
            clientWorkCumulative = @{ completedConnections = 0L; bytesSent = 0L; bytesRecv = 0L }
            sessions             = @{
                Server = [pscustomobject]@{ Channel = 'Direct'; Target = 'ctsRel-A'; Session = [pscustomobject]@{ Id = 1 }; LogPath = '' }
                Client = [pscustomobject]@{ Channel = 'Direct'; Target = 'ctsRel-B'; Session = [pscustomobject]@{ Id = 2 }; LogPath = '' }
            }
        }

        $null = Invoke-CtsG1bLiveCaptureSnapshot -State $snapState -PointName 'S0' -CapStartMs 1000L
        $null = Invoke-CtsG1bLiveCaptureSnapshot -State $snapState -PointName 'PostCooldown' -CapStartMs 2000L
        $snapState.serverExited = $true
        $null = Invoke-CtsG1bLiveCaptureSnapshot -State $snapState -PointName 'S5' -CapStartMs 3000L

        $s0Srv = @($script:Fix2Calls | Where-Object { $_.CapturePoint -ceq 'S0' -and $_.Role -ceq 'server' })[0]
        $postSrv = @($script:Fix2Calls | Where-Object { $_.CapturePoint -ceq 'PostCooldown' -and $_.Role -ceq 'server' })[0]
        $s5Srv = @($script:Fix2Calls | Where-Object { $_.CapturePoint -ceq 'S5' -and $_.Role -ceq 'server' })[0]
        $s0Srv.ServerPid | Should -Be 5150
        $postSrv.ServerPid | Should -Be 0
        $s5Srv.ServerPid | Should -Be 0
    }

    It 'Fix #3: Invoke-CtsG1bLiveFailureCleanupRehearsal records TIME_WAIT (State=11) on port 4444 without failing port4444ListenerCount == 0' {
        $fx = New-Step4V2SnapshotFixture -LabRoot $case.Work
        $runsOut = Join-Path $case.Work 'runs-timewait'
        $null = [IO.Directory]::CreateDirectory($runsOut)
        Set-TestProtectedDirAcl -Path $runsOut

        InModuleScope CtsReliability -Parameters @{
            Case         = $case
            Fx           = $fx
            RunsOut      = $runsOut
            WorkerSha256 = $script:WorkerSha256
        } {
            param($Case, $Fx, $RunsOut, $WorkerSha256)

            $invokeAnchored = ${function:Invoke-CtsPilotAnchoredAdmission}
            $storeDir = Join-Path $Case.Work 'host-store-timewait'
            $kn = 'ctsPilotAuth-' + [guid]::NewGuid().ToString('N')
            $Case.KeyNames.Add($kn)
            $Case.Singletons.Add($Case.Singleton)
            $reg = Register-CtsPilotConnectedHost -HostStoreDirectory $storeDir -RequireMachineScope $false `
                -EnrollmentRegistryPath $Case.Singleton -AuthorityKeyName $kn
            $Case.AnchorPaths.Add($reg.RegistryAnchorPath)
            $Case.Disposables.Add($reg.Signer)

            $runId = [guid]::NewGuid()
            $attemptId = [guid]::NewGuid()
            $app = New-CtsG1bLiveApproval -Signer $reg.Signer -Definition $Fx.Definition -SnapshotBytes $Fx.SnapshotBytes `
                -RunId $runId -AttemptId $attemptId -BinarySha256 $WorkerSha256 -RequireMachineScope $false -AllowOfflineTestScope
            $cred = [pscredential]::new('offline', (ConvertTo-SecureString 'offline' -AsPlainText -Force))

            $rehearsalState = @{
                authorityBinding = (Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $Case.Singleton).AuthorityBinding
                bundleState      = $null
            }
            $mockClock = [pscustomobject]@{
                Stopwatch    = $null
                GetElapsedMs = { 100L }
                WaitMs       = { param([long]$d) }
            }
            $mockAdapters = @{
                StartServer = {
                    param($nowMs, $dl)
                    $srvGuest = ([guid]::NewGuid()).ToString('D')
                    $srvVm = ([guid]::NewGuid()).ToString('D')
                    $srvBoot = ([guid]::NewGuid()).ToString('D')
                    $srvPin = ([guid]::NewGuid()).ToString('D')
                    $expectedRole = @{
                        Role              = 'Server'
                        Vm                = $srvVm
                        Boot              = $srvBoot
                        GuestInstallation = $srvGuest
                        SpecHash          = 'F' * 64
                        ExecutableHash    = $WorkerSha256
                        GuardianPin       = $srvPin
                    }
                    $rb = @{
                        HostInstallation  = ([guid]$rehearsalState.authorityBinding.StoreEnrollment.HostInstallation).ToString('D')
                        GuestInstallation = $srvGuest
                        Run               = $runId.ToString('D')
                        Attempt           = $attemptId.ToString('D')
                        Epoch             = 1L
                        Role              = 'Server'
                        Vm                = $srvVm
                        Boot              = $srvBoot
                        SpecHash          = 'F' * 64
                        ExecutableHash    = $WorkerSha256
                        GuardianPin       = $srvPin
                        Reservation       = ([guid]::NewGuid()).ToString('D')
                    }
                    if ($null -ne $rehearsalState.bundleState) {
                        $rehearsalState.bundleState.serverRoleBinding = $rb
                    }
                    $null = & $invokeAnchored -Binding $rehearsalState.authorityBinding -Operation Start -Data @{
                        Run = $runId; Attempt = $attemptId; Epoch = 1L; ExpectedRoles = @($expectedRole)
                    }
                    @{ started = $true; pid = 5150 }
                }.GetNewClosure()
                StartClient  = { param($idx, $slotName, $nowMs, $dl) @{ started = $true; pid = 6160 } }.GetNewClosure()
                StopClient   = { param($idx, $slotName, $nowMs, $reason) @{ exitProven = $true } }.GetNewClosure()
                DispatchStop = { param($intent, $nowMs) @{ acknowledged = $true; exitProven = $true; exitCode = 1 } }.GetNewClosure()
            }
            $mockBundle = [pscustomobject]@{
                Adapters = $mockAdapters
                Cleanup  = { }
                State    = @{
                    authorityBinding  = $rehearsalState.authorityBinding
                    runId             = $runId
                    attemptId         = $attemptId
                    epoch             = 1L
                    binarySha256      = $WorkerSha256
                    serverRoleBinding = $null
                    serverPort        = 4444
                    sessions          = @{
                        Server = [pscustomobject]@{ Channel = 'Direct'; Target = 'ctsRel-A'; Session = [pscustomobject]@{ Role = 'Server' }; LogPath = '' }
                        Client = [pscustomobject]@{ Channel = 'Direct'; Target = 'ctsRel-B'; Session = [pscustomobject]@{ Role = 'Client' }; LogPath = '' }
                    }
                }
            }
            $rehearsalState.bundleState = $mockBundle.State

            Mock New-CtsG1bLiveClock { $mockClock }.GetNewClosure()
            Mock New-CtsG1bLiveAdapters { $mockBundle }.GetNewClosure()
            Mock Get-Process -ParameterFilter { $Name -contains 'ctsTraffic' } { @() }
            Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'MSFT_NetTCPConnection' } {
                @(
                    [pscustomobject]@{ LocalPort = 4444; RemotePort = 51001; State = 11 }
                    [pscustomobject]@{ LocalPort = 4444; RemotePort = 51002; State = 11 }
                )
            }
            Mock Invoke-CtsG1bDirectJob {
                param($GuestSession, $ScriptBlock, $ArgumentList, $TimeoutSeconds, $Operation)
                & $ScriptBlock @ArgumentList
            }

            $res = Invoke-CtsG1bLiveFailureCleanupRehearsal `
                -Approval $app `
                -Credential $cred `
                -Definition $Fx.Definition `
                -SnapshotBytes $Fx.SnapshotBytes `
                -RunId $runId `
                -ReconcileSigner $reg.Signer `
                -OutputDirectory $RunsOut `
                -RequireMachineScope $false `
                -EnrollmentRegistryPath $Case.Singleton `
                -Mode 'WarmupAndAbort'

            $res.rehearsalPassed | Should -BeTrue -Because "errors=$($res.errors -join '; ')"
            $res.survivingProcessCount | Should -Be 0
            $res.port4444ListenerCount | Should -Be 0
            $res.residualNonListenerPort4444Count | Should -Be 4
            $res.port4444TimeWaitCount | Should -Be 4
            $res.errors.Count | Should -Be 0
        }
    }

    It 'Fix #4 (G1B-01): refuses RequireMachineScope=$false across approval, adapters, and series without -AllowOfflineTestScope' {
        $fx = New-Step4V2SnapshotFixture -LabRoot $case.Work
        $signer = New-CtsPilotAuthoritySigner
        $case.Disposables.Add($signer)
        $cred = [pscredential]::new('offline', (ConvertTo-SecureString 'offline' -AsPlainText -Force))
        $runId = [guid]::NewGuid()
        $attemptId = [guid]::NewGuid()
        $binHash = $script:WorkerSha256

        {
            $null = New-CtsG1bLiveApproval `
                -Signer $signer `
                -Definition $fx.Definition `
                -SnapshotBytes $fx.SnapshotBytes `
                -RunId $runId `
                -AttemptId $attemptId `
                -BinarySha256 $binHash `
                -RequireMachineScope $false
        } | Should -Throw '*PilotG1bLiveMachineScopeRequired*'

        $offlineApproval = New-CtsG1bLiveApproval `
            -Signer $signer `
            -Definition $fx.Definition `
            -SnapshotBytes $fx.SnapshotBytes `
            -RunId $runId `
            -AttemptId $attemptId `
            -BinarySha256 $binHash `
            -RequireMachineScope $false `
            -AllowOfflineTestScope

        {
            $null = Test-CtsG1bLiveApproval `
                -Approval $offlineApproval `
                -ExpectedPublicKeySha256 $signer.PublicKeySha256 `
                -ExpectedRequireMachineScope $false `
                -Definition $fx.Definition
        } | Should -Throw '*PilotG1bLiveMachineScopeRequired*'

        {
            $null = Test-CtsG1bLiveApproval `
                -Approval $offlineApproval `
                -ExpectedPublicKeySha256 $signer.PublicKeySha256 `
                -ExpectedRequireMachineScope $true `
                -Definition $fx.Definition
        } | Should -Throw '*PilotG1bLiveMachineScopeRequired*'

        (Test-CtsG1bLiveApproval `
            -Approval $offlineApproval `
            -ExpectedPublicKeySha256 $signer.PublicKeySha256 `
            -ExpectedRequireMachineScope $false `
            -AllowOfflineTestScope `
            -Definition $fx.Definition) | Should -BeTrue

        {
            $null = New-CtsG1bLiveAdapters `
                -Approval $offlineApproval `
                -Credential $cred `
                -Definition $fx.Definition `
                -SnapshotBytes $fx.SnapshotBytes `
                -RunId $runId `
                -HostRunDirectory (Join-Path $case.Work 'g1b01-adapters') `
                -Clock (New-CtsG1bLiveClock) `
                -RequireMachineScope $false
        } | Should -Throw '*PilotG1bLiveMachineScopeRequired*'

        {
            $null = Invoke-CtsG1bLiveSeries `
                -Approval $offlineApproval `
                -Credential $cred `
                -Definition $fx.Definition `
                -OutputDirectory (Join-Path $case.Work 'g1b01-series') `
                -RequireMachineScope $false `
                -Apply
        } | Should -Throw '*PilotG1bLiveMachineScopeRequired*'

        $dummyBundle = [pscustomobject]@{
            Adapters         = @{ CheckRebootOrCrash = { @{ rebooted = $false; crashed = $false } } }
            State            = @{ serverAttemptStarted = $false; serverExited = $true; healthProbeFailed = $false; bootstrapFailed = $false; serverLossLatched = $false; hostTelemetry = [Collections.Generic.List[object]]::new() }
            RenewServerLease = { }
            Cleanup          = { }
        }
        {
            $null = Invoke-CtsG1bLiveSeries `
                -Approval $offlineApproval `
                -Credential $cred `
                -Definition $fx.Definition `
                -OutputDirectory (Join-Path $case.Work 'g1b01-series-no-optin') `
                -RequireMachineScope $false `
                -AdaptersOverride $dummyBundle `
                -Apply
        } | Should -Throw '*PilotG1bLiveMachineScopeRequired*'
    }

    It 'Fix #5: provenance gate rejects null missingSampleCount (never coerced to 0)' {
        $fx = New-Step4V2SnapshotFixture -LabRoot $case.Work
        $runsOut = Join-Path $case.Work 'runs-prov-null-missing'
        $null = [IO.Directory]::CreateDirectory($runsOut)
        Set-TestProtectedDirAcl -Path $runsOut

        InModuleScope CtsReliability -Parameters @{
            Case         = $case
            Fx           = $fx
            RunsOut      = $runsOut
            WorkerSha256 = $script:WorkerSha256
        } {
            param($Case, $Fx, $RunsOut, $WorkerSha256)

            $storeDir = Join-Path $Case.Work 'host-store-prov-null-missing'
            $kn = 'ctsPilotAuth-' + [guid]::NewGuid().ToString('N')
            $Case.KeyNames.Add($kn)
            $Case.Singletons.Add($Case.Singleton)
            $reg = Register-CtsPilotConnectedHost -HostStoreDirectory $storeDir -RequireMachineScope $false `
                -EnrollmentRegistryPath $Case.Singleton -AuthorityKeyName $kn
            $Case.AnchorPaths.Add($reg.RegistryAnchorPath)
            $Case.Disposables.Add($reg.Signer)
            $cred = [pscredential]::new('offline', (ConvertTo-SecureString 'offline' -AsPlainText -Force))

            $rId1 = [guid]::NewGuid()
            $aId1 = [guid]::NewGuid()
            $app1 = New-CtsG1bLiveApproval -Signer $reg.Signer -Definition $Fx.Definition -SnapshotBytes $Fx.SnapshotBytes `
                -RunId $rId1 -AttemptId $aId1 -BinarySha256 $WorkerSha256 -RequireMachineScope $false -AllowOfflineTestScope

            $simClock1 = [pscustomobject]@{ Stopwatch = $null; GetElapsedMs = { 1000L }; WaitMs = { param([long]$d) } }
            $bundleNullMissing = [pscustomobject]@{
                Adapters = @{
                    CheckRebootOrCrash = { param([long]$atMs) @{ rebooted = $false; crashed = $false; bootIds = @{ server = 'boot-server-1'; client = 'boot-client-1' } } }
                }
                RenewServerLease = { }
                Cleanup          = { }
                State            = @{
                    serverAttemptStarted = $false
                    authorityBinding     = (Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $Case.Singleton).AuthorityBinding
                    runId                = $rId1
                    attemptId            = $aId1
                    epoch                = 1L
                    binarySha256         = $WorkerSha256
                    serverExited         = $true
                    serverLossLatched    = $false
                    healthProbeFailed    = $false
                    healthChecked        = $true
                    bootstrapFailed      = $false
                    hostTelemetry        = [Collections.Generic.List[object]]::new()
                }
            }
            Mock New-CtsG1bLiveClock { $simClock1 }.GetNewClosure()
            Mock Invoke-CtsG1bOfflineSeries {
                param($RunId, $AttemptId, $EndpointId, $OutputDirectory, $GetElapsedMs, $WaitMs, $Adapters, $Approval, $PollIntervalMs, $MeasuredIterations, $IntervalJitterToleranceMs, $Apply)
                $null = & $Adapters.CheckRebootOrCrash 100L
                $runDir = Join-Path $OutputDirectory "baseline-$RunId"
                $null = [IO.Directory]::CreateDirectory($runDir)
                $slots = for ($i = 0; $i -lt 6; $i++) {
                    [pscustomobject]@{
                        slotIndex          = $i
                        slotName           = "client-$i"
                        measured           = ($i -ge 1)
                        clientExitCode     = 0
                        summaryStatus      = 'Present'
                        samplingComplete   = $true
                        missingSampleCount = $(if ($i -eq 1) { $null } else { 0 })
                    }
                }
                [pscustomobject]@{
                    seriesOutcome               = 'CompletedCharacterization'
                    offlineContractChecksPassed = $true
                    calibrationDisqualifiers    = @()
                    stopState                   = [pscustomobject]@{ stopOutcome = 'StoppedClean'; exitCode = 0; summaryStatus = 'Present' }
                    slots                       = $slots
                    runDirectory                = $runDir
                    closeoutPath                = (Join-Path $runDir 'closeout.json')
                    closeoutSha256              = 'A' * 64
                    errors                      = @()
                }
            }

            $resNullMissing = Invoke-CtsG1bLiveSeries `
                -Approval $app1 -Credential $cred -Definition $Fx.Definition `
                -OutputDirectory $RunsOut -RequireMachineScope $false -EnrollmentRegistryPath $Case.Singleton `
                -ReconcileSigner $reg.Signer -AdaptersOverride $bundleNullMissing -AllowOfflineTestScope -Apply

            $resNullMissing.validForCalibration | Should -BeFalse
            $resNullMissing.hostReconciled | Should -BeFalse
            $resNullMissing.disqualifiers | Should -Contain 'IncompleteMeasuredSampleCount'
        }
    }

    It 'Fix #6: provenance gate rejects null CheckRebootOrCrash health proof (never coerced to healthy)' {
        $fx = New-Step4V2SnapshotFixture -LabRoot $case.Work
        $runsOut = Join-Path $case.Work 'runs-prov-null-health'
        $null = [IO.Directory]::CreateDirectory($runsOut)
        Set-TestProtectedDirAcl -Path $runsOut
        $newSnapPair = ${function:New-TestSnapshotPairLocal}

        InModuleScope CtsReliability -Parameters @{
            Case         = $case
            Fx           = $fx
            RunsOut      = $runsOut
            WorkerSha256 = $script:WorkerSha256
            NewSnapPair  = $newSnapPair
        } {
            param($Case, $Fx, $RunsOut, $WorkerSha256, $NewSnapPair)

            $storeDir = Join-Path $Case.Work 'host-store-prov-null-health'
            $kn = 'ctsPilotAuth-' + [guid]::NewGuid().ToString('N')
            $Case.KeyNames.Add($kn)
            $Case.Singletons.Add($Case.Singleton)
            $reg = Register-CtsPilotConnectedHost -HostStoreDirectory $storeDir -RequireMachineScope $false `
                -EnrollmentRegistryPath $Case.Singleton -AuthorityKeyName $kn
            $Case.AnchorPaths.Add($reg.RegistryAnchorPath)
            $Case.Disposables.Add($reg.Signer)
            $cred = [pscredential]::new('offline', (ConvertTo-SecureString 'offline' -AsPlainText -Force))
            $validSummary = @(
                'Historic Connection Statistics (all connections over the complete lifetime)'
                'SuccessfulConnections [8] NetworkErrors [0] ProtocolErrors [0]'
                'Total Bytes Recv : 1024'
                'Total Bytes Sent : 1024'
                'Total Time : 100 ms.'
            ) -join "`r`n"

            $rId2 = [guid]::NewGuid()
            $aId2 = [guid]::NewGuid()
            $app2 = New-CtsG1bLiveApproval -Signer $reg.Signer -Definition $Fx.Definition -SnapshotBytes $Fx.SnapshotBytes `
                -RunId $rId2 -AttemptId $aId2 -BinarySha256 $WorkerSha256 -RequireMachineScope $false -AllowOfflineTestScope

            $sim2 = @{ ms = 0L }
            $simClock2 = [pscustomobject]@{
                Stopwatch    = $null
                GetElapsedMs = { $sim2.ms }.GetNewClosure()
                WaitMs       = { param([long]$d) $sim2.ms += $d }.GetNewClosure()
            }
            $localNewSnapPair = $NewSnapPair
            $localValidSummary = $validSummary
            $bundleNullHealth = [pscustomobject]@{
                Adapters = @{
                    StartServer        = { param($nowMs, $dl) $sim2.ms += 100L; @{ started = $true; pid = 5150; bootIds = @{ server = 'boot-server-1'; client = 'boot-client-1' } } }.GetNewClosure()
                    CheckListener      = { param($nowMs) @{ listening = $true; pid = 5150 } }.GetNewClosure()
                    StartClient        = { param($idx, $slotName, $nowMs, $dl) @{ started = $true; pid = 6000 } }.GetNewClosure()
                    SampleIteration    = { param($idx, $slotName, $nowMs) @{ elapsedMs = $nowMs; status = 'Present'; clientProcess = @{ pid = 6000; privateBytes = 8388608L; handleCount = 45L; threadCount = 6L } } }.GetNewClosure()
                    PollClient         = { param($idx, $slotName, $nowMs) @{ exited = $true; exitCode = 0; summary = $localValidSummary; rebooted = $false; crashed = $false } }.GetNewClosure()
                    StopClient         = { param($idx, $slotName, $nowMs, $reason) @{ exitProven = $true } }.GetNewClosure()
                    ProbeQuiescence    = { param($idx, $slotName, $nowMs, $dl) @{ clientsExited = $true; clientExitCode = 0; residualNonListenerTestPortCount = 0L; cpuPercent = 1.0 } }.GetNewClosure()
                    CaptureSnapshot    = { param($pt, $nowMs, $q) $sim2.ms += 100L; & $localNewSnapPair -PointName $pt -ElapsedMs $sim2.ms -Quiescence $q }.GetNewClosure()
                    DispatchStop       = { param($intent, $nowMs) @{ acknowledged = $true; exitProven = $true; exitCode = 0; summary = $localValidSummary; identityLost = $false } }.GetNewClosure()
                    PollServerExit     = { param($nowMs) @{ exitProven = $true; exitCode = 0; summary = $localValidSummary; identityLost = $false } }.GetNewClosure()
                    CheckRebootOrCrash = { param($nowMs) $null }
                }
                RenewServerLease = { }
                Cleanup          = { }
                State            = @{
                    serverAttemptStarted = $false
                    authorityBinding     = (Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $Case.Singleton).AuthorityBinding
                    runId                = $rId2
                    attemptId            = $aId2
                    epoch                = 1L
                    binarySha256         = $WorkerSha256
                    serverExited         = $true
                    serverLossLatched    = $false
                    healthProbeFailed    = $false
                    bootstrapFailed      = $false
                    hostTelemetry        = [Collections.Generic.List[object]]::new()
                }
            }
            Mock New-CtsG1bLiveClock { $simClock2 }.GetNewClosure()

            $resNullHealth = Invoke-CtsG1bLiveSeries `
                -Approval $app2 -Credential $cred -Definition $Fx.Definition `
                -OutputDirectory $RunsOut -RequireMachineScope $false -EnrollmentRegistryPath $Case.Singleton `
                -ReconcileSigner $reg.Signer -AdaptersOverride $bundleNullHealth -AllowOfflineTestScope -Apply

            $resNullHealth.validForCalibration | Should -BeFalse
            $resNullHealth.hostReconciled | Should -BeFalse
            $resNullHealth.disqualifiers | Should -Contain 'HealthProbeFailedOrTimedOut'
        }
    }

    It 'Fix #7: Test-CtsG1bLiveHealth unwraps PSSerializer-deserialized ArrayList dumps without false crash on empty and flags new.dmp' {
        $srvVmId = [guid]::NewGuid()
        $cliVmId = [guid]::NewGuid()
        $srvGuid = [guid]::NewGuid().ToString('D')
        $cliGuid = [guid]::NewGuid().ToString('D')
        $bootUtc = '2026-12-23T00:00:00.0000000Z'

        $deserialize = {
            param([string]$MachineGuid, [string]$ComputerName, [string[]]$DumpEntries)
            $dumpList = [System.Collections.ArrayList]::new()
            foreach ($entry in $DumpEntries) { $null = $dumpList.Add($entry) }
            $wire = [System.Management.Automation.PSSerializer]::Serialize([pscustomobject]@{
                computerName = $ComputerName
                machineGuid  = $MachineGuid
                bootUtc      = $bootUtc
                dumps        = $dumpList
                systemDump   = $null
            })
            [System.Management.Automation.PSSerializer]::Deserialize($wire)
        }

        $script:Fix7HealthPayloads = @{
            server = & $deserialize $srvGuid 'CTSREL-A' @()
            client = & $deserialize $cliGuid 'CTSREL-B' @()
        }

        Mock Invoke-CtsG1bDirectJob {
            param($GuestSession, $ScriptBlock, $ArgumentList, $TimeoutSeconds, $Operation)
            if ($Operation -ceq 'HealthProbe:server') { return $script:Fix7HealthPayloads['server'] }
            if ($Operation -ceq 'HealthProbe:client') { return $script:Fix7HealthPayloads['client'] }
            throw "Unexpected Direct operation '$Operation'."
        }

        $srvGs = [pscustomobject]@{ Channel = 'Direct'; Target = 'ctsRel-A'; Session = [pscustomobject]@{ Role = 'Server' }; LogPath = '' }
        $cliGs = [pscustomobject]@{ Channel = 'Direct'; Target = 'ctsRel-B'; Session = [pscustomobject]@{ Role = 'Client' }; LogPath = '' }

        $base = Test-CtsG1bLiveHealth -ServerSession $srvGs -ClientSession $cliGs -ServerVmId $srvVmId -ClientVmId $cliVmId
        $base.crashed | Should -BeFalse
        $base.rebooted | Should -BeFalse
        $base.healthProbeFailed | Should -BeFalse

        $baselineHealth = @{
            bootIds    = @{ server = $base.bootIds['server']; client = $base.bootIds['client'] }
            dumps      = @{ server = $base.bootIds['server_raw'].dumps; client = $base.bootIds['client_raw'].dumps }
            systemDump = @{ server = $base.bootIds['server_raw'].systemDump; client = $base.bootIds['client_raw'].systemDump }
        }

        $emptyCheck = Test-CtsG1bLiveHealth -ServerSession $srvGs -ClientSession $cliGs -ServerVmId $srvVmId -ClientVmId $cliVmId -BaselineHealth $baselineHealth
        $emptyCheck.crashed | Should -BeFalse
        $emptyCheck.rebooted | Should -BeFalse
        $emptyCheck.healthProbeFailed | Should -BeFalse
        $emptyCheck.detail | Should -BeNullOrEmpty

        $script:Fix7HealthPayloads['server'] = & $deserialize $srvGuid 'CTSREL-A' @('new.dmp|100|2026-12-23T00:05:00.0000000Z')
        $crashCheck = Test-CtsG1bLiveHealth -ServerSession $srvGs -ClientSession $cliGs -ServerVmId $srvVmId -ClientVmId $cliVmId -BaselineHealth $baselineHealth
        $crashCheck.crashed | Should -BeTrue
        $crashCheck.rebooted | Should -BeFalse
        $crashCheck.healthProbeFailed | Should -BeFalse
        $crashCheck.detail | Should -Match 'new\.dmp'
    }

    # BS28: the health probe must read dumps under the definition's guest.rootPath, at both call sites.
    It 'BS28: <Site> probes the dump directory under a non-default guest.rootPath' -ForEach @(
        @{ Site = 'the StartServer baseline health check' }
        @{ Site = 'CheckRebootOrCrash' }
    ) {
        $script:DumpProbes = [System.Collections.Generic.List[string]]::new()
        Mock Invoke-CtsG1bDirectJob {
            param($GuestSession, $ScriptBlock, $ArgumentList, $TimeoutSeconds, $Operation)
            $script:DumpProbes.Add("$Operation=$($ArgumentList[0])")
            return $null   # fail the probe so neither path goes further
        }
        $definition = [pscustomobject]@{ guest = [pscustomobject]@{ rootPath = 'C:\ctsAltRoot' } }
        $state = @{
            definition = $definition; serverExited = $true; serverGuardian = $null; baselineHealth = $null
            sessions = @{ Server = [pscustomobject]@{ Channel = 'Direct' }; Client = [pscustomobject]@{ Channel = 'Direct' } }
            vmIds = @{ Server = [guid]::NewGuid(); Client = [guid]::NewGuid() }
        }

        if ($Site -ceq 'CheckRebootOrCrash') {
            $null = Invoke-CtsG1bLiveCheckRebootOrCrash -State $state -AtMs 1000L
        }
        else {
            Mock Invoke-CtsG1bLiveEnsureHostAuxDirs { }
            Mock Invoke-CtsG1bLiveCloseoutServerForAbort { }
            Mock Get-VM { [pscustomobject]@{ Name = 'vm'; Id = [guid]::NewGuid() } }
            Mock New-CtsGuestSession { [pscustomobject]@{ Channel = 'Direct'; Session = $null } }
            $state.sessions = @{}
            $state.vmIds = @{}
            $state.serverVmName = 'ctsRel-A'
            $state.clientVmName = 'ctsRel-B'
            $state.credential = [pscredential]::new('offline', (ConvertTo-SecureString 'offline' -AsPlainText -Force))
            $state.evidenceDir = Join-Path $TestDrive 'bs28-evidence'
            $res = Invoke-CtsG1bLiveStartServer -State $state -NowMs 1000L -DeadlineMs 31000L
            $res.started | Should -BeFalse
        }

        @($script:DumpProbes) | Should -BeExactly @(
            'HealthProbe:server=C:\ctsAltRoot\dumps'
            'HealthProbe:client=C:\ctsAltRoot\dumps'
        )
    }
}

Context 'Series 1 calibration-readiness fixes' {
    It 'Series 1 Fix 2a: Invoke-CtsG1bLiveStartClient sets connCsvGuest and statusCsvGuest to client-SlotIndex-{connection,status}.csv' {
        $fx = New-Step4V2SnapshotFixture -LabRoot $case.Work
        $runsOut = Join-Path $case.Work 'runs-startclient-csv'
        $null = [IO.Directory]::CreateDirectory($runsOut)
        Set-TestProtectedDirAcl -Path $runsOut

        InModuleScope CtsReliability -Parameters @{
            Case         = $case
            Fx           = $fx
            RunsOut      = $runsOut
            WorkerSha256 = $script:WorkerSha256
            WorkerPath   = $script:WorkerExePath
        } {
            param($Case, $Fx, $RunsOut, $WorkerSha256, $WorkerPath)

            $signer = New-CtsPilotAuthoritySigner
            $Case.Disposables.Add($signer)
            $runId = [guid]::NewGuid()
            $attemptId = [guid]::NewGuid()
            $app = New-CtsG1bLiveApproval -Signer $signer -Definition $Fx.Definition -SnapshotBytes $Fx.SnapshotBytes `
                -RunId $runId -AttemptId $attemptId -BinarySha256 $WorkerSha256 -RequireMachineScope $false -AllowOfflineTestScope

            $hostRunDir = Join-Path $RunsOut "baseline-$($runId.ToString('D'))"
            $evDir = Join-Path $hostRunDir 'evidence'
            $slotsDir = Join-Path $hostRunDir 'slots'
            $null = [IO.Directory]::CreateDirectory($evDir)
            $null = [IO.Directory]::CreateDirectory($slotsDir)

            $srvVm = [guid]::NewGuid()
            $cliVm = [guid]::NewGuid()
            $srvBoot = [guid]::NewGuid()
            $cliBoot = [guid]::NewGuid()
            $cliGuestInstall = [guid]::NewGuid()
            $srvPin = [guid]::NewGuid()
            $srvRes = [guid]::NewGuid()
            $srvStart = [guid]::NewGuid()
            $srvChildPin = [guid]::NewGuid()
            $srvSpecHash = 'A' * 64
            $hostInstallId = [guid]::NewGuid()

            $srvStartedBinding = [pscustomobject]@{
                Binding = [pscustomobject]@{
                    Run            = $runId.ToString('D')
                    Attempt        = $attemptId.ToString('D')
                    Epoch          = 1L
                    Vm             = $srvVm.ToString('D')
                    Boot           = $srvBoot.ToString('D')
                    SpecHash       = $srvSpecHash
                    ExecutableHash = $WorkerSha256
                    GuardianPin    = $srvPin.ToString('D')
                    Reservation    = $srvRes.ToString('D')
                }
                Start    = $srvStart.ToString('D')
                ChildPin = $srvChildPin.ToString('D')
                Created  = 1000L
            }

            $newMockDisposable = {
                $obj = [pscustomobject]@{}
                Add-Member -InputObject $obj -MemberType ScriptMethod -Name Dispose -Value { }
                $obj
            }
            $newMockAuth = {
                $obj = [pscustomobject]@{ Authenticated = $true }
                Add-Member -InputObject $obj -MemberType ScriptMethod -Name Dispose -Value { }
                $obj
            }
            $newMockSigner = {
                $obj = [pscustomobject]@{ PublicKeySha256 = ('D' * 64) }
                Add-Member -InputObject $obj -MemberType ScriptMethod -Name Dispose -Value { }
                $obj
            }

            Mock Invoke-CtsG1bLiveEnsureHostAuxDirs { }
            Mock Invoke-CtsG1bLiveRenewServerLease { }
            Mock Invoke-CtsPilotConnectedServerProbe {
                [pscustomobject]@{ HostObservedTicks = [long][System.Diagnostics.Stopwatch]::GetTimestamp() }
            }
            Mock Use-CtsPilotGuestReservationHostDispatchFence {
                [pscustomobject]@{ Outcome = [PilotGuestReservationOutcome]::LeaseValid; Reason = 'None' }
            }
            Mock New-CtsPilotConnectedProtectedDirectory { & $newMockDisposable }.GetNewClosure()
            Mock New-CtsPilotHostAdmissionStoreOffline {
                @{ Enrollment = @{ StoreId = [guid]::NewGuid() } }
            }
            Mock New-CtsPilotAuthoritySigner { & $newMockSigner }.GetNewClosure()
            Mock New-CtsPilotHostAuthorityBinding {
                @{ MockBinding = $true }
            }
            Mock Invoke-CtsPilotAnchoredAdmission {
                @{ AttemptSession = @{ MockSession = $true } }
            }
            Mock ConvertTo-CtsPilotConnectedHostUseReceipt {
                @{ MockReceipt = $true }
            }
            Mock Invoke-CtsG1bDirectJob {
                @{
                    BundleDirectory    = 'C:\ctsReliability\runs\mock\bundle'
                    GuardianScriptPath = 'C:\ctsReliability\runs\mock\PilotConnectedGuardian.ps1'
                    SpecPath           = 'C:\ctsReliability\runs\mock\spec.json'
                }
            }
            Mock New-CtsPilotPeerAuthSession { & $newMockAuth }.GetNewClosure()
            Mock Start-CtsPilotConnectedGuestGuardian {
                @{ Token = 'mock-cli-token' }
            }
            Mock Invoke-CtsPilotConnectedAuthHandshake { }
            Mock Invoke-CtsPilotConnectedClientProbe { }
            Mock Send-CtsPilotConnectedAuthFrameRpc {
                param($HostAuthSession, $FrameType, $Body, $Token, $TimeoutSeconds, $GuestSession)
                if ($FrameType -ceq 'SpendAndLaunch') {
                    return @{
                        Body = @{
                            startedBinding = @{
                                Created = 2000L
                                Binding = @{ SpecHash = ('B' * 64) }
                            }
                            childProcessId = 7100
                        }
                    }
                }
                return @{ Body = @{} }
            }

            $childEnv = [hashtable]::new([StringComparer]::OrdinalIgnoreCase)
            $childEnv['SystemRoot'] = 'C:\Windows'
            $guestRunDir = [string]$app['guestRunDirectory']
            $state = @{
                approval             = $app
                requireMachineScope  = $false
                authorityBinding     = @{ StoreEnrollment = @{ HostInstallation = $hostInstallId; SupervisorPin = [guid]::NewGuid() } }
                hostInstallId        = $hostInstallId
                runId                = $runId
                attemptId            = $attemptId
                epoch                = 1L
                serverPort           = 4444
                serverAddress        = [string]$app['serverAddress']
                clientAddress        = [string]$app['clientAddress']
                executable           = $WorkerPath
                binarySha256         = $WorkerSha256
                guestRunDir          = $guestRunDir
                hostRunDir           = $hostRunDir
                evidenceDir          = $evDir
                slotsRootDir         = $slotsDir
                childEnv             = $childEnv
                depManifest          = @{ Base64Files = @{}; Hashes = @{} }
                ticksPerMs           = 10000L
                maxListenerAgeMs     = 15000L
                gracefulStopTimeoutMs = 30000
                powerShellPath       = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
                vmIds                = @{ Server = $srvVm; Client = $cliVm }
                bootGuids            = @{ Server = $srvBoot; Client = $cliBoot }
                guestInstallIds      = @{ Server = [guid]::NewGuid(); Client = $cliGuestInstall }
                serverStartedBinding = $srvStartedBinding
                serverHostAuth       = [pscustomobject]@{ Authenticated = $true }
                serverGuardian       = @{ Token = 'mock-srv-token' }
                serverPid            = 5150
                serverLastProbe      = $null
                sessions             = @{
                    Server = [pscustomobject]@{ Channel = 'Direct'; Target = 'ctsRel-A'; Session = [pscustomobject]@{ Id = 1 }; LogPath = '' }
                    Client = [pscustomobject]@{ Channel = 'Direct'; Target = 'ctsRel-B'; Session = [pscustomobject]@{ Id = 2 }; LogPath = '' }
                }
                activeClient         = $null
                clock                = [pscustomobject]@{ GetElapsedMs = { 1000L } }
                slotResults          = @{}
                clientWorkCumulative = @{ completedConnections = 0L; bytesSent = 0L; bytesRecv = 0L }
                errors               = [Collections.Generic.List[string]]::new()
            }

            foreach ($slotPair in @(
                @{ Index = 0; Name = 'warmup' }
                @{ Index = 2; Name = 'iter2' }
            )) {
                $startRes = Invoke-CtsG1bLiveStartClient -State $state -SlotIndex $slotPair.Index -SlotName $slotPair.Name -NowMs 1000L -DeadlineMs 31000L
                $startRes.started | Should -BeTrue -Because "detail=$($startRes['detail'])"
                $ac = $state.activeClient
                $ac | Should -Not -BeNullOrEmpty
                if ($null -ne $ac.secret) { $Case.Disposables.Add($ac.secret) }
                $ac.connCsvGuest | Should -BeExactly "$guestRunDir\client-$($slotPair.Index)-connection.csv"
                $ac.statusCsvGuest | Should -BeExactly "$guestRunDir\client-$($slotPair.Index)-status.csv"
                $ac.stdoutGuest | Should -BeExactly "$guestRunDir\$($slotPair.Name)-stdout.txt"
                $ac.stderrGuest | Should -BeExactly "$guestRunDir\$($slotPair.Name)-stderr.txt"
            }
        }
    }

    It 'S15: Invoke-CtsG1bLiveStartClient joins argv with the canonical helper under the registry gate, tells the guardian argumentPolicy ctsTraffic, and refuses a forbidden argv before any admission or stage; it never launches at or past DeadlineMs (<scenario>)' -ForEach @(
        @{ scenario = 'within deadline' }
        @{ scenario = 'expired at entry' }
        @{ scenario = 'expires during Claim' }
    ) {
        $fx = New-Step4V2SnapshotFixture -LabRoot $case.Work
        $runsOut = Join-Path $case.Work 'runs-startclient-s15'
        $null = [IO.Directory]::CreateDirectory($runsOut)
        Set-TestProtectedDirAcl -Path $runsOut

        InModuleScope CtsReliability -Parameters @{
            Case         = $case
            Fx           = $fx
            RunsOut      = $runsOut
            WorkerSha256 = $script:WorkerSha256
            WorkerPath   = $script:WorkerExePath
            Scenario     = $scenario
        } {
            param($Case, $Fx, $RunsOut, $WorkerSha256, $WorkerPath, $Scenario)

            $signer = New-CtsPilotAuthoritySigner
            $Case.Disposables.Add($signer)
            $runId = [guid]::NewGuid()
            $attemptId = [guid]::NewGuid()
            $app = New-CtsG1bLiveApproval -Signer $signer -Definition $Fx.Definition -SnapshotBytes $Fx.SnapshotBytes `
                -RunId $runId -AttemptId $attemptId -BinarySha256 $WorkerSha256 -RequireMachineScope $false -AllowOfflineTestScope

            $hostRunDir = Join-Path $RunsOut "baseline-$($runId.ToString('D'))"
            $evDir = Join-Path $hostRunDir 'evidence'
            $slotsDir = Join-Path $hostRunDir 'slots'
            $null = [IO.Directory]::CreateDirectory($evDir)
            $null = [IO.Directory]::CreateDirectory($slotsDir)

            $srvVm = [guid]::NewGuid(); $cliVm = [guid]::NewGuid()
            $srvBoot = [guid]::NewGuid(); $cliBoot = [guid]::NewGuid()
            $hostInstallId = [guid]::NewGuid()
            $srvStartedBinding = [pscustomobject]@{
                Binding = [pscustomobject]@{
                    Run = $runId.ToString('D'); Attempt = $attemptId.ToString('D'); Epoch = 1L
                    Vm = $srvVm.ToString('D'); Boot = $srvBoot.ToString('D'); SpecHash = ('A' * 64)
                    ExecutableHash = $WorkerSha256; GuardianPin = [guid]::NewGuid().ToString('D'); Reservation = [guid]::NewGuid().ToString('D')
                }
                Start = [guid]::NewGuid().ToString('D'); ChildPin = [guid]::NewGuid().ToString('D'); Created = 1000L
            }

            $global:S15Cap = @{ Stage = @(); Admission = @(); Rpc = @(); Closeout = 0; Now = 1000L; ExpireOnClaim = $false }
            if ($Scenario -ceq 'expired at entry') { $global:S15Cap.Now = 31000L }
            if ($Scenario -ceq 'expires during Claim') { $global:S15Cap.ExpireOnClaim = $true }
            $newMockDisposable = {
                $obj = [pscustomobject]@{}
                Add-Member -InputObject $obj -MemberType ScriptMethod -Name Dispose -Value { }
                $obj
            }
            $newMockAuth = {
                $obj = [pscustomobject]@{ Authenticated = $true }
                Add-Member -InputObject $obj -MemberType ScriptMethod -Name Dispose -Value { }
                $obj
            }
            $newMockSigner = {
                $obj = [pscustomobject]@{ PublicKeySha256 = ('D' * 64) }
                Add-Member -InputObject $obj -MemberType ScriptMethod -Name Dispose -Value { }
                $obj
            }

            Mock Invoke-CtsG1bLiveEnsureHostAuxDirs { }
            Mock Invoke-CtsG1bLiveRenewServerLease { }
            Mock Invoke-CtsG1bLiveCloseoutClientSlot { $global:S15Cap.Closeout++ }
            Mock Invoke-CtsPilotConnectedServerProbe {
                [pscustomobject]@{ HostObservedTicks = [long][System.Diagnostics.Stopwatch]::GetTimestamp() }
            }
            Mock Use-CtsPilotGuestReservationHostDispatchFence {
                [pscustomobject]@{ Outcome = [PilotGuestReservationOutcome]::LeaseValid; Reason = 'None' }
            }
            Mock New-CtsPilotConnectedProtectedDirectory { & $newMockDisposable }.GetNewClosure()
            Mock New-CtsPilotHostAdmissionStoreOffline { @{ Enrollment = @{ StoreId = [guid]::NewGuid() } } }
            Mock New-CtsPilotAuthoritySigner { & $newMockSigner }.GetNewClosure()
            Mock New-CtsPilotHostAuthorityBinding { @{ MockBinding = $true } }
            Mock Invoke-CtsPilotAnchoredAdmission {
                param($Binding, $Operation, $Data, $AttemptSession)
                $global:S15Cap.Admission += , @{ Operation = [string]$Operation; Data = $Data }
                @{ AttemptSession = @{ MockSession = $true } }
            }
            Mock ConvertTo-CtsPilotConnectedHostUseReceipt { @{ MockReceipt = $true } }
            Mock Invoke-CtsG1bDirectJob {
                param($GuestSession, $TimeoutSeconds, $Operation, $ScriptBlock, $ArgumentList)
                $global:S15Cap.Stage += , @($ArgumentList)
                @{
                    BundleDirectory    = 'C:\ctsReliability\runs\mock\bundle'
                    GuardianScriptPath = 'C:\ctsReliability\runs\mock\PilotConnectedGuardian.ps1'
                    SpecPath           = 'C:\ctsReliability\runs\mock\spec.json'
                }
            }
            Mock New-CtsPilotPeerAuthSession { & $newMockAuth }.GetNewClosure()
            Mock Start-CtsPilotConnectedGuestGuardian { @{ Token = 'mock-cli-token' } }
            Mock Invoke-CtsPilotConnectedAuthHandshake { }
            Mock Invoke-CtsPilotConnectedClientProbe { }
            Mock Send-CtsPilotConnectedAuthFrameRpc {
                param($HostAuthSession, $FrameType, $Body, $Token, $TimeoutSeconds, $GuestSession)
                $global:S15Cap.Rpc += , [string]$FrameType
                if ($FrameType -ceq 'Claim' -and $global:S15Cap.ExpireOnClaim) { $global:S15Cap.Now = 31000L }
                if ($FrameType -ceq 'SpendAndLaunch') {
                    return @{ Body = @{ startedBinding = @{ Created = 2000L; Binding = @{ SpecHash = ('B' * 64) } }; childProcessId = 7100 } }
                }
                return @{ Body = @{} }
            }

            $childEnv = [hashtable]::new([StringComparer]::OrdinalIgnoreCase)
            $childEnv['SystemRoot'] = 'C:\Windows'
            $guestRunDir = [string]$app['guestRunDirectory']
            $newState = {
                @{
                    clock                = [pscustomobject]@{ GetElapsedMs = { [long]$global:S15Cap.Now } }
                    approval             = $app
                    requireMachineScope  = $false
                    authorityBinding     = @{ StoreEnrollment = @{ HostInstallation = $hostInstallId; SupervisorPin = [guid]::NewGuid() } }
                    hostInstallId        = $hostInstallId
                    runId                = $runId
                    attemptId            = $attemptId
                    epoch                = 1L
                    serverPort           = 4444
                    serverAddress        = [string]$app['serverAddress']
                    clientAddress        = [string]$app['clientAddress']
                    executable           = $WorkerPath
                    binarySha256         = $WorkerSha256
                    guestRunDir          = $guestRunDir
                    hostRunDir           = $hostRunDir
                    evidenceDir          = $evDir
                    slotsRootDir         = $slotsDir
                    childEnv             = $childEnv
                    depManifest          = @{ Base64Files = @{}; Hashes = @{} }
                    ticksPerMs           = 10000L
                    maxListenerAgeMs     = 15000L
                    gracefulStopTimeoutMs = 30000
                    powerShellPath       = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
                    vmIds                = @{ Server = $srvVm; Client = $cliVm }
                    bootGuids            = @{ Server = $srvBoot; Client = $cliBoot }
                    guestInstallIds      = @{ Server = [guid]::NewGuid(); Client = [guid]::NewGuid() }
                    serverStartedBinding = $srvStartedBinding
                    serverHostAuth       = [pscustomobject]@{ Authenticated = $true }
                    serverGuardian       = @{ Token = 'mock-srv-token' }
                    serverPid            = 5150
                    serverLastProbe      = $null
                    sessions             = @{
                        Server = [pscustomobject]@{ Channel = 'Direct'; Target = 'ctsRel-A'; Session = [pscustomobject]@{ Id = 1 }; LogPath = '' }
                        Client = [pscustomobject]@{ Channel = 'Direct'; Target = 'ctsRel-B'; Session = [pscustomobject]@{ Id = 2 }; LogPath = '' }
                    }
                    activeClient         = $null
                    slotResults          = @{}
                    clientWorkCumulative = @{ completedConnections = 0L; bytesSent = 0L; bytesRecv = 0L }
                    errors               = [Collections.Generic.List[string]]::new()
                }
            }.GetNewClosure()

            # In-memory slot 0 whose host-owned path contains a space: the canonical join quotes it, a plain space join would not.
            $orig = @($app['clientSlots'][0])
            $spaced = [string[]]@($orig | ForEach-Object {
                if ($_ -clike '-ConnectionFilename:*') { '-ConnectionFilename:' + (Split-Path -Parent $_.Substring(20)) + '\sp ace\' + (Split-Path -Leaf $_.Substring(20)) } else { $_ }
            })
            ($spaced -join ' ') | Should -Not -BeExactly ($orig -join ' ')
            (Test-CtsTrafficLaunchArgv -Argv $spaced).Ok | Should -BeTrue
            $app['clientSlots'][0] = $spaced
            $canonicalLine = ConvertTo-CtsWindowsCommandLine -Argv $spaced -ApplicationPath $WorkerPath
            $plainLine = $spaced -join ' '
            $canonicalLine | Should -Not -BeExactly $plainLine
            $canonicalHash = [CtsReliability.PilotSuspended.LaunchSpec]::Create($WorkerPath, $canonicalLine, $guestRunDir, $childEnv).SpecSha256
            $plainHash = [CtsReliability.PilotSuspended.LaunchSpec]::Create($WorkerPath, $plainLine, $guestRunDir, $childEnv).SpecSha256
            $canonicalHash | Should -Not -BeExactly $plainHash

            $state = & $newState
            $res = Invoke-CtsG1bLiveStartClient -State $state -SlotIndex 0 -SlotName 'warmup' -NowMs 1000L -DeadlineMs 31000L
            if ($Scenario -cne 'within deadline') {
                if ($null -ne $state.activeClient -and $null -ne $state.activeClient.secret) { $Case.Disposables.Add($state.activeClient.secret) }
                @($global:S15Cap.Rpc) | Should -Not -Contain 'SpendAndLaunch'
                if ($Scenario -ceq 'expired at entry') {
                    @($global:S15Cap.Admission | Where-Object { $_.Operation -ceq 'Use' }).Count | Should -Be 0
                }
                $res.started | Should -BeFalse
                $res.detail | Should -Match 'deadline'
                $global:S15Cap.Closeout | Should -Be 1
                $state.activeClient | Should -BeNullOrEmpty
                return
            }
            $res.started | Should -BeTrue -Because "detail=$($res['detail'])"
            if ($null -ne $state.activeClient.secret) { $Case.Disposables.Add($state.activeClient.secret) }

            $tmpl = $global:S15Cap.Stage[0][5]
            $tmpl['argumentPolicy'] | Should -BeExactly 'ctsTraffic'
            @($tmpl['arguments']) | Should -BeExactly $spaced
            $tmpl['specHash'] | Should -BeExactly $canonicalHash
            $rb = $global:S15Cap.Stage[0][6]
            $rb['SpecHash'] | Should -BeExactly $canonicalHash
            $startAdm = @($global:S15Cap.Admission | Where-Object { $_.Operation -ceq 'Start' })[0]
            $startAdm.Data.ExpectedRoles[0].SpecHash | Should -BeExactly $canonicalHash
            $reserveAdm = @($global:S15Cap.Admission | Where-Object { $_.Operation -ceq 'Reserve' })[0]
            $reserveAdm.Data.SpecHash | Should -BeExactly $canonicalHash

            # A forbidden option in the approved slot never reaches admission, staging or the guardian.
            $global:S15Cap = @{ Stage = @(); Admission = @(); Rpc = @(); Closeout = 0 }
            $app['clientSlots'][1] = [string[]]@($app['clientSlots'][1] + '-Shutdown:rude')
            (Test-CtsTrafficLaunchArgv -Argv @($app['clientSlots'][1])).Ok | Should -BeFalse
            $state2 = & $newState
            $res2 = Invoke-CtsG1bLiveStartClient -State $state2 -SlotIndex 1 -SlotName 'iter1' -NowMs 1000L -DeadlineMs 31000L
            $res2.started | Should -BeFalse
            $res2.detail | Should -Match 'LAUNCH-ARGV-FORBIDDEN'
            $global:S15Cap.Stage.Count | Should -Be 0
            $global:S15Cap.Admission.Count | Should -Be 0
            $global:S15Cap.Rpc.Count | Should -Be 0
            $global:S15Cap.Closeout | Should -Be 1
        }
    }

    It 'S15: Invoke-CtsG1bLiveStartServer joins argv with the canonical helper under the registry gate, tells the guardian argumentPolicy ctsTraffic, and refuses a forbidden argv before any admission or stage' {
        $fx = New-Step4V2SnapshotFixture -LabRoot $case.Work
        $runsOut = Join-Path $case.Work 'runs-startserver-s15'
        $null = [IO.Directory]::CreateDirectory($runsOut)
        Set-TestProtectedDirAcl -Path $runsOut

        InModuleScope CtsReliability -Parameters @{
            Case         = $case
            Fx           = $fx
            RunsOut      = $runsOut
            WorkerSha256 = $script:WorkerSha256
            WorkerPath   = $script:WorkerExePath
        } {
            param($Case, $Fx, $RunsOut, $WorkerSha256, $WorkerPath)

            $signer = New-CtsPilotAuthoritySigner
            $Case.Disposables.Add($signer)
            $runId = [guid]::NewGuid()
            $attemptId = [guid]::NewGuid()
            $app = New-CtsG1bLiveApproval -Signer $signer -Definition $Fx.Definition -SnapshotBytes $Fx.SnapshotBytes `
                -RunId $runId -AttemptId $attemptId -BinarySha256 $WorkerSha256 -RequireMachineScope $false -AllowOfflineTestScope

            $hostRunDir = Join-Path $RunsOut "baseline-$($runId.ToString('D'))"
            $evDir = Join-Path $hostRunDir 'evidence'
            $null = [IO.Directory]::CreateDirectory($evDir)
            $null = [IO.Directory]::CreateDirectory((Join-Path $hostRunDir 'slots'))

            $vmA = [guid]::NewGuid(); $vmB = [guid]::NewGuid()
            $mgA = [guid]::NewGuid().ToString('D'); $mgB = [guid]::NewGuid().ToString('D')
            $srvVmName = [string]$app['serverVMName']
            $cliVmName = [string]$app['clientVMName']
            $global:S15Cap = @{ Stage = @(); Admission = @(); Rpc = @(); Closeout = 0 }
            $newMockAuth = {
                $obj = [pscustomobject]@{ Authenticated = $true }
                Add-Member -InputObject $obj -MemberType ScriptMethod -Name Dispose -Value { }
                $obj
            }

            Mock Invoke-CtsG1bLiveEnsureHostAuxDirs { }
            Mock Invoke-CtsG1bLiveRenewServerLease { }
            Mock Invoke-CtsG1bLiveCloseoutServerForAbort { $global:S15Cap.Closeout++ }
            Mock Get-VM {
                param([string[]]$Name)
                $n = @($Name)[0]
                if ($n -ceq $srvVmName) { [pscustomobject]@{ Name = $n; Id = $vmA } } else { [pscustomobject]@{ Name = $n; Id = $vmB } }
            }.GetNewClosure()
            Mock New-CtsGuestSession {
                param($VMName, $Channel, $Credential, $LogPath)
                [pscustomobject]@{ Channel = $Channel; VMName = $VMName; Target = $VMName; LogPath = $LogPath; Session = [pscustomobject]@{ Id = 1 } }
            }
            Mock Get-CtsPilotLiveBinary { [pscustomobject]@{ WorkloadAuthorized = $false } }
            Mock Assert-CtsPilotServerPortFree { }
            Mock Test-CtsG1bLiveHealth {
                [pscustomobject]@{
                    rebooted = $false; crashed = $false; healthProbeFailed = $false; detail = $null
                    bootIds = @{
                        server     = 'A' * 64
                        client     = 'B' * 64
                        server_raw = [pscustomobject]@{ machineGuid = $mgA; bootUtc = '2026-12-23T00:00:00Z'; dumps = @(); systemDump = $null }
                        client_raw = [pscustomobject]@{ machineGuid = $mgB; bootUtc = '2026-12-23T00:00:00Z'; dumps = @(); systemDump = $null }
                    }
                }
            }.GetNewClosure()
            Mock Invoke-CtsPilotAnchoredAdmission {
                param($Binding, $Operation, $Data, $AttemptSession)
                $global:S15Cap.Admission += , @{ Operation = [string]$Operation; Data = $Data }
                @{ AttemptSession = @{ MockSession = $true } }
            }
            Mock ConvertTo-CtsPilotConnectedHostUseReceipt { @{ MockReceipt = $true } }
            Mock Invoke-CtsG1bDirectJob {
                param($GuestSession, $TimeoutSeconds, $Operation, $ScriptBlock, $ArgumentList)
                $global:S15Cap.Stage += , @($ArgumentList)
                @{
                    BundleDirectory    = 'C:\ctsReliability\runs\mock\bundle'
                    GuardianScriptPath = 'C:\ctsReliability\runs\mock\PilotConnectedGuardian.ps1'
                    SpecPath           = 'C:\ctsReliability\runs\mock\spec.json'
                }
            }
            Mock New-CtsPilotPeerAuthSession { & $newMockAuth }.GetNewClosure()
            Mock Start-CtsPilotConnectedGuestGuardian { @{ Token = 'mock-srv-token' } }
            Mock Invoke-CtsPilotConnectedAuthHandshake { }
            Mock Invoke-CtsPilotConnectedServerProbe {
                [pscustomobject]@{ Listening = $true; HostObservedTicks = [long][System.Diagnostics.Stopwatch]::GetTimestamp() }
            }
            Mock Send-CtsPilotConnectedAuthFrameRpc {
                param($HostAuthSession, $FrameType, $Body, $Token, $TimeoutSeconds, $GuestSession)
                $global:S15Cap.Rpc += , [string]$FrameType
                if ($FrameType -ceq 'SpendAndLaunch') {
                    return @{ Body = @{ startedBinding = @{ Created = 2000L; Binding = @{ SpecHash = ('B' * 64) } }; childProcessId = 7100 } }
                }
                return @{ Body = @{} }
            }

            $childEnv = [hashtable]::new([StringComparer]::OrdinalIgnoreCase)
            $childEnv['SystemRoot'] = 'C:\Windows'
            $guestRunDir = [string]$app['guestRunDirectory']
            $hostInstallId = [guid]::NewGuid()
            $cred = [pscredential]::new('offline', (ConvertTo-SecureString 'offline' -AsPlainText -Force))
            $newState = {
                @{
                    approval              = $app
                    credential            = $cred
                    clock                 = [pscustomobject]@{ GetElapsedMs = { 0L } }
                    requireMachineScope   = $false
                    authorityBinding      = @{ MockBinding = $true }
                    hostInstallId         = $hostInstallId
                    runId                 = $runId
                    attemptId             = $attemptId
                    epoch                 = 1L
                    serverPort            = 4444
                    serverVmName          = $srvVmName
                    clientVmName          = $cliVmName
                    serverDeviceId        = $srvVmName.ToUpperInvariant()
                    clientDeviceId        = $cliVmName.ToUpperInvariant()
                    serverAddress         = [string]$app['serverAddress']
                    clientAddress         = [string]$app['clientAddress']
                    executable            = $WorkerPath
                    binarySha256          = $WorkerSha256
                    guestRunDir           = $guestRunDir
                    hostRunDir            = $hostRunDir
                    evidenceDir           = $evDir
                    childEnv              = $childEnv
                    depManifest           = @{ Base64Files = @{}; Hashes = @{} }
                    serverLeaseMs         = 60000
                    serverMaxLeaseMs      = 6500000L
                    maxListenerAgeMs      = 15000L
                    gracefulStopTimeoutMs = 30000
                    powerShellPath        = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
                    sessions              = @{}
                    vmIds                 = @{}
                    bootGuids             = @{}
                    bootAnchors           = @{}
                    guestInstallIds       = @{}
                    serverAttemptStarted  = $false
                    serverGuardianPin     = [guid]::NewGuid()
                    serverReservationId   = [guid]::NewGuid()
                    serverStartId         = [guid]::NewGuid()
                    serverChildPin        = [guid]::NewGuid()
                    serverStdoutGuest     = "$guestRunDir\server-stdout.txt"
                    serverStderrGuest     = "$guestRunDir\server-stderr.txt"
                    bootstrapFailed       = $false
                    healthProbeFailed     = $false
                }
            }.GetNewClosure()

            # In-memory server argv with a spaced host-owned path: the canonical join quotes it, a plain space join would not.
            $spaced = [string[]]@(@($app['serverArguments']) | ForEach-Object {
                if ($_ -clike '-ConnectionFilename:*') { '-ConnectionFilename:' + $guestRunDir + '\sp ace\server-connection.csv' } else { $_ }
            })
            ($spaced -join ' ') | Should -Not -BeExactly (@($app['serverArguments']) -join ' ')
            (Test-CtsTrafficLaunchArgv -Argv $spaced).Ok | Should -BeTrue -Because ($spaced -join ' | ')
            $app['serverArguments'] = $spaced
            $canonicalLine = ConvertTo-CtsWindowsCommandLine -Argv $spaced -ApplicationPath $WorkerPath
            $plainLine = $spaced -join ' '
            $canonicalLine | Should -Not -BeExactly $plainLine
            $canonicalHash = [CtsReliability.PilotSuspended.LaunchSpec]::Create($WorkerPath, $canonicalLine, $guestRunDir, $childEnv).SpecSha256
            $plainHash = [CtsReliability.PilotSuspended.LaunchSpec]::Create($WorkerPath, $plainLine, $guestRunDir, $childEnv).SpecSha256
            $canonicalHash | Should -Not -BeExactly $plainHash

            $state = & $newState
            $res = Invoke-CtsG1bLiveStartServer -State $state -NowMs 1000L -DeadlineMs 31000L
            $res.started | Should -BeTrue -Because "detail=$($res['detail'])"
            if ($null -ne $state.serverSecret) { $Case.Disposables.Add($state.serverSecret) }

            $tmpl = $global:S15Cap.Stage[0][5]
            $tmpl['role'] | Should -BeExactly 'Server'
            $tmpl['argumentPolicy'] | Should -BeExactly 'ctsTraffic'
            @($tmpl['arguments']) | Should -BeExactly $spaced
            $tmpl['specHash'] | Should -BeExactly $canonicalHash
            $global:S15Cap.Stage[0][6]['SpecHash'] | Should -BeExactly $canonicalHash
            $startAdm = @($global:S15Cap.Admission | Where-Object { $_.Operation -ceq 'Start' })[0]
            $startAdm.Data.ExpectedRoles[0].SpecHash | Should -BeExactly $canonicalHash
            $reserveAdm = @($global:S15Cap.Admission | Where-Object { $_.Operation -ceq 'Reserve' })[0]
            $reserveAdm.Data.SpecHash | Should -BeExactly $canonicalHash

            # A forbidden option in the approved server argv never reaches admission, staging or the guardian.
            $global:S15Cap = @{ Stage = @(); Admission = @(); Rpc = @(); Closeout = 0 }
            $app['serverArguments'] = [string[]]@($spaced + '-Shutdown:rude')
            (Test-CtsTrafficLaunchArgv -Argv @($app['serverArguments'])).Ok | Should -BeFalse
            $state2 = & $newState
            $res2 = Invoke-CtsG1bLiveStartServer -State $state2 -NowMs 1000L -DeadlineMs 31000L
            $res2.started | Should -BeFalse
            $res2.detail | Should -Match 'LAUNCH-ARGV-FORBIDDEN'
            $state2.bootstrapFailed | Should -BeTrue
            $global:S15Cap.Stage.Count | Should -Be 0
            $global:S15Cap.Admission.Count | Should -Be 0
            $global:S15Cap.Rpc.Count | Should -Be 0
        }
    }

    It 'S15: the live adapter has exactly two argv joins, both ConvertTo-CtsWindowsCommandLine -CtsTrafficRegistry, and both guardian specs carry argumentPolicy ctsTraffic' {
        $path = Join-Path $script:ReliabilityRoot 'src\G1bLiveSeriesAdapter.ps1'
        $tokens = $null; $errs = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errs)
        $errs.Count | Should -Be 0
        $calls = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -ceq 'ConvertTo-CtsWindowsCommandLine' }, $true))
        $calls.Count | Should -Be 2
        foreach ($c in $calls) {
            @($c.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] -and $_.ParameterName -ceq 'CtsTrafficRegistry' }).Count | Should -Be 1
            @($c.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] -and $_.ParameterName -ceq 'ApplicationPath' }).Count | Should -Be 1
        }
        $policy = @($ast.FindAll({ param($n)
            $n -is [System.Management.Automation.Language.HashtableAst] -and @($n.KeyValuePairs | Where-Object { $_.Item1.Extent.Text -ceq 'argumentPolicy' }).Count -gt 0 }, $true))
        $policy.Count | Should -Be 2
        foreach ($h in $policy) {
            $kv = @($h.KeyValuePairs | Where-Object { $_.Item1.Extent.Text -ceq 'argumentPolicy' })[0]
            $kv.Item2.Extent.Text | Should -BeExactly "'ctsTraffic'"
        }
    }

    It 'Series 1 Fix 2b: Invoke-CtsG1bLiveCloseoutClientSlot accumulates clientWorkCumulative and records copy/parse failures in State.errors' {
        $workDir = Join-Path $case.Work 'closeout-slot'
        $evDir = Join-Path $workDir 'evidence'
        $guestSrc = Join-Path $workDir 'guest-src'
        $null = [IO.Directory]::CreateDirectory($evDir)
        $null = [IO.Directory]::CreateDirectory($guestSrc)

        $validStdout = @(
            'Historic Connection Statistics (all connections over the complete lifetime)'
            'SuccessfulConnections [2] NetworkErrors [0] ProtocolErrors [0]'
            'Total Bytes Recv : 600'
            'Total Bytes Sent : 400'
            'Total Time : 100 ms.'
        ) -join "`r`n"
        $connHeader = 'TimeSlice,LocalAddress,RemoteAddress,SendBytes,SendBps,RecvBytes,RecvBps,TimeMs,Result,ConnectionId'
        $statusHeader = 'TimeSlice,SendBps,RecvBps,In-Flight,Completed,NetError,DataError'

        # Slot 1: 2 connections (100+300 sent, 200+400 recv)
        [IO.File]::WriteAllText((Join-Path $guestSrc 'iter1-stdout.txt'), $validStdout, [Text.Encoding]::UTF8)
        [IO.File]::WriteAllText((Join-Path $guestSrc 'iter1-stderr.txt'), '', [Text.Encoding]::UTF8)
        [IO.File]::WriteAllLines((Join-Path $guestSrc 'client-1-connection.csv'), @(
            $connHeader
            '5.0,192.168.1.2:50001,192.168.1.1:4444,100,20,200,40,1000,Succeeded,1'
            '5.0,192.168.1.2:50002,192.168.1.1:4444,300,60,400,80,1000,Succeeded,2'
        ), [Text.Encoding]::UTF8)
        [IO.File]::WriteAllLines((Join-Path $guestSrc 'client-1-status.csv'), @(
            $statusHeader
            '5.0,80,120,0,2,0,0'
        ), [Text.Encoding]::UTF8)

        # Slot 2: 1 connection (500 sent, 600 recv)
        [IO.File]::WriteAllText((Join-Path $guestSrc 'iter2-stdout.txt'), $validStdout, [Text.Encoding]::UTF8)
        [IO.File]::WriteAllText((Join-Path $guestSrc 'iter2-stderr.txt'), '', [Text.Encoding]::UTF8)
        [IO.File]::WriteAllLines((Join-Path $guestSrc 'client-2-connection.csv'), @(
            $connHeader
            '5.0,192.168.1.2:50003,192.168.1.1:4444,500,100,600,120,1000,Succeeded,3'
        ), [Text.Encoding]::UTF8)
        [IO.File]::WriteAllLines((Join-Path $guestSrc 'client-2-status.csv'), @(
            $statusHeader
            '5.0,100,120,0,1,0,0'
        ), [Text.Encoding]::UTF8)

        # Slot 3: malformed connection CSV (only 5 columns) + incomplete stdout
        [IO.File]::WriteAllText((Join-Path $guestSrc 'iter3-stdout.txt'), 'truncated stdout', [Text.Encoding]::UTF8)
        [IO.File]::WriteAllText((Join-Path $guestSrc 'iter3-stderr.txt'), '', [Text.Encoding]::UTF8)
        [IO.File]::WriteAllLines((Join-Path $guestSrc 'client-3-connection.csv'), @(
            $connHeader
            '5.0,192.168.1.2:50004,192.168.1.1:4444,badrow'
        ), [Text.Encoding]::UTF8)
        [IO.File]::WriteAllLines((Join-Path $guestSrc 'client-3-status.csv'), @(
            $statusHeader
            '5.0,0,0,0,0,0,0'
        ), [Text.Encoding]::UTF8)

        InModuleScope CtsReliability -Parameters @{
            WorkDir  = $workDir
            EvDir    = $evDir
            GuestSrc = $guestSrc
        } {
            param($WorkDir, $EvDir, $GuestSrc)

            $script:TestGuestSrc = $GuestSrc
            $script:TestMissingLeaf = $null
            Mock Copy-CtsG1bGuestFileVerified {
                param($GuestSession, $GuestPath, $HostDestinationPath)
                $leaf = [IO.Path]::GetFileName($GuestPath)
                if ($null -ne $script:TestMissingLeaf -and $leaf -ceq $script:TestMissingLeaf) {
                    return @{ copied = $false; reason = 'SimulatedGuestFileMissing' }
                }
                $src = Join-Path $script:TestGuestSrc $leaf
                if (-not [IO.File]::Exists($src)) {
                    return @{ copied = $false; reason = 'NotFoundInFixture' }
                }
                [IO.File]::Copy($src, $HostDestinationPath, $true)
                return @{ copied = $true; reason = $null }
            }
            Mock Invoke-CtsG1bLiveEnsureHostAuxDirs { }

            $newSlotAc = {
                param([int]$idx, [string]$name)
                @{
                    slotIndex      = $idx
                    slotName       = $name
                    attemptStarted = $false
                    useObserved    = $false
                    childBound     = $false
                    guardian       = $null
                    hostAuth       = $null
                    bundle         = $null
                    secret         = $null
                    slotSigner     = $null
                    startedBinding = $null
                    exited         = $true
                    loss           = $false
                    closed         = $false
                    stdoutGuest    = "C:\ctsReliability\runs\baseline-test\$name-stdout.txt"
                    stderrGuest    = "C:\ctsReliability\runs\baseline-test\$name-stderr.txt"
                    connCsvGuest   = "C:\ctsReliability\runs\baseline-test\client-$idx-connection.csv"
                    statusCsvGuest = "C:\ctsReliability\runs\baseline-test\client-$idx-status.csv"
                    exitCode       = $null
                    summary        = $null
                }
            }

            $state = @{
                evidenceDir          = $EvDir
                sessions             = @{ Client = [pscustomobject]@{ Channel = 'Direct'; Target = 'ctsRel-B'; Session = [pscustomobject]@{ Id = 2 }; LogPath = '' } }
                slotResults          = @{}
                clientWorkCumulative = @{ completedConnections = 0L; bytesSent = 0L; bytesRecv = 0L }
                errors               = [Collections.Generic.List[string]]::new()
            }

            $null = Invoke-CtsG1bLiveCloseoutClientSlot -State $state -Ac (& $newSlotAc 1 'iter1')
            $state.clientWorkCumulative.completedConnections | Should -Be 2L
            $state.clientWorkCumulative.bytesSent | Should -Be 400L
            $state.clientWorkCumulative.bytesRecv | Should -Be 600L
            $state.errors.Count | Should -Be 0

            $null = Invoke-CtsG1bLiveCloseoutClientSlot -State $state -Ac (& $newSlotAc 2 'iter2')
            $state.clientWorkCumulative.completedConnections | Should -Be 3L
            $state.clientWorkCumulative.bytesSent | Should -Be 900L
            $state.clientWorkCumulative.bytesRecv | Should -Be 1200L
            $state.errors.Count | Should -Be 0

            # Parse failures (incomplete stdout + malformed connection CSV) recorded in State.errors
            $null = Invoke-CtsG1bLiveCloseoutClientSlot -State $state -Ac (& $newSlotAc 3 'iter3')
            $state.errors.Count | Should -BeGreaterOrEqual 2
            (@($state.errors | Where-Object { $_ -like '*iter3*stdout*' })).Count | Should -Be 1
            (@($state.errors | Where-Object { $_ -like '*iter3*connection CSV*' })).Count | Should -Be 1

            # Copy failure recorded in State.errors (not silently ignored)
            $script:TestMissingLeaf = 'client-4-connection.csv'
            $stateCopyErr = @{
                evidenceDir          = $EvDir
                sessions             = @{ Client = [pscustomobject]@{ Channel = 'Direct'; Target = 'ctsRel-B'; Session = [pscustomobject]@{ Id = 2 }; LogPath = '' } }
                slotResults          = @{}
                clientWorkCumulative = @{ completedConnections = 0L; bytesSent = 0L; bytesRecv = 0L }
                errors               = [Collections.Generic.List[string]]::new()
            }
            $null = Invoke-CtsG1bLiveCloseoutClientSlot -State $stateCopyErr -Ac (& $newSlotAc 4 'iter4')
            (@($stateCopyErr.errors | Where-Object { $_ -like '*client-4-connection.csv*SimulatedGuestFileMissing*' })).Count | Should -Be 1
        }
    }

    It 'Series 1 Fix 2c: Invoke-CtsG1bLiveCloseoutClientSlot disposes hostAuth, secret and slotSigner once, after the guardian-result fallback, when closeout <outcome>' -ForEach @(
        @{ outcome = 'completes'; failDirs = $false }
        @{ outcome = 'throws'; failDirs = $true }
    ) {
        InModuleScope CtsReliability -Parameters @{ EvDir = $case.Work; FailDirs = $failDirs } {
            param($EvDir, $FailDirs)

            $disposed = @{ hostAuth = 0; secret = 0; slotSigner = 0; secretAtFallback = -1 }
            $newDisposable = {
                param([string]$Name)
                $obj = [pscustomobject]@{ Authenticated = $false; Name = $Name; Counts = $disposed }
                Add-Member -InputObject $obj -MemberType ScriptMethod -Name Dispose -Value { $this.Counts[$this.Name]++ }
                $obj
            }
            Mock Get-CtsG1bVerifiedGuardianResult { $disposed.secretAtFallback = $disposed.secret }
            Mock Invoke-CtsG1bLiveEnsureHostAuxDirs { if ($FailDirs) { throw 'SimulatedAuxDirFailure' } }
            Mock Copy-CtsG1bGuestFileVerified { @{ copied = $false; reason = 'NotUnderTest' } }

            $ac = @{
                slotIndex = 0; slotName = 'iter1'; closed = $false; guardian = $null; exited = $false; loss = $true
                attemptStarted = $false; useObserved = $false; childBound = $false; startedBinding = $null; launched = $null
                startId = [guid]::NewGuid(); childPin = [guid]::NewGuid()
                bundle = @{ BundleDirectory = 'C:\ctsReliability\runs\baseline-test\bundle' }
                hostAuth = & $newDisposable 'hostAuth'
                secret = & $newDisposable 'secret'
                slotSigner = & $newDisposable 'slotSigner'
                stdoutGuest = 'o.txt'; stderrGuest = 'e.txt'; connCsvGuest = 'c.csv'; statusCsvGuest = 's.csv'
                exitCode = $null; summary = $null
            }
            $state = @{
                attemptId = [guid]::NewGuid(); runId = [guid]::NewGuid(); epoch = 1L
                evidenceDir = $EvDir
                sessions = @{ Client = [pscustomobject]@{ Channel = 'Direct'; Target = 'ctsRel-B'; Session = [pscustomobject]@{ Id = 2 }; LogPath = '' } }
                slotResults = @{}
                clientWorkCumulative = @{ completedConnections = 0L; bytesSent = 0L; bytesRecv = 0L }
                errors = [Collections.Generic.List[string]]::new()
            }

            $thrown = $null
            try { $null = Invoke-CtsG1bLiveCloseoutClientSlot -State $state -Ac $ac }
            catch { $thrown = $_.Exception.Message }

            if ($FailDirs) { $thrown | Should -Match 'SimulatedAuxDirFailure' } else { $thrown | Should -BeNullOrEmpty }
            $disposed.secretAtFallback | Should -Be 0 -Because 'the fallback still needs the secret'
            $disposed.hostAuth | Should -Be 1
            $disposed.secret | Should -Be 1
            $disposed.slotSigner | Should -Be 1
        }
    }

    It 'Series 1 Fix 3b: Invoke-CtsG1bLiveSeries provenance gate handles serverExitCode=48 (<caseName>)' -ForEach @(
        @{ caseName = 'accepts 48 10054 resets with ProtocolErrors=0'; srvExit = 48; protoErrs = 0; badResultRow = $null; stateErrs = @(); expectValid = $true; expectDisq = $null }
        @{ caseName = 'rejects ProtocolErrors>0'; srvExit = 48; protoErrs = 1; badResultRow = $null; stateErrs = @(); expectValid = $false; expectDisq = 'UnexpectedServerNetworkOrProtocolErrors' }
        @{ caseName = 'rejects non-10054 error row in server-connection.csv'; srvExit = 48; protoErrs = 0; badResultRow = '10053'; stateErrs = @(); expectValid = $false; expectDisq = 'UnexpectedServerNetworkOrProtocolErrors' }
        @{ caseName = 'rejects non-empty State.errors with LiveArtifactCopyOrParseFailed'; srvExit = 0; protoErrs = 0; badResultRow = $null; stateErrs = @('Client iter1 connection CSV copy failed'); expectValid = $false; expectDisq = 'LiveArtifactCopyOrParseFailed' }
    ) {
        $fx = New-Step4V2SnapshotFixture -LabRoot $case.Work
        $runsOut = Join-Path $case.Work 'runs-fix3b'
        $null = [IO.Directory]::CreateDirectory($runsOut)
        Set-TestProtectedDirAcl -Path $runsOut
        $newSnapPair = ${function:New-TestSnapshotPairLocal}

        InModuleScope CtsReliability -Parameters @{
            Case         = $case
            Fx           = $fx
            RunsOut      = $runsOut
            WorkerSha256 = $script:WorkerSha256
            NewSnapPair  = $newSnapPair
            SrvExit      = $srvExit
            ProtoErrs    = $protoErrs
            BadResultRow = $badResultRow
            StateErrs    = $stateErrs
            ExpectValid  = $expectValid
            ExpectDisq   = $expectDisq
        } {
            param($Case, $Fx, $RunsOut, $WorkerSha256, $NewSnapPair, $SrvExit, $ProtoErrs, $BadResultRow, $StateErrs, $ExpectValid, $ExpectDisq)

            $invokeAnchored = ${function:Invoke-CtsPilotAnchoredAdmission}
            $storeDir = Join-Path $Case.Work 'host-store-fix3b'
            $kn = 'ctsPilotAuth-' + [guid]::NewGuid().ToString('N')
            $Case.KeyNames.Add($kn)
            $Case.Singletons.Add($Case.Singleton)
            $reg = Register-CtsPilotConnectedHost -HostStoreDirectory $storeDir -RequireMachineScope $false `
                -EnrollmentRegistryPath $Case.Singleton -AuthorityKeyName $kn
            $Case.AnchorPaths.Add($reg.RegistryAnchorPath)
            $Case.Disposables.Add($reg.Signer)
            $cred = [pscredential]::new('offline', (ConvertTo-SecureString 'offline' -AsPlainText -Force))

            $rId = [guid]::NewGuid()
            $aId = [guid]::NewGuid()
            $app = New-CtsG1bLiveApproval -Signer $reg.Signer -Definition $Fx.Definition -SnapshotBytes $Fx.SnapshotBytes `
                -RunId $rId -AttemptId $aId -BinarySha256 $WorkerSha256 -RequireMachineScope $false -AllowOfflineTestScope

            $evDir = Join-Path $Case.Work 'mock-evidence'
            $null = [IO.Directory]::CreateDirectory($evDir)

            $clientSummary = @(
                'Historic Connection Statistics (all connections over the complete lifetime)'
                'SuccessfulConnections [8] NetworkErrors [0] ProtocolErrors [0]'
                'Total Bytes Recv : 1024'
                'Total Bytes Sent : 1024'
                'Total Time : 100 ms.'
            ) -join "`r`n"
            $srvNetErrs = if ($SrvExit -gt 0) { $SrvExit } else { 0 }
            $srvSummary = @(
                'Historic Connection Statistics (all connections over the complete lifetime)'
                "SuccessfulConnections [16] NetworkErrors [$srvNetErrs] ProtocolErrors [$ProtoErrs]"
                'Total Bytes Recv : 4096'
                'Total Bytes Sent : 4096'
                'Total Time : 500 ms.'
            ) -join "`r`n"
            [IO.File]::WriteAllText((Join-Path $evDir 'server-stdout.txt'), $srvSummary, [Text.Encoding]::UTF8)

            $csvLines = [Collections.Generic.List[string]]::new()
            $csvLines.Add('TimeSlice,LocalAddress,RemoteAddress,SendBytes,SendBps,RecvBytes,RecvBps,TimeMs,Result,ConnectionId')
            for ($k = 1; $k -le 16; $k++) {
                $csvLines.Add("5.0,192.168.1.1:4444,192.168.1.2:$(50000 + $k),256,50,256,50,1000,Succeeded,$k")
            }
            if ($srvNetErrs -gt 0) {
                $resetRows = if ($null -ne $BadResultRow) { $srvNetErrs - 1 } else { $srvNetErrs }
                for ($k = 1; $k -le $resetRows; $k++) {
                    $csvLines.Add("5.0,192.168.1.1:4444,192.168.1.2:$(51000 + $k),0,0,0,0,1000,10054,$(100 + $k)")
                }
                if ($null -ne $BadResultRow) {
                    $csvLines.Add("5.0,192.168.1.1:4444,192.168.1.2:52000,0,0,0,0,1000,$BadResultRow,999")
                }
            }
            [IO.File]::WriteAllLines((Join-Path $evDir 'server-connection.csv'), $csvLines.ToArray(), [Text.Encoding]::UTF8)

            $sim = @{
                ms               = 0L
                slotPolls        = @{}
                authorityBinding = (Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $Case.Singleton).AuthorityBinding
                reservationId    = [guid]::NewGuid()
                startId          = [guid]::NewGuid()
                childPin         = [guid]::NewGuid()
                specHash         = 'D' * 64
            }
            $simClock = [pscustomobject]@{
                Stopwatch    = $null
                GetElapsedMs = { $sim.ms }.GetNewClosure()
                WaitMs       = { param([long]$d) $sim.ms += $d }.GetNewClosure()
            }
            $errList = [Collections.Generic.List[string]]::new()
            foreach ($se in @($StateErrs)) { $errList.Add([string]$se) }

            $localInvokeAnchored = $invokeAnchored
            $localNewSnapPair = $NewSnapPair
            $localWorkerSha256 = $WorkerSha256
            $localClientSummary = $clientSummary
            $localSrvSummary = $srvSummary
            $localSrvExit = $SrvExit
            $simAdapters = @{
                StartServer = {
                    param($nowMs, $dl)
                    $srvVm = ([guid]::NewGuid()).ToString('D')
                    $srvBoot = ([guid]::NewGuid()).ToString('D')
                    $srvGuest = ([guid]::NewGuid()).ToString('D')
                    $srvPin = ([guid]::NewGuid()).ToString('D')
                    $expectedRole = @{
                        Role = 'Server'; Vm = $srvVm; Boot = $srvBoot
                        GuestInstallation = $srvGuest; SpecHash = $sim.specHash
                        ExecutableHash = $localWorkerSha256; GuardianPin = $srvPin
                    }
                    $adm = & $localInvokeAnchored -Binding $sim.authorityBinding -Operation Start -Data @{
                        Run = $rId; Attempt = $aId; Epoch = 1L; ExpectedRoles = @($expectedRole)
                    }
                    $rb = @{
                        HostInstallation  = ([guid]$sim.authorityBinding.StoreEnrollment.HostInstallation).ToString('D')
                        GuestInstallation = $srvGuest; Run = $rId.ToString('D'); Attempt = $aId.ToString('D')
                        Epoch = 1L; Role = 'Server'; Vm = $srvVm; Boot = $srvBoot; SpecHash = $sim.specHash
                        ExecutableHash = $localWorkerSha256; GuardianPin = $srvPin; Reservation = $sim.reservationId.ToString('D')
                    }
                    $null = & $localInvokeAnchored -Binding $sim.authorityBinding -Operation Reserve -Data $rb -AttemptSession $adm.AttemptSession
                    $null = & $localInvokeAnchored -Binding $sim.authorityBinding -Operation Use -Data @{ Binding = $rb; Start = $sim.startId } -AttemptSession $adm.AttemptSession
                    $null = & $localInvokeAnchored -Binding $sim.authorityBinding -Operation Observe -Data @{
                        Kind = 'ChildBound'; ObservationId = [guid]::NewGuid(); Run = $rId; Attempt = $aId; Epoch = 1L
                        Reservation = $sim.reservationId; Start = $sim.startId; ChildPin = $sim.childPin
                        Created = 1000L; ExitCode = $null; PositiveExitProof = $false; EvidenceDigest = $sim.specHash
                    }
                    $sim.ms += 500L
                    @{ started = $true; pid = 5150; bootIds = @{ server = 'boot-server-1'; client = 'boot-client-1' } }
                }.GetNewClosure()
                CheckListener      = { param($nowMs) @{ listening = $true; pid = 5150 } }.GetNewClosure()
                StartClient        = { param($idx, $slotName, $nowMs, $dl) $sim.slotPolls[$slotName] = 0; $sim.ms += 500L; @{ started = $true; pid = (6000 + $idx) } }.GetNewClosure()
                SampleIteration    = { param($idx, $slotName, $nowMs) @{ elapsedMs = $nowMs; status = 'Present'; clientProcess = @{ pid = (6000 + $idx); privateBytes = 8388608L; handleCount = 45L; threadCount = 6L } } }.GetNewClosure()
                PollClient         = {
                    param($idx, $slotName, $nowMs)
                    $sim.slotPolls[$slotName] = [int]$sim.slotPolls[$slotName] + 1
                    if ($sim.slotPolls[$slotName] -ge 6) {
                        return @{ exited = $true; exitCode = 0; summary = $localClientSummary; rebooted = $false; crashed = $false }
                    }
                    return @{ exited = $false; exitCode = $null; summary = $null; rebooted = $false; crashed = $false }
                }.GetNewClosure()
                StopClient         = { param($idx, $slotName, $nowMs, $reason) @{ exitProven = $true } }.GetNewClosure()
                ProbeQuiescence    = { param($idx, $slotName, $nowMs, $dl) @{ clientsExited = $true; clientExitCode = 0; residualNonListenerTestPortCount = 0L; cpuPercent = 1.0 } }.GetNewClosure()
                CaptureSnapshot    = {
                    param($pt, $nowMs, $q)
                    $sim.ms += 1000L
                    $w = if ($pt -cmatch '\AS([0-5])\z') { [int]$Matches[1] } else { 0 }
                    & $localNewSnapPair -PointName $pt -ElapsedMs $sim.ms -Quiescence $q -WorkIndex $w
                }.GetNewClosure()
                DispatchStop       = {
                    param($intent, $nowMs)
                    $null = & $localInvokeAnchored -Binding $sim.authorityBinding -Operation Observe -Data @{
                        Kind = 'PositiveExit'; ObservationId = [guid]::NewGuid(); Run = $rId; Attempt = $aId; Epoch = 1L
                        Reservation = $sim.reservationId; Start = $sim.startId; ChildPin = $sim.childPin
                        Created = 1000L; ExitCode = $localSrvExit; PositiveExitProof = $true; EvidenceDigest = $sim.specHash
                    }
                    @{ acknowledged = $true; exitProven = $true; exitCode = $localSrvExit; summary = $localSrvSummary; identityLost = $false }
                }.GetNewClosure()
                PollServerExit     = { param($nowMs) @{ exitProven = $true; exitCode = $localSrvExit; summary = $localSrvSummary; identityLost = $false } }.GetNewClosure()
                CheckRebootOrCrash = { param($nowMs) @{ rebooted = $false; crashed = $false; bootIds = @{ server = 'boot-server-1'; client = 'boot-client-1' } } }.GetNewClosure()
            }
            $simBundle = [pscustomobject]@{
                Adapters         = $simAdapters
                RenewServerLease = { }
                Cleanup          = { }
                State            = @{
                    serverAttemptStarted = $true
                    authorityBinding     = $sim.authorityBinding
                    runId                = $rId
                    attemptId            = $aId
                    epoch                = 1L
                    binarySha256         = $WorkerSha256
                    evidenceDir          = $evDir
                    errors               = $errList
                    serverExited         = $true
                    serverLossLatched    = $false
                    healthProbeFailed    = $false
                    bootstrapFailed      = $false
                    hostTelemetry        = [Collections.Generic.List[object]]::new()
                }
            }
            Mock New-CtsG1bLiveClock { $simClock }.GetNewClosure()

            if ($SrvExit -gt 0 -and $null -eq $BadResultRow -and $ProtoErrs -eq 0) {
                # Pure-10054 resets must sit in a -TimeLimit cutoff window, so each simulated client slot runs its full
                # 300 s limit and the reset rows are rewritten (spread across the slots) to land at each slot's end.
                $sim.serverStartMs = 0L
                $sim.slotEnds = [Collections.Generic.List[long]]::new()
                $resetCsvPath = Join-Path $evDir 'server-connection.csv'
                $rewriteResetCsv = {
                    $rows = [Collections.Generic.List[string]]::new()
                    $rows.Add('TimeSlice,LocalAddress,RemoteAddress,SendBytes,SendBps,RecvBytes,RecvBps,TimeMs,Result,ConnectionId')
                    for ($k = 1; $k -le 16; $k++) {
                        $rows.Add("5.0,192.168.1.1:4444,192.168.1.2:$(50000 + $k),256,50,256,50,1000,Succeeded,$k")
                    }
                    for ($k = 1; $k -le $localSrvExit; $k++) {
                        # With no client slot exit there is no window to land in; the rows sit at the server start so the run fails closed.
                        $endMs = if ($sim.slotEnds.Count -gt 0) { $sim.slotEnds[($k - 1) % $sim.slotEnds.Count] } else { $sim.serverStartMs }
                        $t = ($endMs - $sim.serverStartMs) / 1000.0
                        $rows.Add(($t.ToString('0.000', [Globalization.CultureInfo]::InvariantCulture)) + ",192.168.1.1:4444,192.168.1.2:$(51000 + $k),0,0,0,0,1000,10054,$(100 + $k)")
                    }
                    [IO.File]::WriteAllLines($resetCsvPath, $rows.ToArray(), [Text.Encoding]::UTF8)
                }.GetNewClosure()
                $origStartServer = $simAdapters.StartServer
                $simAdapters.StartServer = { param($nowMs, $dl) $r = & $origStartServer $nowMs $dl; $sim.serverStartMs = $sim.ms; $r }.GetNewClosure()
                $origPollClient = $simAdapters.PollClient
                $simAdapters.PollClient = {
                    param($idx, $slotName, $nowMs)
                    $r = & $origPollClient $idx $slotName $nowMs
                    if ($r.exited) { $sim.ms += 300000L; $sim.slotEnds.Add($sim.ms) }
                    $r
                }.GetNewClosure()
                $origDispatchStop = $simAdapters.DispatchStop
                $simAdapters.DispatchStop = { param($intent, $nowMs) & $rewriteResetCsv; & $origDispatchStop $intent $nowMs }.GetNewClosure()
                $origPollServerExit = $simAdapters.PollServerExit
                $simAdapters.PollServerExit = { param($nowMs) & $rewriteResetCsv; & $origPollServerExit $nowMs }.GetNewClosure()
            }

            $res = Invoke-CtsG1bLiveSeries `
                -Approval $app -Credential $cred -Definition $Fx.Definition `
                -OutputDirectory $RunsOut -RequireMachineScope $false -EnrollmentRegistryPath $Case.Singleton `
                -ReconcileSigner $reg.Signer -AdaptersOverride $simBundle -AllowOfflineTestScope -Apply

            if ($ExpectValid) {
                $res.validForCalibration | Should -BeTrue -Because "disq=$($res.disqualifiers -join '; ')"
                $res.hostReconciled | Should -BeTrue
                $res.disqualifiers.Count | Should -Be 0
            } else {
                $res.validForCalibration | Should -BeFalse
                $res.hostReconciled | Should -BeFalse
                $res.disqualifiers | Should -Contain $ExpectDisq
                $null = Invoke-CtsPilotConnectedReconciliation -Signer $reg.Signer -RequireMachineScope $false -EnrollmentRegistryPath $Case.Singleton
            }
        }
    }

    It 'Series 1 Fix 3c: CtsReliability.G1bCpuTimeProbe::MeasureCpuPercent compiles cleanly and returns [0..100]' {
        InModuleScope CtsReliability {
            Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'MSFT_NetTCPConnection' } { @() }

            $probeRes = & $script:CtsG1bLiveQuiescenceProbeScript 'client' 0 4444
            $probeRes | Should -Not -BeNullOrEmpty
            $probeRes.cpuPercent | Should -BeOfType [double]
            $probeRes.cpuPercent | Should -BeGreaterOrEqual 0.0
            $probeRes.cpuPercent | Should -BeLessOrEqual 100.0

            ('CtsReliability.G1bCpuTimeProbe' -as [type]) | Should -Not -BeNullOrEmpty
            $directPct = [CtsReliability.G1bCpuTimeProbe]::MeasureCpuPercent(50)
            $directPct | Should -BeOfType [double]
            $directPct | Should -BeGreaterOrEqual 0.0
            $directPct | Should -BeLessOrEqual 100.0
        }
    }

    It 'CAL-1: Invoke-CtsG1bLiveSeries fails closed when serverExitCode=0 has <caseName>' -ForEach @(
        @{ caseName = 'missing server-connection.csv'; netErrs = 0; omitConnCsv = $true; expectDisqs = @('LiveArtifactCopyOrParseFailed', 'UnexpectedServerNetworkOrProtocolErrors') }
        @{ caseName = 'NetworkErrors > 0'; netErrs = 2; omitConnCsv = $false; expectDisqs = @('UnexpectedServerNetworkOrProtocolErrors') }
    ) {
        $fx = New-Step4V2SnapshotFixture -LabRoot $case.Work
        $runsOut = Join-Path $case.Work 'runs-cal1'
        $null = [IO.Directory]::CreateDirectory($runsOut)
        Set-TestProtectedDirAcl -Path $runsOut
        $newSnapPair = ${function:New-TestSnapshotPairLocal}

        InModuleScope CtsReliability -Parameters @{
            Case         = $case
            Fx           = $fx
            RunsOut      = $runsOut
            WorkerSha256 = $script:WorkerSha256
            NewSnapPair  = $newSnapPair
            NetErrs      = $netErrs
            OmitConnCsv  = $omitConnCsv
            ExpectDisqs  = $expectDisqs
        } {
            param($Case, $Fx, $RunsOut, $WorkerSha256, $NewSnapPair, $NetErrs, $OmitConnCsv, $ExpectDisqs)

            $invokeAnchored = ${function:Invoke-CtsPilotAnchoredAdmission}
            $storeDir = Join-Path $Case.Work 'host-store-cal1'
            $kn = 'ctsPilotAuth-' + [guid]::NewGuid().ToString('N')
            $Case.KeyNames.Add($kn)
            $Case.Singletons.Add($Case.Singleton)
            $reg = Register-CtsPilotConnectedHost -HostStoreDirectory $storeDir -RequireMachineScope $false `
                -EnrollmentRegistryPath $Case.Singleton -AuthorityKeyName $kn
            $Case.AnchorPaths.Add($reg.RegistryAnchorPath)
            $Case.Disposables.Add($reg.Signer)
            $cred = [pscredential]::new('offline', (ConvertTo-SecureString 'offline' -AsPlainText -Force))

            $rId = [guid]::NewGuid()
            $aId = [guid]::NewGuid()
            $app = New-CtsG1bLiveApproval -Signer $reg.Signer -Definition $Fx.Definition -SnapshotBytes $Fx.SnapshotBytes `
                -RunId $rId -AttemptId $aId -BinarySha256 $WorkerSha256 -RequireMachineScope $false -AllowOfflineTestScope

            $evDir = Join-Path $Case.Work 'cal1-evidence'
            $null = [IO.Directory]::CreateDirectory($evDir)

            $clientSummary = @(
                'Historic Connection Statistics (all connections over the complete lifetime)'
                'SuccessfulConnections [8] NetworkErrors [0] ProtocolErrors [0]'
                'Total Bytes Recv : 1024'
                'Total Bytes Sent : 1024'
                'Total Time : 100 ms.'
            ) -join "`r`n"
            $srvSummary = @(
                'Historic Connection Statistics (all connections over the complete lifetime)'
                "SuccessfulConnections [16] NetworkErrors [$NetErrs] ProtocolErrors [0]"
                'Total Bytes Recv : 4096'
                'Total Bytes Sent : 4096'
                'Total Time : 500 ms.'
            ) -join "`r`n"
            [IO.File]::WriteAllText((Join-Path $evDir 'server-stdout.txt'), $srvSummary, [Text.Encoding]::UTF8)

            if (-not $OmitConnCsv) {
                $csvLines = [Collections.Generic.List[string]]::new()
                $csvLines.Add('TimeSlice,LocalAddress,RemoteAddress,SendBytes,SendBps,RecvBytes,RecvBps,TimeMs,Result,ConnectionId')
                for ($k = 1; $k -le 16; $k++) {
                    $csvLines.Add("5.0,192.168.1.1:4444,192.168.1.2:$(50000 + $k),256,50,256,50,1000,Succeeded,$k")
                }
                for ($k = 1; $k -le $NetErrs; $k++) {
                    $csvLines.Add("5.0,192.168.1.1:4444,192.168.1.2:$(51000 + $k),0,0,0,0,1000,10054,$(100 + $k)")
                }
                [IO.File]::WriteAllLines((Join-Path $evDir 'server-connection.csv'), $csvLines.ToArray(), [Text.Encoding]::UTF8)
            }

            $sim = @{
                ms               = 0L
                slotPolls        = @{}
                authorityBinding = (Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $Case.Singleton).AuthorityBinding
                reservationId    = [guid]::NewGuid()
                startId          = [guid]::NewGuid()
                childPin         = [guid]::NewGuid()
                specHash         = 'E' * 64
            }
            $simClock = [pscustomobject]@{
                Stopwatch    = $null
                GetElapsedMs = { $sim.ms }.GetNewClosure()
                WaitMs       = { param([long]$d) $sim.ms += $d }.GetNewClosure()
            }

            $localInvokeAnchored = $invokeAnchored
            $localNewSnapPair = $NewSnapPair
            $localWorkerSha256 = $WorkerSha256
            $localClientSummary = $clientSummary
            $localSrvSummary = $srvSummary
            $simAdapters = @{
                StartServer = {
                    param($nowMs, $dl)
                    $srvVm = ([guid]::NewGuid()).ToString('D')
                    $srvBoot = ([guid]::NewGuid()).ToString('D')
                    $srvGuest = ([guid]::NewGuid()).ToString('D')
                    $srvPin = ([guid]::NewGuid()).ToString('D')
                    $expectedRole = @{
                        Role = 'Server'; Vm = $srvVm; Boot = $srvBoot
                        GuestInstallation = $srvGuest; SpecHash = $sim.specHash
                        ExecutableHash = $localWorkerSha256; GuardianPin = $srvPin
                    }
                    $adm = & $localInvokeAnchored -Binding $sim.authorityBinding -Operation Start -Data @{
                        Run = $rId; Attempt = $aId; Epoch = 1L; ExpectedRoles = @($expectedRole)
                    }
                    $rb = @{
                        HostInstallation  = ([guid]$sim.authorityBinding.StoreEnrollment.HostInstallation).ToString('D')
                        GuestInstallation = $srvGuest; Run = $rId.ToString('D'); Attempt = $aId.ToString('D')
                        Epoch = 1L; Role = 'Server'; Vm = $srvVm; Boot = $srvBoot; SpecHash = $sim.specHash
                        ExecutableHash = $localWorkerSha256; GuardianPin = $srvPin; Reservation = $sim.reservationId.ToString('D')
                    }
                    $null = & $localInvokeAnchored -Binding $sim.authorityBinding -Operation Reserve -Data $rb -AttemptSession $adm.AttemptSession
                    $null = & $localInvokeAnchored -Binding $sim.authorityBinding -Operation Use -Data @{ Binding = $rb; Start = $sim.startId } -AttemptSession $adm.AttemptSession
                    $null = & $localInvokeAnchored -Binding $sim.authorityBinding -Operation Observe -Data @{
                        Kind = 'ChildBound'; ObservationId = [guid]::NewGuid(); Run = $rId; Attempt = $aId; Epoch = 1L
                        Reservation = $sim.reservationId; Start = $sim.startId; ChildPin = $sim.childPin
                        Created = 1000L; ExitCode = $null; PositiveExitProof = $false; EvidenceDigest = $sim.specHash
                    }
                    $sim.ms += 500L
                    @{ started = $true; pid = 5150; bootIds = @{ server = 'boot-server-1'; client = 'boot-client-1' } }
                }.GetNewClosure()
                CheckListener      = { param($nowMs) @{ listening = $true; pid = 5150 } }.GetNewClosure()
                StartClient        = { param($idx, $slotName, $nowMs, $dl) $sim.slotPolls[$slotName] = 0; $sim.ms += 500L; @{ started = $true; pid = (6000 + $idx) } }.GetNewClosure()
                SampleIteration    = { param($idx, $slotName, $nowMs) @{ elapsedMs = $nowMs; status = 'Present'; clientProcess = @{ pid = (6000 + $idx); privateBytes = 8388608L; handleCount = 45L; threadCount = 6L } } }.GetNewClosure()
                PollClient         = {
                    param($idx, $slotName, $nowMs)
                    $sim.slotPolls[$slotName] = [int]$sim.slotPolls[$slotName] + 1
                    if ($sim.slotPolls[$slotName] -ge 6) {
                        return @{ exited = $true; exitCode = 0; summary = $localClientSummary; rebooted = $false; crashed = $false }
                    }
                    return @{ exited = $false; exitCode = $null; summary = $null; rebooted = $false; crashed = $false }
                }.GetNewClosure()
                StopClient         = { param($idx, $slotName, $nowMs, $reason) @{ exitProven = $true } }.GetNewClosure()
                ProbeQuiescence    = { param($idx, $slotName, $nowMs, $dl) @{ clientsExited = $true; clientExitCode = 0; residualNonListenerTestPortCount = 0L; cpuPercent = 1.0 } }.GetNewClosure()
                CaptureSnapshot    = {
                    param($pt, $nowMs, $q)
                    $sim.ms += 1000L
                    $w = if ($pt -cmatch '\AS([0-5])\z') { [int]$Matches[1] } else { 0 }
                    & $localNewSnapPair -PointName $pt -ElapsedMs $sim.ms -Quiescence $q -WorkIndex $w
                }.GetNewClosure()
                DispatchStop       = {
                    param($intent, $nowMs)
                    $null = & $localInvokeAnchored -Binding $sim.authorityBinding -Operation Observe -Data @{
                        Kind = 'PositiveExit'; ObservationId = [guid]::NewGuid(); Run = $rId; Attempt = $aId; Epoch = 1L
                        Reservation = $sim.reservationId; Start = $sim.startId; ChildPin = $sim.childPin
                        Created = 1000L; ExitCode = 0; PositiveExitProof = $true; EvidenceDigest = $sim.specHash
                    }
                    @{ acknowledged = $true; exitProven = $true; exitCode = 0; summary = $localSrvSummary; identityLost = $false }
                }.GetNewClosure()
                PollServerExit     = { param($nowMs) @{ exitProven = $true; exitCode = 0; summary = $localSrvSummary; identityLost = $false } }.GetNewClosure()
                CheckRebootOrCrash = { param($nowMs) @{ rebooted = $false; crashed = $false; bootIds = @{ server = 'boot-server-1'; client = 'boot-client-1' } } }.GetNewClosure()
            }
            $simBundle = [pscustomobject]@{
                Adapters         = $simAdapters
                RenewServerLease = { }
                Cleanup          = { }
                State            = @{
                    serverAttemptStarted = $true
                    authorityBinding     = $sim.authorityBinding
                    runId                = $rId
                    attemptId            = $aId
                    epoch                = 1L
                    binarySha256         = $WorkerSha256
                    evidenceDir          = $evDir
                    errors               = [Collections.Generic.List[string]]::new()
                    serverExited         = $true
                    serverLossLatched    = $false
                    healthProbeFailed    = $false
                    bootstrapFailed      = $false
                    hostTelemetry        = [Collections.Generic.List[object]]::new()
                }
            }
            Mock New-CtsG1bLiveClock { $simClock }.GetNewClosure()

            $res = Invoke-CtsG1bLiveSeries `
                -Approval $app -Credential $cred -Definition $Fx.Definition `
                -OutputDirectory $RunsOut -RequireMachineScope $false -EnrollmentRegistryPath $Case.Singleton `
                -ReconcileSigner $reg.Signer -AdaptersOverride $simBundle -AllowOfflineTestScope -Apply

            $res.validForCalibration | Should -BeFalse
            $res.hostReconciled | Should -BeFalse
            foreach ($expectedDisq in $ExpectDisqs) {
                $res.disqualifiers | Should -Contain $expectedDisq
            }
            $null = Invoke-CtsPilotConnectedReconciliation -Signer $reg.Signer -RequireMachineScope $false -EnrollmentRegistryPath $Case.Singleton
        }
    }

    It 'CAL-1: Invoke-CtsG1bLiveFinalizeServerExitArtifacts records failed server artifact copy (copied=$false) and incomplete summary into State.errors' {
        $workDir = Join-Path $case.Work 'finalize-server-errors'
        $evDirCopy = Join-Path $workDir 'evidence-copy-fail'
        $evDirBadSum = Join-Path $workDir 'evidence-bad-summary'
        $guestSrc = Join-Path $workDir 'guest-src'
        $null = [IO.Directory]::CreateDirectory($evDirCopy)
        $null = [IO.Directory]::CreateDirectory($evDirBadSum)
        $null = [IO.Directory]::CreateDirectory($guestSrc)

        $validStdout = @(
            'Historic Connection Statistics (all connections over the complete lifetime)'
            'SuccessfulConnections [2] NetworkErrors [0] ProtocolErrors [0]'
            'Total Bytes Recv : 600'
            'Total Bytes Sent : 400'
            'Total Time : 100 ms.'
        ) -join "`r`n"
        [IO.File]::WriteAllText((Join-Path $guestSrc 'server-stdout.txt'), $validStdout, [Text.Encoding]::UTF8)
        [IO.File]::WriteAllText((Join-Path $guestSrc 'server-stderr.txt'), '', [Text.Encoding]::UTF8)
        [IO.File]::WriteAllLines((Join-Path $guestSrc 'server-connection.csv'), @(
            'TimeSlice,LocalAddress,RemoteAddress,SendBytes,SendBps,RecvBytes,RecvBps,TimeMs,Result,ConnectionId'
            '5.0,192.168.1.1:4444,192.168.1.2:50001,100,20,200,40,1000,Succeeded,1'
        ), [Text.Encoding]::UTF8)
        [IO.File]::WriteAllLines((Join-Path $guestSrc 'server-status.csv'), @(
            'TimeSlice,SendBps,RecvBps,In-Flight,Completed,NetError,DataError'
            '5.0,20,40,0,1,0,0'
        ), [Text.Encoding]::UTF8)
        [IO.File]::WriteAllText((Join-Path $guestSrc 'truncated-stdout.txt'), 'truncated server stdout', [Text.Encoding]::UTF8)

        InModuleScope CtsReliability -Parameters @{
            GuestSrc    = $guestSrc
            EvDirCopy   = $evDirCopy
            EvDirBadSum = $evDirBadSum
        } {
            param($GuestSrc, $EvDirCopy, $EvDirBadSum)

            $script:Cal1GuestSrc = $GuestSrc
            $script:Cal1MissingLeaf = $null
            $script:Cal1StdoutOverride = $null

            Mock Invoke-CtsG1bLiveEnsureHostAuxDirs { }
            Mock Copy-CtsG1bGuestFileVerified {
                param($GuestSession, $GuestPath, $HostDestinationPath)
                $leaf = [IO.Path]::GetFileName($GuestPath)
                if ($null -ne $script:Cal1MissingLeaf -and $leaf -ceq $script:Cal1MissingLeaf) {
                    return [pscustomobject]@{ copied = $false; reason = 'SimulatedGuestFileMissing' }
                }
                $srcName = if ($leaf -ceq 'server-stdout.txt' -and $null -ne $script:Cal1StdoutOverride) {
                    $script:Cal1StdoutOverride
                } else {
                    $leaf
                }
                $src = Join-Path $script:Cal1GuestSrc $srcName
                [IO.File]::Copy($src, $HostDestinationPath, $true)
                return [pscustomobject]@{ copied = $true; reason = $null }
            }

            $newServerState = {
                param([string]$EvidenceDir)
                @{
                    serverPositiveExit   = $true
                    serverChildBound     = $false
                    serverStartedBinding = $null
                    serverExited         = $false
                    serverExitCode       = $null
                    serverSummary        = $null
                    evidenceDir          = $EvidenceDir
                    serverStdoutGuest    = 'C:\ctsReliability\runs\baseline-test\server-stdout.txt'
                    serverStderrGuest    = 'C:\ctsReliability\runs\baseline-test\server-stderr.txt'
                    serverConnCsvGuest   = 'C:\ctsReliability\runs\baseline-test\server-connection.csv'
                    serverStatusCsvGuest = 'C:\ctsReliability\runs\baseline-test\server-status.csv'
                    sessions             = @{
                        Server = [pscustomobject]@{ Channel = 'Direct'; Target = 'ctsRel-A'; Session = [pscustomobject]@{ Id = 1 }; LogPath = '' }
                    }
                    errors               = [Collections.Generic.List[string]]::new()
                }
            }

            # 1) Copy failure (copied = $false) recorded in State.errors
            $script:Cal1MissingLeaf = 'server-connection.csv'
            $script:Cal1StdoutOverride = $null
            $stateCopyErr = & $newServerState $EvDirCopy
            Invoke-CtsG1bLiveFinalizeServerExitArtifacts -State $stateCopyErr -ExitCode 0 -StopReason 'RequestedStop'
            (@($stateCopyErr.errors | Where-Object { $_ -like '*server-connection.csv*SimulatedGuestFileMissing*' })).Count | Should -Be 1
            $stateCopyErr.serverSummary | Should -Not -BeNullOrEmpty

            # 2) Incomplete stdout summary recorded in State.errors and serverSummary cleared
            $script:Cal1MissingLeaf = $null
            $script:Cal1StdoutOverride = 'truncated-stdout.txt'
            $stateBadSum = & $newServerState $EvDirBadSum
            $stateBadSum.serverSummary = 'stale-summary'
            Invoke-CtsG1bLiveFinalizeServerExitArtifacts -State $stateBadSum -ExitCode 0 -StopReason 'RequestedStop'
            $stateBadSum.serverSummary | Should -BeNullOrEmpty
            (@($stateBadSum.errors | Where-Object { $_ -like '*Server stdout summary incomplete*server-stdout.txt*' })).Count | Should -Be 1
        }
    }

    It 'Series 1 TreatAbsentTagInCompleteSnapshotAsZero: Invoke-CtsG1bLiveSeries handles transient tag in S2/S5 (<caseName>)' -ForEach @(
        @{ caseName = 'Complete snapshots yield validForCalibration = true'; partialS0PoolTags = $false }
        @{ caseName = 'Partial poolTags on S0 disqualifies ServerLeak:MissingMetricData'; partialS0PoolTags = $true }
    ) {
        $fx = New-Step4V2SnapshotFixture -LabRoot $case.Work
        $runsOut = Join-Path $case.Work 'runs-transient-tag'
        $null = [IO.Directory]::CreateDirectory($runsOut)
        Set-TestProtectedDirAcl -Path $runsOut
        $newSnapPair = ${function:New-TestSnapshotPairLocal}

        InModuleScope CtsReliability -Parameters @{
            Case              = $case
            Fx                = $fx
            RunsOut           = $runsOut
            WorkerSha256      = $script:WorkerSha256
            NewSnapPair       = $newSnapPair
            PartialS0PoolTags = $partialS0PoolTags
        } {
            param($Case, $Fx, $RunsOut, $WorkerSha256, $NewSnapPair, $PartialS0PoolTags)

            $invokeAnchored = ${function:Invoke-CtsPilotAnchoredAdmission}
            $storeDir = Join-Path $Case.Work 'host-store-transient'
            $kn = 'ctsPilotAuth-' + [guid]::NewGuid().ToString('N')
            $Case.KeyNames.Add($kn)
            $Case.Singletons.Add($Case.Singleton)
            $reg = Register-CtsPilotConnectedHost -HostStoreDirectory $storeDir -RequireMachineScope $false `
                -EnrollmentRegistryPath $Case.Singleton -AuthorityKeyName $kn
            $Case.AnchorPaths.Add($reg.RegistryAnchorPath)
            $Case.Disposables.Add($reg.Signer)
            $cred = [pscredential]::new('offline', (ConvertTo-SecureString 'offline' -AsPlainText -Force))

            $rId = [guid]::NewGuid()
            $aId = [guid]::NewGuid()
            $app = New-CtsG1bLiveApproval -Signer $reg.Signer -Definition $Fx.Definition -SnapshotBytes $Fx.SnapshotBytes `
                -RunId $rId -AttemptId $aId -BinarySha256 $WorkerSha256 -RequireMachineScope $false -AllowOfflineTestScope

            $evDir = Join-Path $Case.Work 'transient-evidence'
            $null = [IO.Directory]::CreateDirectory($evDir)

            $clientSummary = @(
                'Historic Connection Statistics (all connections over the complete lifetime)'
                'SuccessfulConnections [8] NetworkErrors [0] ProtocolErrors [0]'
                'Total Bytes Recv : 1024'
                'Total Bytes Sent : 1024'
                'Total Time : 100 ms.'
            ) -join "`r`n"
            $srvSummary = @(
                'Historic Connection Statistics (all connections over the complete lifetime)'
                'SuccessfulConnections [16] NetworkErrors [0] ProtocolErrors [0]'
                'Total Bytes Recv : 4096'
                'Total Bytes Sent : 4096'
                'Total Time : 500 ms.'
            ) -join "`r`n"
            [IO.File]::WriteAllText((Join-Path $evDir 'server-stdout.txt'), $srvSummary, [Text.Encoding]::UTF8)

            $csvLines = [Collections.Generic.List[string]]::new()
            $csvLines.Add('TimeSlice,LocalAddress,RemoteAddress,SendBytes,SendBps,RecvBytes,RecvBps,TimeMs,Result,ConnectionId')
            for ($k = 1; $k -le 16; $k++) {
                $csvLines.Add("5.0,192.168.1.1:4444,192.168.1.2:$(50000 + $k),256,50,256,50,1000,Succeeded,$k")
            }
            [IO.File]::WriteAllLines((Join-Path $evDir 'server-connection.csv'), $csvLines.ToArray(), [Text.Encoding]::UTF8)

            $sim = @{
                ms               = 0L
                slotPolls        = @{}
                authorityBinding = (Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $Case.Singleton).AuthorityBinding
                reservationId    = [guid]::NewGuid()
                startId          = [guid]::NewGuid()
                childPin         = [guid]::NewGuid()
                specHash         = 'F' * 64
            }
            $simClock = [pscustomobject]@{
                Stopwatch    = $null
                GetElapsedMs = { $sim.ms }.GetNewClosure()
                WaitMs       = { param([long]$d) $sim.ms += $d }.GetNewClosure()
            }

            $localInvokeAnchored = $invokeAnchored
            $localNewSnapPair = $NewSnapPair
            $localWorkerSha256 = $WorkerSha256
            $localClientSummary = $clientSummary
            $localSrvSummary = $srvSummary
            $localPartialS0 = $PartialS0PoolTags
            $simAdapters = @{
                StartServer = {
                    param($nowMs, $dl)
                    $srvVm = ([guid]::NewGuid()).ToString('D')
                    $srvBoot = ([guid]::NewGuid()).ToString('D')
                    $srvGuest = ([guid]::NewGuid()).ToString('D')
                    $srvPin = ([guid]::NewGuid()).ToString('D')
                    $expectedRole = @{
                        Role = 'Server'; Vm = $srvVm; Boot = $srvBoot
                        GuestInstallation = $srvGuest; SpecHash = $sim.specHash
                        ExecutableHash = $localWorkerSha256; GuardianPin = $srvPin
                    }
                    $adm = & $localInvokeAnchored -Binding $sim.authorityBinding -Operation Start -Data @{
                        Run = $rId; Attempt = $aId; Epoch = 1L; ExpectedRoles = @($expectedRole)
                    }
                    $rb = @{
                        HostInstallation  = ([guid]$sim.authorityBinding.StoreEnrollment.HostInstallation).ToString('D')
                        GuestInstallation = $srvGuest; Run = $rId.ToString('D'); Attempt = $aId.ToString('D')
                        Epoch = 1L; Role = 'Server'; Vm = $srvVm; Boot = $srvBoot; SpecHash = $sim.specHash
                        ExecutableHash = $localWorkerSha256; GuardianPin = $srvPin; Reservation = $sim.reservationId.ToString('D')
                    }
                    $null = & $localInvokeAnchored -Binding $sim.authorityBinding -Operation Reserve -Data $rb -AttemptSession $adm.AttemptSession
                    $null = & $localInvokeAnchored -Binding $sim.authorityBinding -Operation Use -Data @{ Binding = $rb; Start = $sim.startId } -AttemptSession $adm.AttemptSession
                    $null = & $localInvokeAnchored -Binding $sim.authorityBinding -Operation Observe -Data @{
                        Kind = 'ChildBound'; ObservationId = [guid]::NewGuid(); Run = $rId; Attempt = $aId; Epoch = 1L
                        Reservation = $sim.reservationId; Start = $sim.startId; ChildPin = $sim.childPin
                        Created = 1000L; ExitCode = $null; PositiveExitProof = $false; EvidenceDigest = $sim.specHash
                    }
                    $sim.ms += 500L
                    @{ started = $true; pid = 5150; bootIds = @{ server = 'boot-server-1'; client = 'boot-client-1' } }
                }.GetNewClosure()
                CheckListener      = { param($nowMs) @{ listening = $true; pid = 5150 } }.GetNewClosure()
                StartClient        = { param($idx, $slotName, $nowMs, $dl) $sim.slotPolls[$slotName] = 0; $sim.ms += 500L; @{ started = $true; pid = (6000 + $idx) } }.GetNewClosure()
                SampleIteration    = { param($idx, $slotName, $nowMs) @{ elapsedMs = $nowMs; status = 'Present'; clientProcess = @{ pid = (6000 + $idx); privateBytes = 8388608L; handleCount = 45L; threadCount = 6L } } }.GetNewClosure()
                PollClient         = {
                    param($idx, $slotName, $nowMs)
                    $sim.slotPolls[$slotName] = [int]$sim.slotPolls[$slotName] + 1
                    if ($sim.slotPolls[$slotName] -ge 6) {
                        return @{ exited = $true; exitCode = 0; summary = $localClientSummary; rebooted = $false; crashed = $false }
                    }
                    return @{ exited = $false; exitCode = $null; summary = $null; rebooted = $false; crashed = $false }
                }.GetNewClosure()
                StopClient         = { param($idx, $slotName, $nowMs, $reason) @{ exitProven = $true } }.GetNewClosure()
                ProbeQuiescence    = { param($idx, $slotName, $nowMs, $dl) @{ clientsExited = $true; clientExitCode = 0; residualNonListenerTestPortCount = 0L; cpuPercent = 1.0 } }.GetNewClosure()
                CaptureSnapshot    = {
                    param($pt, $nowMs, $q)
                    $sim.ms += 1000L
                    $w = if ($pt -cmatch '\AS([0-5])\z') { [int]$Matches[1] } else { 0 }
                    $pair = & $localNewSnapPair -PointName $pt -ElapsedMs $sim.ms -Quiescence $q -WorkIndex $w
                    if ($pt -ceq 'S2' -or $pt -ceq 'S5') {
                        $trnsRow = [pscustomobject][ordered]@{
                            Tag = 'Trns'; PagedAllocs = 10L; PagedFrees = 5L; PagedDiff = 5L; PagedUsed = 1024L
                            NonPagedAllocs = 20L; NonPagedFrees = 10L; NonPagedDiff = 10L; NonPagedUsed = 2048L
                        }
                        foreach ($rl in 'server', 'client') {
                            $snap = $pair[$rl]
                            $snap.poolTags = @(@($snap.poolTags) + $trnsRow | Sort-Object -CaseSensitive -Property Tag)
                        }
                    }
                    if ($localPartialS0 -and $pt -ceq 'S0') {
                        $pair.server.categoryStatus.poolTags = 'Partial'
                    }
                    $pair
                }.GetNewClosure()
                DispatchStop       = {
                    param($intent, $nowMs)
                    $null = & $localInvokeAnchored -Binding $sim.authorityBinding -Operation Observe -Data @{
                        Kind = 'PositiveExit'; ObservationId = [guid]::NewGuid(); Run = $rId; Attempt = $aId; Epoch = 1L
                        Reservation = $sim.reservationId; Start = $sim.startId; ChildPin = $sim.childPin
                        Created = 1000L; ExitCode = 0; PositiveExitProof = $true; EvidenceDigest = $sim.specHash
                    }
                    @{ acknowledged = $true; exitProven = $true; exitCode = 0; summary = $localSrvSummary; identityLost = $false }
                }.GetNewClosure()
                PollServerExit     = { param($nowMs) @{ exitProven = $true; exitCode = 0; summary = $localSrvSummary; identityLost = $false } }.GetNewClosure()
                CheckRebootOrCrash = { param($nowMs) @{ rebooted = $false; crashed = $false; bootIds = @{ server = 'boot-server-1'; client = 'boot-client-1' } } }.GetNewClosure()
            }
            $simBundle = [pscustomobject]@{
                Adapters         = $simAdapters
                RenewServerLease = { }
                Cleanup          = { }
                State            = @{
                    serverAttemptStarted = $true
                    authorityBinding     = $sim.authorityBinding
                    runId                = $rId
                    attemptId            = $aId
                    epoch                = 1L
                    binarySha256         = $WorkerSha256
                    evidenceDir          = $evDir
                    errors               = [Collections.Generic.List[string]]::new()
                    serverExited         = $true
                    serverLossLatched    = $false
                    healthProbeFailed    = $false
                    bootstrapFailed      = $false
                    hostTelemetry        = [Collections.Generic.List[object]]::new()
                }
            }
            Mock New-CtsG1bLiveClock { $simClock }.GetNewClosure()

            $res = Invoke-CtsG1bLiveSeries `
                -Approval $app -Credential $cred -Definition $Fx.Definition `
                -OutputDirectory $RunsOut -RequireMachineScope $false -EnrollmentRegistryPath $Case.Singleton `
                -ReconcileSigner $reg.Signer -AdaptersOverride $simBundle -AllowOfflineTestScope -Apply

            $srvTrns = @($res.seriesResult.leakAnalysis.server.metrics | Where-Object name -CEQ 'poolTag.Trns.nonPagedUsed')[0]
            $cliTrns = @($res.seriesResult.leakAnalysis.client.metrics | Where-Object name -CEQ 'poolTag.Trns.nonPagedUsed')[0]
            $srvTrns.firstSeenCapturePoint | Should -BeExactly 'S2'
            $cliTrns.firstSeenCapturePoint | Should -BeExactly 'S2'
            $cliTrns.complete | Should -BeTrue
            $cliTrns.noiseSpread | Should -Be 0.0

            if (-not $PartialS0PoolTags) {
                $res.validForCalibration | Should -BeTrue -Because "disq=$($res.disqualifiers -join '; ')"
                $res.hostReconciled | Should -BeTrue
                $res.disqualifiers.Count | Should -Be 0
                $srvTrns.complete | Should -BeTrue
                $srvTrns.noiseSpread | Should -Be 0.0
                $srvTrns.values | Should -Be @(0.0, 0.0, 2048.0, 0.0, 0.0, 2048.0)
            } else {
                $res.validForCalibration | Should -BeFalse
                $res.hostReconciled | Should -BeFalse
                $res.disqualifiers | Should -Contain 'ServerLeak:MissingMetricData'
                $srvTrns.complete | Should -BeFalse
                ($null -eq $srvTrns.values[0]) | Should -BeTrue
                $null = Invoke-CtsPilotConnectedReconciliation -Signer $reg.Signer -RequireMachineScope $false -EnrollmentRegistryPath $Case.Singleton
            }
        }
    }
}

Context 'Server reset provenance & -TimeLimit burst attribution' {
    It 'LiveSeries provenance: <caseName>' -ForEach @(
        @{
            caseName         = 'accepts cbfd56ad-style -TimeLimit burst (47 10054 across 6 bursts + 1 ErrorNotAllDataTransferred at iter2 cutoff 1425.697s)'
            mode             = 'PassCbfd56ad'
            srvExit          = 48
            netErrs          = 47
            protoErrs        = 1
            expectValid      = $true
            expectDisq       = $null
        }
        @{
            caseName         = 'accepts 7e8a2df0-style mixed 10054 + 10053 + +18.92s 10054 tail (47 10054 + 1 10053 at iter4 cutoff 300.008s)'
            mode             = 'Pass7e8a2df0'
            srvExit          = 48
            netErrs          = 48
            protoErrs        = 0
            expectValid      = $true
            expectDisq       = $null
        }
        @{
            caseName         = 'rejects paired mid-run 10054 + ErrorNotAllDataTransferred inside iter2 (~1275s) outside -TimeLimit window'
            mode             = 'FailMidRunBurst'
            srvExit          = 48
            netErrs          = 47
            protoErrs        = 1
            expectValid      = $false
            expectDisq       = 'UnexpectedServerNetworkOrProtocolErrors'
        }
        @{
            caseName         = 'rejects paired mid-run 10054 + 10053 inside iter2 (~1275s) outside -TimeLimit window'
            mode             = 'FailMidRun10053'
            srvExit          = 48
            netErrs          = 48
            protoErrs        = 0
            expectValid      = $false
            expectDisq       = 'UnexpectedServerNetworkOrProtocolErrors'
        }
        @{
            caseName         = 'rejects 10060 at iter2 cutoff timestamp'
            mode             = 'Fail10060'
            srvExit          = 1
            netErrs          = 1
            protoErrs        = 0
            expectValid      = $false
            expectDisq       = 'UnexpectedServerNetworkOrProtocolErrors'
        }
        @{
            caseName         = 'rejects ErrorDataDidNotMatch at iter2 cutoff timestamp'
            mode             = 'FailDataDidNotMatch'
            srvExit          = 1
            netErrs          = 0
            protoErrs        = 1
            expectValid      = $false
            expectDisq       = 'UnexpectedServerNetworkOrProtocolErrors'
        }
        @{
            caseName         = 'rejects ErrorTooMuchDataTransferred at iter2 cutoff timestamp'
            mode             = 'FailTooMuchData'
            srvExit          = 1
            netErrs          = 0
            protoErrs        = 1
            expectValid      = $false
            expectDisq       = 'UnexpectedServerNetworkOrProtocolErrors'
        }
        @{
            caseName         = 'rejects oversized server-stdout.txt line (> 8192 chars, no trailing newline) at caller level'
            mode             = 'FailOversizedSrvStdoutLine'
            srvExit          = 0
            netErrs          = 0
            protoErrs        = 0
            expectValid      = $false
            expectDisq       = @('LiveArtifactCopyOrParseFailed', 'UnexpectedServerNetworkOrProtocolErrors')
        }
        @{
            caseName         = 'rejects oversized server-connection.csv line (> 8192 chars, no trailing newline) at caller level'
            mode             = 'FailOversizedSrvCsvLine'
            srvExit          = 0
            netErrs          = 0
            protoErrs        = 0
            expectValid      = $false
            expectDisq       = @('LiveArtifactCopyOrParseFailed', 'UnexpectedServerNetworkOrProtocolErrors')
        }
    ) {
        $fx = New-Step4V2SnapshotFixture -LabRoot $case.Work
        $runsOut = Join-Path $case.Work 'runs-provenance-e2e'
        $null = [IO.Directory]::CreateDirectory($runsOut)
        Set-TestProtectedDirAcl -Path $runsOut
        $newSnapPair = ${function:New-TestSnapshotPairLocal}

        InModuleScope CtsReliability -Parameters @{
            Case         = $case
            Fx           = $fx
            RunsOut      = $runsOut
            WorkerSha256 = $script:WorkerSha256
            NewSnapPair  = $newSnapPair
            Mode         = $mode
            SrvExit      = $srvExit
            NetErrs      = $netErrs
            ProtoErrs    = $protoErrs
            ExpectValid  = $expectValid
            ExpectDisq   = $expectDisq
        } {
            param($Case, $Fx, $RunsOut, $WorkerSha256, $NewSnapPair, $Mode, $SrvExit, $NetErrs, $ProtoErrs, $ExpectValid, $ExpectDisq)

            $invokeAnchored = ${function:Invoke-CtsPilotAnchoredAdmission}
            $storeDir = Join-Path $Case.Work 'host-store-prov'
            $kn = 'ctsPilotAuth-' + [guid]::NewGuid().ToString('N')
            $Case.KeyNames.Add($kn)
            $Case.Singletons.Add($Case.Singleton)
            $reg = Register-CtsPilotConnectedHost -HostStoreDirectory $storeDir -RequireMachineScope $false `
                -EnrollmentRegistryPath $Case.Singleton -AuthorityKeyName $kn
            $Case.AnchorPaths.Add($reg.RegistryAnchorPath)
            $Case.Disposables.Add($reg.Signer)
            $cred = [pscredential]::new('offline', (ConvertTo-SecureString 'offline' -AsPlainText -Force))

            $rId = [guid]::NewGuid()
            $aId = [guid]::NewGuid()
            $app = New-CtsG1bLiveApproval -Signer $reg.Signer -Definition $Fx.Definition -SnapshotBytes $Fx.SnapshotBytes `
                -RunId $rId -AttemptId $aId -BinarySha256 $WorkerSha256 -RequireMachineScope $false -AllowOfflineTestScope

            $evDir = Join-Path $Case.Work 'prov-evidence'
            $null = [IO.Directory]::CreateDirectory($evDir)

            $clientSummary = @(
                'Historic Connection Statistics (all connections over the complete lifetime)'
                'SuccessfulConnections [7] NetworkErrors [0] ProtocolErrors [0]'
                'Total Bytes Recv : 1024'
                'Total Bytes Sent : 1024'
                'Total Time : 300500 ms.'
            ) -join "`r`n"
            $srvSummary = @(
                'Historic Connection Statistics (all connections over the complete lifetime)'
                "SuccessfulConnections [16] NetworkErrors [$NetErrs] ProtocolErrors [$ProtoErrs]"
                'Total Bytes Recv : 4096'
                'Total Bytes Sent : 4096'
                'Total Time : 2400000 ms.'
            ) -join "`r`n"
            [IO.File]::WriteAllText((Join-Path $evDir 'server-stdout.txt'), $srvSummary, [Text.Encoding]::UTF8)

            foreach ($sn in @('warmup', 'iter1', 'iter2', 'iter3', 'iter4', 'iter5')) {
                $slotOutLines = [Collections.Generic.List[string]]::new()
                if ($Mode -ceq 'Pass7e8a2df0' -and $sn -ceq 'iter4') {
                    $slotOutLines.Add('[299.425] TCP connection established [192.168.1.2:57224 - 192.168.1.1:4444]')
                } else {
                    $slotOutLines.Add('[5.123] TCP connection established [192.168.1.2:53397 - 192.168.1.1:4444]')
                }
                $slotOutLines.Add('[6.000] TCP connection succeeded : [192.168.1.2:53398 - 192.168.1.1:4444]')
                $slotOutLines.Add('**** Time-limit of 300000 reached ****')
                $slotOutLines.Add($clientSummary)
                $slotOut = $slotOutLines -join "`r`n"
                [IO.File]::WriteAllText((Join-Path $evDir "$sn-stdout.txt"), $slotOut, [Text.Encoding]::UTF8)
            }

            $csvLines = [Collections.Generic.List[string]]::new()
            $csvLines.Add('TimeSlice,LocalAddress,RemoteAddress,SendBytes,SendBps,RecvBytes,RecvBps,TimeMs,Result,ConnectionId')
            for ($k = 1; $k -le 16; $k++) {
                $csvLines.Add("5.0,192.168.1.1:4444,192.168.1.2:$(50000 + $k),256,50,256,50,1000,Succeeded,$k")
            }

            $connId = 100
            switch ($Mode) {
                'PassCbfd56ad' {
                    # Bursts at warmup (~425s), iter1 (~787s), iter3 (~1788s), iter4 (~2151s), iter5 (~2513s) -> 5 * 8 = 40
                    foreach ($burstTs in @('425.000', '787.000', '1788.500', '2151.000', '2513.500')) {
                        for ($b = 0; $b -lt 8; $b++) {
                            $connId++
                            $csvLines.Add("$burstTs,192.168.1.1:4444,192.168.1.2:$(51000 + $connId),0,0,0,0,300100,10054,$connId")
                        }
                    }
                    # iter2 cutoff burst at 1425.697s: 7 * 10054 + 1 * ErrorNotAllDataTransferred = 8
                    for ($b = 0; $b -lt 7; $b++) {
                        $connId++
                        $csvLines.Add("1425.650,192.168.1.1:4444,192.168.1.2:$(52000 + $b),0,0,0,0,295100,10054,$connId")
                    }
                    $connId++
                    $csvLines.Add("1425.697,192.168.1.1:4444,192.168.1.2:53397,256,10,256,10,295100,ErrorNotAllDataTransferred,$connId")
                }
                'Pass7e8a2df0' {
                    # warmup (~425s), iter1 (~787s), iter2 (~1425.65s), iter5 (~2513.5s) -> 4 * 8 = 32
                    foreach ($burstTs in @('425.000', '787.000', '1425.650', '2513.500')) {
                        for ($b = 0; $b -lt 8; $b++) {
                            $connId++
                            $csvLines.Add("$burstTs,192.168.1.1:4444,192.168.1.2:$(51000 + $connId),0,0,0,0,300100,10054,$connId")
                        }
                    }
                    # iter3 cutoff (~1788.5s): 7 * 10054 + 1 * +18.92s tail 10054 inside iter3 teardown window (1807.420s) = 8
                    for ($b = 0; $b -lt 7; $b++) {
                        $connId++
                        $csvLines.Add("1788.500,192.168.1.1:4444,192.168.1.2:$(52100 + $b),0,0,0,0,300100,10054,$connId")
                    }
                    $connId++
                    $csvLines.Add("1807.420,192.168.1.1:4444,192.168.1.2:52199,0,0,0,0,318900,10054,$connId")
                    # iter4 cutoff (~2151.0s): 7 * 10054 + 1 * 10053 (192.168.1.2:57224, TimeMs=583, established [299.425] -> 300.008s) = 8
                    for ($b = 0; $b -lt 7; $b++) {
                        $connId++
                        $csvLines.Add("2151.000,192.168.1.1:4444,192.168.1.2:$(52200 + $b),0,0,0,0,300100,10054,$connId")
                    }
                    $connId++
                    $csvLines.Add("2151.000,192.168.1.1:4444,192.168.1.2:57224,0,0,0,0,583,10053,$connId")
                }
                'FailMidRunBurst' {
                    foreach ($burstTs in @('425.000', '728.000', '1730.000', '2033.500', '2337.000')) {
                        for ($b = 0; $b -lt 8; $b++) {
                            $connId++
                            $csvLines.Add("$burstTs,192.168.1.1:4444,192.168.1.2:$(51000 + $connId),0,0,0,0,300100,10054,$connId")
                        }
                    }
                    # Paired burst mid-iteration inside iter2 (~1275s, ~150s before iter2 cutoff ~1426s)
                    for ($b = 0; $b -lt 7; $b++) {
                        $connId++
                        $csvLines.Add("1275.000,192.168.1.1:4444,192.168.1.2:$(52000 + $b),0,0,0,0,144000,10054,$connId")
                    }
                    $connId++
                    $csvLines.Add("1275.050,192.168.1.1:4444,192.168.1.2:53397,256,10,256,10,295100,ErrorNotAllDataTransferred,$connId")
                }
                'FailMidRun10053' {
                    foreach ($burstTs in @('425.000', '787.000', '1788.500', '2151.000', '2513.500')) {
                        for ($b = 0; $b -lt 8; $b++) {
                            $connId++
                            $csvLines.Add("$burstTs,192.168.1.1:4444,192.168.1.2:$(51000 + $connId),0,0,0,0,300100,10054,$connId")
                        }
                    }
                    # Paired 10054 + 10053 mid-iteration inside iter2 (~1275s, ~150s before iter2 cutoff ~1426s)
                    for ($b = 0; $b -lt 7; $b++) {
                        $connId++
                        $csvLines.Add("1275.000,192.168.1.1:4444,192.168.1.2:$(52000 + $b),0,0,0,0,144000,10054,$connId")
                    }
                    $connId++
                    $csvLines.Add("1275.050,192.168.1.1:4444,192.168.1.2:53397,0,0,0,0,295100,10053,$connId")
                }
                'Fail10060' {
                    $csvLines.Add('1425.697,192.168.1.1:4444,192.168.1.2:53397,0,0,0,0,295100,10060,201')
                }
                'FailDataDidNotMatch' {
                    $csvLines.Add('1425.697,192.168.1.1:4444,192.168.1.2:53397,256,10,256,10,295100,ErrorDataDidNotMatch,201')
                }
                'FailTooMuchData' {
                    $csvLines.Add('1425.697,192.168.1.1:4444,192.168.1.2:53397,256,10,256,10,295100,ErrorTooMuchDataTransferred,201')
                }
                'FailOversizedSrvStdoutLine' {
                    [IO.File]::WriteAllText((Join-Path $evDir 'server-stdout.txt'), ($srvSummary + "`r`n" + ('X' * 8500)), [Text.Encoding]::UTF8)
                }
                'FailOversizedSrvCsvLine' {
                    $csvLines[$csvLines.Count - 1] = "5.0,192.168.1.1:4444,192.168.1.2:50016,256,50,256,50,1000,Succeeded,$('9' * 8500)"
                }
            }
            if ($Mode -ceq 'FailOversizedSrvCsvLine') {
                [IO.File]::WriteAllText((Join-Path $evDir 'server-connection.csv'), ($csvLines -join "`r`n"), [Text.Encoding]::UTF8)
            } else {
                [IO.File]::WriteAllLines((Join-Path $evDir 'server-connection.csv'), $csvLines.ToArray(), [Text.Encoding]::UTF8)
            }

            $sim = @{
                ms               = 0L
                slotPolls        = @{}
                qProbes          = @{}
                authorityBinding = (Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $Case.Singleton).AuthorityBinding
                reservationId    = [guid]::NewGuid()
                startId          = [guid]::NewGuid()
                childPin         = [guid]::NewGuid()
                specHash         = 'A' * 64
            }
            $simClock = [pscustomobject]@{
                Stopwatch    = $null
                GetElapsedMs = { $sim.ms }.GetNewClosure()
                WaitMs       = { param([long]$d) $sim.ms += $d }.GetNewClosure()
            }

            $localInvokeAnchored = $invokeAnchored
            $localNewSnapPair = $NewSnapPair
            $localWorkerSha256 = $WorkerSha256
            $localClientSummary = $clientSummary
            $localSrvSummary = $srvSummary
            $localSrvExit = $SrvExit
            $simAdapters = @{
                StartServer = {
                    param($nowMs, $dl)
                    $srvVm = ([guid]::NewGuid()).ToString('D')
                    $srvBoot = ([guid]::NewGuid()).ToString('D')
                    $srvGuest = ([guid]::NewGuid()).ToString('D')
                    $srvPin = ([guid]::NewGuid()).ToString('D')
                    $expectedRole = @{
                        Role = 'Server'; Vm = $srvVm; Boot = $srvBoot
                        GuestInstallation = $srvGuest; SpecHash = $sim.specHash
                        ExecutableHash = $localWorkerSha256; GuardianPin = $srvPin
                    }
                    $adm = & $localInvokeAnchored -Binding $sim.authorityBinding -Operation Start -Data @{
                        Run = $rId; Attempt = $aId; Epoch = 1L; ExpectedRoles = @($expectedRole)
                    }
                    $rb = @{
                        HostInstallation  = ([guid]$sim.authorityBinding.StoreEnrollment.HostInstallation).ToString('D')
                        GuestInstallation = $srvGuest; Run = $rId.ToString('D'); Attempt = $aId.ToString('D')
                        Epoch = 1L; Role = 'Server'; Vm = $srvVm; Boot = $srvBoot; SpecHash = $sim.specHash
                        ExecutableHash = $localWorkerSha256; GuardianPin = $srvPin; Reservation = $sim.reservationId.ToString('D')
                    }
                    $null = & $localInvokeAnchored -Binding $sim.authorityBinding -Operation Reserve -Data $rb -AttemptSession $adm.AttemptSession
                    $null = & $localInvokeAnchored -Binding $sim.authorityBinding -Operation Use -Data @{ Binding = $rb; Start = $sim.startId } -AttemptSession $adm.AttemptSession
                    $null = & $localInvokeAnchored -Binding $sim.authorityBinding -Operation Observe -Data @{
                        Kind = 'ChildBound'; ObservationId = [guid]::NewGuid(); Run = $rId; Attempt = $aId; Epoch = 1L
                        Reservation = $sim.reservationId; Start = $sim.startId; ChildPin = $sim.childPin
                        Created = 1000L; ExitCode = $null; PositiveExitProof = $false; EvidenceDigest = $sim.specHash
                    }
                    $sim.ms += 500L
                    @{ started = $true; pid = 5150; bootIds = @{ server = 'boot-server-1'; client = 'boot-client-1' } }
                }.GetNewClosure()
                CheckListener      = { param($nowMs) @{ listening = $true; pid = 5150 } }.GetNewClosure()
                StartClient        = { param($idx, $slotName, $nowMs, $dl) $sim.slotPolls[$slotName] = 0; $sim.ms += 500L; @{ started = $true; pid = (6000 + $idx) } }.GetNewClosure()
                SampleIteration    = { param($idx, $slotName, $nowMs) @{ elapsedMs = $nowMs; status = 'Present'; clientProcess = @{ pid = (6000 + $idx); privateBytes = 8388608L; handleCount = 45L; threadCount = 6L } } }.GetNewClosure()
                PollClient         = {
                    param($idx, $slotName, $nowMs)
                    $sim.slotPolls[$slotName] = [int]$sim.slotPolls[$slotName] + 1
                    if ($sim.slotPolls[$slotName] -ge 6) {
                        $sim.ms += 276000L
                        return @{ exited = $true; exitCode = 0; summary = $localClientSummary; rebooted = $false; crashed = $false }
                    }
                    return @{ exited = $false; exitCode = $null; summary = $null; rebooted = $false; crashed = $false }
                }.GetNewClosure()
                StopClient         = { param($idx, $slotName, $nowMs, $reason) @{ exitProven = $true } }.GetNewClosure()
                ProbeQuiescence    = {
                    param($idx, $slotName, $nowMs, $dl)
                    $cnt = if ($sim.qProbes.ContainsKey($slotName)) { [int]$sim.qProbes[$slotName] } else { 0 }
                    $sim.qProbes[$slotName] = $cnt + 1
                    if ($slotName -ceq 'iter1' -and $cnt -eq 0) { $sim.ms += 177500L }
                    @{ clientsExited = $true; clientExitCode = 0; residualNonListenerTestPortCount = 0L; cpuPercent = 1.0 }
                }.GetNewClosure()
                CaptureSnapshot    = {
                    param($pt, $nowMs, $q)
                    if ($pt -ceq 'S1') { $sim.ms += 100500L } else { $sim.ms += 1000L }
                    $w = if ($pt -cmatch '\AS([0-5])\z') { [int]$Matches[1] } else { 0 }
                    & $localNewSnapPair -PointName $pt -ElapsedMs $sim.ms -Quiescence $q -WorkIndex $w
                }.GetNewClosure()
                DispatchStop       = {
                    param($intent, $nowMs)
                    $null = & $localInvokeAnchored -Binding $sim.authorityBinding -Operation Observe -Data @{
                        Kind = 'PositiveExit'; ObservationId = [guid]::NewGuid(); Run = $rId; Attempt = $aId; Epoch = 1L
                        Reservation = $sim.reservationId; Start = $sim.startId; ChildPin = $sim.childPin
                        Created = 1000L; ExitCode = $localSrvExit; PositiveExitProof = $true; EvidenceDigest = $sim.specHash
                    }
                    @{ acknowledged = $true; exitProven = $true; exitCode = $localSrvExit; summary = $localSrvSummary; identityLost = $false }
                }.GetNewClosure()
                PollServerExit     = { param($nowMs) @{ exitProven = $true; exitCode = $localSrvExit; summary = $localSrvSummary; identityLost = $false } }.GetNewClosure()
                CheckRebootOrCrash = { param($nowMs) @{ rebooted = $false; crashed = $false; bootIds = @{ server = 'boot-server-1'; client = 'boot-client-1' } } }.GetNewClosure()
            }
            $simBundle = [pscustomobject]@{
                Adapters         = $simAdapters
                RenewServerLease = { }
                Cleanup          = { }
                State            = @{
                    serverAttemptStarted = $true
                    authorityBinding     = $sim.authorityBinding
                    runId                = $rId
                    attemptId            = $aId
                    epoch                = 1L
                    binarySha256         = $WorkerSha256
                    evidenceDir          = $evDir
                    errors               = [Collections.Generic.List[string]]::new()
                    serverExited         = $true
                    serverLossLatched    = $false
                    healthProbeFailed    = $false
                    bootstrapFailed      = $false
                    hostTelemetry        = [Collections.Generic.List[object]]::new()
                }
            }
            Mock New-CtsG1bLiveClock { $simClock }.GetNewClosure()

            $res = Invoke-CtsG1bLiveSeries `
                -Approval $app -Credential $cred -Definition $Fx.Definition `
                -OutputDirectory $RunsOut -RequireMachineScope $false -EnrollmentRegistryPath $Case.Singleton `
                -ReconcileSigner $reg.Signer -AdaptersOverride $simBundle -AllowOfflineTestScope -Apply

            if ($ExpectValid) {
                $res.validForCalibration | Should -BeTrue -Because "disq=$($res.disqualifiers -join '; ')"
                $res.hostReconciled | Should -BeTrue
                $res.disqualifiers.Count | Should -Be 0
            } else {
                $res.validForCalibration | Should -BeFalse
                $res.hostReconciled | Should -BeFalse
                foreach ($ed in @($ExpectDisq)) {
                    $res.disqualifiers | Should -Contain $ed
                }
                $null = Invoke-CtsPilotConnectedReconciliation -Signer $reg.Signer -RequireMachineScope $false -EnrollmentRegistryPath $Case.Singleton
            }
        }
    }

    It 'Test-CtsG1bServerResetProvenance edge-case matrix: <caseName>' -ForEach @(
        @{ caseName = 'boundary +1.999s passes'; variant = 'BoundaryPass1999'; expected = $true }
        @{ caseName = 'boundary +2.001s fails'; variant = 'BoundaryFail2001'; expected = $false }
        @{ caseName = 'multi-cutoff ErrorNotAllDataTransferred across iter1 and iter2 passes'; variant = 'MultiCutoffPass'; expected = $true }
        @{ caseName = 'isolated ErrorNotAllDataTransferred with no 10054 within +-2.0s fails'; variant = 'IsolatedProtoErrFail'; expected = $false }
        @{ caseName = 'early slot exit (ended - started < timeLimit - 2000) fails'; variant = 'EarlySlotExitFail'; expected = $false }
        @{ caseName = 'missing Time-limit reached banner in slot stdout fails'; variant = 'MissingBannerFail'; expected = $false }
        @{ caseName = 'RemoteAddress missing from slot stdout established lines fails'; variant = 'MissingEstablishedAddrFail'; expected = $false }
        @{ caseName = 'RemoteAddress already listed as TCP connection succeeded fails'; variant = 'AlreadySucceededAddrFail'; expected = $false }
        @{ caseName = 'duplicate (slotName, RemoteAddress) claim across two ErrorNotAllDataTransferred rows fails'; variant = 'DuplicateSlotAddrClaimFail'; expected = $false }
        @{ caseName = 'excess bursts (7 > 6) fails'; variant = 'ExcessBurstsFail'; expected = $false }
        @{ caseName = 'oversized burst (9 > 8) fails'; variant = 'OversizedBurstFail'; expected = $false }
        @{ caseName = 'SuccessfulConnections count mismatch fails'; variant = 'SuccCountMismatchFail'; expected = $false }
        @{ caseName = '10054 NetworkErrors count mismatch fails'; variant = 'NetErrCountMismatchFail'; expected = $false }
        @{ caseName = 'ErrorNotAllDataTransferred ProtocolErrors count mismatch fails'; variant = 'ProtoErrCountMismatchFail'; expected = $false }
        @{ caseName = 'ServerExitCode mismatch fails'; variant = 'ExitCodeMismatchFail'; expected = $false }
        @{ caseName = 'missing ServerStartElapsedMs ($null) with ProtocolErrors>0 fails'; variant = 'MissingServerStartMsFail'; expected = $false }
        @{ caseName = '$null SlotTimings with ProtocolErrors>0 fails'; variant = 'NullSlotTimingsFail'; expected = $false }
        @{ caseName = 'iter2-stdout.txt with 100+ unrelated established/succeeded addresses passes ($protoAddrSet filtering)'; variant = 'HighNoiseUnrelatedAddrsPass'; expected = $true }
        @{ caseName = 'server-connection.csv with more 10054 rows than MaxResets (even if summary lies) fails closed'; variant = 'CsvMore10054ThanMaxResetsFail'; expected = $false }
    ) {
        $evDir = Join-Path $case.Work 'prov-matrix-ev'
        $null = [IO.Directory]::CreateDirectory($evDir)

        InModuleScope CtsReliability -Parameters @{
            EvDir    = $evDir
            Variant  = $variant
            Expected = $expected
        } {
            param($EvDir, $Variant, $Expected)

            $srvStdoutPath = Join-Path $EvDir 'server-stdout.txt'
            $srvCsvPath = Join-Path $EvDir 'server-connection.csv'

            $succSum = 16
            $succCsv = 16
            $netSum = 1
            $protoSum = 1
            $srvExit = 2
            $maxResets = 48
            $slotCount = 6
            $maxSlotConns = 8
            $srvStartMs = 0.0
            $slotTimings = [ordered]@{
                iter1 = @{ slotName = 'iter1'; startedElapsedMs = 0L; endedElapsedMs = 301000L; timeLimitMs = 300000L }
                iter2 = @{ slotName = 'iter2'; startedElapsedMs = 400000L; endedElapsedMs = 701000L; timeLimitMs = 300000L }
            }

            $iter1Lines = [Collections.Generic.List[string]]::new()
            $iter1Lines.Add('[5.000] TCP connection established [192.168.1.2:53397 - 192.168.1.1:4444]')
            $iter1Lines.Add('[6.000] TCP connection succeeded : [192.168.1.2:53398 - 192.168.1.1:4444]')
            $iter1Lines.Add('**** Time-limit of 300000 reached ****')
            $iter1Lines.Add('Total Time : 300500 ms.')

            $iter2Lines = [Collections.Generic.List[string]]::new()
            $iter2Lines.Add('[5.000] TCP connection established [192.168.1.2:53497 - 192.168.1.1:4444]')
            $iter2Lines.Add('**** Time-limit of 300000 reached ****')
            $iter2Lines.Add('Total Time : 300500 ms.')

            $extraCsvRows = [Collections.Generic.List[string]]::new()
            $extraCsvRows.Add('300.000,192.168.1.1:4444,192.168.1.2:53397,256,10,256,10,295100,ErrorNotAllDataTransferred,101')
            $extraCsvRows.Add('301.999,192.168.1.1:4444,192.168.1.2:53301,0,0,0,0,295100,10054,102')

            switch ($Variant) {
                'BoundaryPass1999' { }
                'BoundaryFail2001' {
                    $extraCsvRows.Clear()
                    $extraCsvRows.Add('300.000,192.168.1.1:4444,192.168.1.2:53397,256,10,256,10,295100,ErrorNotAllDataTransferred,101')
                    $extraCsvRows.Add('302.001,192.168.1.1:4444,192.168.1.2:53301,0,0,0,0,295100,10054,102')
                }
                'MultiCutoffPass' {
                    $netSum = 2; $protoSum = 2; $srvExit = 4
                    $extraCsvRows.Clear()
                    $extraCsvRows.Add('300.000,192.168.1.1:4444,192.168.1.2:53397,256,10,256,10,295100,ErrorNotAllDataTransferred,101')
                    $extraCsvRows.Add('300.500,192.168.1.1:4444,192.168.1.2:53301,0,0,0,0,295100,10054,102')
                    $extraCsvRows.Add('700.000,192.168.1.1:4444,192.168.1.2:53497,256,10,256,10,295100,ErrorNotAllDataTransferred,103')
                    $extraCsvRows.Add('700.500,192.168.1.1:4444,192.168.1.2:53401,0,0,0,0,295100,10054,104')
                }
                'IsolatedProtoErrFail' {
                    $extraCsvRows.Clear()
                    $extraCsvRows.Add('300.000,192.168.1.1:4444,192.168.1.2:53397,256,10,256,10,295100,ErrorNotAllDataTransferred,101')
                    $extraCsvRows.Add('700.000,192.168.1.1:4444,192.168.1.2:53401,0,0,0,0,295100,10054,102')
                }
                'EarlySlotExitFail' {
                    $slotTimings = [ordered]@{
                        iter1 = @{ slotName = 'iter1'; startedElapsedMs = 0L; endedElapsedMs = 297999L; timeLimitMs = 300000L }
                    }
                }
                'MissingBannerFail' {
                    $iter1Lines.Clear()
                    $iter1Lines.Add('[5.000] TCP connection established [192.168.1.2:53397 - 192.168.1.1:4444]')
                    $iter1Lines.Add('Total Time : 300500 ms.')
                }
                'MissingEstablishedAddrFail' {
                    $iter1Lines.Clear()
                    $iter1Lines.Add('[5.000] TCP connection established [192.168.1.2:59999 - 192.168.1.1:4444]')
                    $iter1Lines.Add('**** Time-limit of 300000 reached ****')
                    $iter1Lines.Add('Total Time : 300500 ms.')
                }
                'AlreadySucceededAddrFail' {
                    $iter1Lines.Add('[6.500] TCP connection succeeded : [192.168.1.2:53397 - 192.168.1.1:4444]')
                }
                'DuplicateSlotAddrClaimFail' {
                    $netSum = 1; $protoSum = 2; $srvExit = 3
                    $iter1Lines.Insert(1, '[5.100] TCP connection established [192.168.1.2:53397 - 192.168.1.1:4444]')
                    $extraCsvRows.Clear()
                    $extraCsvRows.Add('300.000,192.168.1.1:4444,192.168.1.2:53397,256,10,256,10,295100,ErrorNotAllDataTransferred,101')
                    $extraCsvRows.Add('300.100,192.168.1.1:4444,192.168.1.2:53397,256,10,256,10,295100,ErrorNotAllDataTransferred,102')
                    $extraCsvRows.Add('300.200,192.168.1.1:4444,192.168.1.2:53301,0,0,0,0,295100,10054,103')
                }
                'ExcessBurstsFail' {
                    $netSum = 7; $protoSum = 1; $srvExit = 8
                    $extraCsvRows.Clear()
                    $extraCsvRows.Add('300.000,192.168.1.1:4444,192.168.1.2:53397,256,10,256,10,295100,ErrorNotAllDataTransferred,101')
                    for ($b = 0; $b -lt 7; $b++) {
                        $ts = 300 + ($b * 5)
                        $extraCsvRows.Add("$ts.000,192.168.1.1:4444,192.168.1.2:$(53300 + $b),0,0,0,0,295100,10054,$(102 + $b)")
                    }
                }
                'OversizedBurstFail' {
                    $netSum = 8; $protoSum = 1; $srvExit = 9
                    $extraCsvRows.Clear()
                    $extraCsvRows.Add('300.000,192.168.1.1:4444,192.168.1.2:53397,256,10,256,10,295100,ErrorNotAllDataTransferred,101')
                    for ($b = 0; $b -lt 8; $b++) {
                        $extraCsvRows.Add("300.100,192.168.1.1:4444,192.168.1.2:$(53300 + $b),0,0,0,0,295100,10054,$(102 + $b)")
                    }
                }
                'SuccCountMismatchFail' {
                    $succSum = 16; $succCsv = 15
                }
                'NetErrCountMismatchFail' {
                    $netSum = 2; $protoSum = 1; $srvExit = 3
                }
                'ProtoErrCountMismatchFail' {
                    $netSum = 1; $protoSum = 2; $srvExit = 3
                }
                'ExitCodeMismatchFail' {
                    $srvExit = 1
                }
                'MissingServerStartMsFail' {
                    $srvStartMs = $null
                }
                'NullSlotTimingsFail' {
                    $slotTimings = $null
                }
                'HighNoiseUnrelatedAddrsPass' {
                    for ($n = 0; $n -lt 120; $n++) {
                        $iter2Lines.Insert(0, "[$($n + 1).000] TCP connection established [192.168.2.10:$(40000 + $n) - 192.168.1.1:4444]")
                        $iter2Lines.Insert(1, "[$($n + 1).500] TCP connection succeeded : [192.168.2.10:$(40000 + $n) - 192.168.1.1:4444]")
                    }
                    $extraCsvRows.Clear()
                    $extraCsvRows.Add('700.000,192.168.1.1:4444,192.168.1.2:53497,256,10,256,10,295100,ErrorNotAllDataTransferred,101')
                    $extraCsvRows.Add('700.500,192.168.1.1:4444,192.168.1.2:53401,0,0,0,0,295100,10054,102')
                }
                'CsvMore10054ThanMaxResetsFail' {
                    $maxResets = 2
                    $netSum = 1
                    $protoSum = 1
                    $srvExit = 2
                    $extraCsvRows.Clear()
                    $extraCsvRows.Add('300.000,192.168.1.1:4444,192.168.1.2:53397,256,10,256,10,295100,ErrorNotAllDataTransferred,101')
                    $extraCsvRows.Add('300.500,192.168.1.1:4444,192.168.1.2:53301,0,0,0,0,295100,10054,102')
                    $extraCsvRows.Add('300.600,192.168.1.1:4444,192.168.1.2:53302,0,0,0,0,295100,10054,103')
                    $extraCsvRows.Add('300.700,192.168.1.1:4444,192.168.1.2:53303,0,0,0,0,295100,10054,104')
                }
            }

            $srvSummary = @(
                'Historic Connection Statistics (all connections over the complete lifetime)'
                "SuccessfulConnections [$succSum] NetworkErrors [$netSum] ProtocolErrors [$protoSum]"
                'Total Bytes Recv : 4096'
                'Total Bytes Sent : 4096'
                'Total Time : 800000 ms.'
            ) -join "`r`n"
            [IO.File]::WriteAllText($srvStdoutPath, $srvSummary, [Text.Encoding]::UTF8)
            [IO.File]::WriteAllLines((Join-Path $EvDir 'iter1-stdout.txt'), $iter1Lines.ToArray(), [Text.Encoding]::UTF8)
            [IO.File]::WriteAllLines((Join-Path $EvDir 'iter2-stdout.txt'), $iter2Lines.ToArray(), [Text.Encoding]::UTF8)

            $csvRows = [Collections.Generic.List[string]]::new()
            $csvRows.Add('TimeSlice,LocalAddress,RemoteAddress,SendBytes,SendBps,RecvBytes,RecvBps,TimeMs,Result,ConnectionId')
            for ($k = 1; $k -le $succCsv; $k++) {
                $csvRows.Add("5.0,192.168.1.1:4444,192.168.1.2:$(50000 + $k),256,50,256,50,1000,Succeeded,$k")
            }
            foreach ($er in $extraCsvRows) { $csvRows.Add($er) }
            [IO.File]::WriteAllLines($srvCsvPath, $csvRows.ToArray(), [Text.Encoding]::UTF8)

            $actual = Test-CtsG1bServerResetProvenance `
                -ServerStdoutPath $srvStdoutPath `
                -ServerConnectionCsvPath $srvCsvPath `
                -ServerExitCode $srvExit `
                -MaxResets $maxResets `
                -SlotCount $slotCount `
                -MaxSlotConnections $maxSlotConns `
                -ServerStartElapsedMs $srvStartMs `
                -SlotTimings $slotTimings `
                -EvidenceDir $EvDir

            $actual | Should -Be $Expected
        }
    }

    It 'Test-CtsG1bServerResetProvenance 10053, pre-cutoff & +18.9s tail matrix: <caseName>' -ForEach @(
        @{ caseName = 'single 10053 only (netErrs=1, protoErrs=0) at -TimeLimit cutoff passes'; variant = 'Single10053CutoffPass'; expected = $true }
        @{ caseName = 'combined 10053 + ErrorNotAllDataTransferred on distinct sockets in same -TimeLimit cutoff burst passes'; variant = 'Combined10053AndProtoErrDistinctSocketsPass'; expected = $true }
        @{ caseName = '+18.9s 10054 tail inside [ended + 22000] alongside 10053 passes'; variant = 'Tail10054Inside22sWith10053Pass'; expected = $true }
        @{ caseName = 'orphan 10054 outside [ended + 22000] (ended + 25000) alongside 10053 fails'; variant = 'Orphan10054Outside22sAfterEndFail'; expected = $false }
        @{ caseName = 'orphan mid-run 10054 alongside 10053 fails'; variant = 'Orphan10054MidRunFail'; expected = $false }
        @{ caseName = 'pre-cutoff 10053 client tEst+TimeMs/1000=295.1s (errHostMs=297.5s within -3000ms) fails'; variant = 'PreCutoff10053Client295_1Host297_5Fail'; expected = $false }
        @{ caseName = 'pre-cutoff ErrorNotAllDataTransferred client tEst+TimeMs/1000=295.1s (errHostMs=297.5s within -3000ms) fails'; variant = 'PreCutoffProtoErrClient295_1Host297_5Fail'; expected = $false }
        @{ caseName = 'pre-cutoff 10053 client tEst+TimeMs/1000=299.4s (just below timeLimitSec-0.5=299.5s) fails'; variant = 'PreCutoff10053Client299_4Below299_5Fail'; expected = $false }
        @{ caseName = 'pre-cutoff ErrorNotAllDataTransferred client tEst+TimeMs/1000=299.4s (just below timeLimitSec-0.5=299.5s) fails'; variant = 'PreCutoffProtoErrClient299_4Below299_5Fail'; expected = $false }
        @{ caseName = 'pre-cutoff 10053 host errHostMs=296.9s (< startedElapsedMs+timeLimitMs-3000) fails'; variant = 'PreCutoffHost296_9BeforeMinus3000MsFail'; expected = $false }
        @{ caseName = 'uncorroborated 10053 with $null SlotTimings fails'; variant = 'Uncorroborated10053NullSlotTimingsFail'; expected = $false }
        @{ caseName = 'uncorroborated 10053 with missing iter1-stdout.txt fails'; variant = 'Uncorroborated10053MissingSlotStdoutFail'; expected = $false }
        @{ caseName = 'oversized burst with 10053 (8 10054 + 1 10053 = 9 > 8) fails'; variant = 'OversizedBurstWith10053Fail'; expected = $false }
        @{ caseName = 'per-slot > 8 errors across cutoff + +18.9s tail (7 10054 + 1 10053 at cutoff + 1 10054 tail) fails'; variant = 'PerSlotOver8AcrossCutoffAnd18_9sTailFail'; expected = $false }
    ) {
        $evDir = Join-Path $case.Work 'prov-10053-matrix-ev'
        $null = [IO.Directory]::CreateDirectory($evDir)

        InModuleScope CtsReliability -Parameters @{
            EvDir    = $evDir
            Variant  = $variant
            Expected = $expected
        } {
            param($EvDir, $Variant, $Expected)

            $srvStdoutPath = Join-Path $EvDir 'server-stdout.txt'
            $srvCsvPath = Join-Path $EvDir 'server-connection.csv'

            $succSum = 16
            $succCsv = 16
            $netSum = 1
            $protoSum = 0
            $srvExit = 1
            $maxResets = 48
            $slotCount = 6
            $maxSlotConns = 8
            $srvStartMs = 0.0
            $skipIter1Stdout = $false
            $slotTimings = [ordered]@{
                iter1 = @{ slotName = 'iter1'; startedElapsedMs = 0L; endedElapsedMs = 301000L; timeLimitMs = 300000L }
                iter2 = @{ slotName = 'iter2'; startedElapsedMs = 400000L; endedElapsedMs = 701000L; timeLimitMs = 300000L }
            }

            $iter1Lines = [Collections.Generic.List[string]]::new()
            $iter1Lines.Add('[5.000] TCP connection established [192.168.1.2:53397 - 192.168.1.1:4444]')
            $iter1Lines.Add('[6.000] TCP connection succeeded : [192.168.1.2:53398 - 192.168.1.1:4444]')
            $iter1Lines.Add('**** Time-limit of 300000 reached ****')
            $iter1Lines.Add('Total Time : 300500 ms.')

            $iter2Lines = [Collections.Generic.List[string]]::new()
            $iter2Lines.Add('[5.000] TCP connection established [192.168.1.2:53497 - 192.168.1.1:4444]')
            $iter2Lines.Add('**** Time-limit of 300000 reached ****')
            $iter2Lines.Add('Total Time : 300500 ms.')

            $extraCsvRows = [Collections.Generic.List[string]]::new()

            switch ($Variant) {
                'Single10053CutoffPass' {
                    $extraCsvRows.Add('300.000,192.168.1.1:4444,192.168.1.2:53397,0,0,0,0,295100,10053,101')
                }
                'Combined10053AndProtoErrDistinctSocketsPass' {
                    $netSum = 1; $protoSum = 1; $srvExit = 2
                    $iter1Lines.Insert(1, '[5.100] TCP connection established [192.168.1.2:53399 - 192.168.1.1:4444]')
                    $extraCsvRows.Add('300.000,192.168.1.1:4444,192.168.1.2:53397,0,0,0,0,295100,10053,101')
                    $extraCsvRows.Add('300.100,192.168.1.1:4444,192.168.1.2:53399,256,10,256,10,295100,ErrorNotAllDataTransferred,102')
                }
                'Tail10054Inside22sWith10053Pass' {
                    $netSum = 2; $protoSum = 0; $srvExit = 2
                    $extraCsvRows.Add('300.000,192.168.1.1:4444,192.168.1.2:53397,0,0,0,0,295100,10053,101')
                    $extraCsvRows.Add('319.900,192.168.1.1:4444,192.168.1.2:53301,0,0,0,0,295100,10054,102')
                }
                'Orphan10054Outside22sAfterEndFail' {
                    $netSum = 2; $protoSum = 0; $srvExit = 2
                    $extraCsvRows.Add('300.000,192.168.1.1:4444,192.168.1.2:53397,0,0,0,0,295100,10053,101')
                    $extraCsvRows.Add('326.000,192.168.1.1:4444,192.168.1.2:53301,0,0,0,0,295100,10054,102')
                }
                'Orphan10054MidRunFail' {
                    $netSum = 2; $protoSum = 0; $srvExit = 2
                    $extraCsvRows.Add('300.000,192.168.1.1:4444,192.168.1.2:53397,0,0,0,0,295100,10053,101')
                    $extraCsvRows.Add('150.000,192.168.1.1:4444,192.168.1.2:53301,0,0,0,0,145000,10054,102')
                }
                'PreCutoff10053Client295_1Host297_5Fail' {
                    $extraCsvRows.Add('297.500,192.168.1.1:4444,192.168.1.2:53397,0,0,0,0,290100,10053,101')
                }
                'PreCutoffProtoErrClient295_1Host297_5Fail' {
                    $netSum = 1; $protoSum = 1; $srvExit = 2
                    $extraCsvRows.Add('297.500,192.168.1.1:4444,192.168.1.2:53397,256,10,256,10,290100,ErrorNotAllDataTransferred,101')
                    $extraCsvRows.Add('297.600,192.168.1.1:4444,192.168.1.2:53301,0,0,0,0,290100,10054,102')
                }
                'PreCutoff10053Client299_4Below299_5Fail' {
                    $extraCsvRows.Add('300.000,192.168.1.1:4444,192.168.1.2:53397,0,0,0,0,294400,10053,101')
                }
                'PreCutoffProtoErrClient299_4Below299_5Fail' {
                    $netSum = 1; $protoSum = 1; $srvExit = 2
                    $extraCsvRows.Add('300.000,192.168.1.1:4444,192.168.1.2:53397,256,10,256,10,294400,ErrorNotAllDataTransferred,101')
                    $extraCsvRows.Add('300.100,192.168.1.1:4444,192.168.1.2:53301,0,0,0,0,294400,10054,102')
                }
                'PreCutoffHost296_9BeforeMinus3000MsFail' {
                    $extraCsvRows.Add('296.900,192.168.1.1:4444,192.168.1.2:53397,0,0,0,0,295100,10053,101')
                }
                'Uncorroborated10053NullSlotTimingsFail' {
                    $slotTimings = $null
                    $extraCsvRows.Add('300.000,192.168.1.1:4444,192.168.1.2:53397,0,0,0,0,295100,10053,101')
                }
                'Uncorroborated10053MissingSlotStdoutFail' {
                    $skipIter1Stdout = $true
                    $extraCsvRows.Add('300.000,192.168.1.1:4444,192.168.1.2:53397,0,0,0,0,295100,10053,101')
                }
                'OversizedBurstWith10053Fail' {
                    $netSum = 9; $protoSum = 0; $srvExit = 9
                    $extraCsvRows.Add('300.000,192.168.1.1:4444,192.168.1.2:53397,0,0,0,0,295100,10053,101')
                    for ($b = 0; $b -lt 8; $b++) {
                        $extraCsvRows.Add("300.100,192.168.1.1:4444,192.168.1.2:$(53300 + $b),0,0,0,0,295100,10054,$(102 + $b)")
                    }
                }
                'PerSlotOver8AcrossCutoffAnd18_9sTailFail' {
                    $netSum = 9; $protoSum = 0; $srvExit = 9
                    $extraCsvRows.Add('300.000,192.168.1.1:4444,192.168.1.2:53397,0,0,0,0,295100,10053,101')
                    for ($b = 0; $b -lt 7; $b++) {
                        $extraCsvRows.Add("300.100,192.168.1.1:4444,192.168.1.2:$(53300 + $b),0,0,0,0,295100,10054,$(102 + $b)")
                    }
                    $extraCsvRows.Add('319.900,192.168.1.1:4444,192.168.1.2:53320,0,0,0,0,295100,10054,109')
                }
            }

            $srvSummary = @(
                'Historic Connection Statistics (all connections over the complete lifetime)'
                "SuccessfulConnections [$succSum] NetworkErrors [$netSum] ProtocolErrors [$protoSum]"
                'Total Bytes Recv : 4096'
                'Total Bytes Sent : 4096'
                'Total Time : 800000 ms.'
            ) -join "`r`n"
            [IO.File]::WriteAllText($srvStdoutPath, $srvSummary, [Text.Encoding]::UTF8)
            if (-not $skipIter1Stdout) {
                [IO.File]::WriteAllLines((Join-Path $EvDir 'iter1-stdout.txt'), $iter1Lines.ToArray(), [Text.Encoding]::UTF8)
            }
            [IO.File]::WriteAllLines((Join-Path $EvDir 'iter2-stdout.txt'), $iter2Lines.ToArray(), [Text.Encoding]::UTF8)

            $csvRows = [Collections.Generic.List[string]]::new()
            $csvRows.Add('TimeSlice,LocalAddress,RemoteAddress,SendBytes,SendBps,RecvBytes,RecvBps,TimeMs,Result,ConnectionId')
            for ($k = 1; $k -le $succCsv; $k++) {
                $csvRows.Add("5.0,192.168.1.1:4444,192.168.1.2:$(50000 + $k),256,50,256,50,1000,Succeeded,$k")
            }
            foreach ($er in $extraCsvRows) { $csvRows.Add($er) }
            [IO.File]::WriteAllLines($srvCsvPath, $csvRows.ToArray(), [Text.Encoding]::UTF8)

            $actual = Test-CtsG1bServerResetProvenance `
                -ServerStdoutPath $srvStdoutPath `
                -ServerConnectionCsvPath $srvCsvPath `
                -ServerExitCode $srvExit `
                -MaxResets $maxResets `
                -SlotCount $slotCount `
                -MaxSlotConnections $maxSlotConns `
                -ServerStartElapsedMs $srvStartMs `
                -SlotTimings $slotTimings `
                -EvidenceDir $EvDir

            $actual | Should -Be $Expected
        }
    }

    # BS24: pure-10054 resets have no per-row provenance (empty provenance rows is the normal, valid state), but each
    # reset must still fall in a slot's server-reset window [start+timeLimit-3000, end+22000] (host ms = srvStart + t*1000)
    # and a slot may hold at most MaxSlotConnections of them. With no resets, no timing input is needed.
    It 'Test-CtsG1bServerResetProvenance pure-10054 per-slot timing (BS24): <caseName>' -ForEach @(
        @{ caseName = 'in-window burst of 8 at iter1 cutoff passes'; times = @(300.1, 300.1, 300.1, 300.1, 300.1, 300.1, 300.1, 300.1); timing = 'Two'; expected = $true }
        @{ caseName = '48 resets as 6 bursts of 8 across 6 slot cutoffs passes'; times = @(0..5 | ForEach-Object { $b = $_; 1..8 | ForEach-Object { 300.0 + (400.0 * $b) } }); timing = 'Six'; expected = $true }
        @{ caseName = 'window lower edge (297.000s) and upper edge (323.000s) pass'; times = @(297.0, 323.0); timing = 'Two'; expected = $true }
        @{ caseName = 'reset just before window (296.999s) fails'; times = @(296.999); timing = 'Two'; expected = $false }
        @{ caseName = 'reset just after window (323.001s) fails'; times = @(323.001); timing = 'Two'; expected = $false }
        @{ caseName = 'mid-run reset (150s) fails'; times = @(150.0); timing = 'Two'; expected = $false }
        @{ caseName = 'reset between slots (350s) fails'; times = @(350.0); timing = 'Two'; expected = $false }
        @{ caseName = 'one in-window burst plus one stray mid-run reset fails'; times = @(300.1, 300.1, 300.1, 300.1, 300.1, 300.1, 300.1, 150.0); timing = 'Two'; expected = $false }
        @{ caseName = 'in-window resets matching second slot pass'; times = @(700.0, 700.5); timing = 'Two'; expected = $true }
        @{ caseName = '9 resets in one slot window (> MaxSlotConnections 8) fails'; times = @(300.1, 300.1, 300.1, 300.1, 300.1, 300.1, 300.1, 300.1, 300.1); timing = 'Two'; expected = $false }
        @{ caseName = 'in-window resets with null SlotTimings fail closed'; times = @(300.1); timing = 'Null'; expected = $false }
        @{ caseName = 'in-window resets with empty SlotTimings fail closed'; times = @(300.1); timing = 'Empty'; expected = $false }
        @{ caseName = 'in-window resets with null ServerStartElapsedMs fail closed'; times = @(300.1); timing = 'NoStart'; expected = $false }
        @{ caseName = 'in-window resets with only an early-exit slot (ended - started < timeLimit - 2000) fail'; times = @(300.1); timing = 'EarlyExit'; expected = $false }
        @{ caseName = 'non-zero ServerStartElapsedMs shifts the window (in-window passes)'; times = @(200.1); timing = 'Offset100s'; expected = $true }
        @{ caseName = 'non-zero ServerStartElapsedMs shifts the window (unshifted time fails)'; times = @(100.0); timing = 'Offset100s'; expected = $false }
        @{ caseName = 'zero resets needs no timing input and passes'; times = @(); timing = 'Null'; expected = $true }
    ) {
        $evDir = Join-Path $case.Work 'prov-10054-ev'
        $null = [IO.Directory]::CreateDirectory($evDir)

        InModuleScope CtsReliability -Parameters @{
            EvDir    = $evDir
            Times    = @($times)
            Timing   = $timing
            Expected = $expected
        } {
            param($EvDir, $Times, $Timing, $Expected)

            $srvStdoutPath = Join-Path $EvDir 'server-stdout.txt'
            $srvCsvPath = Join-Path $EvDir 'server-connection.csv'
            $resetCount = @($Times).Count

            $twoSlots = [ordered]@{
                iter1 = @{ slotName = 'iter1'; startedElapsedMs = 0L; endedElapsedMs = 301000L; timeLimitMs = 300000L }
                iter2 = @{ slotName = 'iter2'; startedElapsedMs = 400000L; endedElapsedMs = 701000L; timeLimitMs = 300000L }
            }
            $srvStartMs = 0.0
            $slotCount = 6
            $slotTimings = switch ($Timing) {
                'Two' { $twoSlots }
                'Six' {
                    $s = [ordered]@{}
                    foreach ($i in 0..5) {
                        $s["iter$($i + 1)"] = @{ slotName = "iter$($i + 1)"; startedElapsedMs = [long](400000 * $i); endedElapsedMs = [long](400000 * $i + 301000); timeLimitMs = 300000L }
                    }
                    $s
                }
                'Null' { $null }
                'Empty' { @{} }
                'NoStart' { $srvStartMs = $null; $twoSlots }
                'EarlyExit' { @{ iter1 = @{ slotName = 'iter1'; startedElapsedMs = 0L; endedElapsedMs = 100000L; timeLimitMs = 300000L } } }
                'Offset100s' { $srvStartMs = 100000.0; $twoSlots }
            }

            $srvSummary = @(
                'Historic Connection Statistics (all connections over the complete lifetime)'
                "SuccessfulConnections [16] NetworkErrors [$resetCount] ProtocolErrors [0]"
                'Total Bytes Recv : 4096'
                'Total Bytes Sent : 4096'
                'Total Time : 800000 ms.'
            ) -join "`r`n"
            [IO.File]::WriteAllText($srvStdoutPath, $srvSummary, [Text.Encoding]::UTF8)

            $csvRows = [Collections.Generic.List[string]]::new()
            $csvRows.Add('TimeSlice,LocalAddress,RemoteAddress,SendBytes,SendBps,RecvBytes,RecvBps,TimeMs,Result,ConnectionId')
            for ($k = 1; $k -le 16; $k++) {
                $csvRows.Add("5.0,192.168.1.1:4444,192.168.1.2:$(50000 + $k),256,50,256,50,1000,Succeeded,$k")
            }
            $k = 0
            foreach ($t in $Times) {
                $k++
                $csvRows.Add(($t.ToString('0.000', [Globalization.CultureInfo]::InvariantCulture)) + ",192.168.1.1:4444,192.168.1.2:$(53300 + $k),0,0,0,0,295100,10054,$(100 + $k)")
            }
            [IO.File]::WriteAllLines($srvCsvPath, $csvRows.ToArray(), [Text.Encoding]::UTF8)

            $actual = Test-CtsG1bServerResetProvenance `
                -ServerStdoutPath $srvStdoutPath `
                -ServerConnectionCsvPath $srvCsvPath `
                -ServerExitCode $resetCount `
                -MaxResets 48 `
                -SlotCount $slotCount `
                -MaxSlotConnections 8 `
                -ServerStartElapsedMs $srvStartMs `
                -SlotTimings $slotTimings `
                -EvidenceDir $EvDir

            $actual | Should -Be $Expected
        }
    }

    It 'Test-CtsG1bServerResetProvenance IPv6 & bounded-read regression matrix: <caseName>' -ForEach @(
        @{ caseName = 'IPv6 bracketed [::1]:53397 established + Time-limit match passes'; variant = 'Ipv6BracketedPass'; maxArtifactBytes = $null; maxLineChars = $null; expected = $true }
        @{ caseName = 'IPv6 bracketed [::1]:53397 also TCP connection succeeded fails'; variant = 'Ipv6BracketedAlreadySucceededFail'; maxArtifactBytes = $null; maxLineChars = $null; expected = $false }
        @{ caseName = 'oversized server-connection.csv (> -MaxArtifactBytes) fails closed'; variant = 'OversizedCsvBytesFail'; maxArtifactBytes = 512L; maxLineChars = $null; expected = $false }
        @{ caseName = 'oversized slot stdout (<slotName>-stdout.txt > -MaxArtifactBytes) fails closed'; variant = 'OversizedSlotStdoutBytesFail'; maxArtifactBytes = 2048L; maxLineChars = $null; expected = $false }
        @{ caseName = 'oversized single line in server-connection.csv (> default 8192 MaxLineChars, no newline) fails closed'; variant = 'OversizedCsvLineDefaultFail'; maxArtifactBytes = $null; maxLineChars = $null; expected = $false }
        @{ caseName = 'oversized single line in slot stdout (> default 8192 MaxLineChars, no newline) fails closed'; variant = 'OversizedSlotStdoutLineDefaultFail'; maxArtifactBytes = $null; maxLineChars = $null; expected = $false }
        @{ caseName = 'oversized single line in server-connection.csv (> explicit -MaxLineChars 128, no newline) fails closed'; variant = 'OversizedCsvLine128Fail'; maxArtifactBytes = $null; maxLineChars = 128; expected = $false }
        @{ caseName = 'non-positive -MaxArtifactBytes 0 fails closed'; variant = 'NonPositiveMaxArtifactBytesFail'; maxArtifactBytes = 0L; maxLineChars = $null; expected = $false }
        @{ caseName = 'non-positive -MaxLineChars 0 fails closed'; variant = 'NonPositiveMaxLineCharsFail'; maxArtifactBytes = $null; maxLineChars = 0; expected = $false }
    ) {
        $evDir = Join-Path $case.Work 'prov-ipv6-bounded-ev'
        $null = [IO.Directory]::CreateDirectory($evDir)

        InModuleScope CtsReliability -Parameters @{
            EvDir            = $evDir
            Variant          = $variant
            MaxArtifactBytes = $maxArtifactBytes
            MaxLineChars     = $maxLineChars
            Expected         = $expected
        } {
            param($EvDir, $Variant, $MaxArtifactBytes, $MaxLineChars, $Expected)

            $srvStdoutPath = Join-Path $EvDir 'server-stdout.txt'
            $srvCsvPath = Join-Path $EvDir 'server-connection.csv'
            $iter1StdoutPath = Join-Path $EvDir 'iter1-stdout.txt'

            $slotTimings = [ordered]@{
                iter1 = @{ slotName = 'iter1'; startedElapsedMs = 0L; endedElapsedMs = 301000L; timeLimitMs = 300000L }
            }

            $srvSummary = @(
                'Historic Connection Statistics (all connections over the complete lifetime)'
                'SuccessfulConnections [16] NetworkErrors [1] ProtocolErrors [1]'
                'Total Bytes Recv : 4096'
                'Total Bytes Sent : 4096'
                'Total Time : 800000 ms.'
            ) -join "`r`n"
            [IO.File]::WriteAllText($srvStdoutPath, $srvSummary, [Text.Encoding]::UTF8)

            $useIpv6 = ($Variant -ceq 'Ipv6BracketedPass' -or $Variant -ceq 'Ipv6BracketedAlreadySucceededFail')
            $iter1Lines = [Collections.Generic.List[string]]::new()
            $csvRows = [Collections.Generic.List[string]]::new()
            $csvRows.Add('TimeSlice,LocalAddress,RemoteAddress,SendBytes,SendBps,RecvBytes,RecvBps,TimeMs,Result,ConnectionId')

            if ($useIpv6) {
                $iter1Lines.Add('[5.000] TCP connection established [[::1]:53397 - [::1]:4444]')
                $iter1Lines.Add('[6.000] TCP connection succeeded : [[::1]:53398 - [::1]:4444]')
                if ($Variant -ceq 'Ipv6BracketedAlreadySucceededFail') {
                    $iter1Lines.Add('[6.500] TCP connection succeeded : [[::1]:53397 - [::1]:4444]')
                }
                $iter1Lines.Add('**** Time-limit of 300000 reached ****')
                $iter1Lines.Add('Total Time : 300500 ms.')

                for ($k = 1; $k -le 16; $k++) {
                    $csvRows.Add("5.0,[::1]:4444,[::1]:$(50000 + $k),256,50,256,50,1000,Succeeded,$k")
                }
                $csvRows.Add('300.000,[::1]:4444,[::1]:53397,256,10,256,10,295100,ErrorNotAllDataTransferred,101')
                $csvRows.Add('301.000,[::1]:4444,[::1]:53301,0,0,0,0,295100,10054,102')
            } else {
                $iter1Lines.Add('[5.000] TCP connection established [192.168.1.2:53397 - 192.168.1.1:4444]')
                $iter1Lines.Add('[6.000] TCP connection succeeded : [192.168.1.2:53398 - 192.168.1.1:4444]')
                $iter1Lines.Add('**** Time-limit of 300000 reached ****')
                $iter1Lines.Add('Total Time : 300500 ms.')

                $succLoops = if ($Variant -ceq 'OversizedCsvLineDefaultFail' -or $Variant -ceq 'OversizedCsvLine128Fail') { 15 } else { 16 }
                for ($k = 1; $k -le $succLoops; $k++) {
                    $csvRows.Add("5.0,192.168.1.1:4444,192.168.1.2:$(50000 + $k),256,50,256,50,1000,Succeeded,$k")
                }
                $csvRows.Add('300.000,192.168.1.1:4444,192.168.1.2:53397,256,10,256,10,295100,ErrorNotAllDataTransferred,101')
                $csvRows.Add('301.000,192.168.1.1:4444,192.168.1.2:53301,0,0,0,0,295100,10054,102')
            }

            if ($Variant -ceq 'OversizedSlotStdoutBytesFail') {
                for ($p = 0; $p -lt 40; $p++) {
                    $iter1Lines.Add('[6.000] TCP connection succeeded : [192.168.1.2:53398 - 192.168.1.1:4444]')
                }
            } elseif ($Variant -ceq 'OversizedSlotStdoutLineDefaultFail') {
                $iter1Lines.Add(('X' * 8500))
            }

            if ($Variant -ceq 'OversizedSlotStdoutLineDefaultFail') {
                [IO.File]::WriteAllText($iter1StdoutPath, ($iter1Lines -join "`r`n"), [Text.Encoding]::UTF8)
            } else {
                [IO.File]::WriteAllLines($iter1StdoutPath, $iter1Lines.ToArray(), [Text.Encoding]::UTF8)
            }

            if ($Variant -ceq 'OversizedCsvLineDefaultFail') {
                $csvRows.Add("5.0,192.168.1.1:4444,192.168.1.2:50016,256,50,256,50,1000,Succeeded,$('9' * 8500)")
                [IO.File]::WriteAllText($srvCsvPath, ($csvRows -join "`r`n"), [Text.Encoding]::UTF8)
            } elseif ($Variant -ceq 'OversizedCsvLine128Fail') {
                $csvRows.Add("5.0,192.168.1.1:4444,192.168.1.2:50016,256,50,256,50,1000,Succeeded,$('9' * 200)")
                [IO.File]::WriteAllText($srvCsvPath, ($csvRows -join "`r`n"), [Text.Encoding]::UTF8)
            } else {
                [IO.File]::WriteAllLines($srvCsvPath, $csvRows.ToArray(), [Text.Encoding]::UTF8)
            }

            if ($Variant -ceq 'OversizedCsvBytesFail') {
                ([IO.FileInfo]::new($srvStdoutPath).Length) | Should -BeLessOrEqual 512
                ([IO.FileInfo]::new($srvCsvPath).Length) | Should -BeGreaterThan 512
            } elseif ($Variant -ceq 'OversizedSlotStdoutBytesFail') {
                ([IO.FileInfo]::new($srvStdoutPath).Length) | Should -BeLessOrEqual 2048
                ([IO.FileInfo]::new($srvCsvPath).Length) | Should -BeLessOrEqual 2048
                ([IO.FileInfo]::new($iter1StdoutPath).Length) | Should -BeGreaterThan 2048
            }

            $invokeArgs = @{
                ServerStdoutPath        = $srvStdoutPath
                ServerConnectionCsvPath = $srvCsvPath
                ServerExitCode          = 2
                MaxResets               = 48
                SlotCount               = 6
                MaxSlotConnections      = 8
                ServerStartElapsedMs    = 0.0
                SlotTimings             = $slotTimings
                EvidenceDir             = $EvDir
            }
            if ($null -ne $MaxArtifactBytes) {
                $invokeArgs['MaxArtifactBytes'] = [long]$MaxArtifactBytes
            }
            if ($null -ne $MaxLineChars) {
                $invokeArgs['MaxLineChars'] = [int]$MaxLineChars
            }

            $actual = Test-CtsG1bServerResetProvenance @invokeArgs
            $actual | Should -Be $Expected
        }
    }

    It 'Read-CtsG1bBoundedLine enforces MaxChars <= 0 and exact character boundary without trailing newline' {
        InModuleScope CtsReliability {
            foreach ($badLimit in @(0, -1)) {
                $sr = [IO.StringReader]::new('abcde')
                try {
                    $r = Read-CtsG1bBoundedLine -Reader $sr -MaxChars $badLimit
                    $r.TooLong | Should -BeTrue
                    $r.Eof | Should -BeFalse
                    ($null -eq $r.Line) | Should -BeTrue
                } finally {
                    $sr.Dispose()
                }
            }

            $srExact = [IO.StringReader]::new('abcde')
            try {
                $r1 = Read-CtsG1bBoundedLine -Reader $srExact -MaxChars 5
                $r1.TooLong | Should -BeFalse
                $r1.Eof | Should -BeFalse
                $r1.Line | Should -BeExactly 'abcde'

                $r2 = Read-CtsG1bBoundedLine -Reader $srExact -MaxChars 5
                $r2.TooLong | Should -BeFalse
                $r2.Eof | Should -BeTrue
                ($null -eq $r2.Line) | Should -BeTrue
            } finally {
                $srExact.Dispose()
            }

            $srOver = [IO.StringReader]::new('abcde')
            try {
                $rOver = Read-CtsG1bBoundedLine -Reader $srOver -MaxChars 4
                $rOver.TooLong | Should -BeTrue
                $rOver.Eof | Should -BeFalse
                ($null -eq $rOver.Line) | Should -BeTrue
            } finally {
                $srOver.Dispose()
            }
        }
    }
}
}
