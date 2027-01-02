#Requires -Version 7.5
#Requires -Modules @{ ModuleName = 'Pester'; RequiredVersion = '6.2.0' }
<#
Purpose:
    Independent offline Pester 6.2.0 contract tests for Slice 3B-2:
    `src\PilotConnectedLaunch.ps1` and `support\PilotConnectedGuardian.ps1`.
    Covers:
    - CtsReliability.psm1 non-export boundary (exact pinned 77-name export list incl. Get-CtsTestAddressPlan) and preserved
      live-operation refusals (PilotSupervisorUnavailable,
      PilotGuestReservationUnavailable, ExecutionUnsupported).
    - Singleton host enrollment registry pointer (RequireMachineScope=$true
      override refusal, HKCU:\Software\ctsReliability-Test\... path validation,
      duplicate/alternate enrollment refusal, Blocked/Pending/Occupied
      unregister refusal until signed reconciliation, corrupt pointer).
    - Stage-bound ECDSA P-256 signed approvals (Channel='Direct' strict
      enforcement without bypass switches, all 5 stages, signature tamper,
      cross-stage / cross-target / cross-hash / cross-run / cross-attempt
      rejection).
    - Pure-CLR PilotConnectedDeadlineMonitor and GuardianDeadlineMonitor
      monotonic deadline behavior before and on/after deadline ticks.
    - Real local connected guardian + host supervisor over ACL-protected
      NamedPipe and Stdio using a standalone benign worker executable
      (LinkCount == 1): clean exit (--exit0), bounded stop (--sleep-ms 60000)
      with graceful + forced RequestStop fallback and reconciliation unlock,
      simulated lease/heartbeat loss & self-fencing refusing restart across
      Open-CtsPilotHostAuthorityBinding until positive exit + reconciliation,
      pre-resume cutoff burning reservation.attempt and rejecting single-use
      replay, dependency script hash / executable hash / ProbeNonce tamper
      rejection, tampered guardian-spec.json environmentVariables rejection and
      removed -EnvironmentVariables override, pre-existing bundle, unprotected GuestRunDirectory,
      untrusted-writable intermediate ancestor, and inherit-only CREATOR OWNER (S-1-3-0)
      Modify/Write ACE rejection in guest staging,
      StopChild graceful CTRL_BREAK safety, cross-process CanonicalJson
      singleton pointer interoperability, early Server lease renewal across
      slow setup, mid-SpendAndLaunch interruption closeout recovery (ChildBound +
      PositiveExit + Loss reconciliation unlock, plus guardian-result.json
      closeout fallback when StopChild/Shutdown fail, guardian-secret.bin
      zero-byte truncation after auth, and mismatched-RunId / tampered
      ResultHmacSha256 rejection), and separate Server listener
      probe + Client TcpConnect (ProbePort > 0) vs ProbePort == 0 non-port-4444
      reachability path timed in their own local [Stopwatch] domains.
    - Zero leftover HKCU test keys, user CNG keys, scratch directories, or
      surviving child processes.

Preconditions:
    - Windows PowerShell 5.1 or PowerShell 7+ on Windows with Pester 6.2.0.
    - Unelevated session (IsAdmin=False) using HKCU:\Software\ctsReliability-Test\...
    - Windows PowerShell 5.1 available for compiling the standalone benign
      worker executable once in BeforeAll.
    - Strictly offline, zero D: drive usage.

Post-conditions:
    - Leaves zero leftover HKCU:\Software\ctsReliability-Test\... leaves, zero
      test-created user CNG keys, zero scratch directories under
      C:\cts-step3b2-connected-scratch, and zero surviving child processes.
#>

Describe 'PilotConnectedLaunch offline and local connected contract' -Tag 'PilotConnectedLaunch' {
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
    $script:GuardianScriptPath = Join-Path $script:SupportRoot 'PilotConnectedGuardian.ps1'
    $script:SelfJobPath = Join-Path $script:SupportRoot 'PilotSelfJob.cs'
    $script:ConnectedLaunchPath = Join-Path $script:SrcRoot 'PilotConnectedLaunch.ps1'

    $script:ProductModule = Import-Module $script:ModulePath -PassThru -Force -ErrorAction Stop

    foreach ($dep in @(
        'SafePath.ps1',
        'CtsTrafficArguments.ps1',
        'PilotCustodyNative.ps1',
        'PilotOriginalProcessHandle.ps1',
        'PilotFiniteFence.ps1',
        'PilotHostAdmissionStore.ps1',
        'PilotHostAdmissionWrapper.ps1',
        'PilotGuestReservation.ps1',
        'PilotSuspendedLaunch.ps1',
        'PilotTransportAuth.ps1',
        'PilotConnectedLaunch.ps1'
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

    $script:ConnectedLaunchFunctions = @(
        'Initialize-CtsPilotConnectedLaunchType',
        'ConvertFrom-CtsConnectedJson',
        'Get-CtsPilotConnectedSha256Hex',
        'New-CtsPilotConnectedProtectedDirectory',
        'Get-CtsPilotConnectedSingletonPath',
        'Invoke-CtsPilotWithSingletonMutex',
        'Register-CtsPilotConnectedHost',
        'Read-CtsPilotConnectedPointer',
        'Get-CtsPilotConnectedHostState',
        'Unregister-CtsPilotConnectedHost',
        'Reset-CtsPilotConnectedEnrollment',
        'Invoke-CtsPilotConnectedReconciliation',
        'New-CtsPilotConnectedDeadlineMonitor',
        'New-CtsPilotConnectedExecutionApproval',
        'Test-CtsPilotConnectedExecutionApproval',
        'Get-CtsPilotConnectedDependencyManifest',
        'Invoke-CtsPilotConnectedHostWaitJob',
        'Start-CtsPilotConnectedGuestGuardian',
        'Invoke-CtsPilotConnectedGuardianRpc',
        'Stop-CtsPilotConnectedGuestGuardian',
        'Send-CtsPilotConnectedAuthFrameRpc',
        'Invoke-CtsPilotConnectedServerProbe',
        'Invoke-CtsPilotConnectedClientProbe',
        'Invoke-CtsPilotConnectedAuthHandshake',
        'Invoke-CtsPilotConnectedLaunch'
    )

    if (-not ('TestPilotConnectedJob' -as [type])) {
        Add-Type -Language CSharp -ErrorAction Stop -TypeDefinition @'
using System;
using System.Management.Automation;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public sealed class TestPilotConnectedJob : Job
{
    private readonly PowerShell ps;
    public TestPilotConnectedJob(PowerShell ps, string command) : base(command)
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
                this.Error.Add(new ErrorRecord(ex, "TestPilotConnectedJobFailed", ErrorCategory.NotSpecified, null));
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

public static class TestPilotConnectedLinkCheck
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
        using (var fs = System.IO.File.Open(path, System.IO.FileMode.Open, System.IO.FileAccess.Read, System.IO.FileShare.ReadWrite))
        {
            BY_HANDLE_FILE_INFORMATION info;
            if (!GetFileInformationByHandle(fs.SafeFileHandle, out info))
            {
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            }
            return info.NumberOfLinks;
        }
    }
}
'@
    }

    if (-not ('CtsReliability.PilotConnectedGuardian.GuardianDeadlineMonitor' -as [type])) {
        $tokens = $null
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:GuardianScriptPath, [ref]$tokens, [ref]$errors)
        if ($null -ne $errors -and $errors.Count -gt 0) {
            throw "Failed to parse PilotConnectedGuardian.ps1: $($errors[0].Message)"
        }
        $initFnAst = $ast.Find({
            param($node)
            $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -ceq 'Initialize-CtsConnectedGuardianNative'
        }, $false)
        if ($null -eq $initFnAst) {
            throw 'Initialize-CtsConnectedGuardianNative not found in PilotConnectedGuardian.ps1.'
        }
        Invoke-Expression $initFnAst.Extent.Text
        Initialize-CtsConnectedGuardianNative
    }

    $script:CurrentUserSid = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $script:SystemSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    $script:AdminSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')

    $script:Ps51Exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    # The host suite runs under pwsh 7.5+ only; children that load host files must use the same pwsh.
    $script:CurrentEditionExe = Join-Path $PSHOME 'pwsh.exe'

    $script:ScratchBase = 'C:\cts-step3b2-connected-scratch'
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
            param([string]$Name)
            throw "Offline test stub Get-VM invoked unexpectedly for '$Name'."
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

    # Compile standalone benign worker .exe once via Windows PowerShell 5.1 (LinkCount == 1)
    $rawWorkerPath = Join-Path $script:SuiteRoot 'raw-benign-worker.exe'
    $workerCs = @'
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

public static class PilotTestBenignWorker
{
    private static volatile bool ctrlBreakSeen = false;

    public static int Main(string[] args)
    {
        int exitCode = 0;
        int sleepMs = 0;
        string markerPath = null;
        string echoArgvPath = null;
        string exitEventName = null;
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
            else if (a == "--echo-argv" && i + 1 < args.Length) { echoArgvPath = args[++i]; }
            else if (a == "--exit-event" && i + 1 < args.Length) { exitEventName = args[++i]; }
            else if (a == "--ignore-ctrl-break") { ignoreCtrlBreak = true; }
            else if (a == "--listen" && i + 2 < args.Length)
            {
                listenIp = args[++i];
                listenPort = int.Parse(args[++i]);
            }
        }

        if (!string.IsNullOrEmpty(echoArgvPath))
        {
            // One argv element per line as this process received it (used to prove the guardian's command line round-trips).
            File.WriteAllLines(echoArgvPath, args, new UTF8Encoding(false));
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
        EventWaitHandle exitEv = null;
        try
        {
            if (!string.IsNullOrEmpty(exitEventName))
            {
                bool createdNew;
                exitEv = new EventWaitHandle(false, EventResetMode.ManualReset, exitEventName, out createdNew);
            }
            // Written after the exit event exists, so a waiter on the marker can signal the event.
            if (!string.IsNullOrEmpty(markerPath))
            {
                File.WriteAllText(markerPath, "started:" + System.Diagnostics.Process.GetCurrentProcess().Id.ToString(), Encoding.UTF8);
            }
            if (!string.IsNullOrEmpty(listenIp) && listenPort > 0)
            {
                listener = new TcpListener(IPAddress.Parse(listenIp), listenPort);
                listener.Start();
            }

            if (sleepMs > 0)
            {
                int waited = 0;
                while (waited < sleepMs)
                {
                    if (ctrlBreakSeen) break;
                    if (exitEv != null && exitEv.WaitOne(0)) break;
                    if (listener != null && listener.Pending())
                    {
                        try
                        {
                            using (TcpClient accepted = listener.AcceptTcpClient()) { }
                        }
                        catch { }
                    }
                    int step = Math.Min(25, sleepMs - waited);
                    Thread.Sleep(step);
                    waited += step;
                }
            }
        }
        finally
        {
            if (listener != null) { try { listener.Stop(); } catch { } }
            if (exitEv != null) { try { exitEv.Dispose(); } catch { } }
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
        throw "Failed to compile TestPilotBenignWorker.exe (exit $LASTEXITCODE): $($compileOut | Out-String)"
    }

    $script:WorkerExePath = Join-Path $script:BinDir 'TestPilotBenignWorker.exe'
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

    if ([TestPilotConnectedLinkCheck]::GetLinkCount($script:WorkerExePath) -ne 1) {
        throw "Benign worker executable LinkCount must be 1."
    }

    function Get-FreeLoopbackPort {
        $l = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
        $l.Start()
        try { return ([System.Net.IPEndPoint]$l.LocalEndpoint).Port }
        finally { $l.Stop() }
    }

    function New-StagedGuardianBundle {
        param(
            [Parameter(Mandatory)][string]$RootDir,
            [Parameter(Mandatory)][ValidateSet('Server', 'Client')][string]$Role,
            [Parameter(Mandatory)][ValidateSet('NamedPipe', 'Stdio')][string]$PipeMode,
            [Parameter(Mandatory)][AllowEmptyString()][string[]]$Arguments,
            [int]$GracefulStopTimeoutMs = 300,
            [long]$MaxLeaseMs = 60000,
            [long]$MaxListenerAgeMs = 15000,
            [string]$GracefulStopEventName = '',
            [string]$TamperManifestRel = '',
            [string]$OverrideExpectedSha256 = '',
            [switch]$CanonicalJoin,
            [string]$ArgumentPolicy = '',
            [string]$ImageLeaf = '',
            [guid]$RunId = ([guid]::NewGuid()),
            [guid]$AttemptId = ([guid]::NewGuid()),
            [long]$Epoch = 1L,
            [guid]$HostInstallation = ([guid]::NewGuid()),
            [guid]$GuestInstallation = ([guid]::NewGuid()),
            [guid]$VmId = ([guid]::NewGuid()),
            [guid]$BootId = ([guid]::NewGuid()),
            [guid]$GuardianPin = ([guid]::NewGuid()),
            [guid]$ReservationId = ([guid]::NewGuid())
        )

        $guestDir = Join-Path $RootDir ("guest-" + $Role.ToLowerInvariant() + "-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
        $null = [IO.Directory]::CreateDirectory($guestDir)
        Set-TestProtectedDirAcl -Path $guestDir
        $workDir = Join-Path $guestDir 'work'
        $null = [IO.Directory]::CreateDirectory($workDir)
        Set-TestProtectedDirAcl -Path $workDir

        $manifest = Get-CtsPilotConnectedDependencyManifest
        $hashes = @{}
        foreach ($k in $manifest.Hashes.Keys) { $hashes[$k] = $manifest.Hashes[$k] }
        $b64 = @{}
        foreach ($k in $manifest.Base64Files.Keys) { $b64[$k] = $manifest.Base64Files[$k] }

        if (-not [string]::IsNullOrEmpty($TamperManifestRel)) {
            $tamperBytes = [Convert]::FromBase64String([string]$b64[$TamperManifestRel])
            $tamperBytes[0] = $tamperBytes[0] -bxor 0x20
            $b64[$TamperManifestRel] = [Convert]::ToBase64String($tamperBytes)
            # Keep expected hash untouched so guardian catches the tamper before dot-sourcing
        }

        # The default join stays the legacy plain join (identical to the helper for tokens without spaces or quotes);
        # -CanonicalJoin uses the production helper so the spec hash covers exactly what the guardian will build.
        $argString = if ($CanonicalJoin) { ConvertTo-CtsWindowsCommandLine -Argv @($Arguments) } else { $Arguments -join ' ' }
        # -ImageLeaf runs a byte copy of the benign fake worker under another file name (e.g. ctsTraffic.exe); the real ctsTraffic.exe is never used.
        $imagePath = $script:WorkerExePath
        if (-not [string]::IsNullOrEmpty($ImageLeaf)) {
            $imagePath = Join-Path $script:BinDir $ImageLeaf
            if (-not [IO.File]::Exists($imagePath)) {
                $copy = New-CtsPilotProtectedMutableFile -TrustedRoot $script:BinDir -FilePath $imagePath -RequireAdminOwner:$false
                try {
                    $workerBytes = [IO.File]::ReadAllBytes($script:WorkerExePath)
                    $cs = $copy.BorrowStream(); $cs.Write($workerBytes, 0, $workerBytes.Length); $cs.Flush($true)
                }
                finally { $copy.Dispose() }
            }
        }
        $childEnv = [hashtable]::new([StringComparer]::OrdinalIgnoreCase)
        $childEnv['SystemRoot'] = 'C:\Windows'
        $childEnv['WINDIR'] = 'C:\Windows'
        $childEnv['SystemDrive'] = 'C:'
        $childEnv['PATH'] = 'C:\Windows\System32;C:\Windows'
        $launchSpec = New-CtsPilotLaunchSpec -ApplicationPath $imagePath -Arguments $argString -WorkingDirectory $workDir -EnvironmentVariables $childEnv
        $secObj = New-CtsPilotGuardianSecret -VmId $VmId -GuardianPin $GuardianPin
        $case.Disposables.Add($secObj)

        $exeSha = if ([string]::IsNullOrEmpty($OverrideExpectedSha256)) { $script:WorkerSha256 } else { $OverrideExpectedSha256 }
        $pipeName = if ($PipeMode -ceq 'NamedPipe') { 'ctsPilotGuardian-' + ([guid]::NewGuid().ToString('N')) } else { '' }

        $roleBinding = @{
            HostInstallation  = $HostInstallation.ToString('D')
            GuestInstallation = $GuestInstallation.ToString('D')
            Run               = $RunId.ToString('D')
            Attempt           = $AttemptId.ToString('D')
            Epoch             = $Epoch
            Role              = $Role
            Vm                = $VmId.ToString('D')
            Boot              = $BootId.ToString('D')
            SpecHash          = $launchSpec.SpecSha256
            ExecutableHash    = $exeSha
            GuardianPin       = $GuardianPin.ToString('D')
            Reservation       = $ReservationId.ToString('D')
        }

        $specTemplate = @{
            version                = 1
            role                   = $Role
            runId                  = $RunId.ToString('D')
            attemptId              = $AttemptId.ToString('D')
            epoch                  = $Epoch
            vmId                   = $VmId.ToString('D')
            bootId                 = $BootId.ToString('D')
            guardianPin            = $GuardianPin.ToString('D')
            reservationId          = $ReservationId.ToString('D')
            hostInstallation       = $HostInstallation.ToString('D')
            guestInstallation      = $GuestInstallation.ToString('D')
            specHash               = $launchSpec.SpecSha256
            executableHash         = $exeSha
            executablePath         = $imagePath
            workingDirectory       = $workDir
            arguments              = @($Arguments)
            environmentVariables   = $childEnv
            scriptHashes           = $hashes
            requireAdminOwner      = $false
            strictVolumeRootAcl    = $false
            pipeMode               = $PipeMode
            pipeName               = $pipeName
            minimumFreeMemoryBytes = 104857600L
            minimumFreeDiskBytes   = 1073741824L
            gracefulStopTimeoutMs  = $GracefulStopTimeoutMs
            maxLeaseMs             = $MaxLeaseMs
            maxListenerAgeMs       = $MaxListenerAgeMs
        }
        if (-not [string]::IsNullOrEmpty($GracefulStopEventName)) {
            $specTemplate['gracefulStopEventName'] = $GracefulStopEventName
        }
        if (-not [string]::IsNullOrEmpty($ArgumentPolicy)) {
            $specTemplate['argumentPolicy'] = $ArgumentPolicy
        }

        $secretBytes = $secObj.Secret
        try { $secretBase64 = [Convert]::ToBase64String($secretBytes) }
        finally { [Array]::Clear($secretBytes, 0, $secretBytes.Length) }

        # Stage manually when tampering manifest (since $CtsPilotConnectedGuestStageScript checks hashes while staging)
        if (-not [string]::IsNullOrEmpty($TamperManifestRel)) {
            $bundleDir = Join-Path $guestDir 'bundle'
            $bundleSrc = Join-Path $bundleDir 'src'
            $resDir = Join-Path $guestDir 'reservation'
            foreach ($d in @($bundleDir, $bundleSrc, $resDir)) {
                $null = [IO.Directory]::CreateDirectory($d)
                Set-TestProtectedDirAcl -Path $d
            }
            foreach ($rel in $b64.Keys) {
                $raw = [Convert]::FromBase64String([string]$b64[$rel])
                [IO.File]::WriteAllBytes((Join-Path $bundleDir $rel), $raw)
            }
            $secClaim = New-CtsPilotProtectedMutableFile -TrustedRoot $bundleDir -FilePath (Join-Path $bundleDir 'guardian-secret.bin') -RequireAdminOwner:$false
            try {
                $rawSec = [Convert]::FromBase64String($secretBase64)
                $ss = $secClaim.BorrowStream(); $ss.Write($rawSec, 0, $rawSec.Length); $ss.Flush($true)
                [Array]::Clear($rawSec, 0, $rawSec.Length)
                $secRec = @{ VolumeGuid = [string]$secClaim.IdentityReceipt.VolumeGuid; DirectoryFileId = [string]$secClaim.IdentityReceipt.DirectoryFileId; FileId = [string]$secClaim.IdentityReceipt.FileId }
            } finally { $secClaim.Dispose() }
            $resTicket = New-CtsPilotGuestReservationConnected -TrustedRootPath $resDir -Binding $roleBinding -RequireAdminOwner:$false
            $specTemplate['reservationDirectory'] = $resDir
            $specTemplate['reservationFileReceipt'] = $resTicket.FileReceipt
            $specTemplate['secretFilePath'] = (Join-Path $bundleDir 'guardian-secret.bin')
            $specTemplate['secretFileReceipt'] = $secRec
            $specTemplate['secretSha256'] = $secObj.SecretSha256
            $specTemplate['executableTrustedRoot'] = $script:BinDir
            $specTemplate['executableReceipt'] = $script:WorkerReceipt
            $specPath = Join-Path $bundleDir 'guardian-spec.json'
            [IO.File]::WriteAllText($specPath, ($specTemplate | ConvertTo-Json -Depth 12), [Text.UTF8Encoding]::new($false))
            $staged = [pscustomobject]@{
                BundleDirectory      = $bundleDir
                SpecPath             = $specPath
                GuardianScriptPath   = (Join-Path $bundleDir 'PilotConnectedGuardian.ps1')
                ReservationDirectory = $resDir
            }
        }
        else {
            $staged = & $script:CtsPilotConnectedGuestStageScript `
                $guestDir $b64 $hashes $secretBase64 $secObj.SecretSha256 $specTemplate $roleBinding $false $false $imagePath $script:WorkerSha256
            if (-not [string]::IsNullOrEmpty($OverrideExpectedSha256)) {
                $specMap = ConvertFrom-CtsConnectedJson -Value (Get-Content -LiteralPath $staged.SpecPath -Raw | ConvertFrom-Json)
                $specMap['executableHash'] = $OverrideExpectedSha256
                $specMap['executableReceipt']['Sha256'] = $OverrideExpectedSha256
                [IO.File]::WriteAllText($staged.SpecPath, ($specMap | ConvertTo-Json -Depth 12), [Text.UTF8Encoding]::new($false))
            }
        }

        $hostSecret = $secObj.Secret
        try {
            $hostAuth = New-CtsPilotPeerAuthSession -SharedSecret $hostSecret -Role 'Host' -Direction $Role `
                -RunId $RunId -AttemptId $AttemptId -Epoch $Epoch -VmId $VmId -BootId $BootId -GuardianPin $GuardianPin
        }
        finally { [Array]::Clear($hostSecret, 0, $hostSecret.Length) }
        $case.Disposables.Add($hostAuth)

        $hostUseReceipt = @{
            Disposition          = 'Recorded'
            Kind                 = 'Use'
            RecordId             = ([guid]::NewGuid()).ToString('D')
            StoreId              = ([guid]::NewGuid()).ToString('D')
            HostInstallation     = $HostInstallation.ToString('D')
            SupervisorPin        = ([guid]::NewGuid()).ToString('D')
            Sequence             = [long]3
            TailHash             = 'A' * 64
            AuthorityModel       = 'CallerSuppliedOfflineContract'
            AntiRollbackBoundary = 'LocalCrashAndJournalTruncationOnly'
            Binding              = @{
                Binding = $roleBinding
                Start   = $null
            }
        }
        $hostUseReceipt.Binding.Start = $hostUseReceipt.RecordId

        return [pscustomobject]@{
            GuestDir       = $guestDir
            WorkDir        = $workDir
            Staged         = $staged
            PipeMode       = $PipeMode
            PipeName       = $pipeName
            RoleBinding    = $roleBinding
            HostAuth       = $hostAuth
            HostUseReceipt = $hostUseReceipt
            LaunchSpec     = $launchSpec
            Secret         = $secObj
        }
    }

    function Start-LocalGuardianTransport {
        param(
            [Parameter(Mandatory)]$Bundle,
            [string]$PreShimScript = ''
        )
        $psi = [Diagnostics.ProcessStartInfo]::new()
        $psi.FileName = $script:CurrentEditionExe
        if ([string]::IsNullOrEmpty($PreShimScript)) {
            $psi.Arguments = "-NoLogo -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File `"$($Bundle.Staged.GuardianScriptPath)`" -SpecPath `"$($Bundle.Staged.SpecPath)`""
        }
        else {
            $cmdText = @"
`$ErrorActionPreference = 'Stop'
$PreShimScript
& '$($Bundle.Staged.GuardianScriptPath.Replace("'", "''"))' -SpecPath '$($Bundle.Staged.SpecPath.Replace("'", "''"))'
exit `$LASTEXITCODE
"@
            $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmdText))
            $psi.Arguments = "-NoLogo -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -EncodedCommand $enc"
        }
        $psi.WorkingDirectory = $Bundle.Staged.BundleDirectory
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.RedirectStandardError = $true
        $psi.RedirectStandardOutput = $true
        if ($Bundle.PipeMode -ceq 'Stdio') {
            $psi.RedirectStandardInput = $true
        }

        $proc = [Diagnostics.Process]::Start($psi)
        $case.Procs.Add($proc)
        $case.Pids.Add([uint32]$proc.Id)

        $stderrTask = $proc.StandardError.ReadToEndAsync()
        if ($Bundle.PipeMode -ceq 'Stdio') {
            $readyTask = $proc.StandardOutput.ReadLineAsync()
            if (-not $readyTask.Wait(60000)) {
                try { $proc.Kill() } catch {}
                throw 'Stdio guardian did not send its Ready banner within 60 s.'
            }
            $readyLine = $readyTask.Result
            if ([string]::IsNullOrWhiteSpace($readyLine)) {
                $errTxt = if ($stderrTask.Wait(2000)) { $stderrTask.Result } else { '' }
                throw "Stdio guardian exited before Ready banner (exit=$($proc.HasExited)): $errTxt"
            }
            $readyMsg = ConvertFrom-CtsConnectedJson -Value ($readyLine | ConvertFrom-Json -ErrorAction Stop)
            return [pscustomobject]@{
                Process         = $proc
                StderrTask      = $stderrTask
                ReadyMessage    = $readyMsg
                PipeClient      = $null
                LocalConnection = @{
                    Writer = $proc.StandardInput
                    Reader = $proc.StandardOutput
                }
            }
        }
        else {
            $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
            $client = [System.IO.Pipes.NamedPipeClientStream]::new('.', $Bundle.PipeName, [System.IO.Pipes.PipeDirection]::InOut, [System.IO.Pipes.PipeOptions]::None)
            $case.Disposables.Add($client)
            $client.Connect(30000)
            $utf8 = [Text.UTF8Encoding]::new($false)
            $writer = [IO.StreamWriter]::new($client, $utf8, 65536, $true)
            $reader = [IO.StreamReader]::new($client, $utf8, $false, 65536, $true)
            $case.Disposables.Add($writer)
            $case.Disposables.Add($reader)
            return [pscustomobject]@{
                Process         = $proc
                StdoutTask      = $stdoutTask
                StderrTask      = $stderrTask
                PipeClient      = $client
                LocalConnection = @{
                    Writer = $writer
                    Reader = $reader
                }
            }
        }
    }

    # Rewrites guardian-spec.json after staging. The edit scriptblock receives the spec hashtable.
    function Edit-TestGuardianSpec {
        param([Parameter(Mandatory)]$Bundle, [Parameter(Mandatory)][scriptblock]$Edit)
        $m = ConvertFrom-CtsConnectedJson -Value (Get-Content -LiteralPath $Bundle.Staged.SpecPath -Raw | ConvertFrom-Json)
        & $Edit $m
        [IO.File]::WriteAllText($Bundle.Staged.SpecPath, ($m | ConvertTo-Json -Depth 12), [Text.UTF8Encoding]::new($false))
    }

    # Guardian shim that records any entry into process creation; the marker alone misses a child that never resumed.
    function Get-TestSpawnTripwireShim {
        param([Parameter(Mandatory)][string]$Path)
        return "`$null = Set-PSBreakpoint -Command Start-CtsPilotSuspendedSession -Action { [IO.File]::WriteAllText('$($Path.Replace("'", "''"))', 'entered') }"
    }

    # Drives Claim + SpendAndLaunch against a staged bundle that is expected to be refused. Returns what the guardian recorded.
    function Invoke-TestGuardianRefusedLaunch {
        param([Parameter(Mandatory)]$Bundle)
        $tripwire = Join-Path $case.Work ('spawn-' + [guid]::NewGuid().ToString('N'))
        $t = Start-LocalGuardianTransport -Bundle $Bundle -PreShimScript (Get-TestSpawnTripwireShim -Path $tripwire)
        $null = Invoke-CtsPilotConnectedAuthHandshake -HostAuthSession $Bundle.HostAuth -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $t.LocalConnection
        $null = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $Bundle.HostAuth -FrameType 'Claim' `
            -Body @{ hostUseReceipt = $Bundle.HostUseReceipt; leaseDurationMs = 15000 } `
            -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $t.LocalConnection
        $threw = $false
        try {
            $null = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $Bundle.HostAuth -FrameType 'SpendAndLaunch' `
                -Body @{ startId = ([guid]$Bundle.HostUseReceipt.RecordId).ToString('D'); childPin = ([guid]::NewGuid()).ToString('D'); hostUseReceipt = $Bundle.HostUseReceipt } `
                -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $t.LocalConnection
        }
        catch { $threw = $true }
        $exited = $t.Process.WaitForExit(10000)
        $res = Get-Content -LiteralPath (Join-Path $Bundle.Staged.BundleDirectory 'guardian-result.json') -Raw | ConvertFrom-Json
        return [pscustomobject]@{
            Threw = $threw; Exited = $exited; ExitCode = $(if ($exited) { $t.Process.ExitCode } else { $null })
            Reason = [string]$res.Reason; Detail = [string]$res.Detail; ChildProcessId = $res.ChildProcessId
            SpawnTripwire = $tripwire
        }
    }

    function Assert-TestGuardianRefused {
        param([Parameter(Mandatory)]$Outcome, [Parameter(Mandatory)][string]$DetailPattern, [Parameter(Mandatory)][string]$Marker)
        $Outcome.Threw | Should -BeTrue
        $Outcome.Exited | Should -BeTrue
        $Outcome.ExitCode | Should -Be 1
        $Outcome.Reason | Should -BeExactly 'LaunchFailed' -Because "Detail: $($Outcome.Detail)"
        $Outcome.Detail | Should -Match $DetailPattern
        $Outcome.ChildProcessId | Should -BeNullOrEmpty
        # Tripwire: the fake worker writes this file the moment a process is created from the image.
        [IO.File]::Exists($Marker) | Should -BeFalse
        [IO.File]::Exists($Outcome.SpawnTripwire) | Should -BeFalse -Because 'the guardian must refuse before it creates any process'
    }

    # Drives a staged bundle to a clean exit over the NamedPipe transport (Claim, SpendAndLaunch, PollStatus, Shutdown).
    function Invoke-TestGuardianCleanLaunch {
        param([Parameter(Mandatory)]$Bundle, [string]$PreShimScript = '')
        $t = Start-LocalGuardianTransport -Bundle $Bundle -PreShimScript $PreShimScript
        $null = Invoke-CtsPilotConnectedAuthHandshake -HostAuthSession $Bundle.HostAuth -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $t.LocalConnection
        $null = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $Bundle.HostAuth -FrameType 'Claim' `
            -Body @{ hostUseReceipt = $Bundle.HostUseReceipt; leaseDurationMs = 15000 } `
            -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $t.LocalConnection
        $launch = $null
        try {
            $launch = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $Bundle.HostAuth -FrameType 'SpendAndLaunch' `
                -Body @{ startId = ([guid]$Bundle.HostUseReceipt.RecordId).ToString('D'); childPin = ([guid]::NewGuid()).ToString('D'); hostUseReceipt = $Bundle.HostUseReceipt } `
                -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $t.LocalConnection
        }
        catch {
            $null = $t.Process.WaitForExit(10000)
            $why = Get-Content -LiteralPath (Join-Path $Bundle.Staged.BundleDirectory 'guardian-result.json') -Raw -ErrorAction SilentlyContinue
            throw "SpendAndLaunch failed: $($_.Exception.Message); guardian-result: $why"
        }
        $case.Pids.Add([uint32]$launch.Body.childProcessId)
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $status = $null
        while ($sw.ElapsedMilliseconds -lt 10000) {
            $poll = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $Bundle.HostAuth -FrameType 'PollStatus' -Body @{} `
                -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $t.LocalConnection
            if ($poll.Body.exited) { $status = $poll.Body; break }
            Start-Sleep -Milliseconds 50
        }
        $final = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $Bundle.HostAuth -FrameType 'Shutdown' -Body @{} `
            -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $t.LocalConnection
        $exited = $t.Process.WaitForExit(10000)
        return [pscustomobject]@{ Launch = $launch; Status = $status; Final = $final; GuardianExited = $exited; GuardianExitCode = $(if ($exited) { $t.Process.ExitCode } else { $null }) }
    }

    # Registers an offline host and mocks VM/remoting so Invoke-CtsPilotConnectedLaunch runs locally. Returns its parameters.
    function Initialize-TestOfflineConnectedLaunch {
        param([int]$ServerSleepMs = 2200)
        $storeDir = Join-Path $case.Work 'host-store'
        $hostRunDir = Join-Path $case.Work 'host-run'
        $guestRunDir = Join-Path $case.Work 'guest-run'
        $null = [IO.Directory]::CreateDirectory($guestRunDir)
        Set-TestProtectedDirAcl -Path $guestRunDir

        $kn = 'ctsPilotAuth-' + [guid]::NewGuid().ToString('N')
        $case.KeyNames.Add($kn)
        $case.Singletons.Add($case.Singleton)
        $reg = Register-CtsPilotConnectedHost -HostStoreDirectory $storeDir -RequireMachineScope $false `
            -EnrollmentRegistryPath $case.Singleton -AuthorityKeyName $kn
        $case.AnchorPaths.Add($reg.RegistryAnchorPath)
        $case.Disposables.Add($reg.Signer)

        $port = Get-FreeLoopbackPort
        $approval = New-CtsPilotConnectedExecutionApproval `
            -Signer $reg.Signer -Stage 'Benign' -Channel 'Direct' `
            -RunId ([guid]::NewGuid()) -AttemptId ([guid]::NewGuid()) -Epoch 1L `
            -ServerVMName 'ctsRel-LocalS' -ClientVMName 'ctsRel-LocalC' `
            -ServerAddress '127.0.0.1' -ClientAddress '127.0.0.2' `
            -Executable $script:WorkerExePath -ExpectedSha256 $script:WorkerSha256 `
            -ServerArguments @('--listen', '127.0.0.1', "$port", '--sleep-ms', "$ServerSleepMs", '--exit0') `
            -ClientArguments @('--sleep-ms', '250', '--exit0') `
            -HostRunDirectory $hostRunDir -GuestRunDirectory $guestRunDir

        $global:CtsTestConnectedMockState.VmIds = @{
            'ctsRel-LocalS' = [guid]::NewGuid()
            'ctsRel-LocalC' = [guid]::NewGuid()
        }
        $global:CtsTestConnectedMockState.MachineIds = @{
            'ctsRel-LocalS' = [guid]::NewGuid().ToString('D')
            'ctsRel-LocalC' = [guid]::NewGuid().ToString('D')
        }
        $global:CtsTestConnectedMockState.RoleRunspaces = @{}
        foreach ($roleName in @('Server', 'Client')) {
            $rs = [runspacefactory]::CreateRunspace()
            $rs.Open()
            $global:CtsTestConnectedMockState.RoleRunspaces[$roleName] = $rs
            $case.Runspaces.Add($rs)
        }

        Mock Get-VM {
            param($Name)
            $vmKey = [string]@($Name)[0]
            [pscustomobject]@{ Name = $vmKey; Id = $global:CtsTestConnectedMockState.VmIds[$vmKey] }
        }
        Mock New-CtsGuestSession {
            param($VMName, $Channel, $Credential, $LogPath)
            $role = if ($VMName -ceq 'ctsRel-LocalS') { 'Server' } else { 'Client' }
            [pscustomobject]@{
                Channel = $Channel; VMName = $VMName; Target = $VMName; LogPath = $LogPath
                Session = [pscustomobject]@{
                    Role = $role; VMName = $VMName; Runspace = $global:CtsTestConnectedMockState.RoleRunspaces[$role]
                }
            }
        }
        Mock Invoke-CtsGuestCommand {
            param($GuestSession, $ScriptBlock, $ArgumentList, $Operation)
            if ($Operation -cne 'ProbeBootIdentity') { throw "Unexpected Invoke-CtsGuestCommand operation: $Operation" }
            return [pscustomobject]@{
                ComputerName = $GuestSession.VMName
                MachineGuid  = $global:CtsTestConnectedMockState.MachineIds[$GuestSession.VMName]
                BootUtc      = '2026-12-23T00:00:00.0000000Z'
            }
        }
        Mock Invoke-Command -RemoveParameterType Session {
            param($Session, $ScriptBlock, $ArgumentList, [switch]$AsJob)
            $argsCopy = @($ArgumentList)
            if ($argsCopy.Count -eq 11 -and $argsCopy[2] -is [hashtable] -and $argsCopy[2].ContainsKey('PilotConnectedGuardian.ps1')) {
                $argsCopy[0] = Join-Path ([string]$argsCopy[0]) $Session.Role
            }
            $ps = [powershell]::Create()
            $ps.Runspace = $Session.Runspace
            $null = $ps.AddScript($ScriptBlock.ToString())
            foreach ($a in $argsCopy) { $null = $ps.AddArgument($a) }
            return [TestPilotConnectedJob]::new($ps, 'MockInvokeCommand')
        }
        Mock Remove-PSSession -RemoveParameterType Session {
            $global:CtsTestConnectedMockState.RemovedRoles += @($Session | ForEach-Object { $_.Role })
        }
        $global:CtsTestConnectedMockState.RemovedRoles = @()

        return @{
            Approval = $approval
            Credential = [pscredential]::new('offline', (ConvertTo-SecureString 'offline' -AsPlainText -Force))
            RequireMachineScope = $false
            EnrollmentRegistryPath = $case.Singleton
            ServerPort = $port
            ClientProbePort = $port
            LeaseDurationMs = 12000
            MaxLeaseMs = 30000
            MaxListenerAgeMs = 6000
            MonitorTimeoutMs = 45000
            PollIntervalMs = 150
            GracefulStopTimeoutMs = 500
            PowerShellPath = $script:CurrentEditionExe
            ReconcileSigner = $reg.Signer
        }
    }

    # Closes streams that a script run with AddScript left open in a runspace, so AfterEach can delete them.
    function Close-TestRunspaceStream {
        param([Parameter(Mandatory)][System.Management.Automation.Runspaces.Runspace]$Runspace)
        $ps = [powershell]::Create()
        try {
            $ps.Runspace = $Runspace
            $null = $ps.AddScript('Get-Variable | ForEach-Object { if ($_.Value -is [IO.Stream]) { $_.Value.Dispose() } }').Invoke()
        }
        finally { $ps.Dispose() }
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

    function Assert-ThrowsCode {
        param(
            [Parameter(Mandatory)][scriptblock]$Action,
            [Parameter(Mandatory)][string]$ExpectedCode
        )
        $caught = $null
        try {
            & $Action
        }
        catch {
            $caught = $_
        }
        if ($null -eq $caught) {
            throw "Expected exception with code '$ExpectedCode', but no exception was thrown."
        }
        $ex = $caught.Exception
        while ($null -ne $ex -and $null -eq $ex.PSObject.Properties['Code']) {
            $ex = $ex.InnerException
        }
        $actualCode = $null
        if ($null -ne $ex -and $null -ne $ex.PSObject.Properties['Code']) {
            $actualCode = [string]$ex.Code
        }
        if ([string]::IsNullOrEmpty($actualCode)) {
            $actualCode = ($caught.FullyQualifiedErrorId -split ',')[0]
        }
        $actualCode | Should -BeLike "$ExpectedCode*" -Because "Actual exception: $($caught.Exception.GetType().FullName): $($caught.Exception.Message)"
    }
}

BeforeEach {
    $caseToken = 'case-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
    $global:CtsTestConnectedMockState = @{
        VmIds        = @{}
        MachineIds   = @{}
        RoleRunspaces = @{}
    }
    $case = @{
        Token        = $caseToken
        Work         = Join-Path $script:SuiteRoot $caseToken
        Singleton    = "$($script:TestHostRegContainer)\$caseToken"
        Singletons   = [Collections.Generic.List[string]]::new()
        AnchorPaths  = [Collections.Generic.List[string]]::new()
        KeyNames     = [Collections.Generic.List[string]]::new()
        Disposables  = [Collections.Generic.List[object]]::new()
        Runspaces    = [Collections.Generic.List[System.Management.Automation.Runspaces.Runspace]]::new()
        Procs        = [Collections.Generic.List[Diagnostics.Process]]::new()
        Pids         = [Collections.Generic.List[uint32]]::new()
        Listeners    = [Collections.Generic.List[System.Net.Sockets.TcpListener]]::new()
    }
    $null = [IO.Directory]::CreateDirectory($case.Work)
    Set-TestProtectedDirAcl -Path $case.Work
}

AfterEach {
    if ($null -eq $case) { return }
    try {
        foreach ($l in $case.Listeners) {
            try { $l.Stop() } catch { }
        }
        foreach ($p in $case.Procs) {
            try {
                if ($null -ne $p -and -not $p.HasExited) {
                    $null = $p.WaitForExit(3000)
                    if (-not $p.HasExited) {
                        $p.Kill()
                        $null = $p.WaitForExit(5000)
                    }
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
        $global:CtsTestConnectedMockState = $null
        [GC]::Collect()
        [GC]::WaitForPendingFinalizers()
        [GC]::Collect()
        if ([IO.Directory]::Exists($case.Work)) {
            foreach ($evFile in @(Get-ChildItem -LiteralPath $case.Work -Recurse -Filter 'guardian-events.jsonl' -Force -ErrorAction SilentlyContinue)) {
                try {
                    $fs = [IO.File]::Open($evFile.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
                    try {
                        $sr = [IO.StreamReader]::new($fs)
                        try {
                            while ($null -ne ($evLine = $sr.ReadLine())) {
                                if ([string]::IsNullOrWhiteSpace($evLine)) { continue }
                                $evObj = $evLine | ConvertFrom-Json
                                if ($null -ne $evObj.pid) {
                                    $gPid = [int]$evObj.pid
                                    if (-not $case.Pids.Contains([uint32]$gPid)) { $case.Pids.Add([uint32]$gPid) }
                                    try {
                                        $gp = [Diagnostics.Process]::GetProcessById($gPid)
                                        if (-not $gp.HasExited) { $gp.Kill(); $null = $gp.WaitForExit(3000) }
                                        $gp.Dispose()
                                    } catch { }
                                }
                            }
                        } finally { $sr.Dispose() }
                    } finally { $fs.Dispose() }
                } catch { }
            }
            foreach ($resFile in @(Get-ChildItem -LiteralPath $case.Work -Recurse -Filter 'guardian-result.json' -Force -ErrorAction SilentlyContinue)) {
                try {
                    $gObj = Get-Content -LiteralPath $resFile.FullName -Raw | ConvertFrom-Json
                    foreach ($pidProp in @('ChildProcessId', 'GuardianProcessId')) {
                        if ($null -ne $gObj.$pidProp) {
                            $gPid = [int]$gObj.$pidProp
                            if (-not $case.Pids.Contains([uint32]$gPid)) { $case.Pids.Add([uint32]$gPid) }
                            try {
                                $gp = [Diagnostics.Process]::GetProcessById($gPid)
                                if (-not $gp.HasExited) { $gp.Kill(); $null = $gp.WaitForExit(3000) }
                                $gp.Dispose()
                            } catch { }
                        }
                    }
                } catch { }
            }
        }
        foreach ($procId in $case.Pids) {
            try {
                $cp = [Diagnostics.Process]::GetProcessById([int]$procId)
                if (-not $cp.HasExited) {
                    $cp.Kill()
                    $null = $cp.WaitForExit(3000)
                }
                $cp.Dispose()
            } catch { }
            Assert-TestProcessNotRunning -ProcessId $procId
        }
    }
    finally {
        try {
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
        if ($null -ne $script:SuiteRoot -and [IO.Directory]::Exists($script:SuiteRoot)) {
            [IO.Directory]::Delete($script:SuiteRoot, $true)
        }
        if ($script:CreatedScratchBase -and $null -ne $script:ScratchBase -and [IO.Directory]::Exists($script:ScratchBase)) {
            if (@([IO.Directory]::GetFileSystemEntries($script:ScratchBase)).Count -eq 0) {
                [IO.Directory]::Delete($script:ScratchBase, $false)
            }
        }
        # Rebind module classes: the src files dot-sourced above bind them to this discarded Pester scope.
        Import-Module $script:ModulePath -Force -ErrorAction Stop
    }
}

Context 'Legacy invariants and module non-export boundaries' {
    It 'pins the exact 77-name export list of CtsReliability.psm1 (including Get-CtsTestAddressPlan) and exports zero PilotConnectedLaunch functions' {
        $expectedExports = @(
            'Compare-CtsPoolTagSnapshot', 'Compare-CtsSnapshot', 'Compare-CtsVersion',
            'ConvertTo-CtsGuestFirewallPortSpec', 'ConvertTo-CtsSnapshotReport', 'Copy-CtsFromGuest',
            'Copy-CtsToGuest', 'Get-CtsDebuggerCacheEntry', 'Get-CtsDebuggerPackageScript',
            'Get-CtsDeviceInventory', 'Get-CtsDeviceInventoryScript', 'Get-CtsG1bBaselinePlan',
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
        $expectedExports.Count | Should -Be 77
        $script:ProductModule.ExportedCommands.Count | Should -Be 77
        $diff = @(Compare-Object -ReferenceObject $expectedExports -DifferenceObject @($script:ProductModule.ExportedCommands.Keys) -CaseSensitive)
        ($diff | ForEach-Object { '{0}{1}' -f $_.SideIndicator, $_.InputObject }) -join ',' | Should -BeNullOrEmpty -Because 'any added, removed or renamed export must be a deliberate change to this pinned list'
        $script:ProductModule.ExportedCommands.ContainsKey('Get-CtsTestAddressPlan') | Should -BeTrue
        foreach ($fnName in $script:ConnectedLaunchFunctions) {
            $script:ProductModule.ExportedCommands.ContainsKey($fnName) | Should -BeFalse -Because "$fnName must stay internal"
        }
        $moduleText = [IO.File]::ReadAllText($script:ModulePath)
        foreach ($fnName in $script:ConnectedLaunchFunctions) {
            $moduleText | Should -Not -Match ([regex]::Escape("'" + $fnName + "'"))
        }
    }

    It 'defines PilotConnectedLaunch functions lazily on dot-source without compiling types' {
        $probe = @"
`$ErrorActionPreference = 'Stop'
. '$($script:ConnectedLaunchPath.Replace("'", "''"))'
[pscustomobject]@{
    TypeLoadedBeforeInit = `$null -ne ('CtsReliability.PilotConnected.SingletonPointerEngine' -as [type])
    HasRegister          = `$null -ne (Get-Command Register-CtsPilotConnectedHost -CommandType Function -ErrorAction SilentlyContinue)
    HasInvoke            = `$null -ne (Get-Command Invoke-CtsPilotConnectedLaunch -CommandType Function -ErrorAction SilentlyContinue)
} | ConvertTo-Json -Compress
"@
        $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($probe))
        $raw = & $script:CurrentEditionExe -NoLogo -NoProfile -NonInteractive -EncodedCommand $enc
        $LASTEXITCODE | Should -Be 0
        $res = ($raw | Out-String).Trim() | ConvertFrom-Json
        $res.TypeLoadedBeforeInit | Should -BeFalse
        $res.HasRegister | Should -BeTrue
        $res.HasInvoke | Should -BeTrue
    }

    It 'preserves Request-CtsPilotFiniteHostOperation, Request-CtsPilotFiniteGuestOperation, and Invoke-CtsFinitePilotRun -Apply refusals' {
        InModuleScope CtsReliability {
            foreach ($op in @('Admit', 'ServerDispatch', 'ClientDispatch', 'CreateWorker')) {
                { Request-CtsPilotFiniteHostOperation -Operation $op } |
                    Should -Throw -ErrorId 'PilotSupervisorUnavailable*'
            }
            { Request-CtsPilotFiniteGuestOperation -Operation 'LaunchGuardian' } |
                Should -Throw -ErrorId 'PilotGuestReservationUnavailable*'
            { Assert-CtsFinitePilotExecutionSupported } |
                Should -Throw -ErrorId 'ExecutionUnsupported*'

            $dummyApproval = [pscustomobject]@{
                ServerVMName  = 'ctsRel-A'
                ClientVMName  = 'ctsRel-B'
                ServerAddress = '192.168.1.1'
                ClientAddress = '192.168.1.2'
            }
            $cred = [pscredential]::new('test', [Security.SecureString]::new())
            {
                Invoke-CtsFinitePilotRun `
                    -Approval $dummyApproval `
                    -ReferenceSnapshotPath 'C:\ref' `
                    -ReferenceSnapshotId 'ref' `
                    -CurrentSnapshotPath 'C:\cur' `
                    -Credential $cred `
                    -Apply
            } | Should -Throw -ErrorId 'ExecutionUnsupported*'
        }
    }
}

Context 'Singleton host enrollment and anchored reconciliation' {
    It 'rejects custom registry override when RequireMachineScope=$true and rejects paths outside HKCU:\Software\ctsReliability-Test\... when $false' {
        Assert-ThrowsCode { Get-CtsPilotConnectedSingletonPath -RequireMachineScope $true -EnrollmentRegistryPath $case.Singleton } 'PilotConnectedHostSingletonOverrideForbidden'
        Assert-ThrowsCode { Register-CtsPilotConnectedHost -HostStoreDirectory (Join-Path $case.Work 'store') -RequireMachineScope $true -EnrollmentRegistryPath $case.Singleton } 'PilotConnectedHostSingletonOverrideForbidden'

        foreach ($badPath in @(
            '',
            'HKLM:\SOFTWARE\ctsReliability\HostEnrollment',
            'HKCU:\Software\OtherProduct\HostEnrollment',
            'HKCU:\Software\ctsReliability-Test',
            'HKCU:\Software\ctsReliability-Test\..\Other',
            'HKCU:\Software\ctsReliability-Test\bad\',
            'HKCU:\Software\ctsReliability-Test\a\b\c\d'
        )) {
            Assert-ThrowsCode { Get-CtsPilotConnectedSingletonPath -RequireMachineScope $false -EnrollmentRegistryPath $badPath } 'PilotConnectedHostInvalidInput'
        }
    }

    It 'enrolls singleton pointer, refuses duplicate/alternate enrollment, and blocks unregister until signed reconciliation' {
        $storeDir1 = Join-Path $case.Work 'store1'
        $storeDir2 = Join-Path $case.Work 'store2'
        $kn = 'ctsPilotAuth-' + [guid]::NewGuid().ToString('N')
        $case.KeyNames.Add($kn)
        $case.Singletons.Add($case.Singleton)

        $reg = Register-CtsPilotConnectedHost `
            -HostStoreDirectory $storeDir1 `
            -RequireMachineScope $false `
            -EnrollmentRegistryPath $case.Singleton `
            -AuthorityKeyName $kn
        $case.AnchorPaths.Add($reg.RegistryAnchorPath)
        $case.Disposables.Add($reg.Signer)

        $state = Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton
        $state.Enrolled | Should -BeTrue
        $state.Disposition | Should -BeExactly 'Idle'
        $state.Pointer.StoreId | Should -BeExactly $reg.StoreId

        # Duplicate enrollment on same singleton or alternate directory is refused
        Assert-ThrowsCode {
            Register-CtsPilotConnectedHost `
                -HostStoreDirectory $storeDir2 `
                -RequireMachineScope $false `
                -EnrollmentRegistryPath $case.Singleton
        } 'PilotConnectedHostAlreadyEnrolled'
        [IO.Directory]::Exists($storeDir2) | Should -BeFalse

        # StoreId / HostStoreDirectory mismatch refused
        Assert-ThrowsCode {
            Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton `
                -ExpectedStoreId ([guid]::NewGuid())
        } 'PilotConnectedHostSingletonViolation'
        Assert-ThrowsCode {
            Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton `
                -ExpectedHostStoreDirectory $storeDir2
        } 'PilotConnectedHostSingletonViolation'

        # Drive store to Occupied (Start) -> Unregister refused
        $roles = @(
            @{ Role = 'Server'; Vm = [guid]::NewGuid(); Boot = [guid]::NewGuid(); GuestInstallation = [guid]::NewGuid(); SpecHash = 'A' * 64; ExecutableHash = 'B' * 64; GuardianPin = [guid]::NewGuid() },
            @{ Role = 'Client'; Vm = [guid]::NewGuid(); Boot = [guid]::NewGuid(); GuestInstallation = [guid]::NewGuid(); SpecHash = 'C' * 64; ExecutableHash = 'D' * 64; GuardianPin = [guid]::NewGuid() }
        )
        $runId = [guid]::NewGuid()
        $attemptId = [guid]::NewGuid()
        $started = Invoke-CtsPilotAnchoredAdmission -Binding $reg.AuthorityBinding -Operation Start -Data @{
            Run = $runId; Attempt = $attemptId; Epoch = 1L; ExpectedRoles = $roles
        }
        Assert-ThrowsCode { Unregister-CtsPilotConnectedHost -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton } 'PilotConnectedHostUnresolvedBlock'

        # Reserve + Use (un-exited launch) + Loss -> Blocked & ineligible for reconciliation -> Unregister & Reconcile both refused
        $srvBinding = $roles[0].Clone()
        $srvBinding.HostInstallation = [guid]$reg.HostInstallation
        $srvBinding.Run = $runId
        $srvBinding.Attempt = $attemptId
        $srvBinding.Epoch = 1L
        $srvBinding.Reservation = [guid]::NewGuid()
        $null = Invoke-CtsPilotAnchoredAdmission -Binding $reg.AuthorityBinding -Operation Reserve -AttemptSession $started.AttemptSession -Data $srvBinding
        $startId = [guid]::NewGuid()
        $null = Invoke-CtsPilotAnchoredAdmission -Binding $reg.AuthorityBinding -Operation Use -AttemptSession $started.AttemptSession -Data @{
            Binding = $srvBinding; Start = $startId
        }
        $null = Invoke-CtsPilotAnchoredAdmission -Binding $reg.AuthorityBinding -Operation Observe -Data @{
            Kind = 'Loss'; ObservationId = [guid]::NewGuid(); Run = $runId; Attempt = $attemptId; Epoch = 1L
            Reservation = [guid]::Empty; Start = [guid]::Empty; ChildPin = [guid]::Empty
            Created = 0L; ExitCode = $null; PositiveExitProof = $false; EvidenceDigest = 'E' * 64
        }

        (Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton).Disposition | Should -BeExactly 'Blocked'
        Assert-ThrowsCode { Unregister-CtsPilotConnectedHost -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton } 'PilotConnectedHostUnresolvedBlock'
        Assert-ThrowsCode { Invoke-CtsPilotConnectedReconciliation -Signer $reg.Signer -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton } 'PilotConnectedHostUnresolvedBlock'

        # Observe ChildBound + PositiveExit -> eligible for signed reconciliation -> Idle -> Unregister succeeds
        $childPin = [guid]::NewGuid()
        $createdFt = [DateTime]::UtcNow.ToFileTimeUtc()
        $null = Invoke-CtsPilotAnchoredAdmission -Binding $reg.AuthorityBinding -Operation Observe -Data @{
            Kind = 'ChildBound'; ObservationId = [guid]::NewGuid(); Run = $runId; Attempt = $attemptId; Epoch = 1L
            Reservation = $srvBinding.Reservation; Start = $startId; ChildPin = $childPin
            Created = $createdFt; ExitCode = $null; PositiveExitProof = $false; EvidenceDigest = 'F' * 64
        }
        $null = Invoke-CtsPilotAnchoredAdmission -Binding $reg.AuthorityBinding -Operation Observe -Data @{
            Kind = 'PositiveExit'; ObservationId = [guid]::NewGuid(); Run = $runId; Attempt = $attemptId; Epoch = 1L
            Reservation = $srvBinding.Reservation; Start = $startId; ChildPin = $childPin
            Created = $createdFt; ExitCode = 0; PositiveExitProof = $true; EvidenceDigest = 'F' * 64
        }

        $rec = Invoke-CtsPilotConnectedReconciliation -Signer $reg.Signer -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton
        $rec.Status | Should -BeExactly 'Reconciled'
        (Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton).Disposition | Should -BeExactly 'Idle'

        $unreg = Unregister-CtsPilotConnectedHost -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton -DeleteAuthorityKey
        $unreg.Unregistered | Should -BeTrue
        (Test-Path -LiteralPath $case.Singleton) | Should -BeFalse
        [Security.Cryptography.CngKey]::Exists($kn, [Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider, [Security.Cryptography.CngKeyOpenOptions]::None) | Should -BeFalse
    }

    It 'fails closed on tampered singleton pointer blob in registry' {
        $storeDir = Join-Path $case.Work 'store-corrupt'
        $kn = 'ctsPilotAuth-' + [guid]::NewGuid().ToString('N')
        $case.KeyNames.Add($kn)
        $case.Singletons.Add($case.Singleton)

        $reg = Register-CtsPilotConnectedHost -HostStoreDirectory $storeDir -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton -AuthorityKeyName $kn
        $case.AnchorPaths.Add($reg.RegistryAnchorPath)
        $case.Disposables.Add($reg.Signer)

        $subKey = $case.Singleton -replace '^HKCU:\\', ''
        $rk = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($subKey, $true)
        try {
            $blob = [byte[]]$rk.GetValue('HostEnrollmentBlob')
            $blob[$blob.Length - 1] = $blob[$blob.Length - 1] -bxor 0xFF
            $rk.SetValue('HostEnrollmentBlob', $blob, [Microsoft.Win32.RegistryValueKind]::Binary)
        }
        finally { $rk.Dispose() }

        Assert-ThrowsCode { Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton } 'PilotConnectedHostCorruptPointer'
    }

    It 'verifies cross-process singleton pointer CanonicalJson interoperability' {
        $storeDir = Join-Path $case.Work 'store-crossproc'
        $kn = 'ctsPilotAuth-' + [guid]::NewGuid().ToString('N')
        $case.KeyNames.Add($kn)
        $case.Singletons.Add($case.Singleton)

        # The child dot-sources host-only files that require PowerShell 7.5, so it must be this host's pwsh.
        $childExe = $script:CurrentEditionExe

        $childScript = @"
`$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
foreach (`$dep in @(
    'PilotCustodyNative.ps1',
    'PilotOriginalProcessHandle.ps1',
    'PilotFiniteFence.ps1',
    'PilotHostAdmissionStore.ps1',
    'PilotHostAdmissionWrapper.ps1',
    'PilotGuestReservation.ps1',
    'PilotSuspendedLaunch.ps1',
    'PilotTransportAuth.ps1',
    'PilotConnectedLaunch.ps1'
)) {
    . (Join-Path '$($script:SrcRoot.Replace("'", "''"))' `$dep)
}
Initialize-CtsPilotConnectedLaunchType
Initialize-CtsPilotHostAdmissionAuthority
Initialize-CtsPilotHostAdmissionEngine
`$reg = Register-CtsPilotConnectedHost ``
    -HostStoreDirectory '$($storeDir.Replace("'", "''"))' ``
    -RequireMachineScope `$false ``
    -EnrollmentRegistryPath '$($case.Singleton.Replace("'", "''"))' ``
    -AuthorityKeyName '$($kn.Replace("'", "''"))'
try {
    [pscustomobject]@{
        StoreId = [string]`$reg.StoreId
        HostInstallation = [string]`$reg.HostInstallation
        RegistryAnchorPath = [string]`$reg.RegistryAnchorPath
        AuthorityPublicKeySha256 = [string]`$reg.AuthorityPublicKeySha256
    } | ConvertTo-Json -Compress
}
finally {
    if (`$null -ne `$reg.Signer) { `$reg.Signer.Dispose() }
}
"@
        $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($childScript))
        $rawOut = & $childExe -NoLogo -NoProfile -NonInteractive -EncodedCommand $enc 2>&1
        $LASTEXITCODE | Should -Be 0 -Because "Child enrollment failed: $($rawOut | Out-String)"
        $jsonLine = @($rawOut | Where-Object { $_ -is [string] -and $_.TrimStart().StartsWith('{') }) | Select-Object -Last 1
        $jsonLine | Should -Not -BeNullOrEmpty
        $childReg = $jsonLine | ConvertFrom-Json
        $case.AnchorPaths.Add([string]$childReg.RegistryAnchorPath)

        $state = Get-CtsPilotConnectedHostState `
            -RequireMachineScope $false `
            -EnrollmentRegistryPath $case.Singleton `
            -ExpectedStoreId ([guid]$childReg.StoreId) `
            -ExpectedHostStoreDirectory $storeDir

        $state.Enrolled | Should -BeTrue
        $state.Disposition | Should -BeExactly 'Idle'
        $state.Pointer.StoreId | Should -BeExactly ([string]$childReg.StoreId)
        $state.Pointer.HostInstallation | Should -BeExactly ([string]$childReg.HostInstallation)
        $state.Pointer.AuthorityPublicKeySha256 | Should -BeExactly ([string]$childReg.AuthorityPublicKeySha256)

        $unreg = Unregister-CtsPilotConnectedHost -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton -DeleteAuthorityKey
        $unreg.Unregistered | Should -BeTrue
        $unreg.StoreId | Should -BeExactly ([string]$childReg.StoreId)
    }
}

Context 'Stage-bound signed approvals and Channel=Direct enforcement' {
    It 'signs and verifies approvals across all 5 stages and enforces Channel=Direct with zero skip switches' {
        $signer = New-CtsPilotAuthoritySigner
        $case.Disposables.Add($signer)

        foreach ($fn in @('New-CtsPilotConnectedExecutionApproval', 'Test-CtsPilotConnectedExecutionApproval', 'Invoke-CtsPilotConnectedLaunch')) {
            $cmd = Get-Command $fn -CommandType Function
            foreach ($forbidden in @('SkipApproval', 'BypassApproval', 'BypassChannel', 'AllowWinRM', 'Force')) {
                $cmd.Parameters.ContainsKey($forbidden) | Should -BeFalse
            }
        }

        $runId = [guid]::NewGuid()
        $attemptId = [guid]::NewGuid()
        foreach ($stage in @('Benign', 'BinaryNatural', 'BinaryCutoff', 'SetupRehearsal', 'FinitePilot')) {
            $app = New-CtsPilotConnectedExecutionApproval `
                -Signer $signer -Stage $stage -Channel 'Direct' `
                -RunId $runId -AttemptId $attemptId -Epoch 1L `
                -ServerVMName 'ctsRel-S' -ClientVMName 'ctsRel-C' `
                -ServerAddress '127.0.0.1' -ClientAddress '127.0.0.2' `
                -Executable $script:WorkerExePath -ExpectedSha256 $script:WorkerSha256 `
                -ServerArguments @('--exit0') -ClientArguments @('--exit0') `
                -HostRunDirectory $case.Work -GuestRunDirectory $case.Work

            (Test-CtsPilotConnectedExecutionApproval `
                -Approval $app -ExpectedPublicKeySha256 $signer.PublicKeySha256 `
                -ExpectedStage $stage -ExpectedRunId $runId -ExpectedAttemptId $attemptId) | Should -BeTrue
        }

        {
            New-CtsPilotConnectedExecutionApproval `
                -Signer $signer -Stage 'Benign' -Channel 'WinRM' `
                -RunId $runId -AttemptId $attemptId -Epoch 1L `
                -ServerVMName 'ctsRel-S' -ClientVMName 'ctsRel-C' `
                -ServerAddress '127.0.0.1' -ClientAddress '127.0.0.2' `
                -Executable $script:WorkerExePath -ExpectedSha256 $script:WorkerSha256 `
                -HostRunDirectory $case.Work -GuestRunDirectory $case.Work
        } | Should -Throw
    }

    It 'rejects signature tamper and cross-stage, cross-target, cross-hash, and Channel=WinRM tampering fail-closed' {
        $signer = New-CtsPilotAuthoritySigner
        $otherSigner = New-CtsPilotAuthoritySigner
        $case.Disposables.Add($signer)
        $case.Disposables.Add($otherSigner)

        $runId = [guid]::NewGuid()
        $attemptId = [guid]::NewGuid()
        $base = New-CtsPilotConnectedExecutionApproval `
            -Signer $signer -Stage 'Benign' -Channel 'Direct' `
            -RunId $runId -AttemptId $attemptId -Epoch 1L `
            -ServerVMName 'ctsRel-S' -ClientVMName 'ctsRel-C' `
            -ServerAddress '127.0.0.1' -ClientAddress '127.0.0.2' `
            -Executable $script:WorkerExePath -ExpectedSha256 $script:WorkerSha256 `
            -ServerArguments @('--exit0') -ClientArguments @('--exit0') `
            -HostRunDirectory $case.Work -GuestRunDirectory $case.Work

        # Signature tamper
        $tamperedSig = $base.Clone()
        $sigBytes = [Convert]::FromBase64String($tamperedSig.SignatureBase64)
        $sigBytes[0] = $sigBytes[0] -bxor 0xFF
        $tamperedSig.SignatureBase64 = [Convert]::ToBase64String($sigBytes)
        Assert-ThrowsCode { Test-CtsPilotConnectedExecutionApproval -Approval $tamperedSig -ExpectedPublicKeySha256 $signer.PublicKeySha256 } 'PilotHostAdmissionAuthoritySignatureInvalid'

        # Wrong authority public key
        Assert-ThrowsCode { Test-CtsPilotConnectedExecutionApproval -Approval $base -ExpectedPublicKeySha256 $otherSigner.PublicKeySha256 } 'PilotConnectedLaunchSignatureInvalid'

        # Cross-stage / cross-run / cross-attempt binding check
        Assert-ThrowsCode { Test-CtsPilotConnectedExecutionApproval -Approval $base -ExpectedPublicKeySha256 $signer.PublicKeySha256 -ExpectedStage 'FinitePilot' } 'PilotConnectedLaunchApprovalInvalid'
        Assert-ThrowsCode { Test-CtsPilotConnectedExecutionApproval -Approval $base -ExpectedPublicKeySha256 $signer.PublicKeySha256 -ExpectedRunId ([guid]::NewGuid()) } 'PilotConnectedLaunchApprovalInvalid'
        Assert-ThrowsCode { Test-CtsPilotConnectedExecutionApproval -Approval $base -ExpectedPublicKeySha256 $signer.PublicKeySha256 -ExpectedAttemptId ([guid]::NewGuid()) } 'PilotConnectedLaunchApprovalInvalid'

        # Mutated Channel -> ChannelRejected
        $badChannel = $base.Clone(); $badChannel.Channel = 'WinRM'
        Assert-ThrowsCode { Test-CtsPilotConnectedExecutionApproval -Approval $badChannel -ExpectedPublicKeySha256 $signer.PublicKeySha256 } 'PilotConnectedLaunchChannelRejected'

        # Mutated stage / target / executable hash after signing -> SignatureInvalid
        foreach ($fieldMut in @(
            @{ Field = 'Stage'; Val = 'FinitePilot' },
            @{ Field = 'ServerVMName'; Val = 'ctsRel-Other' },
            @{ Field = 'ServerAddress'; Val = '10.0.0.9' },
            @{ Field = 'ExpectedSha256'; Val = ('F' * 64) }
        )) {
            $mut = $base.Clone()
            $mut[$fieldMut.Field] = $fieldMut.Val
            Assert-ThrowsCode { Test-CtsPilotConnectedExecutionApproval -Approval $mut -ExpectedPublicKeySha256 $signer.PublicKeySha256 } 'PilotHostAdmissionAuthoritySignatureInvalid'
        }
    }

    It 'rejects non-ASCII, control, and pipe characters in signed approvals fail-closed' {
        $signer = New-CtsPilotAuthoritySigner
        $case.Disposables.Add($signer)

        $runId = [guid]::NewGuid()
        $attemptId = [guid]::NewGuid()
        $base = New-CtsPilotConnectedExecutionApproval `
            -Signer $signer -Stage 'Benign' -Channel 'Direct' `
            -RunId $runId -AttemptId $attemptId -Epoch 1L `
            -ServerVMName 'ctsRel-S' -ClientVMName 'ctsRel-C' `
            -ServerAddress '127.0.0.1' -ClientAddress '127.0.0.2' `
            -Executable $script:WorkerExePath -ExpectedSha256 $script:WorkerSha256 `
            -ServerArguments @('--exit0') -ClientArguments @('--exit0') `
            -HostRunDirectory $case.Work -GuestRunDirectory $case.Work

        $badTokens = @(
            ('ctsRel-' + [char]0x00E9),
            ('ctsRel-' + [char]0x00F8),
            ("ctsRel-`n"),
            ('ctsRel-' + [char]0x001F),
            ('ctsRel-' + [char]0x007F),
            'ctsRel|pipe'
        )
        foreach ($bad in $badTokens) {
            Assert-ThrowsCode {
                New-CtsPilotConnectedExecutionApproval `
                    -Signer $signer -Stage 'Benign' -Channel 'Direct' `
                    -RunId $runId -AttemptId $attemptId -Epoch 1L `
                    -ServerVMName $bad -ClientVMName 'ctsRel-C' `
                    -ServerAddress '127.0.0.1' -ClientAddress '127.0.0.2' `
                    -Executable $script:WorkerExePath -ExpectedSha256 $script:WorkerSha256 `
                    -ServerArguments @('--exit0') -ClientArguments @('--exit0') `
                    -HostRunDirectory $case.Work -GuestRunDirectory $case.Work
            } 'PilotConnectedLaunchApprovalInvalid'

            Assert-ThrowsCode {
                New-CtsPilotConnectedExecutionApproval `
                    -Signer $signer -Stage 'Benign' -Channel 'Direct' `
                    -RunId $runId -AttemptId $attemptId -Epoch 1L `
                    -ServerVMName 'ctsRel-S' -ClientVMName 'ctsRel-C' `
                    -ServerAddress '127.0.0.1' -ClientAddress '127.0.0.2' `
                    -Executable $script:WorkerExePath -ExpectedSha256 $script:WorkerSha256 `
                    -ServerArguments @($bad) -ClientArguments @('--exit0') `
                    -HostRunDirectory $case.Work -GuestRunDirectory $case.Work
            } 'PilotConnectedLaunchApprovalInvalid'

            $mutVm = $base.Clone()
            $mutVm.ServerVMName = $bad
            Assert-ThrowsCode {
                Test-CtsPilotConnectedExecutionApproval -Approval $mutVm -ExpectedPublicKeySha256 $signer.PublicKeySha256
            } 'PilotConnectedLaunchApprovalInvalid'

            $mutArg = $base.Clone()
            $mutArg.ClientArguments = @($bad)
            Assert-ThrowsCode {
                Test-CtsPilotConnectedExecutionApproval -Approval $mutArg -ExpectedPublicKeySha256 $signer.PublicKeySha256
            } 'PilotConnectedLaunchApprovalInvalid'
        }
    }
}

Context 'Pure-CLR GuardianDeadlineMonitor and PilotConnectedDeadlineMonitor' {
    It 'does not fire before deadline ticks and fires LeaseExpired on/after deadline ticks' {
        $ticksPerMs = [long][Math]::Floor([Diagnostics.Stopwatch]::Frequency / 1000)
        $arb = New-CtsPilotSuspendedResumeArbitrator
        $deadline = [long]([Diagnostics.Stopwatch]::GetTimestamp() + (350L * $ticksPerMs))
        $gMon = [CtsReliability.PilotConnectedGuardian.GuardianDeadlineMonitor]::new($arb, $deadline, 25)
        $case.Disposables.Add($gMon)

        $gMon.IsLost | Should -BeFalse
        $gMon.CheckNow() | Should -BeTrue
        $gMon.LossWaitHandle.WaitOne(0) | Should -BeFalse
        $arb.IsWatchdogLost | Should -BeFalse

        # UpdateDeadline strictly advances before expiry; non-advancing throws
        $extended = [long]($deadline + (300L * $ticksPerMs))
        { $gMon.UpdateDeadline($deadline) } | Should -Throw
        $gMon.UpdateDeadline($extended)
        $gMon.DeadlineTicks | Should -Be $extended

        $signaled = $gMon.LossWaitHandle.WaitOne(4000)
        $signaled | Should -BeTrue
        $gMon.IsLost | Should -BeTrue
        $gMon.LossReason | Should -BeExactly 'LeaseExpired'
        $arb.IsWatchdogLost | Should -BeTrue
        $arb.LossReason | Should -BeExactly 'LeaseExpired'

        # Host PilotConnectedDeadlineMonitor via New-CtsPilotConnectedDeadlineMonitor
        $hDeadline = [long]([Diagnostics.Stopwatch]::GetTimestamp() + (180L * $ticksPerMs))
        $hCts = [System.Threading.CancellationTokenSource]::new()
        $case.Disposables.Add($hCts)
        $hMon = New-CtsPilotConnectedDeadlineMonitor -DeadlineTicks $hDeadline -PollMilliseconds 25 -CancellationTokenSource $hCts
        $case.Disposables.Add($hMon)
        $hMon.IsLost | Should -BeFalse
        $hMon.CheckNow() | Should -BeTrue
        $hMon.LossWaitHandle.WaitOne(3000) | Should -BeTrue
        $hMon.IsLost | Should -BeTrue
        $hMon.LossReason | Should -BeExactly 'LeaseExpired'
        $hCts.IsCancellationRequested | Should -BeTrue
        $hMon.TriggerLoss('Duplicate') | Should -BeFalse

        $lossReasons = [Collections.Generic.List[string]]::new()
        $onLoss = [Action[string]]{ param($r) $lossReasons.Add($r) }
        $hMonSync = New-CtsPilotConnectedDeadlineMonitor -DeadlineTicks ([long]([Diagnostics.Stopwatch]::GetTimestamp() + (5000L * $ticksPerMs))) -PollMilliseconds 25 -OnLossAction $onLoss
        $case.Disposables.Add($hMonSync)
        $hMonSync.TriggerLoss('ManualLoss') | Should -BeTrue
        $hMonSync.IsLost | Should -BeTrue
        $hMonSync.LossWaitHandle.WaitOne(100) | Should -BeTrue
        $lossReasons | Should -Contain 'ManualLoss'
    }

    It 'does not report ClockRegression when a concurrent CheckNow records a later sample while an earlier one is in flight (BS18)' {
        $arb = New-CtsPilotSuspendedResumeArbitrator
        $mon = [CtsReliability.PilotConnectedGuardian.GuardianDeadlineMonitor]::new($arb, [long]([Diagnostics.Stopwatch]::GetTimestamp() + 3600L * [Diagnostics.Stopwatch]::Frequency), 250)
        $case.Disposables.Add($mon)
        $state = @{ Calls = 0 }
        # The 250 ms poll is the maximum and the deadline is an hour away. The scripted clock is passed per call, never stored on the monitor, so the monitor's timer thread cannot invoke a scriptblock (it has no runspace there).
        # The clock returns real timestamps, so a timer tick that fires during a stall still sees a monotonic sequence.
        # The first sample is taken, then a second caller samples later and records it before the first reads the last observation.
        $clock = [Func[long]]{
            $state.Calls++
            $sample = [long][Diagnostics.Stopwatch]::GetTimestamp()
            if ($state.Calls -eq 1) { $null = $mon.CheckNow($clock) }
            $sample
        }
        $mon.CheckNow($clock) | Should -BeTrue
        $state.Calls | Should -Be 2
        $mon.LossReason | Should -BeNullOrEmpty
        $mon.IsLost | Should -BeFalse
    }

    # The src monitor has no timestamp seam, so this is a stochastic stress check of the same read-before-sample ordering (BS18-G1).
    # Concurrent CheckNow callers on a real monotonic clock must never be reported as ClockRegression.
    # Stochastic limit: a pass does not prove the ordering is correct; it only fails when the scheduler happens to interleave a regression (the deterministic proof is the BS18 test).
    # Uses a RunspacePool so it runs on Windows PowerShell 5.1 as well as PowerShell 7.
    It 'does not report ClockRegression from concurrent CheckNow callers on the host PilotConnectedDeadlineMonitor (BS18-G1)' {
        $lossReasons = [Collections.Concurrent.ConcurrentQueue[string]]::new()
        $onLoss = [Action[string]]{ param($r) $lossReasons.Enqueue($r) }
        $deadline = [long]([Diagnostics.Stopwatch]::GetTimestamp() + 3600L * [Diagnostics.Stopwatch]::Frequency)
        $mon = New-CtsPilotConnectedDeadlineMonitor -DeadlineTicks $deadline -PollMilliseconds 10 -OnLossAction $onLoss
        $case.Disposables.Add($mon)
        $pool = [runspacefactory]::CreateRunspacePool(8, 8)
        $pool.Open()
        $workers = [Collections.Generic.List[object]]::new()
        try {
            1..8 | ForEach-Object {
                $ps = [powershell]::Create()
                $ps.RunspacePool = $pool
                $null = $ps.AddScript({
                    param($m)
                    for ($n = 0; $n -lt 200000 -and -not $m.IsLost; $n++) { $null = $m.CheckNow() }
                }).AddArgument($mon)
                $workers.Add([pscustomobject]@{ Ps = $ps; Async = $ps.BeginInvoke() })
            }
            foreach ($w in $workers) { $null = $w.Ps.EndInvoke($w.Async) }
        }
        finally {
            foreach ($w in $workers) { $w.Ps.Dispose() }
            $pool.Dispose()
        }
        $mon.IsLost | Should -BeFalse -Because ($lossReasons.ToArray() -join ',')
        $lossReasons.Count | Should -Be 0
    }
}

Context 'Real local connected guardian and host supervisor (NamedPipe & Stdio)' {
    It 'runs full Invoke-CtsPilotConnectedLaunch end-to-end over ACL-protected NamedPipe with clean exit and reconciliation' {
        $storeDir = Join-Path $case.Work 'host-store'
        $hostRunDir = Join-Path $case.Work 'host-run'
        $guestRunDir = Join-Path $case.Work 'guest-run'
        $null = [IO.Directory]::CreateDirectory($guestRunDir)
        Set-TestProtectedDirAcl -Path $guestRunDir

        $kn = 'ctsPilotAuth-' + [guid]::NewGuid().ToString('N')
        $case.KeyNames.Add($kn)
        $case.Singletons.Add($case.Singleton)

        $reg = Register-CtsPilotConnectedHost `
            -HostStoreDirectory $storeDir `
            -RequireMachineScope $false `
            -EnrollmentRegistryPath $case.Singleton `
            -AuthorityKeyName $kn
        $case.AnchorPaths.Add($reg.RegistryAnchorPath)
        $case.Disposables.Add($reg.Signer)

        $port = Get-FreeLoopbackPort
        $runId = [guid]::NewGuid()
        $attemptId = [guid]::NewGuid()
        $approval = New-CtsPilotConnectedExecutionApproval `
            -Signer $reg.Signer -Stage 'Benign' -Channel 'Direct' `
            -RunId $runId -AttemptId $attemptId -Epoch 1L `
            -ServerVMName 'ctsRel-LocalS' -ClientVMName 'ctsRel-LocalC' `
            -ServerAddress '127.0.0.1' -ClientAddress '127.0.0.2' `
            -Executable $script:WorkerExePath -ExpectedSha256 $script:WorkerSha256 `
            -ServerArguments @('--listen', '127.0.0.1', "$port", '--sleep-ms', '2200', '--exit0') `
            -ClientArguments @('--sleep-ms', '250', '--exit0') `
            -HostRunDirectory $hostRunDir -GuestRunDirectory $guestRunDir

        $global:CtsTestConnectedMockState.VmIds = @{
            'ctsRel-LocalS' = [guid]::NewGuid()
            'ctsRel-LocalC' = [guid]::NewGuid()
        }
        $global:CtsTestConnectedMockState.MachineIds = @{
            'ctsRel-LocalS' = [guid]::NewGuid().ToString('D')
            'ctsRel-LocalC' = [guid]::NewGuid().ToString('D')
        }
        $global:CtsTestConnectedMockState.RoleRunspaces = @{}
        foreach ($roleName in @('Server', 'Client')) {
            $rs = [runspacefactory]::CreateRunspace()
            $rs.Open()
            $global:CtsTestConnectedMockState.RoleRunspaces[$roleName] = $rs
            $case.Runspaces.Add($rs)
        }

        Mock Get-VM {
            param($Name)
            $vmKey = [string]@($Name)[0]
            [pscustomobject]@{ Name = $vmKey; Id = $global:CtsTestConnectedMockState.VmIds[$vmKey] }
        }
        Mock New-CtsGuestSession {
            param($VMName, $Channel, $Credential, $LogPath)
            if ($Channel -cne 'Direct') { throw "Expected Direct channel, got $Channel" }
            $role = if ($VMName -ceq 'ctsRel-LocalS') { 'Server' } else { 'Client' }
            [pscustomobject]@{
                Channel = $Channel
                VMName  = $VMName
                Target  = $VMName
                LogPath = $LogPath
                Session = [pscustomobject]@{
                    Role     = $role
                    VMName   = $VMName
                    Runspace = $global:CtsTestConnectedMockState.RoleRunspaces[$role]
                }
            }
        }
        Mock Invoke-CtsGuestCommand {
            param($GuestSession, $ScriptBlock, $ArgumentList, $Operation)
            if ($Operation -ceq 'ProbeBootIdentity') {
                return [pscustomobject]@{
                    ComputerName = $GuestSession.VMName
                    MachineGuid  = $global:CtsTestConnectedMockState.MachineIds[$GuestSession.VMName]
                    BootUtc      = '2026-12-23T00:00:00.0000000Z'
                }
            }
            throw "Unexpected Invoke-CtsGuestCommand operation: $Operation"
        }
        Mock Invoke-Command -RemoveParameterType Session {
            param($Session, $ScriptBlock, $ArgumentList, [switch]$AsJob)
            $argsCopy = @($ArgumentList)
            if ($argsCopy.Count -eq 11 -and $argsCopy[2] -is [hashtable] -and $argsCopy[2].ContainsKey('PilotConnectedGuardian.ps1')) {
                $argsCopy[0] = Join-Path ([string]$argsCopy[0]) $Session.Role
            }
            $ps = [powershell]::Create()
            $ps.Runspace = $Session.Runspace
            $null = $ps.AddScript($ScriptBlock.ToString())
            foreach ($a in $argsCopy) { $null = $ps.AddArgument($a) }
            return [TestPilotConnectedJob]::new($ps, 'MockInvokeCommand')
        }
        Mock Remove-PSSession -RemoveParameterType Session { }

        $cred = [pscredential]::new('offline', (ConvertTo-SecureString 'offline' -AsPlainText -Force))
        $result = Invoke-CtsPilotConnectedLaunch `
            -Approval $approval `
            -Credential $cred `
            -RequireMachineScope $false `
            -EnrollmentRegistryPath $case.Singleton `
            -ServerPort $port `
            -ClientProbePort $port `
            -LeaseDurationMs 12000 `
            -MaxLeaseMs 30000 `
            -MaxListenerAgeMs 6000 `
            -MonitorTimeoutMs 45000 `
            -PollIntervalMs 150 `
            -GracefulStopTimeoutMs 500 `
            -PowerShellPath $script:CurrentEditionExe `
            -ReconcileSigner $reg.Signer

        $result.Outcome | Should -BeExactly 'Completed' -Because "LossReason=$($result.LossReason)"
        $result.LossLatched | Should -BeFalse
        $result.Server.childExitCode | Should -Be 0
        $result.Client.childExitCode | Should -Be 0
        $result.Server.reason | Should -BeExactly 'Exited'
        $result.Client.reason | Should -BeExactly 'Exited'
        $result.Server.selfFenced | Should -BeTrue
        $result.Client.selfFenced | Should -BeTrue
        $result.Reconciliation.Status | Should -BeExactly 'Reconciled'

        $srvResJson = Get-Content -LiteralPath (Join-Path $guestRunDir 'Server\bundle\guardian-result.json') -Raw | ConvertFrom-Json
        $cliResJson = Get-Content -LiteralPath (Join-Path $guestRunDir 'Client\bundle\guardian-result.json') -Raw | ConvertFrom-Json
        $srvResJson.Reason | Should -BeExactly 'Exited'
        $cliResJson.Reason | Should -BeExactly 'Exited'
        $srvResJson.ChildExitCode | Should -Be 0
        $cliResJson.ChildExitCode | Should -Be 0
        Assert-TestProcessNotRunning -ProcessId ([uint32]$srvResJson.ChildProcessId)
        Assert-TestProcessNotRunning -ProcessId ([uint32]$cliResJson.ChildProcessId)
        Assert-TestProcessNotRunning -ProcessId ([uint32]$srvResJson.GuardianProcessId)
        Assert-TestProcessNotRunning -ProcessId ([uint32]$cliResJson.GuardianProcessId)

        (Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton).Disposition | Should -BeExactly 'Idle'
    }

    It 'BS19: removes the Direct session whose boot-identity probe failed' {
        $launch = Initialize-TestOfflineConnectedLaunch
        Mock Invoke-CtsGuestCommand {
            param($GuestSession, $ScriptBlock, $ArgumentList, $Operation)
            if ($GuestSession.VMName -ceq 'ctsRel-LocalC') { throw 'CTS-TEST-PROBE-FAILURE' }
            return [pscustomobject]@{
                ComputerName = $GuestSession.VMName
                MachineGuid  = $global:CtsTestConnectedMockState.MachineIds[$GuestSession.VMName]
                BootUtc      = '2026-12-23T00:00:00.0000000Z'
            }
        }

        $text = try { ConvertTo-Json -InputObject (Invoke-CtsPilotConnectedLaunch @launch) -Depth 15 } catch { "$_" }

        $text | Should -Match 'CTS-TEST-PROBE-FAILURE'
        $global:CtsTestConnectedMockState.RemovedRoles | Should -Contain 'Client'
    }

    It 'BS20: releases the guardian stdout stream when <Name> fails' -ForEach @(
        @{ Name = 'opening the stderr stream'; BlockStderr = $true }
        @{ Name = 'Process.Start'; BlockStderr = $false }
    ) {
        $bundleDir = Join-Path $case.Work 'bs20'
        $null = [IO.Directory]::CreateDirectory($bundleDir)
        if ($BlockStderr) { [IO.File]::WriteAllText((Join-Path $bundleDir 'guardian-stderr.txt'), 'existing') }
        $rs = [runspacefactory]::CreateRunspace()
        $rs.Open()
        $case.Runspaces.Add($rs)
        Mock Invoke-Command -RemoveParameterType Session {
            param($Session, $ScriptBlock, $ArgumentList, [switch]$AsJob)
            $ps = [powershell]::Create()
            $ps.Runspace = $Session.Runspace
            $null = $ps.AddScript($ScriptBlock.ToString())
            foreach ($a in @($ArgumentList)) { $null = $ps.AddArgument($a) }
            $case.Disposables.Add($ps)
            return [TestPilotConnectedJob]::new($ps, 'MockInvokeCommand')
        }
        $exe = if ($BlockStderr) { $script:CurrentEditionExe } else { Join-Path $bundleDir 'missing.exe' }

        {
            Start-CtsPilotConnectedGuestGuardian -GuestSession @{ Session = [pscustomobject]@{ Runspace = $rs } } `
                -GuardianScriptPath (Join-Path $bundleDir 'guardian.ps1') -SpecPath (Join-Path $bundleDir 'guardian-spec.json') `
                -PipeName ('cts-bs20-' + [guid]::NewGuid().ToString('N')) -PowerShellPath $exe -TimeoutSeconds 30
        } | Should -Throw

        # No garbage collection before this: a leaked stream still holds the file open here.
        try {
            {
                [IO.File]::Open((Join-Path $bundleDir 'guardian-stdout.txt'), [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None).Dispose()
            } | Should -Not -Throw
        }
        finally {
            Close-TestRunspaceStream -Runspace $rs
        }
    }

    It 'BS20: stops the guardian process when setup after Process.Start fails' {
        $bundleDir = Join-Path $case.Work 'bs20-proc'
        $null = [IO.Directory]::CreateDirectory($bundleDir)
        $leaf = 'guardian-' + [guid]::NewGuid().ToString('N') + '.ps1'
        [IO.File]::WriteAllText((Join-Path $bundleDir $leaf), 'Start-Sleep -Seconds 30')
        $rs = [runspacefactory]::CreateRunspace()
        $rs.Open()
        $case.Runspaces.Add($rs)
        Mock Invoke-Command -RemoveParameterType Session {
            param($Session, $ScriptBlock, $ArgumentList, [switch]$AsJob)
            $ps = [powershell]::Create()
            $ps.Runspace = $Session.Runspace
            $null = $ps.AddScript($ScriptBlock.ToString())
            foreach ($a in @($ArgumentList)) { $null = $ps.AddArgument($a) }
            $case.Disposables.Add($ps)
            return [TestPilotConnectedJob]::new($ps, 'MockInvokeCommand')
        }
        $findGuardians = { @(Get-CimInstance Win32_Process -Filter "CommandLine LIKE '%$leaf%'") }

        try {
            # The pipe name 'anonymous' is reserved, so the client pipe constructor throws after the process has started.
            {
                Start-CtsPilotConnectedGuestGuardian -GuestSession @{ Session = [pscustomobject]@{ Runspace = $rs } } `
                    -GuardianScriptPath (Join-Path $bundleDir $leaf) -SpecPath (Join-Path $bundleDir 'guardian-spec.json') `
                    -PipeName 'anonymous' -PowerShellPath $script:CurrentEditionExe -TimeoutSeconds 30
            } | Should -Throw
            [IO.File]::Exists((Join-Path $bundleDir 'guardian-stdout.txt')) | Should -BeTrue -Because 'the failure must come after the streams and process are created'

            $sw = [Diagnostics.Stopwatch]::StartNew()
            while (@(& $findGuardians).Count -gt 0 -and $sw.ElapsedMilliseconds -lt 5000) { Start-Sleep -Milliseconds 100 }
            @(& $findGuardians).Count | Should -Be 0
        }
        finally {
            foreach ($p in @(& $findGuardians)) { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }
            Close-TestRunspaceStream -Runspace $rs
        }
    }

    It 'BS20: the host stops a guest-registered guardian when <Name>' -ForEach @(
        @{ Name = 'the start job fails'; Mode = 'JobFailed'; Expected = '*did not complete: Job state Failed*' }
        @{ Name = 'the start job times out'; Mode = 'Timeout'; Expected = '*timed out after*' }
        @{ Name = 'the host watchdog fires'; Mode = 'Watchdog'; Expected = '*CTS-TEST-HOST-LOSS*' }
    ) {
        $bundleDir = Join-Path $case.Work 'bs20-host'
        $null = [IO.Directory]::CreateDirectory($bundleDir)
        $leaf = 'guardian-' + [guid]::NewGuid().ToString('N') + '.ps1'
        $pipeName = 'cts-bs20-host-' + [guid]::NewGuid().ToString('N')
        # Stands in for the guardian: serves the pipe and exits when the guest side closes it.
        [IO.File]::WriteAllText((Join-Path $bundleDir $leaf), @"
param([string]`$SpecPath)
`$pipe = [IO.Pipes.NamedPipeServerStream]::new('$pipeName', [IO.Pipes.PipeDirection]::InOut)
if (`$pipe.WaitForConnectionAsync().Wait(30000)) { `$null = `$pipe.ReadByteAsync().Wait(60000) }
"@)
        $rs = [runspacefactory]::CreateRunspace()
        $rs.Open()
        $case.Runspaces.Add($rs)
        $state = @{ Mode = $Mode; Registered = $null }
        $countGuestGuardians = {
            $ps = [powershell]::Create()
            $ps.Runspace = $rs
            try { @($ps.AddScript('if ($global:CtsConnectedGuardians) { @($global:CtsConnectedGuardians.Keys) }').Invoke()).Count }
            finally { $ps.Dispose() }
        }
        Mock Invoke-Command -RemoveParameterType Session {
            param($Session, $ScriptBlock, $ArgumentList, [switch]$AsJob)
            $ps = [powershell]::Create()
            $ps.Runspace = $Session.Runspace
            $null = $ps.AddScript($ScriptBlock.ToString())
            foreach ($a in @($ArgumentList)) { $null = $ps.AddArgument($a) }
            $case.Disposables.Add($ps)
            if (@($ArgumentList).Count -eq 1) { return [TestPilotConnectedJob]::new($ps, 'MockInvokeCommand') }

            # Start script: let the guest finish registering, then make the host's view of the job fail.
            $null = $ps.Invoke()
            $state.Registered = & $countGuestGuardians
            $hostView = [powershell]::Create()
            $case.Disposables.Add($hostView)
            $null = $hostView.AddScript($(if ($state.Mode -ceq 'JobFailed') { "throw 'CTS-TEST-START-JOB-FAILED'" } else { 'Start-Sleep -Seconds 20' }))
            return [TestPilotConnectedJob]::new($hostView, 'MockInvokeCommand')
        }
        $monitor = if ($Mode -ceq 'Watchdog') { [pscustomobject]@{ IsLost = $true; LossReason = 'CTS-TEST-HOST-LOSS' } } else { $null }
        $timeout = if ($Mode -ceq 'Timeout') { 2 } else { 30 }
        $findGuardians = { @(Get-CimInstance Win32_Process -Filter "CommandLine LIKE '%$leaf%'") }

        try {
            {
                Start-CtsPilotConnectedGuestGuardian -GuestSession @{ Session = [pscustomobject]@{ Runspace = $rs } } `
                    -GuardianScriptPath (Join-Path $bundleDir $leaf) -SpecPath (Join-Path $bundleDir 'guardian-spec.json') `
                    -PipeName $pipeName -PowerShellPath $script:CurrentEditionExe -TimeoutSeconds $timeout -HostMonitor $monitor
            } | Should -Throw -ExpectedMessage $Expected

            $state.Registered | Should -Be 1 -Because 'the guest must have registered the guardian before the host saw the failure'
            & $countGuestGuardians | Should -Be 0
            $sw = [Diagnostics.Stopwatch]::StartNew()
            while (@(& $findGuardians).Count -gt 0 -and $sw.ElapsedMilliseconds -lt 5000) { Start-Sleep -Milliseconds 100 }
            @(& $findGuardians).Count | Should -Be 0
        }
        finally {
            foreach ($p in @(& $findGuardians)) { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }
            Close-TestRunspaceStream -Runspace $rs
        }
    }

    It 'BS36: the guardian reports StopDelivered=<Delivered> when the arbitrator stop attempt <Name>, on every path' -ForEach @(
        # Each entry is the first RequestStop call: 'Throws' or '<Outcome>:<StopDelivery>'.
        @{ Name = 'did not deliver'; Delivered = $false
            Attempts = 'Throws', 'StopUnknown:Unknown', 'Disposed:NotRequested', 'IdentityMismatch:NotRequested', 'AlreadyReserved:Unknown' }
        @{ Name = 'delivered or found the child exited'; Delivered = $true
            Attempts = 'StopDelivered:Delivered', 'AlreadyExited:NotRequested', 'AlreadyReserved:Delivered' }
    ) {
        # A child process runs the guardian's own stop code against a real ResumeArbitrator. The fake handle types
        # carry the names PublishRetainedHandle requires. Only the arbitrator's attempt (the first call) can deliver;
        # later calls answer as PilotOriginalProcessHandle.RequestStop would after that first result.
        $child = @'
$ErrorActionPreference = 'Stop'
foreach ($f in 'PilotCustodyNative', 'PilotFiniteFence', 'PilotSuspendedLaunch') {
    . (Join-Path '__SRC__' "$f.ps1")
}
$null = New-CtsPilotSuspendedResumeArbitrator
Add-Type -TypeDefinition @"
public enum PilotGuestReservationOutcome { LeaseValid, Expired }
namespace CtsReliability
{
    public enum PilotOriginalProcessDelivery { NotRequested, Unknown, Delivered }
    public enum PilotOriginalProcessOutcome { StopDelivered, StopUnknown, AlreadyReserved, AlreadyExited, IdentityMismatch, Disposed }
    public sealed class PilotOriginalProcessIdentity { }
    public sealed class FakeResult
    {
        public PilotOriginalProcessDelivery StopDelivery { get; set; }
        public PilotOriginalProcessOutcome Outcome { get; set; }
        public bool OriginalExitObserved { get; set; }
        public uint ExitCode { get; set; }
    }
    public sealed class PilotOriginalProcessHandle
    {
        public string Attempt;
        public bool ExitsAfterFirstObserve;
        private int stops;
        private int observes;
        private readonly PilotOriginalProcessIdentity identity = new PilotOriginalProcessIdentity();
        public PilotOriginalProcessIdentity Identity { get { return identity; } }
        public FakeResult Observe(PilotOriginalProcessIdentity expected)
        {
            // Ends the forced fallback's 10 s exit wait once it has decided.
            if (!ExitsAfterFirstObserve && stops > 1) { throw new System.InvalidOperationException("CTS-TEST-NEVER-EXITS"); }
            return new FakeResult { OriginalExitObserved = ExitsAfterFirstObserve && observes++ > 0 };
        }
        public FakeResult RequestStop(PilotOriginalProcessIdentity expected, uint exitCode)
        {
            bool first = stops++ == 0;
            if (Attempt == "Throws")
            {
                if (first) { throw new System.InvalidOperationException("CTS-TEST-STOP-THROWS"); }
                return Result(PilotOriginalProcessOutcome.AlreadyReserved, PilotOriginalProcessDelivery.Unknown);
            }
            string[] parts = Attempt.Split(':');
            var outcome = (PilotOriginalProcessOutcome)System.Enum.Parse(typeof(PilotOriginalProcessOutcome), parts[0]);
            var delivery = (PilotOriginalProcessDelivery)System.Enum.Parse(typeof(PilotOriginalProcessDelivery), parts[1]);
            if (!first && (outcome == PilotOriginalProcessOutcome.StopDelivered || outcome == PilotOriginalProcessOutcome.StopUnknown))
            {
                outcome = PilotOriginalProcessOutcome.AlreadyReserved;
            }
            return Result(outcome, delivery);
        }
        private static FakeResult Result(PilotOriginalProcessOutcome outcome, PilotOriginalProcessDelivery delivery)
        {
            return new FakeResult { Outcome = outcome, StopDelivery = delivery };
        }
    }
}
"@

$ast = [System.Management.Automation.Language.Parser]::ParseFile('__GUARDIAN__', [ref]$null, [ref]$null)
$functions = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $n.Name -in 'Test-CtsGuardianStopIssued', 'Invoke-GracefulAndForcedStop', 'ConvertTo-SignedInt32' }, $false)
foreach ($fn in $functions) { . ([scriptblock]::Create($fn.Extent.Text)) }

$switch = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.SwitchStatementAst] -and
        @($n.Clauses | ForEach-Object { $_.Item1.Extent.Text }) -contains "'PollStatus'" }, $true)
$clause = @{}
foreach ($c in $switch.Clauses) {
    $text = $c.Item2.Extent.Text
    $clause[$c.Item1.Value] = [scriptblock]::Create($text.Substring(1, $text.Length - 2))
}
$outerTry = $ast.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.TryStatementAst] } | Select-Object -Last 1
$cleanup = [scriptblock]::Create(($outerTry.Finally.Statements |
        Where-Object { $_.Extent.Text -like 'if ($null -ne $originalHandle)*' }).Extent.Text)

function Send-GuardianMessage { param($Writer, $Message) $script:sent = $Message }
function New-AuthEnvelope { param($FrameType, $Body) $Body }

function New-Fixture([bool]$ExitsAfterFirstObserve) {
    $h = [CtsReliability.PilotOriginalProcessHandle]::new()
    $h.Attempt = $attempt
    $h.ExitsAfterFirstObserve = $ExitsAfterFirstObserve
    $a = New-CtsPilotSuspendedResumeArbitrator
    $a.PublishRetainedHandle($h)
    [pscustomobject]@{ Handle = $h; Arbitrator = $a }
}

$all = [ordered]@{}
foreach ($attempt in '__ATTEMPTS__' -split ',') {
$result = [ordered]@{}

# Graceful stop falling back to the forced stop; the child never exits, so the function throws after it decides.
$f = New-Fixture $false
$script:originalHandle = $f.Handle
$script:arbitrator = $f.Arbitrator
$script:stopDelivered = $false
$spec = @{ gracefulStopTimeoutMs = 100 }
try { Invoke-GracefulAndForcedStop -StopReason 'test' } catch { if ("$_" -notlike '*CTS-TEST-NEVER-EXITS*') { throw } }
$result.ForcedFallback = $script:stopDelivered

$f = New-Fixture $true
$result.ForceStopChild = & {
    $originalHandle = $f.Handle; $arbitrator = $f.Arbitrator
    $stopDelivered = $false; $reason = 'GuardianError'; $body = @{ mode = 'Force'; reason = 'test' }
    . $clause['StopChild']
    $script:sent.stopDelivered
}

# PollStatus: loss seen by the deadline monitor (which has already triggered the arbitrator).
$f = New-Fixture $false
$null = $f.Arbitrator.TryTriggerWatchdogLoss('test')
$result.PollDeadline = & {
    $originalHandle = $null; $guard = $null; $arbitrator = $f.Arbitrator
    $stopDelivered = $false; $stopRequested = $false
    $deadlineMonitor = [pscustomobject]@{ LossReason = 'LeaseExpired' }
    $deadlineMonitor | Add-Member -MemberType ScriptMethod -Name CheckNow -Value { $false }
    . $clause['PollStatus']
    $script:sent.stopDelivered
}

# PollStatus: loss seen by the reservation guard tick.
$f = New-Fixture $false
$result.PollGuard = & {
    $originalHandle = $null; $deadlineMonitor = $null; $arbitrator = $f.Arbitrator
    $stopDelivered = $false; $stopRequested = $false
    $guard = [pscustomobject]@{}
    $guard | Add-Member -MemberType ScriptMethod -Name Tick -Value { [pscustomobject]@{ Outcome = [PilotGuestReservationOutcome]::Expired; Reason = 'test' } }
    . $clause['PollStatus']
    $script:sent.stopDelivered
}

$f = New-Fixture $true
$result.FinalCleanup = & {
    $originalHandle = $f.Handle; $arbitrator = $f.Arbitrator
    $stopDelivered = $false; $reason = 'test'
    . $cleanup
    $stopDelivered
}
$all[$attempt] = $result
}
$all | ConvertTo-Json -Compress
'@
        $src = $script:SrcRoot.Replace("'", "''")
        $guardian = $script:GuardianScriptPath.Replace("'", "''")
        $childPath = Join-Path $case.Work 'bs36-guardian.ps1'
        [IO.File]::WriteAllText($childPath, $child.Replace('__SRC__', $src).Replace('__GUARDIAN__', $guardian).Replace('__ATTEMPTS__', $Attempts -join ','))

        $output = & $script:CurrentEditionExe -NoLogo -NoProfile -NonInteractive -File $childPath
        $LASTEXITCODE | Should -Be 0 -Because ($output -join "`n")

        $expected = [ordered]@{}
        foreach ($attempt in $Attempts) {
            $expected[$attempt] = [ordered]@{}
            foreach ($path in 'ForcedFallback', 'ForceStopChild', 'PollDeadline', 'PollGuard', 'FinalCleanup') {
                $expected[$attempt][$path] = $Delivered
            }
        }
        # Keyed by the arbitrator attempt; a mismatch shows every path.
        @($output)[-1] | Should -BeExactly ($expected | ConvertTo-Json -Compress)
    }

    It 'V-02: PollStatus keeps StopDelivered true when loss is seen by the <Loss>' -ForEach @(
        @{ Loss = 'deadline monitor' }
        @{ Loss = 'reservation guard tick' }
    ) {
        # Runs the guardian's own PollStatus clause after an earlier stop already proved delivery, while the
        # arbitrator has no delivery outcome of its own.
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:GuardianScriptPath, [ref]$null, [ref]$null)
        $helper = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
                $n.Name -eq 'Test-CtsGuardianStopIssued' }, $false)
        . ([scriptblock]::Create($helper.Extent.Text))
        $switch = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.SwitchStatementAst] -and
                @($n.Clauses | ForEach-Object { $_.Item1.Extent.Text }) -contains "'PollStatus'" }, $true)
        $text = ($switch.Clauses | Where-Object { $_.Item1.Value -eq 'PollStatus' }).Item2.Extent.Text
        $pollStatus = [scriptblock]::Create($text.Substring(1, $text.Length - 2))
        function Send-GuardianMessage { param($Writer, $Message) $script:PollSent = $Message }
        function New-AuthEnvelope { param($FrameType, $Body) $Body }

        $arbitrator = [pscustomobject]@{ PostResumeStopIssued = $true; StopOutcome = $null }
        $arbitrator | Add-Member -MemberType ScriptMethod -Name TryTriggerWatchdogLoss -Value { $false }
        $originalHandle = $null; $deadlineMonitor = $null; $guard = $null
        if ($Loss -eq 'deadline monitor') {
            $deadlineMonitor = [pscustomobject]@{ LossReason = 'LeaseExpired' }
            $deadlineMonitor | Add-Member -MemberType ScriptMethod -Name CheckNow -Value { $false }
        }
        else {
            $guard = [pscustomobject]@{}
            $guard | Add-Member -MemberType ScriptMethod -Name Tick -Value {
                [pscustomobject]@{ Outcome = [PilotGuestReservationOutcome]::Lost; Reason = 'test' }
            }
        }
        $stopDelivered = $true; $stopRequested = $true
        $script:PollSent = $null

        . $pollStatus

        $script:PollSent.lost | Should -BeTrue
        $script:PollSent.stopDelivered | Should -BeTrue
    }

    It 'BS29: records a failed CleanCompletionObserved observation without changing the run outcome' {
        $launch = Initialize-TestOfflineConnectedLaunch
        $script:OriginalAdmission = (Get-Command Invoke-CtsPilotAnchoredAdmission -CommandType Function).ScriptBlock
        Mock Invoke-CtsPilotAnchoredAdmission { & $script:OriginalAdmission @PesterBoundParameters }
        Mock Invoke-CtsPilotAnchoredAdmission { throw 'CTS-TEST-CLEAN-OBSERVE-FAILURE' } -ParameterFilter {
            $Operation -ceq 'Observe' -and $Data.Kind -ceq 'CleanCompletionObserved'
        }

        $result = Invoke-CtsPilotConnectedLaunch @launch

        Should -Invoke Invoke-CtsPilotAnchoredAdmission -Times 1 -Exactly -ParameterFilter {
            $Operation -ceq 'Observe' -and $Data.Kind -ceq 'CleanCompletionObserved'
        }
        $result.Outcome | Should -BeExactly 'Completed' -Because "LossReason=$($result.LossReason)"
        $result.LossLatched | Should -BeFalse
        (ConvertTo-Json -InputObject $result -Depth 15) | Should -Match 'CTS-TEST-CLEAN-OBSERVE-FAILURE'
    }

    It 'host supervisor joins argv with ConvertTo-CtsWindowsCommandLine: the spaced and quoted client argv reaches the child exactly and the signed spec hash matches the guardian rebuild' {
        $storeDir = Join-Path $case.Work 'host-store'
        $hostRunDir = Join-Path $case.Work 'host-run'
        $guestRunDir = Join-Path $case.Work 'guest-run'
        $null = [IO.Directory]::CreateDirectory($guestRunDir)
        Set-TestProtectedDirAcl -Path $guestRunDir

        $kn = 'ctsPilotAuth-' + [guid]::NewGuid().ToString('N')
        $case.KeyNames.Add($kn)
        $case.Singletons.Add($case.Singleton)
        $reg = Register-CtsPilotConnectedHost -HostStoreDirectory $storeDir -RequireMachineScope $false `
            -EnrollmentRegistryPath $case.Singleton -AuthorityKeyName $kn
        $case.AnchorPaths.Add($reg.RegistryAnchorPath)
        $case.Disposables.Add($reg.Signer)

        $port = Get-FreeLoopbackPort
        $echo = Join-Path $case.Work 'host argv echo.txt'
        $echoSrv = Join-Path $case.Work 'host srv argv echo.txt'
        $cliArgv = @('--echo-argv', $echo, 'a b', 'q"x', 'trail\', 'sp ace\', '--sleep-ms', '250', '--exit0')
        $srvArgv = @('--echo-argv', $echoSrv, 'srv arg', 'say"hi', 'back\', '--listen', '127.0.0.1', "$port", '--sleep-ms', '2200', '--exit0')
        $approval = New-CtsPilotConnectedExecutionApproval `
            -Signer $reg.Signer -Stage 'Benign' -Channel 'Direct' `
            -RunId ([guid]::NewGuid()) -AttemptId ([guid]::NewGuid()) -Epoch 1L `
            -ServerVMName 'ctsRel-JoinS' -ClientVMName 'ctsRel-JoinC' `
            -ServerAddress '127.0.0.1' -ClientAddress '127.0.0.2' `
            -Executable $script:WorkerExePath -ExpectedSha256 $script:WorkerSha256 `
            -ServerArguments $srvArgv `
            -ClientArguments $cliArgv `
            -HostRunDirectory $hostRunDir -GuestRunDirectory $guestRunDir

        $global:CtsTestConnectedMockState.VmIds = @{ 'ctsRel-JoinS' = [guid]::NewGuid(); 'ctsRel-JoinC' = [guid]::NewGuid() }
        $global:CtsTestConnectedMockState.MachineIds = @{ 'ctsRel-JoinS' = [guid]::NewGuid().ToString('D'); 'ctsRel-JoinC' = [guid]::NewGuid().ToString('D') }
        $global:CtsTestConnectedMockState.RoleRunspaces = @{}
        foreach ($roleName in @('Server', 'Client')) {
            $rs = [runspacefactory]::CreateRunspace()
            $rs.Open()
            $global:CtsTestConnectedMockState.RoleRunspaces[$roleName] = $rs
            $case.Runspaces.Add($rs)
        }

        Mock Get-VM {
            param($Name)
            $vmKey = [string]@($Name)[0]
            [pscustomobject]@{ Name = $vmKey; Id = $global:CtsTestConnectedMockState.VmIds[$vmKey] }
        }
        Mock New-CtsGuestSession {
            param($VMName, $Channel, $Credential, $LogPath)
            $role = if ($VMName -ceq 'ctsRel-JoinS') { 'Server' } else { 'Client' }
            [pscustomobject]@{
                Channel = $Channel; VMName = $VMName; Target = $VMName; LogPath = $LogPath
                Session = [pscustomobject]@{ Role = $role; VMName = $VMName; Runspace = $global:CtsTestConnectedMockState.RoleRunspaces[$role] }
            }
        }
        Mock Invoke-CtsGuestCommand {
            param($GuestSession, $ScriptBlock, $ArgumentList, $Operation)
            if ($Operation -ceq 'ProbeBootIdentity') {
                return [pscustomobject]@{
                    ComputerName = $GuestSession.VMName
                    MachineGuid  = $global:CtsTestConnectedMockState.MachineIds[$GuestSession.VMName]
                    BootUtc      = '2026-12-23T00:00:00.0000000Z'
                }
            }
            throw "Unexpected Invoke-CtsGuestCommand operation: $Operation"
        }
        Mock Invoke-Command -RemoveParameterType Session {
            param($Session, $ScriptBlock, $ArgumentList, [switch]$AsJob)
            $argsCopy = @($ArgumentList)
            if ($argsCopy.Count -eq 11 -and $argsCopy[2] -is [hashtable] -and $argsCopy[2].ContainsKey('PilotConnectedGuardian.ps1')) {
                $argsCopy[0] = Join-Path ([string]$argsCopy[0]) $Session.Role
            }
            $ps = [powershell]::Create()
            $ps.Runspace = $Session.Runspace
            $null = $ps.AddScript($ScriptBlock.ToString())
            foreach ($a in $argsCopy) { $null = $ps.AddArgument($a) }
            return [TestPilotConnectedJob]::new($ps, 'MockInvokeCommand')
        }
        Mock Remove-PSSession -RemoveParameterType Session { }

        $cred = [pscredential]::new('offline', (ConvertTo-SecureString 'offline' -AsPlainText -Force))
        $result = Invoke-CtsPilotConnectedLaunch -Approval $approval -Credential $cred -RequireMachineScope $false `
            -EnrollmentRegistryPath $case.Singleton -ServerPort $port -ClientProbePort $port `
            -LeaseDurationMs 12000 -MaxLeaseMs 30000 -MaxListenerAgeMs 6000 -MonitorTimeoutMs 45000 -PollIntervalMs 150 `
            -GracefulStopTimeoutMs 500 -PowerShellPath $script:CurrentEditionExe -ReconcileSigner $reg.Signer

        # A hash computed over a different join string than the guardian rebuilds would be refused (LaunchSpec SHA-256 mismatch) and never reach Completed.
        $result.Outcome | Should -BeExactly 'Completed' -Because "LossReason=$($result.LossReason)"
        $result.Client.childExitCode | Should -Be 0
        $got = @([IO.File]::ReadAllLines($echo, [Text.UTF8Encoding]::new($false)))
        $got.Count | Should -Be $cliArgv.Count
        for ($i = 0; $i -lt $cliArgv.Count; $i++) { $got[$i] | Should -BeExactly $cliArgv[$i] -Because "argv[$i]" }
        $gotSrv = @([IO.File]::ReadAllLines($echoSrv, [Text.UTF8Encoding]::new($false)))
        $gotSrv.Count | Should -Be $srvArgv.Count
        for ($i = 0; $i -lt $srvArgv.Count; $i++) { $gotSrv[$i] | Should -BeExactly $srvArgv[$i] -Because "server argv[$i]" }
    }

    It 'executes clean exit over Stdio guardian transport and writes SelfFenced guardian-result.json' {
        $bundle = New-StagedGuardianBundle -RootDir $case.Work -Role 'Server' -PipeMode 'Stdio' -Arguments @('--exit0')
        $tr = Start-LocalGuardianTransport -Bundle $bundle
        $tr.ReadyMessage.type | Should -BeExactly 'Ready'
        $tr.ReadyMessage.selfFenced | Should -BeTrue

        $authReady = Invoke-CtsPilotConnectedAuthHandshake -HostAuthSession $bundle.HostAuth -Token 'stdio' -TimeoutSeconds 15 -LocalConnection $tr.LocalConnection
        $authReady.selfFenced | Should -BeTrue

        $claim = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $bundle.HostAuth -FrameType 'Claim' `
            -Body @{ hostUseReceipt = $bundle.HostUseReceipt; leaseDurationMs = 15000 } `
            -Token 'stdio' -TimeoutSeconds 15 -LocalConnection $tr.LocalConnection
        $claim.FrameType | Should -BeExactly 'Claimed'
        $claim.Body.claimed | Should -BeTrue

        $launch = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $bundle.HostAuth -FrameType 'SpendAndLaunch' `
            -Body @{
                startId        = ([guid]$bundle.HostUseReceipt.RecordId).ToString('D')
                childPin       = ([guid]::NewGuid()).ToString('D')
                hostUseReceipt = $bundle.HostUseReceipt
            } `
            -Token 'stdio' -TimeoutSeconds 15 -LocalConnection $tr.LocalConnection
        $launch.FrameType | Should -BeExactly 'ChildStarted'
        $case.Pids.Add([uint32]$launch.Body.childProcessId)

        $sw = [Diagnostics.Stopwatch]::StartNew()
        $status = $null
        while ($sw.ElapsedMilliseconds -lt 10000) {
            $poll = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $bundle.HostAuth -FrameType 'PollStatus' -Body @{} `
                -Token 'stdio' -TimeoutSeconds 15 -LocalConnection $tr.LocalConnection
            if ($poll.Body.exited) { $status = $poll.Body; break }
            Start-Sleep -Milliseconds 50
        }
        $status | Should -Not -BeNullOrEmpty
        $status.childExitCode | Should -Be 0
        $status.reason | Should -BeExactly 'Exited'

        $final = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $bundle.HostAuth -FrameType 'Shutdown' -Body @{} `
            -Token 'stdio' -TimeoutSeconds 15 -LocalConnection $tr.LocalConnection
        $final.FrameType | Should -BeExactly 'FinalResult'
        $final.Body.Reason | Should -BeExactly 'Exited'
        $final.Body.ChildExitCode | Should -Be 0

        $tr.Process.WaitForExit(10000) | Should -BeTrue
        $tr.Process.ExitCode | Should -Be 0
        Assert-TestProcessNotRunning -ProcessId ([uint32]$launch.Body.childProcessId)
    }

    It 'enforces bounded stop (--sleep-ms 60000) with graceful + forced RequestStop fallback and unlocks only after signed reconciliation' {
        # Part A: Graceful stop via named exit event over NamedPipe
        $evName = 'Local\ctsPilotGraceful-' + [guid]::NewGuid().ToString('N')
        $graceMarker = Join-Path $case.Work 'graceful-ready.marker'
        $bundleGrace = New-StagedGuardianBundle -RootDir $case.Work -Role 'Server' -PipeMode 'NamedPipe' `
            -Arguments @('--marker', $graceMarker, '--sleep-ms', '60000', '--exit-event', $evName) `
            -GracefulStopEventName $evName -GracefulStopTimeoutMs 3000
        $trG = Start-LocalGuardianTransport -Bundle $bundleGrace
        $null = Invoke-CtsPilotConnectedAuthHandshake -HostAuthSession $bundleGrace.HostAuth -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $trG.LocalConnection
        $null = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $bundleGrace.HostAuth -FrameType 'Claim' `
            -Body @{ hostUseReceipt = $bundleGrace.HostUseReceipt; leaseDurationMs = 20000 } `
            -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $trG.LocalConnection
        $lG = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $bundleGrace.HostAuth -FrameType 'SpendAndLaunch' `
            -Body @{ startId = ([guid]$bundleGrace.HostUseReceipt.RecordId).ToString('D'); childPin = ([guid]::NewGuid()).ToString('D'); hostUseReceipt = $bundleGrace.HostUseReceipt } `
            -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $trG.LocalConnection
        $case.Pids.Add([uint32]$lG.Body.childProcessId)

        $swWaitGrace = [Diagnostics.Stopwatch]::StartNew()
        while (-not [IO.File]::Exists($graceMarker) -and $swWaitGrace.ElapsedMilliseconds -lt 5000) {
            Start-Sleep -Milliseconds 25
        }
        [IO.File]::Exists($graceMarker) | Should -BeTrue

        $stopG = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $bundleGrace.HostAuth -FrameType 'StopChild' `
            -Body @{ mode = 'Graceful'; reason = 'StopRequested' } -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $trG.LocalConnection
        $stopG.Body.stopRequested | Should -BeTrue
        $stopG.Body.stopDelivered | Should -BeTrue
        $stopG.Body.childExitCode | Should -Be 0
        $null = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $bundleGrace.HostAuth -FrameType 'Shutdown' -Body @{} `
            -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $trG.LocalConnection
        $trG.Process.WaitForExit(10000) | Should -BeTrue
        Assert-TestProcessNotRunning -ProcessId ([uint32]$lG.Body.childProcessId)

        # Part B: Forced RequestStop fallback + Blocked host store + signed reconciliation via Invoke-CtsPilotConnectedLaunch
        $storeDir = Join-Path $case.Work 'host-store-stop'
        $hostRunDir = Join-Path $case.Work 'host-run-stop'
        $guestRunDir = Join-Path $case.Work 'guest-run-stop'
        $null = [IO.Directory]::CreateDirectory($guestRunDir)
        Set-TestProtectedDirAcl -Path $guestRunDir

        $kn = 'ctsPilotAuth-' + [guid]::NewGuid().ToString('N')
        $case.KeyNames.Add($kn)
        $case.Singletons.Add($case.Singleton)
        $reg = Register-CtsPilotConnectedHost -HostStoreDirectory $storeDir -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton -AuthorityKeyName $kn
        $case.AnchorPaths.Add($reg.RegistryAnchorPath)
        $case.Disposables.Add($reg.Signer)

        $port = Get-FreeLoopbackPort
        $runId = [guid]::NewGuid()
        $attemptId = [guid]::NewGuid()
        $approval = New-CtsPilotConnectedExecutionApproval `
            -Signer $reg.Signer -Stage 'BinaryCutoff' -Channel 'Direct' `
            -RunId $runId -AttemptId $attemptId -Epoch 1L `
            -ServerVMName 'ctsRel-StopS' -ClientVMName 'ctsRel-StopC' `
            -ServerAddress '127.0.0.1' -ClientAddress '127.0.0.2' `
            -Executable $script:WorkerExePath -ExpectedSha256 $script:WorkerSha256 `
            -ServerArguments @('--listen', '127.0.0.1', "$port", '--sleep-ms', '60000', '--ignore-ctrl-break') `
            -ClientArguments @('--sleep-ms', '60000', '--ignore-ctrl-break') `
            -HostRunDirectory $hostRunDir -GuestRunDirectory $guestRunDir

        $global:CtsTestConnectedMockState.VmIds = @{ 'ctsRel-StopS' = [guid]::NewGuid(); 'ctsRel-StopC' = [guid]::NewGuid() }
        $global:CtsTestConnectedMockState.MachineIds = @{ 'ctsRel-StopS' = [guid]::NewGuid().ToString('D'); 'ctsRel-StopC' = [guid]::NewGuid().ToString('D') }
        $global:CtsTestConnectedMockState.RoleRunspaces = @{}
        foreach ($roleName in @('Server', 'Client')) {
            $rs = [runspacefactory]::CreateRunspace(); $rs.Open()
            $global:CtsTestConnectedMockState.RoleRunspaces[$roleName] = $rs
            $case.Runspaces.Add($rs)
        }
        Mock Get-VM {
            param($Name)
            $vmKey = [string]@($Name)[0]
            [pscustomobject]@{ Name = $vmKey; Id = $global:CtsTestConnectedMockState.VmIds[$vmKey] }
        }
        Mock New-CtsGuestSession {
            param($VMName, $Channel, $Credential, $LogPath)
            $role = if ($VMName -ceq 'ctsRel-StopS') { 'Server' } else { 'Client' }
            [pscustomobject]@{ Channel = $Channel; VMName = $VMName; Target = $VMName; LogPath = $LogPath; Session = [pscustomobject]@{ Role = $role; VMName = $VMName; Runspace = $global:CtsTestConnectedMockState.RoleRunspaces[$role] } }
        }
        Mock Invoke-CtsGuestCommand {
            param($GuestSession, $ScriptBlock, $ArgumentList, $Operation)
            [pscustomobject]@{ ComputerName = $GuestSession.VMName; MachineGuid = $global:CtsTestConnectedMockState.MachineIds[$GuestSession.VMName]; BootUtc = '2026-12-23T00:00:00.0000000Z' }
        }
        Mock Invoke-Command -RemoveParameterType Session {
            param($Session, $ScriptBlock, $ArgumentList, [switch]$AsJob)
            $argsCopy = @($ArgumentList)
            if ($argsCopy.Count -eq 11 -and $argsCopy[2] -is [hashtable] -and $argsCopy[2].ContainsKey('PilotConnectedGuardian.ps1')) {
                $argsCopy[0] = Join-Path ([string]$argsCopy[0]) $Session.Role
            }
            $ps = [powershell]::Create(); $ps.Runspace = $Session.Runspace
            $null = $ps.AddScript($ScriptBlock.ToString())
            foreach ($a in $argsCopy) { $null = $ps.AddArgument($a) }
            return [TestPilotConnectedJob]::new($ps, 'MockInvokeCommand')
        }
        Mock Remove-PSSession -RemoveParameterType Session { }

        $cred = [pscredential]::new('offline', (ConvertTo-SecureString 'offline' -AsPlainText -Force))
        $res = Invoke-CtsPilotConnectedLaunch `
            -Approval $approval -Credential $cred -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton `
            -ServerPort $port -ClientProbePort $port `
            -LeaseDurationMs 30000 -MaxLeaseMs 50000 -MaxListenerAgeMs 12000 `
            -MonitorTimeoutMs 25000 -PollIntervalMs 150 -GracefulStopTimeoutMs 250 `
            -PowerShellPath $script:CurrentEditionExe

        $res.Outcome | Should -BeExactly 'Blocked'
        $res.LossLatched | Should -BeTrue
        $res.Server | Should -Not -BeNullOrEmpty -Because "LossReason=$($res.LossReason)"
        $res.Server.StopRequested | Should -BeTrue -Because "LossReason=$($res.LossReason)"
        $res.Server.StopDelivered | Should -BeTrue
        $res.Client.StopRequested | Should -BeTrue
        $res.Client.StopDelivered | Should -BeTrue
        $res.Server.ChildExitCode | Should -Be 1
        $res.Client.ChildExitCode | Should -Be 1

        Assert-TestProcessNotRunning -ProcessId ([uint32]$res.Server.ChildProcessId)
        Assert-TestProcessNotRunning -ProcessId ([uint32]$res.Client.ChildProcessId)
        (Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton).Disposition | Should -BeExactly 'Blocked'

        Assert-ThrowsCode { Unregister-CtsPilotConnectedHost -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton } 'PilotConnectedHostUnresolvedBlock'
        Assert-ThrowsCode {
            Invoke-CtsPilotConnectedLaunch -Approval $approval -Credential $cred -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton
        } 'PilotConnectedHostUnresolvedBlock'

        $rec = Invoke-CtsPilotConnectedReconciliation -Signer $reg.Signer -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton
        $rec.Status | Should -BeExactly 'Reconciled'
        (Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton).Disposition | Should -BeExactly 'Idle'
    }

    It 'self-fences on guardian lease loss and pipe MonitorLost, refusing restart across host reopen until positive exit + reconciliation' {
        # Part A: Guardian lease expiration self-fences and kills child
        $bundleLease = New-StagedGuardianBundle -RootDir $case.Work -Role 'Server' -PipeMode 'NamedPipe' `
            -Arguments @('--sleep-ms', '60000', '--ignore-ctrl-break') -MaxLeaseMs 5000 -MaxListenerAgeMs 2000
        $trL = Start-LocalGuardianTransport -Bundle $bundleLease
        $null = Invoke-CtsPilotConnectedAuthHandshake -HostAuthSession $bundleLease.HostAuth -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $trL.LocalConnection
        $null = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $bundleLease.HostAuth -FrameType 'Claim' `
            -Body @{ hostUseReceipt = $bundleLease.HostUseReceipt; leaseDurationMs = 2500 } `
            -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $trL.LocalConnection
        $lL = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $bundleLease.HostAuth -FrameType 'SpendAndLaunch' `
            -Body @{ startId = ([guid]$bundleLease.HostUseReceipt.RecordId).ToString('D'); childPin = ([guid]::NewGuid()).ToString('D'); hostUseReceipt = $bundleLease.HostUseReceipt } `
            -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $trL.LocalConnection
        $childPidL = [uint32]$lL.Body.childProcessId
        $case.Pids.Add($childPidL)

        Start-Sleep -Milliseconds 2900
        $pollL = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $bundleLease.HostAuth -FrameType 'PollStatus' -Body @{} `
            -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $trL.LocalConnection
        $pollL.Body.lost | Should -BeTrue
        $pollL.Body.reason | Should -BeExactly 'LeaseExpired'
        $pollL.Body.selfFenced | Should -BeTrue
        $pollL.Body.stopRequested | Should -BeTrue
        $pollL.Body.stopDelivered | Should -BeTrue
        $pollL.Body.exited | Should -BeTrue

        $null = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $bundleLease.HostAuth -FrameType 'Shutdown' -Body @{} `
            -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $trL.LocalConnection
        $trL.Process.WaitForExit(10000) | Should -BeTrue
        $trL.Process.ExitCode | Should -Be 1
        Assert-TestProcessNotRunning -ProcessId $childPidL

        # Part B: Pipe disconnect (MonitorLost) terminates running child in guardian
        $bundlePipe = New-StagedGuardianBundle -RootDir $case.Work -Role 'Server' -PipeMode 'NamedPipe' `
            -Arguments @('--sleep-ms', '60000', '--ignore-ctrl-break') -GracefulStopTimeoutMs 200
        $trP = Start-LocalGuardianTransport -Bundle $bundlePipe
        $null = Invoke-CtsPilotConnectedAuthHandshake -HostAuthSession $bundlePipe.HostAuth -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $trP.LocalConnection
        $null = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $bundlePipe.HostAuth -FrameType 'Claim' `
            -Body @{ hostUseReceipt = $bundlePipe.HostUseReceipt; leaseDurationMs = 20000 } `
            -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $trP.LocalConnection
        $lP = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $bundlePipe.HostAuth -FrameType 'SpendAndLaunch' `
            -Body @{ startId = ([guid]$bundlePipe.HostUseReceipt.RecordId).ToString('D'); childPin = ([guid]::NewGuid()).ToString('D'); hostUseReceipt = $bundlePipe.HostUseReceipt } `
            -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $trP.LocalConnection
        $childPidP = [uint32]$lP.Body.childProcessId
        $case.Pids.Add($childPidP)

        # Simulate monitor/transport drop by closing pipe streams without Shutdown
        $trP.LocalConnection.Writer.Dispose()
        $trP.LocalConnection.Reader.Dispose()
        $trP.PipeClient.Dispose()
        $trP.Process.WaitForExit(15000) | Should -BeTrue
        $trP.Process.ExitCode | Should -Be 1
        Assert-TestProcessNotRunning -ProcessId $childPidP
        $resPipe = Get-Content -LiteralPath (Join-Path $bundlePipe.Staged.BundleDirectory 'guardian-result.json') -Raw | ConvertFrom-Json
        $resPipe.Reason | Should -BeExactly 'MonitorLost'
        $resPipe.StopRequested | Should -BeTrue
        $resPipe.StopDelivered | Should -BeTrue
        $resPipe.SelfFenced | Should -BeTrue

        # Part C: Host reopen (Open-CtsPilotHostAuthorityBinding) sees Blocked and refuses restart until PositiveExit + reconciliation
        $storeDir = Join-Path $case.Work 'host-reopen'
        $kn = 'ctsPilotAuth-' + [guid]::NewGuid().ToString('N')
        $case.KeyNames.Add($kn)
        $case.Singletons.Add($case.Singleton)
        $reg = Register-CtsPilotConnectedHost -HostStoreDirectory $storeDir -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton -AuthorityKeyName $kn
        $case.AnchorPaths.Add($reg.RegistryAnchorPath)
        $case.Disposables.Add($reg.Signer)

        $roles = @(
            @{ Role = 'Server'; Vm = [guid]::NewGuid(); Boot = [guid]::NewGuid(); GuestInstallation = [guid]::NewGuid(); SpecHash = 'A' * 64; ExecutableHash = 'B' * 64; GuardianPin = [guid]::NewGuid() },
            @{ Role = 'Client'; Vm = [guid]::NewGuid(); Boot = [guid]::NewGuid(); GuestInstallation = [guid]::NewGuid(); SpecHash = 'C' * 64; ExecutableHash = 'D' * 64; GuardianPin = [guid]::NewGuid() }
        )
        $runId = [guid]::NewGuid(); $attemptId = [guid]::NewGuid()
        $st = Invoke-CtsPilotAnchoredAdmission -Binding $reg.AuthorityBinding -Operation Start -Data @{ Run = $runId; Attempt = $attemptId; Epoch = 1L; ExpectedRoles = $roles }
        $srvB = $roles[0].Clone(); $srvB.HostInstallation = [guid]$reg.HostInstallation; $srvB.Run = $runId; $srvB.Attempt = $attemptId; $srvB.Epoch = 1L; $srvB.Reservation = [guid]::NewGuid()
        $null = Invoke-CtsPilotAnchoredAdmission -Binding $reg.AuthorityBinding -Operation Reserve -AttemptSession $st.AttemptSession -Data $srvB
        $startId = [guid]::NewGuid()
        $null = Invoke-CtsPilotAnchoredAdmission -Binding $reg.AuthorityBinding -Operation Use -AttemptSession $st.AttemptSession -Data @{ Binding = $srvB; Start = $startId }
        $null = Invoke-CtsPilotAnchoredAdmission -Binding $reg.AuthorityBinding -Operation Observe -Data @{
            Kind = 'Loss'; ObservationId = [guid]::NewGuid(); Run = $runId; Attempt = $attemptId; Epoch = 1L
            Reservation = [guid]::Empty; Start = [guid]::Empty; ChildPin = [guid]::Empty
            Created = 0L; ExitCode = $null; PositiveExitProof = $false; EvidenceDigest = 'E' * 64
        }

        $reopenedBinding = Open-CtsPilotHostAuthorityBinding -RegistryAnchorPath $reg.RegistryAnchorPath -RequireMachineScope $false -ExpectedAuthorityPublicKeySha256 $reg.AuthorityPublicKeySha256
        (Invoke-CtsPilotAnchoredAdmission -Binding $reopenedBinding -Operation Open).Disposition | Should -BeExactly 'Blocked'
        Assert-ThrowsCode { Invoke-CtsPilotConnectedReconciliation -Signer $reg.Signer -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton } 'PilotConnectedHostUnresolvedBlock'

        $cred = [pscredential]::new('offline', (ConvertTo-SecureString 'offline' -AsPlainText -Force))
        $dummyApp = New-CtsPilotConnectedExecutionApproval -Signer $reg.Signer -Stage 'Benign' -Channel 'Direct' `
            -RunId ([guid]::NewGuid()) -AttemptId ([guid]::NewGuid()) -Epoch 2L -ServerVMName 'S' -ClientVMName 'C' `
            -ServerAddress '127.0.0.1' -ClientAddress '127.0.0.2' -Executable $script:WorkerExePath -ExpectedSha256 $script:WorkerSha256 `
            -HostRunDirectory $case.Work -GuestRunDirectory $case.Work
        Assert-ThrowsCode { Invoke-CtsPilotConnectedLaunch -Approval $dummyApp -Credential $cred -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton } 'PilotConnectedHostUnresolvedBlock'

        $childPin = [guid]::NewGuid(); $ft = [DateTime]::UtcNow.ToFileTimeUtc()
        $null = Invoke-CtsPilotAnchoredAdmission -Binding $reopenedBinding -Operation Observe -Data @{
            Kind = 'ChildBound'; ObservationId = [guid]::NewGuid(); Run = $runId; Attempt = $attemptId; Epoch = 1L
            Reservation = $srvB.Reservation; Start = $startId; ChildPin = $childPin; Created = $ft; ExitCode = $null; PositiveExitProof = $false; EvidenceDigest = 'E' * 64
        }
        $null = Invoke-CtsPilotAnchoredAdmission -Binding $reopenedBinding -Operation Observe -Data @{
            Kind = 'PositiveExit'; ObservationId = [guid]::NewGuid(); Run = $runId; Attempt = $attemptId; Epoch = 1L
            Reservation = $srvB.Reservation; Start = $startId; ChildPin = $childPin; Created = $ft; ExitCode = 1; PositiveExitProof = $true; EvidenceDigest = 'E' * 64
        }
        $rec = Invoke-CtsPilotConnectedReconciliation -Signer $reg.Signer -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton
        $rec.Status | Should -BeExactly 'Reconciled'
        (Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton).Disposition | Should -BeExactly 'Idle'
    }

    It 'aborts pre-resume cutoff before ResumeThread, burns reservation.attempt, and rejects single-use replay' {
        $marker = Join-Path $case.Work 'pre-resume-never-ran.marker'
        $bundle = New-StagedGuardianBundle -RootDir $case.Work -Role 'Server' -PipeMode 'NamedPipe' `
            -Arguments @('--marker', $marker, '--exit0') -MaxLeaseMs 5000 -MaxListenerAgeMs 2000
        $tr = Start-LocalGuardianTransport -Bundle $bundle
        $null = Invoke-CtsPilotConnectedAuthHandshake -HostAuthSession $bundle.HostAuth -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $tr.LocalConnection

        # Claim with 1500ms lease and wait 1800ms so deadline expires before SpendAndLaunch / ResumeThread
        $null = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $bundle.HostAuth -FrameType 'Claim' `
            -Body @{ hostUseReceipt = $bundle.HostUseReceipt; leaseDurationMs = 1500 } `
            -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $tr.LocalConnection

        # Wait for lease expiry before SpendAndLaunch
        Start-Sleep -Milliseconds 1800

        {
            Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $bundle.HostAuth -FrameType 'SpendAndLaunch' `
                -Body @{ startId = ([guid]$bundle.HostUseReceipt.RecordId).ToString('D'); childPin = ([guid]::NewGuid()).ToString('D'); hostUseReceipt = $bundle.HostUseReceipt } `
                -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $tr.LocalConnection
        } | Should -Throw

        $tr.Process.WaitForExit(10000) | Should -BeTrue
        $tr.Process.ExitCode | Should -Be 1
        [IO.File]::Exists($marker) | Should -BeFalse

        $resJson = Get-Content -LiteralPath (Join-Path $bundle.Staged.BundleDirectory 'guardian-result.json') -Raw | ConvertFrom-Json
        $resJson.Reason | Should -BeExactly 'LeaseExpired'
        $resJson.ChildProcessId | Should -BeNullOrEmpty

        # reservation.attempt was created during Claim and blocks any second guard attempt in the same directory
        [IO.File]::Exists((Join-Path $bundle.Staged.ReservationDirectory 'reservation.attempt')) | Should -BeTrue
        {
            New-CtsPilotGuestReservationGuardConnected `
                -TrustedRootPath $bundle.Staged.ReservationDirectory `
                -FileReceipt $bundle.Staged.ReservationFileReceipt `
                -Binding $bundle.RoleBinding `
                -HostUseReceipt $bundle.HostUseReceipt `
                -LeaseDeadlineTimestamp ([Diagnostics.Stopwatch]::GetTimestamp() + 10000000L) `
                -MaximumLeaseTicks 50000000L `
                -MaximumListenerAgeTicks 10000000L `
                -RequireAdminOwner:$false `
                -ConnectedContract
        } | Should -Throw -ErrorId 'PilotGuestReservationBlocked*'

        # Single-use authenticated frame replay rejection on fresh PeerAuthSession
        $bundle2 = New-StagedGuardianBundle -RootDir $case.Work -Role 'Server' -PipeMode 'NamedPipe' -Arguments @('--exit0')
        $tr2 = Start-LocalGuardianTransport -Bundle $bundle2
        $null = Invoke-CtsPilotConnectedAuthHandshake -HostAuthSession $bundle2.HostAuth -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $tr2.LocalConnection
        $payloadBytes = [Text.Encoding]::UTF8.GetBytes((@{ hostUseReceipt = $bundle2.HostUseReceipt; leaseDurationMs = 15000 } | ConvertTo-Json -Compress -Depth 10))
        $frame = Protect-CtsPilotAuthenticatedFrame -Session $bundle2.HostAuth -FrameType 'Claim' -Payload $payloadBytes
        $resp1 = Invoke-CtsPilotConnectedGuardianRpc -Token 'pipe' -RequestMessage @{ type = 'AuthFrame'; frame = $frame } -TimeoutSeconds 15 -LocalConnection $tr2.LocalConnection
        $resp1['type'] | Should -BeExactly 'AuthFrame'
        # Replay exact same authenticated frame -> guardian rejects and exits 1
        {
            $null = Invoke-CtsPilotConnectedGuardianRpc -Token 'pipe' -RequestMessage @{ type = 'AuthFrame'; frame = $frame } -TimeoutSeconds 15 -LocalConnection $tr2.LocalConnection
        } | Should -Throw
        $tr2.Process.WaitForExit(10000) | Should -BeTrue
        $tr2.Process.ExitCode | Should -Be 1
    }

    It 'rejects dependency script hash tamper, executable hash mismatch, and mismatched/replayed ProbeNonce fail-closed' {
        # 1. Dependency script hash tamper (src\PilotTransportAuth.ps1)
        $bundleDep = New-StagedGuardianBundle -RootDir $case.Work -Role 'Server' -PipeMode 'Stdio' `
            -Arguments @('--exit0') -TamperManifestRel 'src\PilotTransportAuth.ps1'
        $psiDep = [Diagnostics.ProcessStartInfo]::new()
        $psiDep.FileName = $script:CurrentEditionExe
        $psiDep.Arguments = "-NoLogo -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File `"$($bundleDep.Staged.GuardianScriptPath)`" -SpecPath `"$($bundleDep.Staged.SpecPath)`""
        $psiDep.WorkingDirectory = $bundleDep.Staged.BundleDirectory
        $psiDep.UseShellExecute = $false; $psiDep.CreateNoWindow = $true
        $psiDep.RedirectStandardError = $true; $psiDep.RedirectStandardOutput = $true
        $pDep = [Diagnostics.Process]::Start($psiDep)
        $case.Procs.Add($pDep); $case.Pids.Add([uint32]$pDep.Id)
        $pDep.WaitForExit(15000) | Should -BeTrue
        $pDep.ExitCode | Should -Be 1
        $depRes = Get-Content -LiteralPath (Join-Path $bundleDep.Staged.BundleDirectory 'guardian-result.json') -Raw | ConvertFrom-Json
        $depRes.Detail | Should -Match 'Bundle integrity check failed'

        # 2. Executable hash mismatch fails in SpendAndLaunch
        $wrongSha = if ($script:WorkerSha256[0] -eq '0') { '1' + $script:WorkerSha256.Substring(1) } else { '0' + $script:WorkerSha256.Substring(1) }
        $bundleExe = New-StagedGuardianBundle -RootDir $case.Work -Role 'Server' -PipeMode 'NamedPipe' `
            -Arguments @('--exit0') -OverrideExpectedSha256 $wrongSha
        $trExe = Start-LocalGuardianTransport -Bundle $bundleExe
        $null = Invoke-CtsPilotConnectedAuthHandshake -HostAuthSession $bundleExe.HostAuth -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $trExe.LocalConnection
        $null = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $bundleExe.HostAuth -FrameType 'Claim' `
            -Body @{ hostUseReceipt = $bundleExe.HostUseReceipt; leaseDurationMs = 15000 } `
            -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $trExe.LocalConnection
        {
            Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $bundleExe.HostAuth -FrameType 'SpendAndLaunch' `
                -Body @{ startId = ([guid]$bundleExe.HostUseReceipt.RecordId).ToString('D'); childPin = ([guid]::NewGuid()).ToString('D'); hostUseReceipt = $bundleExe.HostUseReceipt } `
                -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $trExe.LocalConnection
        } | Should -Throw
        $trExe.Process.WaitForExit(10000) | Should -BeTrue
        $trExe.Process.ExitCode | Should -Be 1

        # 3. Mismatched / replayed ProbeNonce rejected fail-closed
        $bundleNonce = New-StagedGuardianBundle -RootDir $case.Work -Role 'Server' -PipeMode 'NamedPipe' -Arguments @('--exit0')
        $trN = Start-LocalGuardianTransport -Bundle $bundleNonce
        $null = Invoke-CtsPilotConnectedAuthHandshake -HostAuthSession $bundleNonce.HostAuth -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $trN.LocalConnection
        $null = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $bundleNonce.HostAuth -FrameType 'Claim' `
            -Body @{ hostUseReceipt = $bundleNonce.HostUseReceipt; leaseDurationMs = 15000 } `
            -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $trN.LocalConnection

        # Non-32-hex ProbeNonce rejected by guardian
        {
            Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $bundleNonce.HostAuth -FrameType 'ProbeReadiness' `
                -Body @{ probeNonce = 'not-a-valid-nonce'; serverAddress = '127.0.0.1'; serverPort = 4444 } `
                -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $trN.LocalConnection
        } | Should -Throw
        $trN.Process.WaitForExit(10000) | Should -BeTrue
        $trN.Process.ExitCode | Should -Be 1
        $nonceRes = Get-Content -LiteralPath (Join-Path $bundleNonce.Staged.BundleDirectory 'guardian-result.json') -Raw | ConvertFrom-Json
        $nonceRes.Reason | Should -BeExactly 'ProbeFailed'
    }

    It 'verifies separate Server listener probe + Client TcpConnect (ProbePort > 0) and ProbePort == 0 non-port-4444 reachability in distinct Stopwatch domains' {
        $port = Get-FreeLoopbackPort
        $runId = [guid]::NewGuid()
        $attemptId = [guid]::NewGuid()
        $hostInst = [guid]::NewGuid()

        # Server guardian launches real TcpListener worker
        $srvBundle = New-StagedGuardianBundle -RootDir $case.Work -Role 'Server' -PipeMode 'NamedPipe' `
            -Arguments @('--listen', '127.0.0.1', "$port", '--sleep-ms', '20000', '--exit0') `
            -RunId $runId -AttemptId $attemptId -HostInstallation $hostInst
        $trS = Start-LocalGuardianTransport -Bundle $srvBundle
        $null = Invoke-CtsPilotConnectedAuthHandshake -HostAuthSession $srvBundle.HostAuth -Token 'srv' -TimeoutSeconds 15 -LocalConnection $trS.LocalConnection
        $null = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $srvBundle.HostAuth -FrameType 'Claim' `
            -Body @{ hostUseReceipt = $srvBundle.HostUseReceipt; leaseDurationMs = 20000 } `
            -Token 'srv' -TimeoutSeconds 15 -LocalConnection $trS.LocalConnection
        $lS = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $srvBundle.HostAuth -FrameType 'SpendAndLaunch' `
            -Body @{ startId = ([guid]$srvBundle.HostUseReceipt.RecordId).ToString('D'); childPin = ([guid]::NewGuid()).ToString('D'); hostUseReceipt = $srvBundle.HostUseReceipt } `
            -Token 'srv' -TimeoutSeconds 15 -LocalConnection $trS.LocalConnection
        $case.Pids.Add([uint32]$lS.Body.childProcessId)

        $beforeHostTicks = [Diagnostics.Stopwatch]::GetTimestamp()
        $srvProbe = $null
        $pollSw = [Diagnostics.Stopwatch]::StartNew()
        while ($pollSw.ElapsedMilliseconds -lt 8000) {
            try {
                $srvProbe = Invoke-CtsPilotConnectedServerProbe -HostAuthSession $srvBundle.HostAuth -Token 'srv' `
                    -ServerAddress '127.0.0.1' -ServerPort $port -ChildProcessId ([int]$lS.Body.childProcessId) `
                    -TimeoutSeconds 10 -LocalConnection $trS.LocalConnection
                break
            }
            catch [CtsReliability.PilotConnected.ConnectedLaunchException] {
                if ($_.Exception.Error -ne [CtsReliability.PilotConnected.ConnectedLaunchError]::ProbeFailed) { throw }
                Start-Sleep -Milliseconds 100
            }
        }
        $afterHostTicks = [Diagnostics.Stopwatch]::GetTimestamp()
        $srvProbe | Should -Not -BeNullOrEmpty
        $srvProbe.Listening | Should -BeTrue
        $srvProbe.ProbeNonce | Should -MatchExactly '\A[0-9a-f]{32}\z'
        $srvProbe.ServerObservedTicks | Should -BeGreaterThan 0
        $srvProbe.HostObservedTicks | Should -BeGreaterOrEqual $beforeHostTicks
        $srvProbe.HostObservedTicks | Should -BeLessOrEqual $afterHostTicks

        # Client guardian 1: ProbePort > 0 TcpConnect against real TcpListener
        $cliBundle1 = New-StagedGuardianBundle -RootDir $case.Work -Role 'Client' -PipeMode 'NamedPipe' `
            -Arguments @('--exit0') -RunId $runId -AttemptId $attemptId -HostInstallation $hostInst
        $trC1 = Start-LocalGuardianTransport -Bundle $cliBundle1
        $null = Invoke-CtsPilotConnectedAuthHandshake -HostAuthSession $cliBundle1.HostAuth -Token 'cli1' -TimeoutSeconds 15 -LocalConnection $trC1.LocalConnection

        $srvSb = $lS.Body.startedBinding
        $origSrvWire = @{
            Binding  = $srvSb.Binding
            Start    = $srvSb.Start
            ChildPin = $srvSb.ChildPin
            Created  = $srvSb.Created
        }
        $null = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $cliBundle1.HostAuth -FrameType 'Claim' `
            -Body @{ hostUseReceipt = $cliBundle1.HostUseReceipt; leaseDurationMs = 20000; originalServer = $origSrvWire } `
            -Token 'cli1' -TimeoutSeconds 15 -LocalConnection $trC1.LocalConnection

        $cliProbe1 = Invoke-CtsPilotConnectedClientProbe -HostAuthSession $cliBundle1.HostAuth -Token 'cli1' `
            -ServerAddress '127.0.0.1' -ClientAddress '127.0.0.2' -ProbePort $port -TimeoutSeconds 15 -LocalConnection $trC1.LocalConnection
        $cliProbe1.Ready | Should -BeTrue
        $cliProbe1.ProbeMode | Should -BeExactly 'TcpConnect'
        $cliProbe1.ProbeNonce | Should -MatchExactly '\A[0-9a-f]{32}\z'
        $cliProbe1.ProbeNonce | Should -Not -BeExactly $srvProbe.ProbeNonce
        $cliProbe1.ClientObservedTicks | Should -BeGreaterThan 0

        $null = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $cliBundle1.HostAuth -FrameType 'Shutdown' -Body @{} `
            -Token 'cli1' -TimeoutSeconds 15 -LocalConnection $trC1.LocalConnection
        $trC1.Process.WaitForExit(10000) | Should -BeTrue

        # Client guardian 2: ProbePort == 0 non-port-4444 reachability path (RouteIcmpNeighbor + real ICMP Ping, 0 TCP touch to ephemeral sentinel port)
        $sentinelPort = Get-FreeLoopbackPort
        $sentinelListener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $sentinelPort)
        $sentinelListener.Start()
        $case.Listeners.Add($sentinelListener)

        $shimNet = @'
function Find-NetRoute {
    param([string]$RemoteIPAddress)
    return @(
        [pscustomobject]@{ CimClass = [pscustomobject]@{ CimClassName = 'MSFT_NetIPAddress' }; InterfaceIndex = 99; IPAddress = '127.0.0.2' },
        [pscustomobject]@{ CimClass = [pscustomobject]@{ CimClassName = 'MSFT_NetRoute' }; InterfaceIndex = 99 }
    )
}
function Get-NetAdapter {
    param([int]$InterfaceIndex)
    return [pscustomobject]@{ Name = 'LoopbackTest'; Status = 'Up'; InterfaceIndex = $InterfaceIndex }
}
function Get-NetNeighbor {
    param([string]$AddressFamily, [int]$InterfaceIndex, [string]$IPAddress)
    return @([pscustomobject]@{ AddressFamily = $AddressFamily; InterfaceIndex = $InterfaceIndex; IPAddress = $IPAddress; State = 'Reachable' })
}
'@
        $cliBundle0 = New-StagedGuardianBundle -RootDir $case.Work -Role 'Client' -PipeMode 'NamedPipe' `
            -Arguments @('--exit0') -RunId $runId -AttemptId $attemptId -HostInstallation $hostInst
        $trC0 = Start-LocalGuardianTransport -Bundle $cliBundle0 -PreShimScript $shimNet
        $null = Invoke-CtsPilotConnectedAuthHandshake -HostAuthSession $cliBundle0.HostAuth -Token 'cli0' -TimeoutSeconds 15 -LocalConnection $trC0.LocalConnection
        $null = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $cliBundle0.HostAuth -FrameType 'Claim' `
            -Body @{ hostUseReceipt = $cliBundle0.HostUseReceipt; leaseDurationMs = 20000; originalServer = $origSrvWire } `
            -Token 'cli0' -TimeoutSeconds 15 -LocalConnection $trC0.LocalConnection

        $cliProbe0 = Invoke-CtsPilotConnectedClientProbe -HostAuthSession $cliBundle0.HostAuth -Token 'cli0' `
            -ServerAddress '127.0.0.1' -ClientAddress '127.0.0.2' -ProbePort 0 -TimeoutSeconds 15 -LocalConnection $trC0.LocalConnection
        $cliProbe0.Ready | Should -BeTrue
        $cliProbe0.ProbeMode | Should -BeExactly 'RouteIcmpNeighbor'
        $cliProbe0.ClientObservedTicks | Should -BeGreaterThan 0
        # Poll waits for a connection still in flight, which an immediate Pending() check can miss.
        $sentinelListener.Server.Poll(1000000, [System.Net.Sockets.SelectMode]::SelectRead) | Should -BeFalse

        $null = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $cliBundle0.HostAuth -FrameType 'Shutdown' -Body @{} `
            -Token 'cli0' -TimeoutSeconds 15 -LocalConnection $trC0.LocalConnection
        $trC0.Process.WaitForExit(10000) | Should -BeTrue

        # Cleanly stop server guardian & child
        $null = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $srvBundle.HostAuth -FrameType 'StopChild' `
            -Body @{ mode = 'Force'; reason = 'StopRequested' } -Token 'srv' -TimeoutSeconds 15 -LocalConnection $trS.LocalConnection
        $null = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $srvBundle.HostAuth -FrameType 'Shutdown' -Body @{} `
            -Token 'srv' -TimeoutSeconds 15 -LocalConnection $trS.LocalConnection
        $trS.Process.WaitForExit(10000) | Should -BeTrue
        Assert-TestProcessNotRunning -ProcessId ([uint32]$lS.Body.childProcessId)

        # Mismatched ProbeNonce returned in response rejected fail-closed by host probes
        Mock Send-CtsPilotConnectedAuthFrameRpc -ParameterFilter { $Token -ceq 'mismatched' } {
            return @{
                FrameType = 'ProbeReadinessResponse'
                Seq       = 99L
                Body      = @{
                    probeNonce     = ('0' * 32)
                    role           = 'Client'
                    ready          = $true
                    probeMode      = 'TcpConnect'
                    detail         = ''
                    observedTicks  = 123L
                    listening      = $true
                    address        = '127.0.0.1'
                    port           = $port
                    childProcessId = [int]$lS.Body.childProcessId
                }
            }
        }
        Assert-ThrowsCode {
            Invoke-CtsPilotConnectedClientProbe -HostAuthSession $cliBundle1.HostAuth -Token 'mismatched' `
                -ServerAddress '127.0.0.1' -ClientAddress '127.0.0.2' -ProbePort $port -TimeoutSeconds 15 -LocalConnection $trC1.LocalConnection
        } 'PilotConnectedLaunchClientProbeFailed'
        Assert-ThrowsCode {
            Invoke-CtsPilotConnectedServerProbe -HostAuthSession $srvBundle.HostAuth -Token 'mismatched' `
                -ServerAddress '127.0.0.1' -ServerPort $port -ChildProcessId ([int]$lS.Body.childProcessId) -TimeoutSeconds 10 -LocalConnection $trS.LocalConnection
        } 'PilotConnectedLaunchServerProbeFailed'
    }

    It 'Invoke-CtsPilotConnectedLaunch runs every type initializer before it reads the host state' {
        # The other tests compile the types up front, so a dropped initializer call is only visible here.
        $initializers = @(
            'Initialize-CtsPilotConnectedLaunchType', 'Initialize-CtsPilotHostAdmissionAuthority',
            'Initialize-CtsPilotHostAdmissionEngine', 'Initialize-CtsPilotGuestReservationType',
            'Initialize-CtsPilotSuspendedLaunchType', 'Initialize-CtsPilotTransportAuthType')
        foreach ($name in $initializers) { Mock $name { } }
        Mock Get-CtsPilotConnectedHostState { throw 'CTS-TEST-STOP-AFTER-INIT' }
        $cred = [pscredential]::new('offline', (ConvertTo-SecureString 'offline' -AsPlainText -Force))

        { Invoke-CtsPilotConnectedLaunch -Approval @{} -Credential $cred -RequireMachineScope $false } |
            Should -Throw '*CTS-TEST-STOP-AFTER-INIT*'

        foreach ($name in $initializers) { Should -Invoke $name -Times 1 -Exactly }
    }

    It 'refuses -ManagementProbe <Name> before any VM or host-state access' -ForEach @(
        @{ Name = 'empty'; Probe = @() }
        @{ Name = 'null entry'; Probe = @($null) }
        @{ Name = 'host name'; Probe = @(@{ Address = 'vm1'; Port = 4444 }) }
        @{ Name = 'port 0'; Probe = @(@{ Address = '192.0.2.1'; Port = 0 }) }
        @{ Name = 'port 65536'; Probe = @(@{ Address = '192.0.2.1'; Port = 65536 }) }
        @{ Name = 'string port'; Probe = @(@{ Address = '192.0.2.1'; Port = '4444' }) }
        @{ Name = 'bad second entry'; Probe = @(@{ Address = '192.0.2.1'; Port = 4444 }, @{ Address = '192.0.2.1' }) }
        @{ Name = '17 entries'; Probe = @(1..17 | ForEach-Object { @{ Address = '192.0.2.1'; Port = $_ } }) }
    ) {
        Mock Get-CtsPilotConnectedHostState { throw 'CTS-TEST-HOST-STATE-REACHED' }
        $cred = [pscredential]::new('offline', (ConvertTo-SecureString 'offline' -AsPlainText -Force))
        { Invoke-CtsPilotConnectedLaunch -Approval @{} -Credential $cred -RequireMachineScope $false -ManagementProbe $Probe } |
            Should -Throw -ExceptionType ([System.ArgumentException]) -ExpectedMessage '*ManagementProbe*'
        Should -Invoke Get-CtsPilotConnectedHostState -Times 0
    }

    It 'accepts 16 -ManagementProbe entries' {
        Mock Get-CtsPilotConnectedHostState { throw 'CTS-TEST-HOST-STATE-REACHED' }
        $cred = [pscredential]::new('offline', (ConvertTo-SecureString 'offline' -AsPlainText -Force))
        $probe = @(1..16 | ForEach-Object { @{ Address = '192.0.2.1'; Port = $_ } })
        { Invoke-CtsPilotConnectedLaunch -Approval @{} -Credential $cred -RequireMachineScope $false -ManagementProbe $probe } |
            Should -Throw '*CTS-TEST-HOST-STATE-REACHED*'
    }

    It 'refuses ClientProbePort equal to ServerPort with <Argument> before any host or VM access' -ForEach @(
        @{ Argument = '-ServerExitLimit:8' }, @{ Argument = '/serverexitlimit:8' }, @{ Argument = '-ServerExitLimit' }
    ) {
        Mock Get-CtsPilotConnectedHostState { throw 'CTS-TEST-HOST-STATE-REACHED' }
        Mock Get-VM { throw 'CTS-TEST-VM-REACHED' }
        Mock New-CtsGuestSession { throw 'CTS-TEST-VM-REACHED' }
        $cred = [pscredential]::new('offline', (ConvertTo-SecureString 'offline' -AsPlainText -Force))
        $launch = @{ Approval = @{ ServerArguments = @('-Listen:127.0.0.1', $Argument) }; Credential = $cred; RequireMachineScope = $false }

        { Invoke-CtsPilotConnectedLaunch @launch -ServerPort 4444 -ClientProbePort 4444 } |
            Should -Throw -ExceptionType ([System.ArgumentException]) -ExpectedMessage '*ClientProbePort must differ from ServerPort*'
        Should -Invoke Get-CtsPilotConnectedHostState -Times 0
        Should -Invoke Get-VM -Times 0
        Should -Invoke New-CtsGuestSession -Times 0
        # Another probe port, or no probe port, gets past this check.
        { Invoke-CtsPilotConnectedLaunch @launch -ServerPort 4444 -ClientProbePort 4445 } | Should -Throw '*CTS-TEST-HOST-STATE-REACHED*'
        { Invoke-CtsPilotConnectedLaunch @launch -ServerPort 4444 } | Should -Throw '*CTS-TEST-HOST-STATE-REACHED*'
    }

    It 'renews the server lease before every management connect and re-observes the listener, retrying a failed re-probe' {
        $launch = Initialize-TestOfflineConnectedLaunch -ServerSleepMs 20000
        $launch.LeaseDurationMs = 7000
        $global:CtsTestConnectedMockState.Events = [Collections.Generic.List[string]]::new()
        $global:CtsTestConnectedMockState.ReProbeFailed = $false
        $script:OriginalRpc = Get-Command Send-CtsPilotConnectedAuthFrameRpc -CommandType Function
        $script:OriginalServerProbe = Get-Command Invoke-CtsPilotConnectedServerProbe -CommandType Function
        Mock Send-CtsPilotConnectedAuthFrameRpc {
            if ($FrameType -ceq 'RenewStart') { $global:CtsTestConnectedMockState.Events.Add('renew') }
            if ($FrameType -ceq 'Claim') { $global:CtsTestConnectedMockState.Events.Add('claim') }
            & $script:OriginalRpc @PesterBoundParameters
        }
        Mock Invoke-CtsPilotConnectedServerProbe {
            $state = $global:CtsTestConnectedMockState
            $state.Events.Add('listener')
            if (-not $state.ReProbeFailed -and ($state.Events -match '^connect ').Count -gt 0) {
                $state.ReProbeFailed = $true
                throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
                    [CtsReliability.PilotConnected.ConnectedLaunchError]::ProbeFailed, 'CtsTestReProbe', 'CTS-TEST-RE-PROBE')
            }
            & $script:OriginalServerProbe @PesterBoundParameters
        }
        Mock Get-CtsPilotConnectedTcpConnectOutcome {
            $global:CtsTestConnectedMockState.Events.Add("connect $Port $TimeoutMs")
            if ($Port -eq 5985) { return 'Connected' }
            Start-Sleep -Milliseconds $TimeoutMs   # a real filtered port uses the whole wait
            return 'TimedOut'
        }

        # Three filtered ports wait 10.5 s in total, longer than the 7 s lease and the 6 s listener age.
        $result = Invoke-CtsPilotConnectedLaunch @launch -ManagementProbe @(
            @{ Address = '192.0.2.10'; Port = 4444 }, @{ Address = '192.0.2.10'; Port = 4445 }, @{ Address = '192.0.2.10'; Port = 4446 })

        $result.Outcome | Should -BeExactly 'Completed' -Because "LossReason=$($result.LossReason)"
        $events = @($global:CtsTestConnectedMockState.Events)
        $connects = @(0..($events.Count - 1) | Where-Object { $events[$_] -like 'connect *' })
        @($connects | ForEach-Object { $events[$_] }) -join ',' |
            Should -BeExactly 'connect 5985 3500,connect 4444 3500,connect 4445 3500,connect 4446 3500'
        foreach ($i in $connects) { $events[$i - 1] | Should -BeExactly 'renew' -Because ($events -join ',') }
        $after = @($events[($connects[-1] + 1)..($events.Count - 1)])
        $after[0] | Should -BeExactly 'renew'
        @($after | Where-Object { $_ -ceq 'listener' }).Count | Should -Be 2
    }

    It 'classifies a loopback TCP connect as Connected or Refused' {
        $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
        $listener.Start()
        $case.Listeners.Add($listener)
        $open = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
        Get-CtsPilotConnectedTcpConnectOutcome -Address '127.0.0.1' -Port $open | Should -BeExactly 'Connected'
        $closed = Get-FreeLoopbackPort
        Get-CtsPilotConnectedTcpConnectOutcome -Address '127.0.0.1' -Port $closed -TimeoutMs 15000 | Should -BeExactly 'Refused'
    }

    It 'classifies a connect that does not finish within TimeoutMs as TimedOut' {
        # No loopback or test address times out on every host, so the helper runs with a client that never connects.
        $body = ${function:Get-CtsPilotConnectedTcpConnectOutcome}.ToString()
        $real = '[System.Net.Sockets.TcpClient]::new($ip.AddressFamily)'
        $body.Contains($real) | Should -BeTrue
        $fake = '([pscustomobject]@{} | Add-Member -PassThru -MemberType ScriptMethod -Name ConnectAsync -Value { [System.Threading.Tasks.TaskCompletionSource[bool]]::new().Task } |
            Add-Member -PassThru -MemberType ScriptMethod -Name Close -Value { })'
        $probe = [scriptblock]::Create($body.Replace($real, $fake))

        & $probe -Address '127.0.0.1' -Port 1 -TimeoutMs 100 | Should -BeExactly 'TimedOut'
    }

    It 'management probe <Name>' -ForEach @(
        @{ Name = 'passes when 5985 connects and every test port times out'; Control = 'Connected'; Test = 'TimedOut'; Failure = '' }
        @{ Name = 'fails without Client approval when a test port connects'; Control = 'Connected'; Test = 'Connected'; Failure = "*must time out but was 'Connected'*" }
        @{ Name = 'fails without Client approval when a test port refuses'; Control = 'Connected'; Test = 'Refused'; Failure = "*must time out but was 'Refused'*" }
        @{ Name = 'fails without Client approval when a test port errors'; Control = 'Connected'; Test = 'Error'; Failure = "*must time out but was 'Error'*" }
        @{ Name = 'fails without Client approval when the 5985 control does not connect'; Control = 'TimedOut'; Test = 'TimedOut'; Failure = '*positive control*' }
    ) {
        $launch = Initialize-TestOfflineConnectedLaunch
        $global:CtsTestConnectedMockState.Probe = @{ Control = $Control; Test = $Test; Calls = [Collections.Generic.List[string]]::new() }
        $global:CtsTestConnectedMockState.ClientUse = 0
        Mock Get-CtsPilotConnectedTcpConnectOutcome {
            $global:CtsTestConnectedMockState.Probe.Calls.Add("${Address}:$Port")
            if ($Port -eq 5985) { return $global:CtsTestConnectedMockState.Probe.Control }
            return $global:CtsTestConnectedMockState.Probe.Test
        }
        $script:OriginalAdmission = Get-Command Invoke-CtsPilotAnchoredAdmission -CommandType Function
        Mock Invoke-CtsPilotAnchoredAdmission {
            if ($Operation -ceq 'Use' -and $Data.Binding.Role -ceq 'Client') { $global:CtsTestConnectedMockState.ClientUse++ }
            & $script:OriginalAdmission @PesterBoundParameters
        }

        $result = Invoke-CtsPilotConnectedLaunch @launch -ManagementProbe @(
            @{ Address = '192.0.2.10'; Port = 4444 }, @{ Address = '192.0.2.10'; Port = 4445 })

        $calls = @($global:CtsTestConnectedMockState.Probe.Calls)
        if ($Failure -eq '') {
            $result.Outcome | Should -BeExactly 'Completed' -Because "LossReason=$($result.LossReason)"
            $calls -join ',' | Should -BeExactly '192.0.2.10:5985,192.0.2.10:4444,192.0.2.10:4445'
            $global:CtsTestConnectedMockState.ClientUse | Should -Be 1
            $result.Client.childExitCode | Should -Be 0
        }
        else {
            $result.Outcome | Should -Not -BeExactly 'Completed'
            $result.LossReason | Should -BeLike $Failure
            $calls.Count | Should -Be $(if ($Control -ceq 'Connected') { 2 } else { 1 })
            $global:CtsTestConnectedMockState.ClientUse | Should -Be 0
            $result.Client.childProcessId | Should -BeNullOrEmpty
        }
    }

    It 'gives a generic image no ctsTraffic policy, process group or output files in either guardian spec' {
        $launch = Initialize-TestOfflineConnectedLaunch
        $result = Invoke-CtsPilotConnectedLaunch @launch
        $result.Outcome | Should -BeExactly 'Completed' -Because "LossReason=$($result.LossReason)"
        foreach ($role in 'Server', 'Client') {
            $spec = Get-Content -LiteralPath (Join-Path $launch.Approval.GuestRunDirectory "$role\bundle\guardian-spec.json") -Raw | ConvertFrom-Json
            foreach ($member in 'argumentPolicy', 'createNewProcessGroup', 'stdoutPath', 'stderrPath') {
                $spec.PSObject.Properties.Name | Should -Not -Contain $member
            }
        }
    }

    It 'gives ctsTraffic.exe the registry policy, a new process group and per-role output files in both guardian specs (a fake worker copy)' {
        $launch = Initialize-TestOfflineConnectedLaunch
        $image = Join-Path $script:BinDir 'ctsTraffic.exe'
        if (-not [IO.File]::Exists($image)) {
            $copy = New-CtsPilotProtectedMutableFile -TrustedRoot $script:BinDir -FilePath $image -RequireAdminOwner:$false
            try {
                $bytes = [IO.File]::ReadAllBytes($script:WorkerExePath)
                $stream = $copy.BorrowStream(); $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true)
            }
            finally { $copy.Dispose() }
        }
        $old = $launch.Approval
        $launch.Approval = New-CtsPilotConnectedExecutionApproval `
            -Signer $launch.ReconcileSigner -Stage 'Benign' -Channel 'Direct' `
            -RunId ([guid]::NewGuid()) -AttemptId ([guid]::NewGuid()) -Epoch 1L `
            -ServerVMName $old.ServerVMName -ClientVMName $old.ClientVMName `
            -ServerAddress '127.0.0.1' -ClientAddress '127.0.0.2' `
            -Executable $image -ExpectedSha256 $script:WorkerSha256 `
            -ServerArguments @('-Listen:127.0.0.1') -ClientArguments @('-Target:127.0.0.1') `
            -HostRunDirectory $old.HostRunDirectory -GuestRunDirectory $old.GuestRunDirectory

        # The fake worker never listens for these arguments; both guardians are staged before that matters.
        $null = Invoke-CtsPilotConnectedLaunch @launch

        foreach ($role in 'Server', 'Client') {
            $spec = Get-Content -LiteralPath (Join-Path $old.GuestRunDirectory "$role\bundle\guardian-spec.json") -Raw | ConvertFrom-Json
            $spec.argumentPolicy | Should -BeExactly 'ctsTraffic'
            $spec.createNewProcessGroup | Should -BeTrue
            $spec.stdoutPath | Should -BeExactly (Join-Path $old.GuestRunDirectory "ctsTraffic.$role.stdout.log")
            $spec.stderrPath | Should -BeExactly (Join-Path $old.GuestRunDirectory "ctsTraffic.$role.stderr.log")
        }
        # The server child really started under that spec.
        [IO.File]::Exists((Join-Path $old.GuestRunDirectory 'ctsTraffic.Server.stdout.log')) | Should -BeTrue

        $launch.Approval = New-CtsPilotConnectedExecutionApproval `
            -Signer $launch.ReconcileSigner -Stage 'Benign' -Channel 'Direct' `
            -RunId ([guid]::NewGuid()) -AttemptId ([guid]::NewGuid()) -Epoch 2L `
            -ServerVMName $old.ServerVMName -ClientVMName $old.ClientVMName `
            -ServerAddress '127.0.0.1' -ClientAddress '127.0.0.2' `
            -Executable $image -ExpectedSha256 $script:WorkerSha256 `
            -ServerArguments @('--exit0') -ClientArguments @('-Target:127.0.0.1') `
            -HostRunDirectory (Join-Path $case.Work 'host-run-2') -GuestRunDirectory $old.GuestRunDirectory
        # A generic join would accept this argument; the registry join refuses it on the host.
        Mock Get-CtsPilotConnectedHostState {
            [pscustomobject]@{ Disposition = 'Idle'; AuthorityBinding = [pscustomobject]@{
                    StoreEnrollment = [pscustomobject]@{ HostInstallation = [guid]::NewGuid() }; AuthorityPublicKeySha256 = 'unused' } }
        }
        Mock Test-CtsPilotConnectedExecutionApproval { $true }
        Mock Get-VM { throw 'CTS-TEST-VM-REACHED' }
        { Invoke-CtsPilotConnectedLaunch @launch } | Should -Throw '*LAUNCH-ARGV-FORBIDDEN*'
    }

    It 'removes unsigned -EnvironmentVariables override and rejects tampered environmentVariables in guardian-spec.json' {
        $launchCmd = Get-Command Invoke-CtsPilotConnectedLaunch -CommandType Function
        $launchCmd.Parameters.ContainsKey('EnvironmentVariables') | Should -BeFalse
        $approvalCmd = Get-Command New-CtsPilotConnectedExecutionApproval -CommandType Function
        $approvalCmd.Parameters.ContainsKey('EnvironmentVariables') | Should -BeFalse

        # 1. Modified baseline value (PATH changed)
        $marker1 = Join-Path $case.Work 'env-tamper-val.marker'
        $bundle1 = New-StagedGuardianBundle -RootDir $case.Work -Role 'Server' -PipeMode 'NamedPipe' -Arguments @('--marker', $marker1, '--exit0')
        $spec1 = ConvertFrom-CtsConnectedJson -Value (Get-Content -LiteralPath $bundle1.Staged.SpecPath -Raw | ConvertFrom-Json)
        $spec1['environmentVariables']['PATH'] = 'C:\Windows\System32;C:\Tampered'
        [IO.File]::WriteAllText($bundle1.Staged.SpecPath, ($spec1 | ConvertTo-Json -Depth 12), [Text.UTF8Encoding]::new($false))

        $tr1 = Start-LocalGuardianTransport -Bundle $bundle1
        $null = Invoke-CtsPilotConnectedAuthHandshake -HostAuthSession $bundle1.HostAuth -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $tr1.LocalConnection
        $null = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $bundle1.HostAuth -FrameType 'Claim' `
            -Body @{ hostUseReceipt = $bundle1.HostUseReceipt; leaseDurationMs = 15000 } `
            -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $tr1.LocalConnection
        {
            Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $bundle1.HostAuth -FrameType 'SpendAndLaunch' `
                -Body @{ startId = ([guid]$bundle1.HostUseReceipt.RecordId).ToString('D'); childPin = ([guid]::NewGuid()).ToString('D'); hostUseReceipt = $bundle1.HostUseReceipt } `
                -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $tr1.LocalConnection
        } | Should -Throw
        $tr1.Process.WaitForExit(10000) | Should -BeTrue
        $tr1.Process.ExitCode | Should -Be 1
        [IO.File]::Exists($marker1) | Should -BeFalse
        $res1 = Get-Content -LiteralPath (Join-Path $bundle1.Staged.BundleDirectory 'guardian-result.json') -Raw | ConvertFrom-Json
        $res1.Reason | Should -BeExactly 'LaunchFailed'
        $res1.Detail | Should -Match 'environmentVariables must match the fixed Windows baseline'
        $res1.ChildProcessId | Should -BeNullOrEmpty

        # 2. Extra unexpected environment key added (count != 4)
        $marker2 = Join-Path $case.Work 'env-tamper-extra.marker'
        $bundle2 = New-StagedGuardianBundle -RootDir $case.Work -Role 'Server' -PipeMode 'NamedPipe' -Arguments @('--marker', $marker2, '--exit0')
        $spec2 = ConvertFrom-CtsConnectedJson -Value (Get-Content -LiteralPath $bundle2.Staged.SpecPath -Raw | ConvertFrom-Json)
        $spec2['environmentVariables']['CTS_UNSIGNED_OVERRIDE'] = '1'
        [IO.File]::WriteAllText($bundle2.Staged.SpecPath, ($spec2 | ConvertTo-Json -Depth 12), [Text.UTF8Encoding]::new($false))

        $tr2 = Start-LocalGuardianTransport -Bundle $bundle2
        $null = Invoke-CtsPilotConnectedAuthHandshake -HostAuthSession $bundle2.HostAuth -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $tr2.LocalConnection
        $null = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $bundle2.HostAuth -FrameType 'Claim' `
            -Body @{ hostUseReceipt = $bundle2.HostUseReceipt; leaseDurationMs = 15000 } `
            -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $tr2.LocalConnection
        {
            Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $bundle2.HostAuth -FrameType 'SpendAndLaunch' `
                -Body @{ startId = ([guid]$bundle2.HostUseReceipt.RecordId).ToString('D'); childPin = ([guid]::NewGuid()).ToString('D'); hostUseReceipt = $bundle2.HostUseReceipt } `
                -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $tr2.LocalConnection
        } | Should -Throw
        $tr2.Process.WaitForExit(10000) | Should -BeTrue
        $tr2.Process.ExitCode | Should -Be 1
        [IO.File]::Exists($marker2) | Should -BeFalse
        $res2 = Get-Content -LiteralPath (Join-Path $bundle2.Staged.BundleDirectory 'guardian-result.json') -Raw | ConvertFrom-Json
        $res2.Reason | Should -BeExactly 'LaunchFailed'
        $res2.Detail | Should -Match 'environmentVariables must match the fixed Windows baseline'
        $res2.ChildProcessId | Should -BeNullOrEmpty
    }

    It 'refuses the ctsTraffic.exe image <Name> without argumentPolicy ctsTraffic before any process is created' -ForEach @(
        @{ Name = 'exact name'; Leaf = 'ctsTraffic.exe'; Mode = 'absent' }
        @{ Name = 'upper case'; Leaf = 'CTSTRAFFIC.EXE'; Mode = 'absent' }
        @{ Name = 'trailing dot'; Leaf = 'ctsTraffic.exe.'; Mode = 'absent' }
        @{ Name = 'trailing space'; Leaf = 'ctsTraffic.exe '; Mode = 'absent' }
        @{ Name = 'trailing dots and spaces'; Leaf = 'ctsTraffic.exe . .'; Mode = 'absent' }
        @{ Name = '8.3 alias'; Leaf = 'CTSTRA~1.EXE'; Mode = 'absent' }
        @{ Name = 'alternate data stream'; Leaf = 'ctsTraffic.exe:x'; Mode = 'absent' }
        @{ Name = 'stream type suffix'; Leaf = 'ctsTraffic.exe::$DATA'; Mode = 'absent' }
        @{ Name = 'forward slash separator'; Leaf = 'sub/ctsTraffic.exe'; Mode = 'absent' }
        @{ Name = 'explicit null policy'; Leaf = 'ctsTraffic.exe'; Mode = 'null' }
    ) {
        $marker = Join-Path $case.Work ('req-' + [guid]::NewGuid().ToString('N') + '.marker')
        $bundle = New-StagedGuardianBundle -RootDir $case.Work -Role 'Server' -PipeMode 'NamedPipe' `
            -Arguments @('--marker', $marker, '--exit0') -ImageLeaf 'ctsTraffic.exe'
        $imagePath = $script:BinDir + '\' + $Leaf
        $edit = { param($m) $m['executablePath'] = $imagePath; if ($Mode -ceq 'null') { $m['argumentPolicy'] = $null } }.GetNewClosure()
        Edit-TestGuardianSpec -Bundle $bundle -Edit $edit
        $o = Invoke-TestGuardianRefusedLaunch -Bundle $bundle
        Assert-TestGuardianRefused -Outcome $o -Marker $marker -DetailPattern 'argumentPolicy ctsTraffic is required for the ctsTraffic\.exe image'
    }

    It 'refuses argumentPolicy <Name> on image <Image> (any value other than the ordinal string ctsTraffic) before any process is created' -ForEach @(
        @{ Name = 'wrong case'; Policy = 'CtsTraffic'; Image = '' }
        @{ Name = 'lower case'; Policy = 'ctstraffic'; Image = '' }
        @{ Name = 'trailing space'; Policy = 'ctsTraffic '; Image = '' }
        @{ Name = 'empty string'; Policy = ''; Image = '' }
        @{ Name = 'other word'; Policy = 'none'; Image = '' }
        @{ Name = 'number'; Policy = 1; Image = '' }
        @{ Name = 'boolean'; Policy = $true; Image = '' }
        @{ Name = 'wrong case'; Policy = 'CtsTraffic'; Image = 'ctsTraffic.exe' }
        @{ Name = 'empty string'; Policy = ''; Image = 'ctsTraffic.exe' }
    ) {
        $marker = Join-Path $case.Work ('pol-' + [guid]::NewGuid().ToString('N') + '.marker')
        $bundle = New-StagedGuardianBundle -RootDir $case.Work -Role 'Server' -PipeMode 'NamedPipe' `
            -Arguments @('--marker', $marker, '--exit0') -ImageLeaf $Image
        $edit = { param($m) $m['argumentPolicy'] = $Policy }.GetNewClosure()
        Edit-TestGuardianSpec -Bundle $bundle -Edit $edit
        $o = Invoke-TestGuardianRefusedLaunch -Bundle $bundle
        Assert-TestGuardianRefused -Outcome $o -Marker $marker -DetailPattern 'argumentPolicy has an unknown value'
    }

    It 'refuses argv <Name> under argumentPolicy ctsTraffic on image <Image> at the launch boundary before any process is created' -ForEach @(
        @{ Name = 'unknown option'; Argv = @('-Foo:1'); Image = '' }
        @{ Name = 'forbidden option'; Argv = @('-Shutdown:rude'); Image = '' }
        @{ Name = 'a non-ctsTraffic worker option'; Argv = @(); Image = '' }
        @{ Name = 'duplicate of a non-repeatable option'; Argv = @('-PrePostRecvs:8', '-PrePostRecvs:9'); Image = '' }
        @{ Name = 'wrong case of a safe option'; Argv = @('-prepostrecvs:8'); Image = '' }
        @{ Name = 'abbreviated safe option'; Argv = @('-PrePost:8'); Image = '' }
        @{ Name = 'relative host-owned path'; Argv = @('-ConnectionFilename:rel.csv'); Image = '' }
        @{ Name = 'host-owned UNC path'; Argv = @('-StatusFilename:\\host\share\s.csv'); Image = '' }
        @{ Name = 'unknown option'; Argv = @('-Foo:1'); Image = 'ctsTraffic.exe' }
        @{ Name = 'forbidden option'; Argv = @('-Shutdown:rude'); Image = 'ctsTraffic.exe' }
    ) {
        $marker = Join-Path $case.Work ('arg-' + [guid]::NewGuid().ToString('N') + '.marker')
        $bundle = New-StagedGuardianBundle -RootDir $case.Work -Role 'Server' -PipeMode 'NamedPipe' `
            -Arguments @('--marker', $marker, '--exit0') -ImageLeaf $Image
        # The worker option --marker is not a ctsTraffic option, so it is refused even when the rest of the vector is clean.
        $vector = @($Argv) + @('--marker', $marker)
        $edit = { param($m) $m['argumentPolicy'] = 'ctsTraffic'; $m['arguments'] = $vector }.GetNewClosure()
        Edit-TestGuardianSpec -Bundle $bundle -Edit $edit
        $o = Invoke-TestGuardianRefusedLaunch -Bundle $bundle
        Assert-TestGuardianRefused -Outcome $o -Marker $marker -DetailPattern 'argument vector rejected at the launch boundary: LAUNCH-ARGV-'
    }

    It 'refuses a control character in argv on the generic (no policy) image and an over-long command line, before any process is created' {
        $marker = Join-Path $case.Work ('gen-' + [guid]::NewGuid().ToString('N') + '.marker')
        $bundleTab = New-StagedGuardianBundle -RootDir $case.Work -Role 'Server' -PipeMode 'NamedPipe' -Arguments @('--marker', $marker, '--exit0')
        $vector = @('--marker', $marker, ('a' + [char]9 + 'b'))
        Edit-TestGuardianSpec -Bundle $bundleTab -Edit ({ param($m) $m['arguments'] = $vector }.GetNewClosure())
        $o = Invoke-TestGuardianRefusedLaunch -Bundle $bundleTab
        Assert-TestGuardianRefused -Outcome $o -Marker $marker -DetailPattern 'argument vector rejected at the launch boundary: argv\[2\] contains a control character'

        $marker2 = Join-Path $case.Work ('long-' + [guid]::NewGuid().ToString('N') + '.marker')
        $bundleLong = New-StagedGuardianBundle -RootDir $case.Work -Role 'Server' -PipeMode 'NamedPipe' -Arguments @('--marker', $marker2, '--exit0')
        $long = @('--marker', $marker2, ('x' * 40000))
        Edit-TestGuardianSpec -Bundle $bundleLong -Edit ({ param($m) $m['arguments'] = $long }.GetNewClosure())
        $o2 = Invoke-TestGuardianRefusedLaunch -Bundle $bundleLong
        Assert-TestGuardianRefused -Outcome $o2 -Marker $marker2 -DetailPattern 'argument vector rejected at the launch boundary: The command line must be strictly less than 32767'
    }

    It 'bounds the guardian command line using the verified image path: 32766 characters launch, 32767 are refused' {
        $prefix = '--exit0 '
        $k = 32766 - 3 - $script:WorkerExePath.Length - $prefix.Length
        $bundleOk = New-StagedGuardianBundle -RootDir $case.Work -Role 'Server' -PipeMode 'NamedPipe' -CanonicalJoin `
            -Arguments @('--exit0', ('x' * $k))
        $bundleOk.LaunchSpec.CommandLine.Length | Should -Be 32766
        $r = Invoke-TestGuardianCleanLaunch -Bundle $bundleOk
        $r.Launch.FrameType | Should -BeExactly 'ChildStarted'
        $r.Final.Body.Reason | Should -BeExactly 'Exited'
        $r.GuardianExitCode | Should -Be 0

        $marker = Join-Path $case.Work ('edge-' + [guid]::NewGuid().ToString('N') + '.marker')
        $bundleBad = New-StagedGuardianBundle -RootDir $case.Work -Role 'Server' -PipeMode 'NamedPipe' -Arguments @('--exit0')
        $over = @('--marker', $marker, ('x' * (32754 - $script:WorkerExePath.Length - $marker.Length)))
        Edit-TestGuardianSpec -Bundle $bundleBad -Edit ({ param($m) $m['arguments'] = $over }.GetNewClosure())
        $o = Invoke-TestGuardianRefusedLaunch -Bundle $bundleBad
        Assert-TestGuardianRefused -Outcome $o -Marker $marker -DetailPattern 'strictly less than 32767'
    }

    It 'launches the generic image with the canonical join: the child receives exactly the approved argv and the spec hash covers the same string' {
        $echo = Join-Path $case.Work 'argv echo.txt'
        $argv = @('--echo-argv', $echo, 'a b', '', 'q"x', 'trail\', 'two\\', 'sp ace\', '-x:"y z"', ('caf' + [char]0xE9 + [string][char]0x2603))
        $bundle = New-StagedGuardianBundle -RootDir $case.Work -Role 'Server' -PipeMode 'NamedPipe' -CanonicalJoin -Arguments $argv
        $r = Invoke-TestGuardianCleanLaunch -Bundle $bundle
        $r.Launch.FrameType | Should -BeExactly 'ChildStarted'
        $r.Final.Body.Reason | Should -BeExactly 'Exited'
        $got = @([IO.File]::ReadAllLines($echo, [Text.UTF8Encoding]::new($false)))
        $got.Count | Should -Be $argv.Count
        for ($i = 0; $i -lt $argv.Count; $i++) { $got[$i] | Should -BeExactly $argv[$i] -Because "argv[$i]" }
    }

    It 'refuses a plain space join of an argv with a spaced token (spec hash is over the quoted canonical join) before any process is created' {
        $marker = Join-Path $case.Work ('hash-' + [guid]::NewGuid().ToString('N') + '.marker')
        $bundle = New-StagedGuardianBundle -RootDir $case.Work -Role 'Server' -PipeMode 'NamedPipe' -Arguments @('--marker', $marker, 'a b')
        $o = Invoke-TestGuardianRefusedLaunch -Bundle $bundle
        Assert-TestGuardianRefused -Outcome $o -Marker $marker -DetailPattern 'LaunchSpec SHA-256 mismatch'
    }

    It 'launches the ctsTraffic.exe image only with argumentPolicy ctsTraffic and a registry-approved argv (a fake worker copy, never the real binary)' {
        $bundle = New-StagedGuardianBundle -RootDir $case.Work -Role 'Server' -PipeMode 'NamedPipe' -CanonicalJoin `
            -Arguments @('-PrePostRecvs:8', '-Listen:127.0.0.1') -ArgumentPolicy 'ctsTraffic' -ImageLeaf 'ctsTraffic.exe'
        $r = Invoke-TestGuardianCleanLaunch -Bundle $bundle -PreShimScript (Get-TestSpawnTripwireShim -Path (Join-Path $case.Work 'spawn-control'))
        # Positive control: the refusal tests rely on this tripwire firing when a process is created.
        [IO.File]::Exists((Join-Path $case.Work 'spawn-control')) | Should -BeTrue
        $r.Launch.FrameType | Should -BeExactly 'ChildStarted'
        $r.Final.Body.Reason | Should -BeExactly 'Exited'
        $r.GuardianExitCode | Should -Be 0
    }

    It 'treats only the exact ctsTraffic.exe name as the policy image: ctsTraffic2.exe and the worker keep the generic join and launch without a policy' {
        $bundle = New-StagedGuardianBundle -RootDir $case.Work -Role 'Server' -PipeMode 'NamedPipe' -CanonicalJoin `
            -Arguments @('--exit0', 'free text') -ImageLeaf 'ctsTraffic2.exe'
        $r = Invoke-TestGuardianCleanLaunch -Bundle $bundle
        $r.Launch.FrameType | Should -BeExactly 'ChildStarted'
        $r.Final.Body.Reason | Should -BeExactly 'Exited'
    }

    It 'fails closed when guardian-spec.json scriptHashes lacks <Rel> (the guardian needs the launch-boundary scripts before it can run)' -ForEach @(
        @{ Rel = 'src\SafePath.ps1' }
        @{ Rel = 'src\CtsTrafficArguments.ps1' }
    ) {
        $bundle = New-StagedGuardianBundle -RootDir $case.Work -Role 'Server' -PipeMode 'Stdio' -Arguments @('--exit0')
        Edit-TestGuardianSpec -Bundle $bundle -Edit ({ param($m) $m['scriptHashes'].Remove($Rel) | Out-Null }.GetNewClosure())
        $psi = [Diagnostics.ProcessStartInfo]::new()
        $psi.FileName = $script:CurrentEditionExe
        $psi.Arguments = "-NoLogo -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File `"$($bundle.Staged.GuardianScriptPath)`" -SpecPath `"$($bundle.Staged.SpecPath)`""
        $psi.WorkingDirectory = $bundle.Staged.BundleDirectory
        $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
        $psi.RedirectStandardError = $true; $psi.RedirectStandardOutput = $true
        $p = [Diagnostics.Process]::Start($psi)
        $case.Procs.Add($p); $case.Pids.Add([uint32]$p.Id)
        $p.WaitForExit(15000) | Should -BeTrue
        $p.ExitCode | Should -Be 1
        $res = Get-Content -LiteralPath (Join-Path $bundle.Staged.BundleDirectory 'guardian-result.json') -Raw | ConvertFrom-Json
        $res.Detail | Should -Match ([regex]::Escape("missing required dependency '$Rel'"))
    }

    It 'rejects a tampered <Rel> in the staged bundle before the guardian dot-sources it' -ForEach @(
        @{ Rel = 'src\SafePath.ps1' }
        @{ Rel = 'src\CtsTrafficArguments.ps1' }
    ) {
        $bundle = New-StagedGuardianBundle -RootDir $case.Work -Role 'Server' -PipeMode 'Stdio' -Arguments @('--exit0') -TamperManifestRel $Rel
        $psi = [Diagnostics.ProcessStartInfo]::new()
        $psi.FileName = $script:CurrentEditionExe
        $psi.Arguments = "-NoLogo -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File `"$($bundle.Staged.GuardianScriptPath)`" -SpecPath `"$($bundle.Staged.SpecPath)`""
        $psi.WorkingDirectory = $bundle.Staged.BundleDirectory
        $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
        $psi.RedirectStandardError = $true; $psi.RedirectStandardOutput = $true
        $p = [Diagnostics.Process]::Start($psi)
        $case.Procs.Add($p); $case.Pids.Add([uint32]$p.Id)
        $p.WaitForExit(15000) | Should -BeTrue
        $p.ExitCode | Should -Be 1
        $res = Get-Content -LiteralPath (Join-Path $bundle.Staged.BundleDirectory 'guardian-result.json') -Raw | ConvertFrom-Json
        $res.Detail | Should -Match 'Bundle integrity check failed'
    }

    It 'pins SafePath.ps1 and CtsTrafficArguments.ps1 in the dependency manifest with the SHA-256 of the exact bytes, and the guardian loads SafePath.ps1 before CtsTrafficArguments.ps1' {
        $manifest = Get-CtsPilotConnectedDependencyManifest
        foreach ($rel in @('src\SafePath.ps1', 'src\CtsTrafficArguments.ps1')) {
            $full = Join-Path $script:ReliabilityRoot $rel
            $bytes = [IO.File]::ReadAllBytes($full)
            $sha = [Security.Cryptography.SHA256]::Create()
            try { $expected = ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-', '') } finally { $sha.Dispose() }
            $manifest.Hashes[$rel] | Should -BeExactly $expected
            $manifest.Base64Files[$rel] | Should -BeExactly ([Convert]::ToBase64String($bytes))
        }
        $manifest.Hashes.Count | Should -Be 10
        $manifest.Base64Files.Count | Should -Be 10

        # The guardian loads dependencies in a fixed array order; CtsTrafficArguments.ps1 calls Get-CtsPathSegmentProblem from SafePath.ps1.
        $guardianText = [IO.File]::ReadAllText($script:GuardianScriptPath)
        $m = [regex]::Match($guardianText, '\$depScripts = @\((?<body>[^)]*)\)')
        $m.Success | Should -BeTrue
        $order = @([regex]::Matches($m.Groups['body'].Value, "'(src\\[^']+)'") | ForEach-Object { $_.Groups[1].Value })
        $order.Count | Should -Be 8
        $order.IndexOf('src\SafePath.ps1') | Should -BeGreaterOrEqual 0
        $order.IndexOf('src\SafePath.ps1') | Should -BeLessThan $order.IndexOf('src\CtsTrafficArguments.ps1')
        # Every src script the guardian loads is pinned by the manifest, and nothing is loaded that the manifest does not pin.
        foreach ($rel in $order) { $manifest.Hashes.ContainsKey($rel) | Should -BeTrue -Because $rel }
        $manifestSrc = @($manifest.Hashes.Keys | Where-Object { $_ -like 'src\*' })
        $manifestSrc.Count | Should -Be $order.Count
    }

    It 'rejects pre-existing bundle directory fail-closed during guest staging' {
        $guestDir = Join-Path $case.Work 'preexisting-bundle-guest'
        $preBundleDir = Join-Path $guestDir 'bundle'
        $null = [IO.Directory]::CreateDirectory($guestDir)
        Set-TestProtectedDirAcl -Path $guestDir
        $null = [IO.Directory]::CreateDirectory($preBundleDir)
        Set-TestProtectedDirAcl -Path $preBundleDir

        $manifest = Get-CtsPilotConnectedDependencyManifest
        $vmId = [guid]::NewGuid()
        $guardianPin = [guid]::NewGuid()
        $secObj = New-CtsPilotGuardianSecret -VmId $vmId -GuardianPin $guardianPin
        $case.Disposables.Add($secObj)
        $secretBytes = $secObj.Secret
        try { $secretBase64 = [Convert]::ToBase64String($secretBytes) }
        finally { [Array]::Clear($secretBytes, 0, $secretBytes.Length) }

        $roleBinding = @{
            HostInstallation  = ([guid]::NewGuid()).ToString('D')
            GuestInstallation = ([guid]::NewGuid()).ToString('D')
            Run               = ([guid]::NewGuid()).ToString('D')
            Attempt           = ([guid]::NewGuid()).ToString('D')
            Epoch             = 1L
            Role              = 'Server'
            Vm                = $vmId.ToString('D')
            Boot              = ([guid]::NewGuid()).ToString('D')
            SpecHash          = 'A' * 64
            ExecutableHash    = $script:WorkerSha256
            GuardianPin       = $guardianPin.ToString('D')
            Reservation       = ([guid]::NewGuid()).ToString('D')
        }
        $specTemplate = @{ version = 1; role = 'Server' }

        {
            & $script:CtsPilotConnectedGuestStageScript `
                $guestDir $manifest.Base64Files $manifest.Hashes `
                $secretBase64 $secObj.SecretSha256 $specTemplate $roleBinding `
                $false $false $script:WorkerExePath $script:WorkerSha256
        } | Should -Throw '*must not pre-exist*'

        @([IO.Directory]::GetFileSystemEntries($preBundleDir)).Count | Should -Be 0
        [IO.Directory]::Exists((Join-Path $guestDir 'reservation')) | Should -BeFalse
    }

    It 'rejects pre-existing unprotected GuestRunDirectory fail-closed before creating bundle or loading scripts' {
        $guestDir = Join-Path $case.Work 'preexisting-unprotected-guest'
        $null = [IO.Directory]::CreateDirectory($guestDir)
        (Get-Acl -LiteralPath $guestDir).AreAccessRulesProtected | Should -BeFalse

        $manifest = Get-CtsPilotConnectedDependencyManifest
        $vmId = [guid]::NewGuid()
        $guardianPin = [guid]::NewGuid()
        $secObj = New-CtsPilotGuardianSecret -VmId $vmId -GuardianPin $guardianPin
        $case.Disposables.Add($secObj)
        $secretBytes = $secObj.Secret
        try { $secretBase64 = [Convert]::ToBase64String($secretBytes) }
        finally { [Array]::Clear($secretBytes, 0, $secretBytes.Length) }

        $roleBinding = @{
            HostInstallation  = ([guid]::NewGuid()).ToString('D')
            GuestInstallation = ([guid]::NewGuid()).ToString('D')
            Run               = ([guid]::NewGuid()).ToString('D')
            Attempt           = ([guid]::NewGuid()).ToString('D')
            Epoch             = 1L
            Role              = 'Server'
            Vm                = $vmId.ToString('D')
            Boot              = ([guid]::NewGuid()).ToString('D')
            SpecHash          = 'A' * 64
            ExecutableHash    = $script:WorkerSha256
            GuardianPin       = $guardianPin.ToString('D')
            Reservation       = ([guid]::NewGuid()).ToString('D')
        }
        $specTemplate = @{ version = 1; role = 'Server' }

        $rs = [runspacefactory]::CreateRunspace()
        $rs.Open()
        $case.Runspaces.Add($rs)
        $ps = [powershell]::Create()
        $ps.Runspace = $rs
        try {
            $null = $ps.AddScript(@'
param(
    $StageScriptText,
    $GuestRunDirectory,
    $BundleFilesBase64,
    $ScriptHashes,
    $SecretBytesBase64,
    $ExpectedSecretSha256,
    $SpecTemplate,
    $RoleBinding,
    $ExecutablePath,
    $ExpectedExeSha256
)
$ErrorActionPreference = 'Stop'
$threw = $null
try {
    & ([ScriptBlock]::Create($StageScriptText)) `
        $GuestRunDirectory $BundleFilesBase64 $ScriptHashes `
        $SecretBytesBase64 $ExpectedSecretSha256 $SpecTemplate $RoleBinding `
        $false $false $ExecutablePath $ExpectedExeSha256
}
catch {
    $threw = $_.Exception.Message
}
[pscustomobject]@{
    ErrorMessage          = $threw
    LoadedCustodyInit     = $null -ne (Get-Command Initialize-CtsPilotCustodyNative -ErrorAction SilentlyContinue)
    LoadedReservationInit = $null -ne (Get-Command Initialize-CtsPilotGuestReservationType -ErrorAction SilentlyContinue)
}
'@)
            $null = $ps.AddArgument($script:CtsPilotConnectedGuestStageScript.ToString())
            $null = $ps.AddArgument($guestDir)
            $null = $ps.AddArgument($manifest.Base64Files)
            $null = $ps.AddArgument($manifest.Hashes)
            $null = $ps.AddArgument($secretBase64)
            $null = $ps.AddArgument($secObj.SecretSha256)
            $null = $ps.AddArgument($specTemplate)
            $null = $ps.AddArgument($roleBinding)
            $null = $ps.AddArgument($script:WorkerExePath)
            $null = $ps.AddArgument($script:WorkerSha256)

            $probe = $ps.Invoke() | Select-Object -First 1
        }
        finally {
            $ps.Dispose()
        }

        $probe | Should -Not -BeNullOrEmpty
        $probe.ErrorMessage | Should -BeLike '*Unsafe owner or unprotected DACL*'
        $probe.LoadedCustodyInit | Should -BeFalse
        $probe.LoadedReservationInit | Should -BeFalse
        [IO.Directory]::Exists((Join-Path $guestDir 'bundle')) | Should -BeFalse
        [IO.Directory]::Exists((Join-Path $guestDir 'reservation')) | Should -BeFalse
        @([IO.Directory]::GetFileSystemEntries($guestDir)).Count | Should -Be 0
    }

    It 'rejects pre-existing untrusted-writable intermediate ancestor fail-closed before creating bundle or loading scripts' {
        $ancestorDir = Join-Path $case.Work 'untrusted-writable-ancestor'
        $guestDir = Join-Path $ancestorDir 'guest-leaf'
        $null = [IO.Directory]::CreateDirectory($ancestorDir)
        $ancestorAcl = Get-Acl -LiteralPath $ancestorDir
        $authUsersSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-11')
        $ancestorAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $authUsersSid, 'Modify', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
        Set-Acl -LiteralPath $ancestorDir -AclObject $ancestorAcl

        $manifest = Get-CtsPilotConnectedDependencyManifest
        $vmId = [guid]::NewGuid()
        $guardianPin = [guid]::NewGuid()
        $secObj = New-CtsPilotGuardianSecret -VmId $vmId -GuardianPin $guardianPin
        $case.Disposables.Add($secObj)
        $secretBytes = $secObj.Secret
        try { $secretBase64 = [Convert]::ToBase64String($secretBytes) }
        finally { [Array]::Clear($secretBytes, 0, $secretBytes.Length) }

        $roleBinding = @{
            HostInstallation  = ([guid]::NewGuid()).ToString('D')
            GuestInstallation = ([guid]::NewGuid()).ToString('D')
            Run               = ([guid]::NewGuid()).ToString('D')
            Attempt           = ([guid]::NewGuid()).ToString('D')
            Epoch             = 1L
            Role              = 'Server'
            Vm                = $vmId.ToString('D')
            Boot              = ([guid]::NewGuid()).ToString('D')
            SpecHash          = 'A' * 64
            ExecutableHash    = $script:WorkerSha256
            GuardianPin       = $guardianPin.ToString('D')
            Reservation       = ([guid]::NewGuid()).ToString('D')
        }
        $specTemplate = @{ version = 1; role = 'Server' }

        $rs = [runspacefactory]::CreateRunspace()
        $rs.Open()
        $case.Runspaces.Add($rs)
        $ps = [powershell]::Create()
        $ps.Runspace = $rs
        try {
            $null = $ps.AddScript(@'
param(
    $StageScriptText,
    $GuestRunDirectory,
    $BundleFilesBase64,
    $ScriptHashes,
    $SecretBytesBase64,
    $ExpectedSecretSha256,
    $SpecTemplate,
    $RoleBinding,
    $ExecutablePath,
    $ExpectedExeSha256
)
$ErrorActionPreference = 'Stop'
$threw = $null
try {
    & ([ScriptBlock]::Create($StageScriptText)) `
        $GuestRunDirectory $BundleFilesBase64 $ScriptHashes `
        $SecretBytesBase64 $ExpectedSecretSha256 $SpecTemplate $RoleBinding `
        $false $false $ExecutablePath $ExpectedExeSha256
}
catch {
    $threw = $_.Exception.Message
}
[pscustomobject]@{
    ErrorMessage          = $threw
    LoadedCustodyInit     = $null -ne (Get-Command Initialize-CtsPilotCustodyNative -ErrorAction SilentlyContinue)
    LoadedReservationInit = $null -ne (Get-Command Initialize-CtsPilotGuestReservationType -ErrorAction SilentlyContinue)
}
'@)
            $null = $ps.AddArgument($script:CtsPilotConnectedGuestStageScript.ToString())
            $null = $ps.AddArgument($guestDir)
            $null = $ps.AddArgument($manifest.Base64Files)
            $null = $ps.AddArgument($manifest.Hashes)
            $null = $ps.AddArgument($secretBase64)
            $null = $ps.AddArgument($secObj.SecretSha256)
            $null = $ps.AddArgument($specTemplate)
            $null = $ps.AddArgument($roleBinding)
            $null = $ps.AddArgument($script:WorkerExePath)
            $null = $ps.AddArgument($script:WorkerSha256)

            $probe = $ps.Invoke() | Select-Object -First 1
        }
        finally {
            $ps.Dispose()
        }

        $probe | Should -Not -BeNullOrEmpty
        $probe.ErrorMessage | Should -BeLike '*Untrusted trustee with write or administrative access on staging ancestor*'
        $probe.LoadedCustodyInit | Should -BeFalse
        $probe.LoadedReservationInit | Should -BeFalse
        [IO.Directory]::Exists($guestDir) | Should -BeFalse
        [IO.Directory]::Exists((Join-Path $guestDir 'bundle')) | Should -BeFalse
        [IO.Directory]::Exists((Join-Path $guestDir 'reservation')) | Should -BeFalse
        @([IO.Directory]::GetFileSystemEntries($ancestorDir)).Count | Should -Be 0
    }

    It 'rejects pre-existing GuestRunDirectory or intermediate ancestor with inherit-only CREATOR OWNER (S-1-3-0) Modify/Write ACE fail-closed' {
        $creatorOwnerSid = [Security.Principal.SecurityIdentifier]::new('S-1-3-0')
        $setDirAcl = {
            param([string]$DirPath, [Security.AccessControl.DirectorySecurity]$Acl)
            $di = [IO.DirectoryInfo]::new($DirPath)
            if ('System.IO.FileSystemAclExtensions' -as [type]) {
                [IO.FileSystemAclExtensions]::SetAccessControl($di, $Acl)
            } else {
                $di.SetAccessControl($Acl)
            }
        }

        $protectedLeaf = Join-Path $case.Work 'creator-owner-guest-dir'
        $null = [IO.Directory]::CreateDirectory($protectedLeaf)
        $leafAcl = [Security.AccessControl.DirectorySecurity]::new()
        $leafAcl.SetAccessRuleProtection($true, $false)
        foreach ($principal in @($script:CurrentUserSid, $script:SystemSid, $script:AdminSid)) {
            $leafAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                $principal, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
        }
        $leafAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $creatorOwnerSid, 'Modify', 'ContainerInherit, ObjectInherit', 'InheritOnly', 'Allow'))
        & $setDirAcl $protectedLeaf $leafAcl

        $ancestorDir = Join-Path $case.Work 'creator-owner-ancestor'
        $ancestorLeaf = Join-Path $ancestorDir 'guest-leaf'
        $null = [IO.Directory]::CreateDirectory($ancestorDir)
        $ancestorDi = [IO.DirectoryInfo]::new($ancestorDir)
        $ancestorAcl = if ('System.IO.FileSystemAclExtensions' -as [type]) {
            [IO.FileSystemAclExtensions]::GetAccessControl($ancestorDi, [Security.AccessControl.AccessControlSections]::Access)
        } else {
            $ancestorDi.GetAccessControl([Security.AccessControl.AccessControlSections]::Access)
        }
        $ancestorAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $creatorOwnerSid, 'Write', 'ContainerInherit, ObjectInherit', 'InheritOnly', 'Allow'))
        & $setDirAcl $ancestorDir $ancestorAcl

        $manifest = Get-CtsPilotConnectedDependencyManifest
        $vmId = [guid]::NewGuid()
        $guardianPin = [guid]::NewGuid()
        $secObj = New-CtsPilotGuardianSecret -VmId $vmId -GuardianPin $guardianPin
        $case.Disposables.Add($secObj)
        $secretBytes = $secObj.Secret
        try { $secretBase64 = [Convert]::ToBase64String($secretBytes) }
        finally { [Array]::Clear($secretBytes, 0, $secretBytes.Length) }

        $roleBinding = @{
            HostInstallation  = ([guid]::NewGuid()).ToString('D')
            GuestInstallation = ([guid]::NewGuid()).ToString('D')
            Run               = ([guid]::NewGuid()).ToString('D')
            Attempt           = ([guid]::NewGuid()).ToString('D')
            Epoch             = 1L
            Role              = 'Server'
            Vm                = $vmId.ToString('D')
            Boot              = ([guid]::NewGuid()).ToString('D')
            SpecHash          = 'A' * 64
            ExecutableHash    = $script:WorkerSha256
            GuardianPin       = $guardianPin.ToString('D')
            Reservation       = ([guid]::NewGuid()).ToString('D')
        }
        $specTemplate = @{ version = 1; role = 'Server' }

        $probeTarget = {
            param($TargetGuestDir)
            $rs = [runspacefactory]::CreateRunspace()
            $rs.Open()
            $case.Runspaces.Add($rs)
            $ps = [powershell]::Create()
            $ps.Runspace = $rs
            try {
                $null = $ps.AddScript(@'
param(
    $StageScriptText,
    $GuestRunDirectory,
    $BundleFilesBase64,
    $ScriptHashes,
    $SecretBytesBase64,
    $ExpectedSecretSha256,
    $SpecTemplate,
    $RoleBinding,
    $ExecutablePath,
    $ExpectedExeSha256
)
$ErrorActionPreference = 'Stop'
$threw = $null
try {
    & ([ScriptBlock]::Create($StageScriptText)) `
        $GuestRunDirectory $BundleFilesBase64 $ScriptHashes `
        $SecretBytesBase64 $ExpectedSecretSha256 $SpecTemplate $RoleBinding `
        $false $false $ExecutablePath $ExpectedExeSha256
}
catch {
    $threw = $_.Exception.Message
}
[pscustomobject]@{
    ErrorMessage          = $threw
    LoadedCustodyInit     = $null -ne (Get-Command Initialize-CtsPilotCustodyNative -ErrorAction SilentlyContinue)
    LoadedReservationInit = $null -ne (Get-Command Initialize-CtsPilotGuestReservationType -ErrorAction SilentlyContinue)
}
'@)
                $null = $ps.AddArgument($script:CtsPilotConnectedGuestStageScript.ToString())
                $null = $ps.AddArgument($TargetGuestDir)
                $null = $ps.AddArgument($manifest.Base64Files)
                $null = $ps.AddArgument($manifest.Hashes)
                $null = $ps.AddArgument($secretBase64)
                $null = $ps.AddArgument($secObj.SecretSha256)
                $null = $ps.AddArgument($specTemplate)
                $null = $ps.AddArgument($roleBinding)
                $null = $ps.AddArgument($script:WorkerExePath)
                $null = $ps.AddArgument($script:WorkerSha256)
                return ($ps.Invoke() | Select-Object -First 1)
            }
            finally {
                $ps.Dispose()
            }
        }

        $leafProbe = & $probeTarget $protectedLeaf
        $leafProbe | Should -Not -BeNullOrEmpty
        $leafProbe.ErrorMessage | Should -BeLike '*Untrusted trustee on staging object: S-1-3-0*'
        $leafProbe.LoadedCustodyInit | Should -BeFalse
        $leafProbe.LoadedReservationInit | Should -BeFalse
        [IO.Directory]::Exists((Join-Path $protectedLeaf 'bundle')) | Should -BeFalse
        [IO.Directory]::Exists((Join-Path $protectedLeaf 'reservation')) | Should -BeFalse
        @([IO.Directory]::GetFileSystemEntries($protectedLeaf)).Count | Should -Be 0

        $ancestorProbe = & $probeTarget $ancestorLeaf
        $ancestorProbe | Should -Not -BeNullOrEmpty
        $ancestorProbe.ErrorMessage | Should -BeLike '*Untrusted trustee with write or administrative access on staging ancestor: S-1-3-0*'
        $ancestorProbe.LoadedCustodyInit | Should -BeFalse
        $ancestorProbe.LoadedReservationInit | Should -BeFalse
        [IO.Directory]::Exists($ancestorLeaf) | Should -BeFalse
        @([IO.Directory]::GetFileSystemEntries($ancestorDir)).Count | Should -Be 0
    }

    It 'stops child cleanly on StopChild Graceful=$true without broadcasting CTRL_BREAK to guardian' {
        $marker = Join-Path $case.Work 'ctrlbreak-safe.marker'
        $bundle = New-StagedGuardianBundle -RootDir $case.Work -Role 'Server' -PipeMode 'NamedPipe' `
            -Arguments @('--marker', $marker, '--sleep-ms', '60000') -GracefulStopTimeoutMs 300
        $tr = Start-LocalGuardianTransport -Bundle $bundle
        $null = Invoke-CtsPilotConnectedAuthHandshake -HostAuthSession $bundle.HostAuth -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $tr.LocalConnection
        $null = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $bundle.HostAuth -FrameType 'Claim' `
            -Body @{ hostUseReceipt = $bundle.HostUseReceipt; leaseDurationMs = 20000 } `
            -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $tr.LocalConnection
        $launch = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $bundle.HostAuth -FrameType 'SpendAndLaunch' `
            -Body @{ startId = ([guid]$bundle.HostUseReceipt.RecordId).ToString('D'); childPin = ([guid]::NewGuid()).ToString('D'); hostUseReceipt = $bundle.HostUseReceipt } `
            -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $tr.LocalConnection
        $childPid = [uint32]$launch.Body.childProcessId
        $case.Pids.Add($childPid)

        $swWait = [Diagnostics.Stopwatch]::StartNew()
        while (-not [IO.File]::Exists($marker) -and $swWait.ElapsedMilliseconds -lt 5000) {
            Start-Sleep -Milliseconds 25
        }
        [IO.File]::Exists($marker) | Should -BeTrue

        $stopResp = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $bundle.HostAuth -FrameType 'StopChild' `
            -Body @{ mode = 'Graceful'; reason = 'StopRequested' } -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $tr.LocalConnection
        $stopResp.FrameType | Should -BeExactly 'StopCompleted'
        $stopResp.Body.stopRequested | Should -BeTrue
        $stopResp.Body.stopDelivered | Should -BeTrue
        $stopResp.Body.reason | Should -BeExactly 'StopRequested'

        $finalResp = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $bundle.HostAuth -FrameType 'Shutdown' `
            -Body @{} -Token 'pipe' -TimeoutSeconds 15 -LocalConnection $tr.LocalConnection
        $finalResp.FrameType | Should -BeExactly 'FinalResult'
        $finalResp.Body.StopRequested | Should -BeTrue
        $finalResp.Body.StopDelivered | Should -BeTrue
        $finalResp.Body.Reason | Should -BeExactly 'StopRequested'

        $tr.Process.WaitForExit(10000) | Should -BeTrue
        $tr.Process.ExitCode | Should -Be 1
        Assert-TestProcessNotRunning -ProcessId $childPid
    }

    It 'renews Server lease early from Claim across slow ServerProbe and Client setup without losing Server lease' {
        $storeDir = Join-Path $case.Work 'host-store-slow-setup'
        $hostRunDir = Join-Path $case.Work 'host-run-slow-setup'
        $guestRunDir = Join-Path $case.Work 'guest-run-slow-setup'
        $null = [IO.Directory]::CreateDirectory($guestRunDir)
        Set-TestProtectedDirAcl -Path $guestRunDir

        $kn = 'ctsPilotAuth-' + [guid]::NewGuid().ToString('N')
        $case.KeyNames.Add($kn)
        $case.Singletons.Add($case.Singleton)

        $reg = Register-CtsPilotConnectedHost `
            -HostStoreDirectory $storeDir `
            -RequireMachineScope $false `
            -EnrollmentRegistryPath $case.Singleton `
            -AuthorityKeyName $kn
        $case.AnchorPaths.Add($reg.RegistryAnchorPath)
        $case.Disposables.Add($reg.Signer)

        $port = Get-FreeLoopbackPort
        $runId = [guid]::NewGuid()
        $attemptId = [guid]::NewGuid()
        $approval = New-CtsPilotConnectedExecutionApproval `
            -Signer $reg.Signer -Stage 'Benign' -Channel 'Direct' `
            -RunId $runId -AttemptId $attemptId -Epoch 1L `
            -ServerVMName 'ctsRel-SlowS' -ClientVMName 'ctsRel-SlowC' `
            -ServerAddress '127.0.0.1' -ClientAddress '127.0.0.2' `
            -Executable $script:WorkerExePath -ExpectedSha256 $script:WorkerSha256 `
            -ServerArguments @('--listen', '127.0.0.1', "$port", '--sleep-ms', '10500', '--exit0') `
            -ClientArguments @('--sleep-ms', '250', '--exit0') `
            -HostRunDirectory $hostRunDir -GuestRunDirectory $guestRunDir

        $global:CtsTestConnectedMockState.VmIds = @{
            'ctsRel-SlowS' = [guid]::NewGuid()
            'ctsRel-SlowC' = [guid]::NewGuid()
        }
        $global:CtsTestConnectedMockState.MachineIds = @{
            'ctsRel-SlowS' = [guid]::NewGuid().ToString('D')
            'ctsRel-SlowC' = [guid]::NewGuid().ToString('D')
        }
        $global:CtsTestConnectedMockState.AuthFrameCounts = @{ Server = 0; Client = 0 }
        $global:CtsTestConnectedMockState.RoleRunspaces = @{}
        foreach ($roleName in @('Server', 'Client')) {
            $rs = [runspacefactory]::CreateRunspace()
            $rs.Open()
            $global:CtsTestConnectedMockState.RoleRunspaces[$roleName] = $rs
            $case.Runspaces.Add($rs)
        }

        Mock Get-VM {
            param($Name)
            $vmKey = [string]@($Name)[0]
            [pscustomobject]@{ Name = $vmKey; Id = $global:CtsTestConnectedMockState.VmIds[$vmKey] }
        }
        Mock New-CtsGuestSession {
            param($VMName, $Channel, $Credential, $LogPath)
            $role = if ($VMName -ceq 'ctsRel-SlowS') { 'Server' } else { 'Client' }
            [pscustomobject]@{
                Channel = $Channel
                VMName  = $VMName
                Target  = $VMName
                LogPath = $LogPath
                Session = [pscustomobject]@{
                    Role     = $role
                    VMName   = $VMName
                    Runspace = $global:CtsTestConnectedMockState.RoleRunspaces[$role]
                }
            }
        }
        Mock Invoke-CtsGuestCommand {
            param($GuestSession, $ScriptBlock, $ArgumentList, $Operation)
            if ($Operation -ceq 'ProbeBootIdentity') {
                return [pscustomobject]@{
                    ComputerName = $GuestSession.VMName
                    MachineGuid  = $global:CtsTestConnectedMockState.MachineIds[$GuestSession.VMName]
                    BootUtc      = '2026-12-23T00:00:00.0000000Z'
                }
            }
            throw "Unexpected Invoke-CtsGuestCommand operation: $Operation"
        }
        Mock Invoke-Command -RemoveParameterType Session {
            param($Session, $ScriptBlock, $ArgumentList, [switch]$AsJob)
            $argsCopy = @($ArgumentList)
            if ($argsCopy.Count -eq 11 -and $argsCopy[2] -is [hashtable] -and $argsCopy[2].ContainsKey('PilotConnectedGuardian.ps1')) {
                $argsCopy[0] = Join-Path ([string]$argsCopy[0]) $Session.Role
            }
            elseif ($argsCopy.Count -eq 2 -and $argsCopy[1] -is [string] -and $argsCopy[1] -match '"AuthFrame"') {
                $rName = $Session.Role
                $global:CtsTestConnectedMockState.AuthFrameCounts[$rName]++
                # Server AuthFrames: 1=Claim, 2=SpendAndLaunch, 3=ProbeReadiness
                # Client AuthFrames: 1=Claim, 2=ProbeReadiness
                if (($rName -ceq 'Server' -and $global:CtsTestConnectedMockState.AuthFrameCounts[$rName] -eq 3) -or
                    ($rName -ceq 'Client' -and $global:CtsTestConnectedMockState.AuthFrameCounts[$rName] -eq 2)) {
                    [System.Threading.Thread]::Sleep(4200)
                }
            }
            $ps = [powershell]::Create()
            $ps.Runspace = $Session.Runspace
            $null = $ps.AddScript($ScriptBlock.ToString())
            foreach ($a in $argsCopy) { $null = $ps.AddArgument($a) }
            return [TestPilotConnectedJob]::new($ps, 'MockInvokeCommand')
        }
        Mock Remove-PSSession -RemoveParameterType Session { }

        $cred = [pscredential]::new('offline', (ConvertTo-SecureString 'offline' -AsPlainText -Force))
        $result = Invoke-CtsPilotConnectedLaunch `
            -Approval $approval `
            -Credential $cred `
            -RequireMachineScope $false `
            -EnrollmentRegistryPath $case.Singleton `
            -ServerPort $port `
            -ClientProbePort $port `
            -LeaseDurationMs 8000 `
            -MaxLeaseMs 30000 `
            -MaxListenerAgeMs 8000 `
            -MonitorTimeoutMs 45000 `
            -PollIntervalMs 150 `
            -GracefulStopTimeoutMs 500 `
            -PowerShellPath $script:CurrentEditionExe `
            -ReconcileSigner $reg.Signer

        $result.Outcome | Should -BeExactly 'Completed' -Because "LossReason=$($result.LossReason)"
        $result.LossLatched | Should -BeFalse
        $result.Server.childExitCode | Should -Be 0
        $result.Client.childExitCode | Should -Be 0
        $result.Reconciliation.Status | Should -BeExactly 'Reconciled'

        $srvEvents = @(Get-Content -LiteralPath (Join-Path $guestRunDir 'Server\bundle\guardian-events.jsonl') | ForEach-Object { $_ | ConvertFrom-Json })
        $cliEvents = @(Get-Content -LiteralPath (Join-Path $guestRunDir 'Client\bundle\guardian-events.jsonl') | ForEach-Object { $_ | ConvertFrom-Json })
        $srvRenewed = @($srvEvents | Where-Object { $_.type -eq 'renewed' })
        $srvClaimed = @($srvEvents | Where-Object { $_.type -eq 'claimed' }) | Select-Object -First 1
        $srvFinished = @($srvEvents | Where-Object { $_.type -eq 'finished' }) | Select-Object -First 1
        $cliChildStarted = @($cliEvents | Where-Object { $_.type -eq 'child_started' }) | Select-Object -First 1

        $srvRenewed.Count | Should -BeGreaterOrEqual 1
        $srvClaimed | Should -Not -BeNullOrEmpty
        $srvFinished | Should -Not -BeNullOrEmpty
        $cliChildStarted | Should -Not -BeNullOrEmpty
        ([DateTimeOffset]::Parse($srvRenewed[0].utc)) | Should -BeLessThan ([DateTimeOffset]::Parse($cliChildStarted.utc))
        ([DateTimeOffset]::Parse($srvFinished.utc) - [DateTimeOffset]::Parse($srvClaimed.utc)).TotalMilliseconds | Should -BeGreaterThan 8000
    }

    It 'recovers ChildBound and PositiveExit from StopChild/Shutdown closeout after mid-SpendAndLaunch interruption and unlocks via reconciliation' {
        $storeDir = Join-Path $case.Work 'host-store-mid-spend'
        $hostRunDir = Join-Path $case.Work 'host-run-mid-spend'
        $guestRunDir = Join-Path $case.Work 'guest-run-mid-spend'
        $null = [IO.Directory]::CreateDirectory($guestRunDir)
        Set-TestProtectedDirAcl -Path $guestRunDir

        $kn = 'ctsPilotAuth-' + [guid]::NewGuid().ToString('N')
        $case.KeyNames.Add($kn)
        $case.Singletons.Add($case.Singleton)
        $reg = Register-CtsPilotConnectedHost `
            -HostStoreDirectory $storeDir `
            -RequireMachineScope $false `
            -EnrollmentRegistryPath $case.Singleton `
            -AuthorityKeyName $kn
        $case.AnchorPaths.Add($reg.RegistryAnchorPath)
        $case.Disposables.Add($reg.Signer)

        $port = Get-FreeLoopbackPort
        $runId = [guid]::NewGuid()
        $attemptId = [guid]::NewGuid()
        $approval = New-CtsPilotConnectedExecutionApproval `
            -Signer $reg.Signer -Stage 'BinaryCutoff' -Channel 'Direct' `
            -RunId $runId -AttemptId $attemptId -Epoch 1L `
            -ServerVMName 'ctsRel-MidSpendS' -ClientVMName 'ctsRel-MidSpendC' `
            -ServerAddress '127.0.0.1' -ClientAddress '127.0.0.2' `
            -Executable $script:WorkerExePath -ExpectedSha256 $script:WorkerSha256 `
            -ServerArguments @('--listen', '127.0.0.1', "$port", '--sleep-ms', '60000', '--ignore-ctrl-break') `
            -ClientArguments @('--sleep-ms', '60000', '--ignore-ctrl-break') `
            -HostRunDirectory $hostRunDir -GuestRunDirectory $guestRunDir

        $global:CtsTestConnectedMockState.VmIds = @{
            'ctsRel-MidSpendS' = [guid]::NewGuid()
            'ctsRel-MidSpendC' = [guid]::NewGuid()
        }
        $global:CtsTestConnectedMockState.MachineIds = @{
            'ctsRel-MidSpendS' = [guid]::NewGuid().ToString('D')
            'ctsRel-MidSpendC' = [guid]::NewGuid().ToString('D')
        }
        $global:CtsTestConnectedMockState.InterruptedChildPid = $null
        $global:CtsTestConnectedMockState.InterruptedStartedBinding = $null
        $global:CtsTestConnectedMockState.RoleRunspaces = @{}
        foreach ($roleName in @('Server', 'Client')) {
            $rs = [runspacefactory]::CreateRunspace()
            $rs.Open()
            $global:CtsTestConnectedMockState.RoleRunspaces[$roleName] = $rs
            $case.Runspaces.Add($rs)
        }

        Mock Get-VM {
            param($Name)
            $vmKey = [string]@($Name)[0]
            [pscustomobject]@{ Name = $vmKey; Id = $global:CtsTestConnectedMockState.VmIds[$vmKey] }
        }
        Mock New-CtsGuestSession {
            param($VMName, $Channel, $Credential, $LogPath)
            $role = if ($VMName -ceq 'ctsRel-MidSpendS') { 'Server' } else { 'Client' }
            [pscustomobject]@{
                Channel = $Channel
                VMName  = $VMName
                Target  = $VMName
                LogPath = $LogPath
                Session = [pscustomobject]@{
                    Role     = $role
                    VMName   = $VMName
                    Runspace = $global:CtsTestConnectedMockState.RoleRunspaces[$role]
                }
            }
        }
        Mock Invoke-CtsGuestCommand {
            param($GuestSession, $ScriptBlock, $ArgumentList, $Operation)
            if ($Operation -ceq 'ProbeBootIdentity') {
                return [pscustomobject]@{
                    ComputerName = $GuestSession.VMName
                    MachineGuid  = $global:CtsTestConnectedMockState.MachineIds[$GuestSession.VMName]
                    BootUtc      = '2026-12-23T00:00:00.0000000Z'
                }
            }
            throw "Unexpected Invoke-CtsGuestCommand operation: $Operation"
        }
        Mock Invoke-Command -RemoveParameterType Session {
            param($Session, $ScriptBlock, $ArgumentList, [switch]$AsJob)
            $argsCopy = @($ArgumentList)
            if ($argsCopy.Count -eq 11 -and $argsCopy[2] -is [hashtable] -and $argsCopy[2].ContainsKey('PilotConnectedGuardian.ps1')) {
                $argsCopy[0] = Join-Path ([string]$argsCopy[0]) $Session.Role
            }
            $ps = [powershell]::Create()
            $ps.Runspace = $Session.Runspace
            $null = $ps.AddScript($ScriptBlock.ToString())
            foreach ($a in $argsCopy) { $null = $ps.AddArgument($a) }
            return [TestPilotConnectedJob]::new($ps, 'MockInvokeCommand')
        }
        Mock Remove-PSSession -RemoveParameterType Session { }
        Mock Send-CtsPilotConnectedAuthFrameRpc {
            param(
                [Parameter(Mandatory)][object]$HostAuthSession,
                [Parameter(Mandatory)][string]$FrameType,
                [Parameter(Mandatory)][hashtable]$Body,
                [Parameter(Mandatory)][string]$Token,
                [Parameter(Mandatory)][int]$TimeoutSeconds,
                [AllowNull()][object]$GuestSession = $null,
                [AllowNull()][object]$LocalConnection = $null,
                [AllowNull()][object]$HostMonitor = $null
            )
            $payloadBytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $Body -Compress -Depth 15))
            $frame = Protect-CtsPilotAuthenticatedFrame -Session $HostAuthSession -FrameType $FrameType -Payload $payloadBytes
            $respMsg = Invoke-CtsPilotConnectedGuardianRpc -Token $Token -RequestMessage @{ type = 'AuthFrame'; frame = $frame } `
                -TimeoutSeconds $TimeoutSeconds -GuestSession $GuestSession -LocalConnection $LocalConnection -HostMonitor $HostMonitor
            if (-not ($respMsg -is [hashtable]) -or $respMsg['type'] -cne 'AuthFrame' -or -not $respMsg.ContainsKey('frame')) {
                throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
                    [CtsReliability.PilotConnected.ConnectedLaunchError]::TransportFailed,
                    'PilotConnectedLaunchAuthFailed',
                    'Guardian returned unauthenticated or malformed response.')
            }
            $rawFrame = $respMsg['frame']
            if ($rawFrame.ContainsKey('FrameType') -and [string]$rawFrame['FrameType'] -ceq 'LeaseRenewalChallenge') {
                return @{
                    FrameType = 'LeaseRenewalChallenge'
                    RawFrame  = $rawFrame
                }
            }
            $unprotected = Unprotect-CtsPilotAuthenticatedFrame -Session $HostAuthSession -Frame $rawFrame
            $respBody = ConvertFrom-CtsConnectedJson -Value (ConvertFrom-Json -InputObject ([Text.Encoding]::UTF8.GetString([byte[]]$unprotected['Payload'])) -ErrorAction Stop)
            if ($FrameType -ceq 'SpendAndLaunch') {
                $global:CtsTestConnectedMockState.InterruptedChildPid = [uint32]$respBody['childProcessId']
                $global:CtsTestConnectedMockState.InterruptedStartedBinding = $respBody['startedBinding']
                throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
                    [CtsReliability.PilotConnected.ConnectedLaunchError]::WatchdogLost,
                    'PilotConnectedLaunchWatchdogLost',
                    'Simulated in-flight SpendAndLaunch WatchdogLost interruption before returning ChildStarted.')
            }
            return @{
                FrameType = [string]$unprotected['FrameType']
                Seq       = [long]$unprotected['Seq']
                Body      = $respBody
            }
        }

        $cred = [pscredential]::new('offline', (ConvertTo-SecureString 'offline' -AsPlainText -Force))
        $res = Invoke-CtsPilotConnectedLaunch `
            -Approval $approval -Credential $cred -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton `
            -ServerPort $port -ClientProbePort $port `
            -LeaseDurationMs 30000 -MaxLeaseMs 50000 -MaxListenerAgeMs 12000 `
            -MonitorTimeoutMs 25000 -PollIntervalMs 150 -GracefulStopTimeoutMs 250 `
            -PowerShellPath $script:CurrentEditionExe

        if ($null -ne $global:CtsTestConnectedMockState.InterruptedChildPid) {
            $case.Pids.Add([uint32]$global:CtsTestConnectedMockState.InterruptedChildPid)
        }

        $res.Outcome | Should -BeExactly 'Blocked'
        $res.LossLatched | Should -BeTrue
        $res.LossReason | Should -BeLike '*WatchdogLost*'
        $res.Server | Should -Not -BeNullOrEmpty -Because "LossReason=$($res.LossReason)"
        $res.Server.StopRequested | Should -BeTrue
        $res.Server.StopDelivered | Should -BeTrue
        $res.Server.ChildExitCode | Should -Be 1
        $res.Server.StartedBinding | Should -Not -BeNullOrEmpty
        $res.Server.StartedBinding.ChildPin | Should -BeExactly $global:CtsTestConnectedMockState.InterruptedStartedBinding.ChildPin
        $res.Server.StartedBinding.Created | Should -Be ([long]$global:CtsTestConnectedMockState.InterruptedStartedBinding.Created)
        Assert-TestProcessNotRunning -ProcessId ([uint32]$global:CtsTestConnectedMockState.InterruptedChildPid)
        Assert-TestProcessNotRunning -ProcessId ([uint32]$res.Server.GuardianProcessId)

        $blockedState = Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton
        $blockedState.Disposition | Should -BeExactly 'Blocked'
        $blockedState.Reason | Should -BeExactly 'StickyLoss'
        $blockedState.OpenState.Loss | Should -BeTrue
        $blockedState.OpenState.Launches.Count | Should -Be 2
        $srvLaunch = @($blockedState.OpenState.Launches | Where-Object { $_.Binding.Role -ceq 'Server' })
        $cliLaunch = @($blockedState.OpenState.Launches | Where-Object { $_.Binding.Role -ceq 'Client' })
        $srvLaunch.Count | Should -Be 1
        $cliLaunch.Count | Should -Be 1
        $srvLaunch[0].ChildPin | Should -BeExactly $global:CtsTestConnectedMockState.InterruptedStartedBinding.ChildPin
        $srvLaunch[0].Created | Should -Be ([long]$global:CtsTestConnectedMockState.InterruptedStartedBinding.Created)
        $srvLaunch[0].PositiveExit | Should -BeTrue
        $cliLaunch[0].Start | Should -BeExactly ([guid]::Empty.ToString('D'))
        $cliLaunch[0].PositiveExit | Should -BeFalse
        $blockedState.ReconciliationPreview.EligibleForReconciliation | Should -BeTrue
        $blockedState.ReconciliationPreview.OutstandingLaunches.Count | Should -Be 0

        $restartApproval = New-CtsPilotConnectedExecutionApproval `
            -Signer $reg.Signer -Stage 'BinaryCutoff' -Channel 'Direct' `
            -RunId ([guid]::NewGuid()) -AttemptId ([guid]::NewGuid()) -Epoch 2L `
            -ServerVMName 'ctsRel-MidSpendS' -ClientVMName 'ctsRel-MidSpendC' `
            -ServerAddress '127.0.0.1' -ClientAddress '127.0.0.2' `
            -Executable $script:WorkerExePath -ExpectedSha256 $script:WorkerSha256 `
            -ServerArguments @('--exit0') -ClientArguments @('--exit0') `
            -HostRunDirectory $hostRunDir -GuestRunDirectory $guestRunDir
        Assert-ThrowsCode {
            Invoke-CtsPilotConnectedLaunch -Approval $restartApproval -Credential $cred -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton
        } 'PilotConnectedHostUnresolvedBlock'

        $rec = Invoke-CtsPilotConnectedReconciliation -Signer $reg.Signer -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton
        $rec.Status | Should -BeExactly 'Reconciled'
        (Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton).Disposition | Should -BeExactly 'Idle'
    }

    It 'recovers ChildBound and PositiveExit from guardian-result.json closeout fallback when StopChild/Shutdown fail, and rejects mismatched RunId fallback' {
        $global:CtsTestConnectedMockState.VmIds = @{
            'ctsRel-FallbackS1' = [guid]::NewGuid()
            'ctsRel-FallbackC1' = [guid]::NewGuid()
            'ctsRel-FallbackS2' = [guid]::NewGuid()
            'ctsRel-FallbackC2' = [guid]::NewGuid()
        }
        $global:CtsTestConnectedMockState.MachineIds = @{
            'ctsRel-FallbackS1' = [guid]::NewGuid().ToString('D')
            'ctsRel-FallbackC1' = [guid]::NewGuid().ToString('D')
            'ctsRel-FallbackS2' = [guid]::NewGuid().ToString('D')
            'ctsRel-FallbackC2' = [guid]::NewGuid().ToString('D')
        }
        $global:CtsTestConnectedMockState.ServerVmName = 'ctsRel-FallbackS1'
        $global:CtsTestConnectedMockState.InterruptedChildPid = $null
        $global:CtsTestConnectedMockState.InterruptedStartedBinding = $null
        $global:CtsTestConnectedMockState.StopChildOrShutdownFaults = 0
        $global:CtsTestConnectedMockState.FallbackReadPaths = [Collections.Generic.List[string]]::new()
        $global:CtsTestConnectedMockState.TamperFallbackRunId = $false
        $global:CtsTestConnectedMockState.TamperedFallbackCount = 0
        $global:CtsTestConnectedMockState.RoleRunspaces = @{}
        foreach ($roleName in @('Server', 'Client')) {
            $rs = [runspacefactory]::CreateRunspace()
            $rs.Open()
            $global:CtsTestConnectedMockState.RoleRunspaces[$roleName] = $rs
            $case.Runspaces.Add($rs)
        }

        Mock Get-VM {
            param($Name)
            $vmKey = [string]@($Name)[0]
            [pscustomobject]@{ Name = $vmKey; Id = $global:CtsTestConnectedMockState.VmIds[$vmKey] }
        }
        Mock New-CtsGuestSession {
            param($VMName, $Channel, $Credential, $LogPath)
            $role = if ($VMName -ceq $global:CtsTestConnectedMockState.ServerVmName) { 'Server' } else { 'Client' }
            [pscustomobject]@{
                Channel = $Channel
                VMName  = $VMName
                Target  = $VMName
                LogPath = $LogPath
                Session = [pscustomobject]@{
                    Role     = $role
                    VMName   = $VMName
                    Runspace = $global:CtsTestConnectedMockState.RoleRunspaces[$role]
                }
            }
        }
        Mock Invoke-CtsGuestCommand {
            param($GuestSession, $ScriptBlock, $ArgumentList, $Operation)
            if ($Operation -ceq 'ProbeBootIdentity') {
                return [pscustomobject]@{
                    ComputerName = $GuestSession.VMName
                    MachineGuid  = $global:CtsTestConnectedMockState.MachineIds[$GuestSession.VMName]
                    BootUtc      = '2026-12-23T00:00:00.0000000Z'
                }
            }
            throw "Unexpected Invoke-CtsGuestCommand operation: $Operation"
        }
        Mock Invoke-Command -RemoveParameterType Session {
            param($Session, $ScriptBlock, $ArgumentList, [switch]$AsJob)
            $argsCopy = @($ArgumentList)
            if ($argsCopy.Count -eq 11 -and $argsCopy[2] -is [hashtable] -and $argsCopy[2].ContainsKey('PilotConnectedGuardian.ps1')) {
                $argsCopy[0] = Join-Path ([string]$argsCopy[0]) $Session.Role
            }
            elseif ($argsCopy.Count -eq 2 -and ($argsCopy[1] -is [string]) -and $argsCopy[1].EndsWith('guardian-result.json', [StringComparison]::OrdinalIgnoreCase)) {
                $global:CtsTestConnectedMockState.FallbackReadPaths.Add([string]$argsCopy[1])
                if ($global:CtsTestConnectedMockState.TamperFallbackRunId -and $Session.Role -ceq 'Server' -and [IO.File]::Exists($argsCopy[1])) {
                    $tamperObj = Get-Content -LiteralPath $argsCopy[1] -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
                    $tamperObj.RunId = ([guid]::NewGuid()).ToString('D')
                    [IO.File]::WriteAllText($argsCopy[1], ($tamperObj | ConvertTo-Json -Compress -Depth 10), [Text.UTF8Encoding]::new($false))
                    $global:CtsTestConnectedMockState.TamperedFallbackCount++
                }
            }
            $ps = [powershell]::Create()
            $ps.Runspace = $Session.Runspace
            $null = $ps.AddScript($ScriptBlock.ToString())
            foreach ($a in $argsCopy) { $null = $ps.AddArgument($a) }
            return [TestPilotConnectedJob]::new($ps, 'MockInvokeCommand')
        }
        Mock Remove-PSSession -RemoveParameterType Session { }
        Mock Send-CtsPilotConnectedAuthFrameRpc {
            param(
                [Parameter(Mandatory)][object]$HostAuthSession,
                [Parameter(Mandatory)][string]$FrameType,
                [Parameter(Mandatory)][hashtable]$Body,
                [Parameter(Mandatory)][string]$Token,
                [Parameter(Mandatory)][int]$TimeoutSeconds,
                [AllowNull()][object]$GuestSession = $null,
                [AllowNull()][object]$LocalConnection = $null,
                [AllowNull()][object]$HostMonitor = $null
            )
            if ($FrameType -ceq 'StopChild' -or $FrameType -ceq 'Shutdown') {
                $global:CtsTestConnectedMockState.StopChildOrShutdownFaults++
                throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
                    [CtsReliability.PilotConnected.ConnectedLaunchError]::TransportFailed,
                    'PilotConnectedLaunchAuthFailed',
                    "Simulated SequenceMismatch on $FrameType closeout RPC.")
            }
            $payloadBytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $Body -Compress -Depth 15))
            $frame = Protect-CtsPilotAuthenticatedFrame -Session $HostAuthSession -FrameType $FrameType -Payload $payloadBytes
            $respMsg = Invoke-CtsPilotConnectedGuardianRpc -Token $Token -RequestMessage @{ type = 'AuthFrame'; frame = $frame } `
                -TimeoutSeconds $TimeoutSeconds -GuestSession $GuestSession -LocalConnection $LocalConnection -HostMonitor $HostMonitor
            if (-not ($respMsg -is [hashtable]) -or $respMsg['type'] -cne 'AuthFrame' -or -not $respMsg.ContainsKey('frame')) {
                throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
                    [CtsReliability.PilotConnected.ConnectedLaunchError]::TransportFailed,
                    'PilotConnectedLaunchAuthFailed',
                    'Guardian returned unauthenticated or malformed response.')
            }
            $rawFrame = $respMsg['frame']
            if ($rawFrame.ContainsKey('FrameType') -and [string]$rawFrame['FrameType'] -ceq 'LeaseRenewalChallenge') {
                return @{
                    FrameType = 'LeaseRenewalChallenge'
                    RawFrame  = $rawFrame
                }
            }
            $unprotected = Unprotect-CtsPilotAuthenticatedFrame -Session $HostAuthSession -Frame $rawFrame
            $respBody = ConvertFrom-CtsConnectedJson -Value (ConvertFrom-Json -InputObject ([Text.Encoding]::UTF8.GetString([byte[]]$unprotected['Payload'])) -ErrorAction Stop)
            if ($FrameType -ceq 'SpendAndLaunch') {
                $global:CtsTestConnectedMockState.InterruptedChildPid = [uint32]$respBody['childProcessId']
                $global:CtsTestConnectedMockState.InterruptedStartedBinding = $respBody['startedBinding']
                throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
                    [CtsReliability.PilotConnected.ConnectedLaunchError]::WatchdogLost,
                    'PilotConnectedLaunchWatchdogLost',
                    'Simulated in-flight SpendAndLaunch WatchdogLost interruption before returning ChildStarted.')
            }
            return @{
                FrameType = [string]$unprotected['FrameType']
                Seq       = [long]$unprotected['Seq']
                Body      = $respBody
            }
        }

        $cred = [pscredential]::new('offline', (ConvertTo-SecureString 'offline' -AsPlainText -Force))

        # Part 1: Valid guardian-result.json fallback recovers ChildBound + PositiveExit + Loss and reconciles back to Idle
        $storeDir1 = Join-Path $case.Work 'host-store-fallback-valid'
        $hostRunDir1 = Join-Path $case.Work 'host-run-fallback-valid'
        $guestRunDir1 = Join-Path $case.Work 'guest-run-fallback-valid'
        $null = [IO.Directory]::CreateDirectory($guestRunDir1)
        Set-TestProtectedDirAcl -Path $guestRunDir1

        $kn1 = 'ctsPilotAuth-' + [guid]::NewGuid().ToString('N')
        $singleton1 = "$($case.Singleton)-p1"
        $case.KeyNames.Add($kn1)
        $case.Singletons.Add($singleton1)
        $reg1 = Register-CtsPilotConnectedHost `
            -HostStoreDirectory $storeDir1 `
            -RequireMachineScope $false `
            -EnrollmentRegistryPath $singleton1 `
            -AuthorityKeyName $kn1
        $case.AnchorPaths.Add($reg1.RegistryAnchorPath)
        $case.Disposables.Add($reg1.Signer)

        $port1 = Get-FreeLoopbackPort
        $runId1 = [guid]::NewGuid()
        $attemptId1 = [guid]::NewGuid()
        $approval1 = New-CtsPilotConnectedExecutionApproval `
            -Signer $reg1.Signer -Stage 'BinaryCutoff' -Channel 'Direct' `
            -RunId $runId1 -AttemptId $attemptId1 -Epoch 1L `
            -ServerVMName 'ctsRel-FallbackS1' -ClientVMName 'ctsRel-FallbackC1' `
            -ServerAddress '127.0.0.1' -ClientAddress '127.0.0.2' `
            -Executable $script:WorkerExePath -ExpectedSha256 $script:WorkerSha256 `
            -ServerArguments @('--listen', '127.0.0.1', "$port1", '--sleep-ms', '60000', '--ignore-ctrl-break') `
            -ClientArguments @('--sleep-ms', '60000', '--ignore-ctrl-break') `
            -HostRunDirectory $hostRunDir1 -GuestRunDirectory $guestRunDir1

        $res1 = Invoke-CtsPilotConnectedLaunch `
            -Approval $approval1 -Credential $cred -RequireMachineScope $false -EnrollmentRegistryPath $singleton1 `
            -ServerPort $port1 -ClientProbePort $port1 `
            -LeaseDurationMs 30000 -MaxLeaseMs 50000 -MaxListenerAgeMs 12000 `
            -MonitorTimeoutMs 25000 -PollIntervalMs 150 -GracefulStopTimeoutMs 250 `
            -PowerShellPath $script:CurrentEditionExe

        if ($null -ne $global:CtsTestConnectedMockState.InterruptedChildPid) {
            $case.Pids.Add([uint32]$global:CtsTestConnectedMockState.InterruptedChildPid)
        }
        if ($null -ne $res1.Server -and $null -ne $res1.Server.GuardianProcessId) {
            $case.Pids.Add([uint32]$res1.Server.GuardianProcessId)
        }

        $global:CtsTestConnectedMockState.StopChildOrShutdownFaults | Should -Be 2
        $srvResultPath1 = Join-Path $guestRunDir1 'Server\bundle\guardian-result.json'
        $global:CtsTestConnectedMockState.FallbackReadPaths | Should -Contain $srvResultPath1
        [IO.File]::Exists($srvResultPath1) | Should -BeTrue
        $diskResult1 = Get-Content -LiteralPath $srvResultPath1 -Raw | ConvertFrom-Json
        $diskResult1.StartedBinding | Should -Not -BeNullOrEmpty
        $diskResult1.ChildExitCode | Should -Be 1

        $res1.Outcome | Should -BeExactly 'Blocked'
        $res1.LossLatched | Should -BeTrue
        $res1.LossReason | Should -BeLike '*WatchdogLost*'
        $res1.Server | Should -Not -BeNullOrEmpty -Because "Fallback should populate Server evidence (LossReason=$($res1.LossReason))"
        $res1.Server.ChildExitCode | Should -Be 1
        $res1.Server.StopRequested | Should -BeTrue
        $res1.Server.StopDelivered | Should -BeTrue
        $res1.Server.StartedBinding | Should -Not -BeNullOrEmpty
        $res1.Server.StartedBinding.ChildPin | Should -BeExactly $global:CtsTestConnectedMockState.InterruptedStartedBinding.ChildPin
        $res1.Server.StartedBinding.Created | Should -Be ([long]$global:CtsTestConnectedMockState.InterruptedStartedBinding.Created)
        $res1.Client | Should -BeNullOrEmpty
        Assert-TestProcessNotRunning -ProcessId ([uint32]$global:CtsTestConnectedMockState.InterruptedChildPid)
        Assert-TestProcessNotRunning -ProcessId ([uint32]$res1.Server.GuardianProcessId)

        $blocked1 = Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $singleton1
        $blocked1.Disposition | Should -BeExactly 'Blocked'
        $blocked1.Reason | Should -BeExactly 'StickyLoss'
        $blocked1.OpenState.Loss | Should -BeTrue
        $srvLaunch1 = @($blocked1.OpenState.Launches | Where-Object { $_.Binding.Role -ceq 'Server' })
        $cliLaunch1 = @($blocked1.OpenState.Launches | Where-Object { $_.Binding.Role -ceq 'Client' })
        $srvLaunch1.Count | Should -Be 1
        $cliLaunch1.Count | Should -Be 1
        $srvLaunch1[0].ChildPin | Should -BeExactly $global:CtsTestConnectedMockState.InterruptedStartedBinding.ChildPin
        $srvLaunch1[0].Created | Should -Be ([long]$global:CtsTestConnectedMockState.InterruptedStartedBinding.Created)
        $srvLaunch1[0].PositiveExit | Should -BeTrue
        $cliLaunch1[0].Start | Should -BeExactly ([guid]::Empty.ToString('D'))
        $cliLaunch1[0].PositiveExit | Should -BeFalse
        $blocked1.ReconciliationPreview.EligibleForReconciliation | Should -BeTrue
        $blocked1.ReconciliationPreview.OutstandingLaunches.Count | Should -Be 0

        $restartApproval1 = New-CtsPilotConnectedExecutionApproval `
            -Signer $reg1.Signer -Stage 'BinaryCutoff' -Channel 'Direct' `
            -RunId ([guid]::NewGuid()) -AttemptId ([guid]::NewGuid()) -Epoch 2L `
            -ServerVMName 'ctsRel-FallbackS1' -ClientVMName 'ctsRel-FallbackC1' `
            -ServerAddress '127.0.0.1' -ClientAddress '127.0.0.2' `
            -Executable $script:WorkerExePath -ExpectedSha256 $script:WorkerSha256 `
            -ServerArguments @('--exit0') -ClientArguments @('--exit0') `
            -HostRunDirectory $hostRunDir1 -GuestRunDirectory $guestRunDir1
        Assert-ThrowsCode {
            Invoke-CtsPilotConnectedLaunch -Approval $restartApproval1 -Credential $cred -RequireMachineScope $false -EnrollmentRegistryPath $singleton1
        } 'PilotConnectedHostUnresolvedBlock'

        $rec1 = Invoke-CtsPilotConnectedReconciliation -Signer $reg1.Signer -RequireMachineScope $false -EnrollmentRegistryPath $singleton1
        $rec1.Status | Should -BeExactly 'Reconciled'
        (Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $singleton1).Disposition | Should -BeExactly 'Idle'

        # Part 2: Mismatched RunId in guardian-result.json is rejected ($exitEvidence stays $null, EligibleForReconciliation = $false)
        $storeDir2 = Join-Path $case.Work 'host-store-fallback-badrunid'
        $hostRunDir2 = Join-Path $case.Work 'host-run-fallback-badrunid'
        $guestRunDir2 = Join-Path $case.Work 'guest-run-fallback-badrunid'
        $null = [IO.Directory]::CreateDirectory($guestRunDir2)
        Set-TestProtectedDirAcl -Path $guestRunDir2

        $kn2 = 'ctsPilotAuth-' + [guid]::NewGuid().ToString('N')
        $singleton2 = "$($case.Singleton)-p2"
        $case.KeyNames.Add($kn2)
        $case.Singletons.Add($singleton2)
        $reg2 = Register-CtsPilotConnectedHost `
            -HostStoreDirectory $storeDir2 `
            -RequireMachineScope $false `
            -EnrollmentRegistryPath $singleton2 `
            -AuthorityKeyName $kn2
        $case.AnchorPaths.Add($reg2.RegistryAnchorPath)
        $case.Disposables.Add($reg2.Signer)

        $global:CtsTestConnectedMockState.ServerVmName = 'ctsRel-FallbackS2'
        $global:CtsTestConnectedMockState.InterruptedChildPid = $null
        $global:CtsTestConnectedMockState.InterruptedStartedBinding = $null
        $global:CtsTestConnectedMockState.StopChildOrShutdownFaults = 0
        $global:CtsTestConnectedMockState.FallbackReadPaths.Clear()
        $global:CtsTestConnectedMockState.TamperFallbackRunId = $true
        $global:CtsTestConnectedMockState.TamperedFallbackCount = 0
        $global:CtsTestConnectedMockState.RoleRunspaces = @{}
        foreach ($roleName in @('Server', 'Client')) {
            $rs = [runspacefactory]::CreateRunspace()
            $rs.Open()
            $global:CtsTestConnectedMockState.RoleRunspaces[$roleName] = $rs
            $case.Runspaces.Add($rs)
        }

        $port2 = Get-FreeLoopbackPort
        $runId2 = [guid]::NewGuid()
        $attemptId2 = [guid]::NewGuid()
        $approval2 = New-CtsPilotConnectedExecutionApproval `
            -Signer $reg2.Signer -Stage 'BinaryCutoff' -Channel 'Direct' `
            -RunId $runId2 -AttemptId $attemptId2 -Epoch 1L `
            -ServerVMName 'ctsRel-FallbackS2' -ClientVMName 'ctsRel-FallbackC2' `
            -ServerAddress '127.0.0.1' -ClientAddress '127.0.0.2' `
            -Executable $script:WorkerExePath -ExpectedSha256 $script:WorkerSha256 `
            -ServerArguments @('--listen', '127.0.0.1', "$port2", '--sleep-ms', '60000', '--ignore-ctrl-break') `
            -ClientArguments @('--sleep-ms', '60000', '--ignore-ctrl-break') `
            -HostRunDirectory $hostRunDir2 -GuestRunDirectory $guestRunDir2

        $res2 = Invoke-CtsPilotConnectedLaunch `
            -Approval $approval2 -Credential $cred -RequireMachineScope $false -EnrollmentRegistryPath $singleton2 `
            -ServerPort $port2 -ClientProbePort $port2 `
            -LeaseDurationMs 30000 -MaxLeaseMs 50000 -MaxListenerAgeMs 12000 `
            -MonitorTimeoutMs 25000 -PollIntervalMs 150 -GracefulStopTimeoutMs 250 `
            -PowerShellPath $script:CurrentEditionExe

        if ($null -ne $global:CtsTestConnectedMockState.InterruptedChildPid) {
            $case.Pids.Add([uint32]$global:CtsTestConnectedMockState.InterruptedChildPid)
        }

        $srvResultPath2 = Join-Path $guestRunDir2 'Server\bundle\guardian-result.json'
        $global:CtsTestConnectedMockState.StopChildOrShutdownFaults | Should -Be 2
        $global:CtsTestConnectedMockState.TamperedFallbackCount | Should -Be 1
        $global:CtsTestConnectedMockState.FallbackReadPaths | Should -Contain $srvResultPath2
        $diskResult2 = Get-Content -LiteralPath $srvResultPath2 -Raw | ConvertFrom-Json
        if ($null -ne $diskResult2.GuardianProcessId) {
            $case.Pids.Add([uint32]$diskResult2.GuardianProcessId)
            Assert-TestProcessNotRunning -ProcessId ([uint32]$diskResult2.GuardianProcessId)
        }
        Assert-TestProcessNotRunning -ProcessId ([uint32]$global:CtsTestConnectedMockState.InterruptedChildPid)

        $res2.Outcome | Should -BeExactly 'Blocked'
        $res2.LossLatched | Should -BeTrue
        $res2.Server | Should -BeNullOrEmpty
        $res2.Client | Should -BeNullOrEmpty

        $blocked2 = Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $singleton2
        $blocked2.Disposition | Should -BeExactly 'Blocked'
        $blocked2.Reason | Should -BeExactly 'StickyLoss'
        $blocked2.OpenState.Loss | Should -BeTrue
        $srvLaunch2 = @($blocked2.OpenState.Launches | Where-Object { $_.Binding.Role -ceq 'Server' })
        $srvLaunch2.Count | Should -Be 1
        $srvLaunch2[0].ChildPin | Should -BeExactly ([guid]::Empty.ToString('D'))
        $srvLaunch2[0].PositiveExit | Should -BeFalse
        $blocked2.ReconciliationPreview.EligibleForReconciliation | Should -BeFalse
        $blocked2.ReconciliationPreview.OutstandingLaunches.Count | Should -Be 1

        Assert-ThrowsCode {
            Invoke-CtsPilotConnectedReconciliation -Signer $reg2.Signer -RequireMachineScope $false -EnrollmentRegistryPath $singleton2
        } 'PilotConnectedHostUnresolvedBlock'
    }

    It 'truncates guardian-secret.bin to 0 bytes after auth and rejects tampered ResultHmacSha256 in guardian-result.json fallback fail-closed' {
        $storeDir = Join-Path $case.Work 'host-store-hmac-tamper'
        $hostRunDir = Join-Path $case.Work 'host-run-hmac-tamper'
        $guestRunDir = Join-Path $case.Work 'guest-run-hmac-tamper'
        $null = [IO.Directory]::CreateDirectory($guestRunDir)
        Set-TestProtectedDirAcl -Path $guestRunDir

        $kn = 'ctsPilotAuth-' + [guid]::NewGuid().ToString('N')
        $case.KeyNames.Add($kn)
        $case.Singletons.Add($case.Singleton)
        $reg = Register-CtsPilotConnectedHost `
            -HostStoreDirectory $storeDir `
            -RequireMachineScope $false `
            -EnrollmentRegistryPath $case.Singleton `
            -AuthorityKeyName $kn
        $case.AnchorPaths.Add($reg.RegistryAnchorPath)
        $case.Disposables.Add($reg.Signer)

        $srvSecretPath = Join-Path $guestRunDir 'Server\bundle\guardian-secret.bin'
        $srvResultPath = Join-Path $guestRunDir 'Server\bundle\guardian-result.json'
        $global:CtsTestConnectedMockState.VmIds = @{
            'ctsRel-HmacS' = [guid]::NewGuid()
            'ctsRel-HmacC' = [guid]::NewGuid()
        }
        $global:CtsTestConnectedMockState.MachineIds = @{
            'ctsRel-HmacS' = [guid]::NewGuid().ToString('D')
            'ctsRel-HmacC' = [guid]::NewGuid().ToString('D')
        }
        $global:CtsTestConnectedMockState.ServerSecretPath = $srvSecretPath
        $global:CtsTestConnectedMockState.SecretLengthAtSpend = -1L
        $global:CtsTestConnectedMockState.InterruptedChildPid = $null
        $global:CtsTestConnectedMockState.StopChildOrShutdownFaults = 0
        $global:CtsTestConnectedMockState.OriginalResultMac = $null
        $global:CtsTestConnectedMockState.TamperedFallbackCount = 0
        $global:CtsTestConnectedMockState.RoleRunspaces = @{}
        foreach ($roleName in @('Server', 'Client')) {
            $rs = [runspacefactory]::CreateRunspace()
            $rs.Open()
            $global:CtsTestConnectedMockState.RoleRunspaces[$roleName] = $rs
            $case.Runspaces.Add($rs)
        }

        Mock Get-VM {
            param($Name)
            $vmKey = [string]@($Name)[0]
            [pscustomobject]@{ Name = $vmKey; Id = $global:CtsTestConnectedMockState.VmIds[$vmKey] }
        }
        Mock New-CtsGuestSession {
            param($VMName, $Channel, $Credential, $LogPath)
            $role = if ($VMName -ceq 'ctsRel-HmacS') { 'Server' } else { 'Client' }
            [pscustomobject]@{
                Channel = $Channel
                VMName  = $VMName
                Target  = $VMName
                LogPath = $LogPath
                Session = [pscustomobject]@{
                    Role     = $role
                    VMName   = $VMName
                    Runspace = $global:CtsTestConnectedMockState.RoleRunspaces[$role]
                }
            }
        }
        Mock Invoke-CtsGuestCommand {
            param($GuestSession, $ScriptBlock, $ArgumentList, $Operation)
            if ($Operation -ceq 'ProbeBootIdentity') {
                return [pscustomobject]@{
                    ComputerName = $GuestSession.VMName
                    MachineGuid  = $global:CtsTestConnectedMockState.MachineIds[$GuestSession.VMName]
                    BootUtc      = '2026-12-23T00:00:00.0000000Z'
                }
            }
            throw "Unexpected Invoke-CtsGuestCommand operation: $Operation"
        }
        Mock Invoke-Command -RemoveParameterType Session {
            param($Session, $ScriptBlock, $ArgumentList, [switch]$AsJob)
            $argsCopy = @($ArgumentList)
            if ($argsCopy.Count -eq 11 -and $argsCopy[2] -is [hashtable] -and $argsCopy[2].ContainsKey('PilotConnectedGuardian.ps1')) {
                $argsCopy[0] = Join-Path ([string]$argsCopy[0]) $Session.Role
            }
            elseif ($argsCopy.Count -eq 2 -and ($argsCopy[1] -is [string]) -and $argsCopy[1].EndsWith('guardian-result.json', [StringComparison]::OrdinalIgnoreCase)) {
                if ($Session.Role -ceq 'Server' -and [IO.File]::Exists($argsCopy[1])) {
                    $tamperObj = Get-Content -LiteralPath $argsCopy[1] -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
                    $origMac = [string]$tamperObj.ResultHmacSha256
                    $global:CtsTestConnectedMockState.OriginalResultMac = $origMac
                    $tamperObj.ResultHmacSha256 = if ($origMac.StartsWith('0', [StringComparison]::Ordinal)) { 'F' + $origMac.Substring(1) } else { '0' + $origMac.Substring(1) }
                    [IO.File]::WriteAllText($argsCopy[1], ($tamperObj | ConvertTo-Json -Compress -Depth 10), [Text.UTF8Encoding]::new($false))
                    $global:CtsTestConnectedMockState.TamperedFallbackCount++
                }
            }
            $ps = [powershell]::Create()
            $ps.Runspace = $Session.Runspace
            $null = $ps.AddScript($ScriptBlock.ToString())
            foreach ($a in $argsCopy) { $null = $ps.AddArgument($a) }
            return [TestPilotConnectedJob]::new($ps, 'MockInvokeCommand')
        }
        Mock Remove-PSSession -RemoveParameterType Session { }
        Mock Send-CtsPilotConnectedAuthFrameRpc {
            param(
                [Parameter(Mandatory)][object]$HostAuthSession,
                [Parameter(Mandatory)][string]$FrameType,
                [Parameter(Mandatory)][hashtable]$Body,
                [Parameter(Mandatory)][string]$Token,
                [Parameter(Mandatory)][int]$TimeoutSeconds,
                [AllowNull()][object]$GuestSession = $null,
                [AllowNull()][object]$LocalConnection = $null,
                [AllowNull()][object]$HostMonitor = $null
            )
            if ($FrameType -ceq 'StopChild' -or $FrameType -ceq 'Shutdown') {
                $global:CtsTestConnectedMockState.StopChildOrShutdownFaults++
                throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
                    [CtsReliability.PilotConnected.ConnectedLaunchError]::TransportFailed,
                    'PilotConnectedLaunchAuthFailed',
                    "Simulated SequenceMismatch on $FrameType closeout RPC.")
            }
            $payloadBytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $Body -Compress -Depth 15))
            $frame = Protect-CtsPilotAuthenticatedFrame -Session $HostAuthSession -FrameType $FrameType -Payload $payloadBytes
            $respMsg = Invoke-CtsPilotConnectedGuardianRpc -Token $Token -RequestMessage @{ type = 'AuthFrame'; frame = $frame } `
                -TimeoutSeconds $TimeoutSeconds -GuestSession $GuestSession -LocalConnection $LocalConnection -HostMonitor $HostMonitor
            if (-not ($respMsg -is [hashtable]) -or $respMsg['type'] -cne 'AuthFrame' -or -not $respMsg.ContainsKey('frame')) {
                throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
                    [CtsReliability.PilotConnected.ConnectedLaunchError]::TransportFailed,
                    'PilotConnectedLaunchAuthFailed',
                    'Guardian returned unauthenticated or malformed response.')
            }
            $rawFrame = $respMsg['frame']
            if ($rawFrame.ContainsKey('FrameType') -and [string]$rawFrame['FrameType'] -ceq 'LeaseRenewalChallenge') {
                return @{
                    FrameType = 'LeaseRenewalChallenge'
                    RawFrame  = $rawFrame
                }
            }
            $unprotected = Unprotect-CtsPilotAuthenticatedFrame -Session $HostAuthSession -Frame $rawFrame
            $respBody = ConvertFrom-CtsConnectedJson -Value (ConvertFrom-Json -InputObject ([Text.Encoding]::UTF8.GetString([byte[]]$unprotected['Payload'])) -ErrorAction Stop)
            if ($FrameType -ceq 'SpendAndLaunch') {
                if ([IO.File]::Exists($global:CtsTestConnectedMockState.ServerSecretPath)) {
                    $global:CtsTestConnectedMockState.SecretLengthAtSpend = ([IO.FileInfo]::new($global:CtsTestConnectedMockState.ServerSecretPath)).Length
                }
                $global:CtsTestConnectedMockState.InterruptedChildPid = [uint32]$respBody['childProcessId']
                throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
                    [CtsReliability.PilotConnected.ConnectedLaunchError]::WatchdogLost,
                    'PilotConnectedLaunchWatchdogLost',
                    'Simulated in-flight SpendAndLaunch WatchdogLost interruption before returning ChildStarted.')
            }
            return @{
                FrameType = [string]$unprotected['FrameType']
                Seq       = [long]$unprotected['Seq']
                Body      = $respBody
            }
        }

        $port = Get-FreeLoopbackPort
        $approval = New-CtsPilotConnectedExecutionApproval `
            -Signer $reg.Signer -Stage 'BinaryCutoff' -Channel 'Direct' `
            -RunId ([guid]::NewGuid()) -AttemptId ([guid]::NewGuid()) -Epoch 1L `
            -ServerVMName 'ctsRel-HmacS' -ClientVMName 'ctsRel-HmacC' `
            -ServerAddress '127.0.0.1' -ClientAddress '127.0.0.2' `
            -Executable $script:WorkerExePath -ExpectedSha256 $script:WorkerSha256 `
            -ServerArguments @('--listen', '127.0.0.1', "$port", '--sleep-ms', '60000', '--ignore-ctrl-break') `
            -ClientArguments @('--sleep-ms', '60000', '--ignore-ctrl-break') `
            -HostRunDirectory $hostRunDir -GuestRunDirectory $guestRunDir

        $cred = [pscredential]::new('offline', (ConvertTo-SecureString 'offline' -AsPlainText -Force))
        $res = Invoke-CtsPilotConnectedLaunch `
            -Approval $approval -Credential $cred -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton `
            -ServerPort $port -ClientProbePort $port `
            -LeaseDurationMs 30000 -MaxLeaseMs 50000 -MaxListenerAgeMs 12000 `
            -MonitorTimeoutMs 25000 -PollIntervalMs 150 -GracefulStopTimeoutMs 250 `
            -PowerShellPath $script:CurrentEditionExe

        if ($null -ne $global:CtsTestConnectedMockState.InterruptedChildPid) {
            $case.Pids.Add([uint32]$global:CtsTestConnectedMockState.InterruptedChildPid)
        }

        [IO.File]::Exists($srvSecretPath) | Should -BeTrue
        $global:CtsTestConnectedMockState.SecretLengthAtSpend | Should -Be 0
        ([IO.FileInfo]::new($srvSecretPath)).Length | Should -Be 0

        $global:CtsTestConnectedMockState.StopChildOrShutdownFaults | Should -Be 2
        $global:CtsTestConnectedMockState.TamperedFallbackCount | Should -Be 1
        $global:CtsTestConnectedMockState.OriginalResultMac | Should -MatchExactly '\A[0-9A-F]{64}\z'
        $diskResult = Get-Content -LiteralPath $srvResultPath -Raw | ConvertFrom-Json
        if ($null -ne $diskResult.GuardianProcessId) {
            $case.Pids.Add([uint32]$diskResult.GuardianProcessId)
            Assert-TestProcessNotRunning -ProcessId ([uint32]$diskResult.GuardianProcessId)
        }
        Assert-TestProcessNotRunning -ProcessId ([uint32]$global:CtsTestConnectedMockState.InterruptedChildPid)

        $res.Outcome | Should -BeExactly 'Blocked'
        $res.LossLatched | Should -BeTrue
        $res.Server | Should -BeNullOrEmpty
        $res.Client | Should -BeNullOrEmpty

        $blocked = Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton
        $blocked.Disposition | Should -BeExactly 'Blocked'
        $blocked.Reason | Should -BeExactly 'StickyLoss'
        $blocked.OpenState.Loss | Should -BeTrue
        $srvLaunch = @($blocked.OpenState.Launches | Where-Object { $_.Binding.Role -ceq 'Server' })
        $srvLaunch.Count | Should -Be 1
        $srvLaunch[0].ChildPin | Should -BeExactly ([guid]::Empty.ToString('D'))
        $srvLaunch[0].PositiveExit | Should -BeFalse
        $blocked.ReconciliationPreview.EligibleForReconciliation | Should -BeFalse
        $blocked.ReconciliationPreview.OutstandingLaunches.Count | Should -Be 1

        Assert-ThrowsCode {
            Invoke-CtsPilotConnectedReconciliation -Signer $reg.Signer -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton
        } 'PilotConnectedHostUnresolvedBlock'
    }

    It 'records PreLaunchAborted and Loss after Use before SpendAndLaunch via pipe Shutdown and guardian-result.json fallback and unlocks via reconciliation' {
        $global:CtsTestConnectedMockState.VmIds = @{
            'ctsRel-PrePipeS' = [guid]::NewGuid()
            'ctsRel-PrePipeC' = [guid]::NewGuid()
            'ctsRel-PreDiskS' = [guid]::NewGuid()
            'ctsRel-PreDiskC' = [guid]::NewGuid()
        }
        $global:CtsTestConnectedMockState.MachineIds = @{
            'ctsRel-PrePipeS' = [guid]::NewGuid().ToString('D')
            'ctsRel-PrePipeC' = [guid]::NewGuid().ToString('D')
            'ctsRel-PreDiskS' = [guid]::NewGuid().ToString('D')
            'ctsRel-PreDiskC' = [guid]::NewGuid().ToString('D')
        }
        $global:CtsTestConnectedMockState.ServerVmName = 'ctsRel-PrePipeS'
        $global:CtsTestConnectedMockState.BreakClientProbeNonce = $false
        $global:CtsTestConnectedMockState.FallbackReadPaths = [Collections.Generic.List[string]]::new()
        $global:CtsTestConnectedMockState.RoleRunspaces = @{}
        foreach ($roleName in @('Server', 'Client')) {
            $rs = [runspacefactory]::CreateRunspace()
            $rs.Open()
            $global:CtsTestConnectedMockState.RoleRunspaces[$roleName] = $rs
            $case.Runspaces.Add($rs)
        }

        Mock Get-VM {
            param($Name)
            $vmKey = [string]@($Name)[0]
            [pscustomobject]@{ Name = $vmKey; Id = $global:CtsTestConnectedMockState.VmIds[$vmKey] }
        }
        Mock New-CtsGuestSession {
            param($VMName, $Channel, $Credential, $LogPath)
            $role = if ($VMName -ceq $global:CtsTestConnectedMockState.ServerVmName) { 'Server' } else { 'Client' }
            [pscustomobject]@{
                Channel = $Channel
                VMName  = $VMName
                Target  = $VMName
                LogPath = $LogPath
                Session = [pscustomobject]@{
                    Role     = $role
                    VMName   = $VMName
                    Runspace = $global:CtsTestConnectedMockState.RoleRunspaces[$role]
                }
            }
        }
        Mock Invoke-CtsGuestCommand {
            param($GuestSession, $ScriptBlock, $ArgumentList, $Operation)
            if ($Operation -ceq 'ProbeBootIdentity') {
                return [pscustomobject]@{
                    ComputerName = $GuestSession.VMName
                    MachineGuid  = $global:CtsTestConnectedMockState.MachineIds[$GuestSession.VMName]
                    BootUtc      = '2026-12-23T00:00:00.0000000Z'
                }
            }
            throw "Unexpected Invoke-CtsGuestCommand operation: $Operation"
        }
        Mock Invoke-Command -RemoveParameterType Session {
            param($Session, $ScriptBlock, $ArgumentList, [switch]$AsJob)
            $argsCopy = @($ArgumentList)
            if ($argsCopy.Count -eq 11 -and $argsCopy[2] -is [hashtable] -and $argsCopy[2].ContainsKey('PilotConnectedGuardian.ps1')) {
                $argsCopy[0] = Join-Path ([string]$argsCopy[0]) $Session.Role
            }
            elseif ($argsCopy.Count -eq 2 -and ($argsCopy[1] -is [string]) -and $argsCopy[1].EndsWith('guardian-result.json', [StringComparison]::OrdinalIgnoreCase)) {
                $global:CtsTestConnectedMockState.FallbackReadPaths.Add([string]$argsCopy[1])
            }
            $ps = [powershell]::Create()
            $ps.Runspace = $Session.Runspace
            $null = $ps.AddScript($ScriptBlock.ToString())
            foreach ($a in $argsCopy) { $null = $ps.AddArgument($a) }
            return [TestPilotConnectedJob]::new($ps, 'MockInvokeCommand')
        }
        Mock Remove-PSSession -RemoveParameterType Session { }
        Mock Send-CtsPilotConnectedAuthFrameRpc {
            param(
                [Parameter(Mandatory)][object]$HostAuthSession,
                [Parameter(Mandatory)][string]$FrameType,
                [Parameter(Mandatory)][hashtable]$Body,
                [Parameter(Mandatory)][string]$Token,
                [Parameter(Mandatory)][int]$TimeoutSeconds,
                [AllowNull()][object]$GuestSession = $null,
                [AllowNull()][object]$LocalConnection = $null,
                [AllowNull()][object]$HostMonitor = $null
            )
            $wireBody = @{}
            foreach ($k in $Body.Keys) { $wireBody[$k] = $Body[$k] }
            if ($global:CtsTestConnectedMockState.BreakClientProbeNonce -and $FrameType -ceq 'ProbeReadiness' -and $wireBody.ContainsKey('probeTimeoutMs')) {
                $wireBody['probeNonce'] = 'bad-nonce'
            }
            $payloadBytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $wireBody -Compress -Depth 15))
            $frame = Protect-CtsPilotAuthenticatedFrame -Session $HostAuthSession -FrameType $FrameType -Payload $payloadBytes
            $respMsg = Invoke-CtsPilotConnectedGuardianRpc -Token $Token -RequestMessage @{ type = 'AuthFrame'; frame = $frame } `
                -TimeoutSeconds $TimeoutSeconds -GuestSession $GuestSession -LocalConnection $LocalConnection -HostMonitor $HostMonitor
            if (-not ($respMsg -is [hashtable]) -or $respMsg['type'] -cne 'AuthFrame' -or -not $respMsg.ContainsKey('frame')) {
                throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
                    [CtsReliability.PilotConnected.ConnectedLaunchError]::TransportFailed,
                    'PilotConnectedLaunchAuthFailed',
                    'Guardian returned unauthenticated or malformed response.')
            }
            $rawFrame = $respMsg['frame']
            if ($rawFrame.ContainsKey('FrameType') -and [string]$rawFrame['FrameType'] -ceq 'LeaseRenewalChallenge') {
                return @{
                    FrameType = 'LeaseRenewalChallenge'
                    RawFrame  = $rawFrame
                }
            }
            $unprotected = Unprotect-CtsPilotAuthenticatedFrame -Session $HostAuthSession -Frame $rawFrame
            $respBody = ConvertFrom-CtsConnectedJson -Value (ConvertFrom-Json -InputObject ([Text.Encoding]::UTF8.GetString([byte[]]$unprotected['Payload'])) -ErrorAction Stop)
            return @{
                FrameType = [string]$unprotected['FrameType']
                Seq       = [long]$unprotected['Seq']
                Body      = $respBody
            }
        }

        $cred = [pscredential]::new('offline', (ConvertTo-SecureString 'offline' -AsPlainText -Force))

        # Part 1: Real guardian pre-launch abort via pipe Shutdown after Client Use (before SpendAndLaunch)
        $storeDir1 = Join-Path $case.Work 'host-store-pre-pipe'
        $hostRunDir1 = Join-Path $case.Work 'host-run-pre-pipe'
        $guestRunDir1 = Join-Path $case.Work 'guest-run-pre-pipe'
        $null = [IO.Directory]::CreateDirectory($guestRunDir1)
        Set-TestProtectedDirAcl -Path $guestRunDir1

        $kn1 = 'ctsPilotAuth-' + [guid]::NewGuid().ToString('N')
        $singleton1 = "$($case.Singleton)-pre1"
        $case.KeyNames.Add($kn1)
        $case.Singletons.Add($singleton1)
        $reg1 = Register-CtsPilotConnectedHost `
            -HostStoreDirectory $storeDir1 `
            -RequireMachineScope $false `
            -EnrollmentRegistryPath $singleton1 `
            -AuthorityKeyName $kn1
        $case.AnchorPaths.Add($reg1.RegistryAnchorPath)
        $case.Disposables.Add($reg1.Signer)

        $srvPort1 = Get-FreeLoopbackPort
        $unusedClientPort1 = Get-FreeLoopbackPort
        if ($unusedClientPort1 -eq $srvPort1) { $unusedClientPort1 = Get-FreeLoopbackPort }
        $approval1 = New-CtsPilotConnectedExecutionApproval `
            -Signer $reg1.Signer -Stage 'BinaryCutoff' -Channel 'Direct' `
            -RunId ([guid]::NewGuid()) -AttemptId ([guid]::NewGuid()) -Epoch 1L `
            -ServerVMName 'ctsRel-PrePipeS' -ClientVMName 'ctsRel-PrePipeC' `
            -ServerAddress '127.0.0.1' -ClientAddress '127.0.0.2' `
            -Executable $script:WorkerExePath -ExpectedSha256 $script:WorkerSha256 `
            -ServerArguments @('--listen', '127.0.0.1', "$srvPort1", '--sleep-ms', '60000', '--ignore-ctrl-break') `
            -ClientArguments @('--exit0') `
            -HostRunDirectory $hostRunDir1 -GuestRunDirectory $guestRunDir1

        $res1 = Invoke-CtsPilotConnectedLaunch `
            -Approval $approval1 -Credential $cred -RequireMachineScope $false -EnrollmentRegistryPath $singleton1 `
            -ServerPort $srvPort1 -ClientProbePort $unusedClientPort1 `
            -LeaseDurationMs 30000 -MaxLeaseMs 50000 -MaxListenerAgeMs 12000 `
            -MonitorTimeoutMs 25000 -PollIntervalMs 150 -GracefulStopTimeoutMs 250 `
            -PowerShellPath $script:CurrentEditionExe

        $res1.Outcome | Should -BeExactly 'Blocked'
        $res1.LossLatched | Should -BeTrue
        $res1.Client | Should -Not -BeNullOrEmpty -Because "LossReason=$($res1.LossReason)"
        $res1.Client.ChildProcessId | Should -BeNullOrEmpty
        $res1.Client.ChildExitCode | Should -BeNullOrEmpty
        $res1.Client.StartedBinding | Should -BeNullOrEmpty
        $res1.Client.Reason | Should -BeExactly 'WatchdogLost'
        $res1.Server | Should -Not -BeNullOrEmpty
        $res1.Server.ChildExitCode | Should -Be 1
        $global:CtsTestConnectedMockState.FallbackReadPaths.Count | Should -Be 0

        $blocked1 = Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $singleton1
        $blocked1.Disposition | Should -BeExactly 'Blocked'
        $blocked1.Reason | Should -BeExactly 'StickyLoss'
        $blocked1.OpenState.Loss | Should -BeTrue
        $blocked1.ReconciliationPreview.EligibleForReconciliation | Should -BeTrue
        $blocked1.ReconciliationPreview.OutstandingLaunches.Count | Should -Be 0

        $restartApproval1 = New-CtsPilotConnectedExecutionApproval `
            -Signer $reg1.Signer -Stage 'BinaryCutoff' -Channel 'Direct' `
            -RunId ([guid]::NewGuid()) -AttemptId ([guid]::NewGuid()) -Epoch 2L `
            -ServerVMName 'ctsRel-PrePipeS' -ClientVMName 'ctsRel-PrePipeC' `
            -ServerAddress '127.0.0.1' -ClientAddress '127.0.0.2' `
            -Executable $script:WorkerExePath -ExpectedSha256 $script:WorkerSha256 `
            -ServerArguments @('--exit0') -ClientArguments @('--exit0') `
            -HostRunDirectory $hostRunDir1 -GuestRunDirectory $guestRunDir1
        Assert-ThrowsCode {
            Invoke-CtsPilotConnectedLaunch -Approval $restartApproval1 -Credential $cred -RequireMachineScope $false -EnrollmentRegistryPath $singleton1
        } 'PilotConnectedHostUnresolvedBlock'

        $rec1 = Invoke-CtsPilotConnectedReconciliation -Signer $reg1.Signer -RequireMachineScope $false -EnrollmentRegistryPath $singleton1
        $rec1.Status | Should -BeExactly 'Reconciled'
        (Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $singleton1).Disposition | Should -BeExactly 'Idle'

        # Part 2: Real guardian pre-launch abort via guardian-result.json fallback with valid ResultHmacSha256
        $storeDir2 = Join-Path $case.Work 'host-store-pre-disk'
        $hostRunDir2 = Join-Path $case.Work 'host-run-pre-disk'
        $guestRunDir2 = Join-Path $case.Work 'guest-run-pre-disk'
        $null = [IO.Directory]::CreateDirectory($guestRunDir2)
        Set-TestProtectedDirAcl -Path $guestRunDir2

        $kn2 = 'ctsPilotAuth-' + [guid]::NewGuid().ToString('N')
        $singleton2 = "$($case.Singleton)-pre2"
        $case.KeyNames.Add($kn2)
        $case.Singletons.Add($singleton2)
        $reg2 = Register-CtsPilotConnectedHost `
            -HostStoreDirectory $storeDir2 `
            -RequireMachineScope $false `
            -EnrollmentRegistryPath $singleton2 `
            -AuthorityKeyName $kn2
        $case.AnchorPaths.Add($reg2.RegistryAnchorPath)
        $case.Disposables.Add($reg2.Signer)

        $global:CtsTestConnectedMockState.ServerVmName = 'ctsRel-PreDiskS'
        $global:CtsTestConnectedMockState.BreakClientProbeNonce = $true
        $global:CtsTestConnectedMockState.FallbackReadPaths.Clear()
        $global:CtsTestConnectedMockState.RoleRunspaces = @{}
        foreach ($roleName in @('Server', 'Client')) {
            $rs = [runspacefactory]::CreateRunspace()
            $rs.Open()
            $global:CtsTestConnectedMockState.RoleRunspaces[$roleName] = $rs
            $case.Runspaces.Add($rs)
        }

        $srvPort2 = Get-FreeLoopbackPort
        $approval2 = New-CtsPilotConnectedExecutionApproval `
            -Signer $reg2.Signer -Stage 'BinaryCutoff' -Channel 'Direct' `
            -RunId ([guid]::NewGuid()) -AttemptId ([guid]::NewGuid()) -Epoch 1L `
            -ServerVMName 'ctsRel-PreDiskS' -ClientVMName 'ctsRel-PreDiskC' `
            -ServerAddress '127.0.0.1' -ClientAddress '127.0.0.2' `
            -Executable $script:WorkerExePath -ExpectedSha256 $script:WorkerSha256 `
            -ServerArguments @('--listen', '127.0.0.1', "$srvPort2", '--sleep-ms', '60000', '--ignore-ctrl-break') `
            -ClientArguments @('--exit0') `
            -HostRunDirectory $hostRunDir2 -GuestRunDirectory $guestRunDir2

        $res2 = Invoke-CtsPilotConnectedLaunch `
            -Approval $approval2 -Credential $cred -RequireMachineScope $false -EnrollmentRegistryPath $singleton2 `
            -ServerPort $srvPort2 -ClientProbePort $srvPort2 `
            -LeaseDurationMs 30000 -MaxLeaseMs 50000 -MaxListenerAgeMs 12000 `
            -MonitorTimeoutMs 25000 -PollIntervalMs 150 -GracefulStopTimeoutMs 250 `
            -PowerShellPath $script:CurrentEditionExe

        $cliResultPath2 = Join-Path $guestRunDir2 'Client\bundle\guardian-result.json'
        $global:CtsTestConnectedMockState.FallbackReadPaths | Should -Contain $cliResultPath2
        [IO.File]::Exists($cliResultPath2) | Should -BeTrue
        $diskCli2 = Get-Content -LiteralPath $cliResultPath2 -Raw | ConvertFrom-Json
        $diskCli2.ChildProcessId | Should -BeNullOrEmpty
        $diskCli2.ChildExitCode | Should -BeNullOrEmpty
        $diskCli2.StartedBinding | Should -BeNullOrEmpty
        $diskCli2.Reason | Should -BeExactly 'ProbeFailed'
        $diskCli2.ResultHmacSha256 | Should -MatchExactly '\A[0-9A-F]{64}\z'

        $res2.Outcome | Should -BeExactly 'Blocked'
        $res2.LossLatched | Should -BeTrue
        $res2.Client | Should -Not -BeNullOrEmpty -Because "Fallback should populate null-child Client evidence (LossReason=$($res2.LossReason))"
        $res2.Client.ChildProcessId | Should -BeNullOrEmpty
        $res2.Client.ChildExitCode | Should -BeNullOrEmpty
        $res2.Client.StartedBinding | Should -BeNullOrEmpty
        $res2.Client.Reason | Should -BeExactly 'ProbeFailed'
        $res2.Server | Should -Not -BeNullOrEmpty
        $res2.Server.ChildExitCode | Should -Be 1

        $blocked2 = Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $singleton2
        $blocked2.Disposition | Should -BeExactly 'Blocked'
        $blocked2.Reason | Should -BeExactly 'StickyLoss'
        $blocked2.OpenState.Loss | Should -BeTrue
        $blocked2.ReconciliationPreview.EligibleForReconciliation | Should -BeTrue
        $blocked2.ReconciliationPreview.OutstandingLaunches.Count | Should -Be 0

        $restartApproval2 = New-CtsPilotConnectedExecutionApproval `
            -Signer $reg2.Signer -Stage 'BinaryCutoff' -Channel 'Direct' `
            -RunId ([guid]::NewGuid()) -AttemptId ([guid]::NewGuid()) -Epoch 2L `
            -ServerVMName 'ctsRel-PreDiskS' -ClientVMName 'ctsRel-PreDiskC' `
            -ServerAddress '127.0.0.1' -ClientAddress '127.0.0.2' `
            -Executable $script:WorkerExePath -ExpectedSha256 $script:WorkerSha256 `
            -ServerArguments @('--exit0') -ClientArguments @('--exit0') `
            -HostRunDirectory $hostRunDir2 -GuestRunDirectory $guestRunDir2
        Assert-ThrowsCode {
            Invoke-CtsPilotConnectedLaunch -Approval $restartApproval2 -Credential $cred -RequireMachineScope $false -EnrollmentRegistryPath $singleton2
        } 'PilotConnectedHostUnresolvedBlock'

        $rec2 = Invoke-CtsPilotConnectedReconciliation -Signer $reg2.Signer -RequireMachineScope $false -EnrollmentRegistryPath $singleton2
        $rec2.Status | Should -BeExactly 'Reconciled'
        (Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $singleton2).Disposition | Should -BeExactly 'Idle'
    }

    It 'rejects tampered ResultHmacSha256 on null-child guardian-result.json and partial ChildProcessId without ChildExitCode fail-closed' {
        $global:CtsTestConnectedMockState.VmIds = @{
            'ctsRel-PreBadMacS' = [guid]::NewGuid()
            'ctsRel-PreBadMacC' = [guid]::NewGuid()
            'ctsRel-PrePartialS' = [guid]::NewGuid()
            'ctsRel-PrePartialC' = [guid]::NewGuid()
        }
        $global:CtsTestConnectedMockState.MachineIds = @{
            'ctsRel-PreBadMacS' = [guid]::NewGuid().ToString('D')
            'ctsRel-PreBadMacC' = [guid]::NewGuid().ToString('D')
            'ctsRel-PrePartialS' = [guid]::NewGuid().ToString('D')
            'ctsRel-PrePartialC' = [guid]::NewGuid().ToString('D')
        }
        $global:CtsTestConnectedMockState.ServerVmName = 'ctsRel-PreBadMacS'
        $global:CtsTestConnectedMockState.BreakClientProbeNonce = $true
        $global:CtsTestConnectedMockState.TamperMode = 'Hmac'
        $global:CtsTestConnectedMockState.TamperAppliedCount = 0
        $global:CtsTestConnectedMockState.RoleRunspaces = @{}
        foreach ($roleName in @('Server', 'Client')) {
            $rs = [runspacefactory]::CreateRunspace()
            $rs.Open()
            $global:CtsTestConnectedMockState.RoleRunspaces[$roleName] = $rs
            $case.Runspaces.Add($rs)
        }

        Mock Get-VM {
            param($Name)
            $vmKey = [string]@($Name)[0]
            [pscustomobject]@{ Name = $vmKey; Id = $global:CtsTestConnectedMockState.VmIds[$vmKey] }
        }
        Mock New-CtsGuestSession {
            param($VMName, $Channel, $Credential, $LogPath)
            $role = if ($VMName -ceq $global:CtsTestConnectedMockState.ServerVmName) { 'Server' } else { 'Client' }
            [pscustomobject]@{
                Channel = $Channel
                VMName  = $VMName
                Target  = $VMName
                LogPath = $LogPath
                Session = [pscustomobject]@{
                    Role     = $role
                    VMName   = $VMName
                    Runspace = $global:CtsTestConnectedMockState.RoleRunspaces[$role]
                }
            }
        }
        Mock Invoke-CtsGuestCommand {
            param($GuestSession, $ScriptBlock, $ArgumentList, $Operation)
            if ($Operation -ceq 'ProbeBootIdentity') {
                return [pscustomobject]@{
                    ComputerName = $GuestSession.VMName
                    MachineGuid  = $global:CtsTestConnectedMockState.MachineIds[$GuestSession.VMName]
                    BootUtc      = '2026-12-23T00:00:00.0000000Z'
                }
            }
            throw "Unexpected Invoke-CtsGuestCommand operation: $Operation"
        }
        Mock Invoke-Command -RemoveParameterType Session {
            param($Session, $ScriptBlock, $ArgumentList, [switch]$AsJob)
            $argsCopy = @($ArgumentList)
            if ($argsCopy.Count -eq 11 -and $argsCopy[2] -is [hashtable] -and $argsCopy[2].ContainsKey('PilotConnectedGuardian.ps1')) {
                $argsCopy[0] = Join-Path ([string]$argsCopy[0]) $Session.Role
            }
            elseif ($argsCopy.Count -eq 2 -and ($argsCopy[1] -is [string]) -and $argsCopy[1].EndsWith('guardian-result.json', [StringComparison]::OrdinalIgnoreCase)) {
                if ($Session.Role -ceq 'Client' -and [IO.File]::Exists($argsCopy[1])) {
                    $tamperObj = Get-Content -LiteralPath $argsCopy[1] -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
                    if ($global:CtsTestConnectedMockState.TamperMode -ceq 'Hmac') {
                        $origMac = [string]$tamperObj.ResultHmacSha256
                        $tamperObj.ResultHmacSha256 = if ($origMac.StartsWith('0', [StringComparison]::Ordinal)) { 'F' + $origMac.Substring(1) } else { '0' + $origMac.Substring(1) }
                    }
                    elseif ($global:CtsTestConnectedMockState.TamperMode -ceq 'PartialPid') {
                        $tamperObj.ChildProcessId = 99999
                    }
                    [IO.File]::WriteAllText($argsCopy[1], ($tamperObj | ConvertTo-Json -Compress -Depth 10), [Text.UTF8Encoding]::new($false))
                    $global:CtsTestConnectedMockState.TamperAppliedCount++
                }
            }
            $ps = [powershell]::Create()
            $ps.Runspace = $Session.Runspace
            $null = $ps.AddScript($ScriptBlock.ToString())
            foreach ($a in $argsCopy) { $null = $ps.AddArgument($a) }
            return [TestPilotConnectedJob]::new($ps, 'MockInvokeCommand')
        }
        Mock Remove-PSSession -RemoveParameterType Session { }
        Mock Send-CtsPilotConnectedAuthFrameRpc {
            param(
                [Parameter(Mandatory)][object]$HostAuthSession,
                [Parameter(Mandatory)][string]$FrameType,
                [Parameter(Mandatory)][hashtable]$Body,
                [Parameter(Mandatory)][string]$Token,
                [Parameter(Mandatory)][int]$TimeoutSeconds,
                [AllowNull()][object]$GuestSession = $null,
                [AllowNull()][object]$LocalConnection = $null,
                [AllowNull()][object]$HostMonitor = $null
            )
            $wireBody = @{}
            foreach ($k in $Body.Keys) { $wireBody[$k] = $Body[$k] }
            if ($global:CtsTestConnectedMockState.BreakClientProbeNonce -and $FrameType -ceq 'ProbeReadiness' -and $wireBody.ContainsKey('probeTimeoutMs')) {
                $wireBody['probeNonce'] = 'bad-nonce'
            }
            $payloadBytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $wireBody -Compress -Depth 15))
            $frame = Protect-CtsPilotAuthenticatedFrame -Session $HostAuthSession -FrameType $FrameType -Payload $payloadBytes
            $respMsg = Invoke-CtsPilotConnectedGuardianRpc -Token $Token -RequestMessage @{ type = 'AuthFrame'; frame = $frame } `
                -TimeoutSeconds $TimeoutSeconds -GuestSession $GuestSession -LocalConnection $LocalConnection -HostMonitor $HostMonitor
            if (-not ($respMsg -is [hashtable]) -or $respMsg['type'] -cne 'AuthFrame' -or -not $respMsg.ContainsKey('frame')) {
                throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
                    [CtsReliability.PilotConnected.ConnectedLaunchError]::TransportFailed,
                    'PilotConnectedLaunchAuthFailed',
                    'Guardian returned unauthenticated or malformed response.')
            }
            $rawFrame = $respMsg['frame']
            if ($rawFrame.ContainsKey('FrameType') -and [string]$rawFrame['FrameType'] -ceq 'LeaseRenewalChallenge') {
                return @{
                    FrameType = 'LeaseRenewalChallenge'
                    RawFrame  = $rawFrame
                }
            }
            $unprotected = Unprotect-CtsPilotAuthenticatedFrame -Session $HostAuthSession -Frame $rawFrame
            $respBody = ConvertFrom-CtsConnectedJson -Value (ConvertFrom-Json -InputObject ([Text.Encoding]::UTF8.GetString([byte[]]$unprotected['Payload'])) -ErrorAction Stop)
            if ($global:CtsTestConnectedMockState.TamperMode -ceq 'PartialPid' -and $FrameType -ceq 'Shutdown' -and
                $respBody.ContainsKey('ChildExitCode') -and $null -eq $respBody['ChildExitCode']) {
                $respBody['ChildProcessId'] = 99999
            }
            return @{
                FrameType = [string]$unprotected['FrameType']
                Seq       = [long]$unprotected['Seq']
                Body      = $respBody
            }
        }

        $cred = [pscredential]::new('offline', (ConvertTo-SecureString 'offline' -AsPlainText -Force))

        # Part 1: Tampered ResultHmacSha256 on null-child guardian-result.json is rejected fail-closed
        $storeDir1 = Join-Path $case.Work 'host-store-pre-badmac'
        $hostRunDir1 = Join-Path $case.Work 'host-run-pre-badmac'
        $guestRunDir1 = Join-Path $case.Work 'guest-run-pre-badmac'
        $null = [IO.Directory]::CreateDirectory($guestRunDir1)
        Set-TestProtectedDirAcl -Path $guestRunDir1

        $kn1 = 'ctsPilotAuth-' + [guid]::NewGuid().ToString('N')
        $singleton1 = "$($case.Singleton)-badmac"
        $case.KeyNames.Add($kn1)
        $case.Singletons.Add($singleton1)
        $reg1 = Register-CtsPilotConnectedHost `
            -HostStoreDirectory $storeDir1 `
            -RequireMachineScope $false `
            -EnrollmentRegistryPath $singleton1 `
            -AuthorityKeyName $kn1
        $case.AnchorPaths.Add($reg1.RegistryAnchorPath)
        $case.Disposables.Add($reg1.Signer)

        $srvPort1 = Get-FreeLoopbackPort
        $approval1 = New-CtsPilotConnectedExecutionApproval `
            -Signer $reg1.Signer -Stage 'BinaryCutoff' -Channel 'Direct' `
            -RunId ([guid]::NewGuid()) -AttemptId ([guid]::NewGuid()) -Epoch 1L `
            -ServerVMName 'ctsRel-PreBadMacS' -ClientVMName 'ctsRel-PreBadMacC' `
            -ServerAddress '127.0.0.1' -ClientAddress '127.0.0.2' `
            -Executable $script:WorkerExePath -ExpectedSha256 $script:WorkerSha256 `
            -ServerArguments @('--listen', '127.0.0.1', "$srvPort1", '--sleep-ms', '60000', '--ignore-ctrl-break') `
            -ClientArguments @('--exit0') `
            -HostRunDirectory $hostRunDir1 -GuestRunDirectory $guestRunDir1

        $res1 = Invoke-CtsPilotConnectedLaunch `
            -Approval $approval1 -Credential $cred -RequireMachineScope $false -EnrollmentRegistryPath $singleton1 `
            -ServerPort $srvPort1 -ClientProbePort $srvPort1 `
            -LeaseDurationMs 30000 -MaxLeaseMs 50000 -MaxListenerAgeMs 12000 `
            -MonitorTimeoutMs 25000 -PollIntervalMs 150 -GracefulStopTimeoutMs 250 `
            -PowerShellPath $script:CurrentEditionExe

        $global:CtsTestConnectedMockState.TamperAppliedCount | Should -Be 1
        $res1.Outcome | Should -BeExactly 'Blocked'
        $res1.LossLatched | Should -BeTrue
        $res1.Client | Should -BeNullOrEmpty

        $blocked1 = Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $singleton1
        $blocked1.Disposition | Should -BeExactly 'Blocked'
        $blocked1.ReconciliationPreview.EligibleForReconciliation | Should -BeFalse
        $blocked1.ReconciliationPreview.OutstandingLaunches.Count | Should -Be 1
        Assert-ThrowsCode {
            Invoke-CtsPilotConnectedReconciliation -Signer $reg1.Signer -RequireMachineScope $false -EnrollmentRegistryPath $singleton1
        } 'PilotConnectedHostUnresolvedBlock'

        # Part 2: Partial ChildProcessId != null with ChildExitCode == null is rejected fail-closed
        $storeDir2 = Join-Path $case.Work 'host-store-pre-partial'
        $hostRunDir2 = Join-Path $case.Work 'host-run-pre-partial'
        $guestRunDir2 = Join-Path $case.Work 'guest-run-pre-partial'
        $null = [IO.Directory]::CreateDirectory($guestRunDir2)
        Set-TestProtectedDirAcl -Path $guestRunDir2

        $kn2 = 'ctsPilotAuth-' + [guid]::NewGuid().ToString('N')
        $singleton2 = "$($case.Singleton)-partial"
        $case.KeyNames.Add($kn2)
        $case.Singletons.Add($singleton2)
        $reg2 = Register-CtsPilotConnectedHost `
            -HostStoreDirectory $storeDir2 `
            -RequireMachineScope $false `
            -EnrollmentRegistryPath $singleton2 `
            -AuthorityKeyName $kn2
        $case.AnchorPaths.Add($reg2.RegistryAnchorPath)
        $case.Disposables.Add($reg2.Signer)

        $global:CtsTestConnectedMockState.ServerVmName = 'ctsRel-PrePartialS'
        $global:CtsTestConnectedMockState.BreakClientProbeNonce = $false
        $global:CtsTestConnectedMockState.TamperMode = 'PartialPid'
        $global:CtsTestConnectedMockState.TamperAppliedCount = 0
        $global:CtsTestConnectedMockState.RoleRunspaces = @{}
        foreach ($roleName in @('Server', 'Client')) {
            $rs = [runspacefactory]::CreateRunspace()
            $rs.Open()
            $global:CtsTestConnectedMockState.RoleRunspaces[$roleName] = $rs
            $case.Runspaces.Add($rs)
        }

        $srvPort2 = Get-FreeLoopbackPort
        $unusedClientPort2 = Get-FreeLoopbackPort
        if ($unusedClientPort2 -eq $srvPort2) { $unusedClientPort2 = Get-FreeLoopbackPort }
        $approval2 = New-CtsPilotConnectedExecutionApproval `
            -Signer $reg2.Signer -Stage 'BinaryCutoff' -Channel 'Direct' `
            -RunId ([guid]::NewGuid()) -AttemptId ([guid]::NewGuid()) -Epoch 1L `
            -ServerVMName 'ctsRel-PrePartialS' -ClientVMName 'ctsRel-PrePartialC' `
            -ServerAddress '127.0.0.1' -ClientAddress '127.0.0.2' `
            -Executable $script:WorkerExePath -ExpectedSha256 $script:WorkerSha256 `
            -ServerArguments @('--listen', '127.0.0.1', "$srvPort2", '--sleep-ms', '60000', '--ignore-ctrl-break') `
            -ClientArguments @('--exit0') `
            -HostRunDirectory $hostRunDir2 -GuestRunDirectory $guestRunDir2

        $res2 = Invoke-CtsPilotConnectedLaunch `
            -Approval $approval2 -Credential $cred -RequireMachineScope $false -EnrollmentRegistryPath $singleton2 `
            -ServerPort $srvPort2 -ClientProbePort $unusedClientPort2 `
            -LeaseDurationMs 30000 -MaxLeaseMs 50000 -MaxListenerAgeMs 12000 `
            -MonitorTimeoutMs 25000 -PollIntervalMs 150 -GracefulStopTimeoutMs 250 `
            -PowerShellPath $script:CurrentEditionExe

        $global:CtsTestConnectedMockState.TamperAppliedCount | Should -Be 1
        $res2.Outcome | Should -BeExactly 'Blocked'
        $res2.LossLatched | Should -BeTrue
        $res2.Client | Should -BeNullOrEmpty

        $blocked2 = Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $singleton2
        $blocked2.Disposition | Should -BeExactly 'Blocked'
        $blocked2.ReconciliationPreview.EligibleForReconciliation | Should -BeFalse
        $blocked2.ReconciliationPreview.OutstandingLaunches.Count | Should -Be 1
        Assert-ThrowsCode {
            Invoke-CtsPilotConnectedReconciliation -Signer $reg2.Signer -RequireMachineScope $false -EnrollmentRegistryPath $singleton2
        } 'PilotConnectedHostUnresolvedBlock'
    }

    It 'aborts pre-resume inside SpendAndLaunch before ResumeThread, writes explicit null child keys in guardian-result.json, records PreLaunchAborted and Loss via fallback, and reconciles back to Idle' {
        $global:CtsTestConnectedMockState.VmIds = @{
            'ctsRel-PreResumeS' = [guid]::NewGuid()
            'ctsRel-PreResumeC' = [guid]::NewGuid()
        }
        $global:CtsTestConnectedMockState.MachineIds = @{
            'ctsRel-PreResumeS' = [guid]::NewGuid().ToString('D')
            'ctsRel-PreResumeC' = [guid]::NewGuid().ToString('D')
        }
        $global:CtsTestConnectedMockState.ServerVmName = 'ctsRel-PreResumeS'
        $global:CtsTestConnectedMockState.SpendAndLaunchCallCount = 0
        $global:CtsTestConnectedMockState.FallbackReadPaths = [Collections.Generic.List[string]]::new()
        $global:CtsTestConnectedMockState.RoleRunspaces = @{}
        foreach ($roleName in @('Server', 'Client')) {
            $rs = [runspacefactory]::CreateRunspace()
            $rs.Open()
            $global:CtsTestConnectedMockState.RoleRunspaces[$roleName] = $rs
            $case.Runspaces.Add($rs)
        }

        Mock Get-VM {
            param($Name)
            $vmKey = [string]@($Name)[0]
            [pscustomobject]@{ Name = $vmKey; Id = $global:CtsTestConnectedMockState.VmIds[$vmKey] }
        }
        Mock New-CtsGuestSession {
            param($VMName, $Channel, $Credential, $LogPath)
            $role = if ($VMName -ceq $global:CtsTestConnectedMockState.ServerVmName) { 'Server' } else { 'Client' }
            [pscustomobject]@{
                Channel = $Channel
                VMName  = $VMName
                Target  = $VMName
                LogPath = $LogPath
                Session = [pscustomobject]@{
                    Role     = $role
                    VMName   = $VMName
                    Runspace = $global:CtsTestConnectedMockState.RoleRunspaces[$role]
                }
            }
        }
        Mock Invoke-CtsGuestCommand {
            param($GuestSession, $ScriptBlock, $ArgumentList, $Operation)
            if ($Operation -ceq 'ProbeBootIdentity') {
                return [pscustomobject]@{
                    ComputerName = $GuestSession.VMName
                    MachineGuid  = $global:CtsTestConnectedMockState.MachineIds[$GuestSession.VMName]
                    BootUtc      = '2026-12-23T00:00:00.0000000Z'
                }
            }
            throw "Unexpected Invoke-CtsGuestCommand operation: $Operation"
        }
        Mock Invoke-Command -RemoveParameterType Session {
            param($Session, $ScriptBlock, $ArgumentList, [switch]$AsJob)
            $argsCopy = @($ArgumentList)
            if ($argsCopy.Count -eq 11 -and $argsCopy[2] -is [hashtable] -and $argsCopy[2].ContainsKey('PilotConnectedGuardian.ps1')) {
                $argsCopy[0] = Join-Path ([string]$argsCopy[0]) $Session.Role
            }
            elseif ($argsCopy.Count -eq 2 -and ($argsCopy[1] -is [string]) -and $argsCopy[1].EndsWith('guardian-result.json', [StringComparison]::OrdinalIgnoreCase)) {
                $global:CtsTestConnectedMockState.FallbackReadPaths.Add([string]$argsCopy[1])
            }
            $ps = [powershell]::Create()
            $ps.Runspace = $Session.Runspace
            $null = $ps.AddScript($ScriptBlock.ToString())
            foreach ($a in $argsCopy) { $null = $ps.AddArgument($a) }
            return [TestPilotConnectedJob]::new($ps, 'MockInvokeCommand')
        }
        Mock Remove-PSSession -RemoveParameterType Session { }
        Mock Send-CtsPilotConnectedAuthFrameRpc {
            param(
                [Parameter(Mandatory)][object]$HostAuthSession,
                [Parameter(Mandatory)][string]$FrameType,
                [Parameter(Mandatory)][hashtable]$Body,
                [Parameter(Mandatory)][string]$Token,
                [Parameter(Mandatory)][int]$TimeoutSeconds,
                [AllowNull()][object]$GuestSession = $null,
                [AllowNull()][object]$LocalConnection = $null,
                [AllowNull()][object]$HostMonitor = $null
            )
            if ($FrameType -ceq 'SpendAndLaunch') {
                $global:CtsTestConnectedMockState.SpendAndLaunchCallCount++
                if ($global:CtsTestConnectedMockState.SpendAndLaunchCallCount -eq 2) {
                    # Allow Client MaxListenerAgeMs (4000ms) to elapse after ProbeReadiness so
                    # Complete-CtsPilotSuspendedLaunch aborts in PreResumeGate before ResumeThread.
                    Start-Sleep -Milliseconds 4300
                }
            }
            $payloadBytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $Body -Compress -Depth 15))
            $frame = Protect-CtsPilotAuthenticatedFrame -Session $HostAuthSession -FrameType $FrameType -Payload $payloadBytes
            $respMsg = Invoke-CtsPilotConnectedGuardianRpc -Token $Token -RequestMessage @{ type = 'AuthFrame'; frame = $frame } `
                -TimeoutSeconds $TimeoutSeconds -GuestSession $GuestSession -LocalConnection $LocalConnection -HostMonitor $HostMonitor
            if (-not ($respMsg -is [hashtable]) -or $respMsg['type'] -cne 'AuthFrame' -or -not $respMsg.ContainsKey('frame')) {
                throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
                    [CtsReliability.PilotConnected.ConnectedLaunchError]::TransportFailed,
                    'PilotConnectedLaunchAuthFailed',
                    'Guardian returned unauthenticated or malformed response.')
            }
            $rawFrame = $respMsg['frame']
            if ($rawFrame.ContainsKey('FrameType') -and [string]$rawFrame['FrameType'] -ceq 'LeaseRenewalChallenge') {
                return @{
                    FrameType = 'LeaseRenewalChallenge'
                    RawFrame  = $rawFrame
                }
            }
            $unprotected = Unprotect-CtsPilotAuthenticatedFrame -Session $HostAuthSession -Frame $rawFrame
            $respBody = ConvertFrom-CtsConnectedJson -Value (ConvertFrom-Json -InputObject ([Text.Encoding]::UTF8.GetString([byte[]]$unprotected['Payload'])) -ErrorAction Stop)
            return @{
                FrameType = [string]$unprotected['FrameType']
                Seq       = [long]$unprotected['Seq']
                Body      = $respBody
            }
        }

        $storeDir = Join-Path $case.Work 'host-store-preresume'
        $hostRunDir = Join-Path $case.Work 'host-run-preresume'
        $guestRunDir = Join-Path $case.Work 'guest-run-preresume'
        $clientMarker = Join-Path $case.Work 'client-never-resumed.marker'
        $null = [IO.Directory]::CreateDirectory($guestRunDir)
        Set-TestProtectedDirAcl -Path $guestRunDir

        $kn = 'ctsPilotAuth-' + [guid]::NewGuid().ToString('N')
        $case.KeyNames.Add($kn)
        $case.Singletons.Add($case.Singleton)
        $reg = Register-CtsPilotConnectedHost `
            -HostStoreDirectory $storeDir `
            -RequireMachineScope $false `
            -EnrollmentRegistryPath $case.Singleton `
            -AuthorityKeyName $kn
        $case.AnchorPaths.Add($reg.RegistryAnchorPath)
        $case.Disposables.Add($reg.Signer)

        $srvPort = Get-FreeLoopbackPort
        $approval = New-CtsPilotConnectedExecutionApproval `
            -Signer $reg.Signer -Stage 'BinaryCutoff' -Channel 'Direct' `
            -RunId ([guid]::NewGuid()) -AttemptId ([guid]::NewGuid()) -Epoch 1L `
            -ServerVMName 'ctsRel-PreResumeS' -ClientVMName 'ctsRel-PreResumeC' `
            -ServerAddress '127.0.0.1' -ClientAddress '127.0.0.2' `
            -Executable $script:WorkerExePath -ExpectedSha256 $script:WorkerSha256 `
            -ServerArguments @('--listen', '127.0.0.1', "$srvPort", '--sleep-ms', '60000', '--ignore-ctrl-break') `
            -ClientArguments @('--marker', $clientMarker, '--exit0') `
            -HostRunDirectory $hostRunDir -GuestRunDirectory $guestRunDir

        $cred = [pscredential]::new('offline', (ConvertTo-SecureString 'offline' -AsPlainText -Force))
        $res = Invoke-CtsPilotConnectedLaunch `
            -Approval $approval -Credential $cred -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton `
            -ServerPort $srvPort -ClientProbePort $srvPort `
            -LeaseDurationMs 30000 -MaxLeaseMs 50000 -MaxListenerAgeMs 4000 `
            -MonitorTimeoutMs 35000 -PollIntervalMs 150 -GracefulStopTimeoutMs 250 `
            -PowerShellPath $script:CurrentEditionExe

        $global:CtsTestConnectedMockState.SpendAndLaunchCallCount | Should -Be 2
        [IO.File]::Exists($clientMarker) | Should -BeFalse

        $cliEventsPath = Join-Path $guestRunDir 'Client\bundle\guardian-events.jsonl'
        [IO.File]::Exists($cliEventsPath) | Should -BeTrue
        $cliEventsRaw = Get-Content -LiteralPath $cliEventsPath -Raw
        $cliEventsRaw | Should -Not -Match '"child_started"'
        $cliEventsRaw | Should -Match '"ReservationDenied"'

        $cliResultPath = Join-Path $guestRunDir 'Client\bundle\guardian-result.json'
        $global:CtsTestConnectedMockState.FallbackReadPaths | Should -Contain $cliResultPath
        [IO.File]::Exists($cliResultPath) | Should -BeTrue
        $diskCli = Get-Content -LiteralPath $cliResultPath -Raw | ConvertFrom-Json
        foreach ($nullKey in @('StartId', 'ChildPin', 'ChildProcessId', 'ChildExitCode', 'StartedBinding', 'ChildStartFileTime')) {
            $diskCli.PSObject.Properties.Name | Should -Contain $nullKey
            $diskCli.$nullKey | Should -Be $null
        }
        $diskCli.Reason | Should -BeExactly 'ReservationDenied'
        $diskCli.ResultHmacSha256 | Should -MatchExactly '\A[0-9A-F]{64}\z'

        $res.Outcome | Should -BeExactly 'Blocked'
        $res.LossLatched | Should -BeTrue
        $res.Client | Should -Not -BeNullOrEmpty -Because "Fallback should populate PreLaunchAborted Client evidence (LossReason=$($res.LossReason))"
        $res.Client.Reason | Should -BeExactly 'ReservationDenied'
        $res.Server | Should -Not -BeNullOrEmpty
        $res.Server.ChildExitCode | Should -Be 1

        $blocked = Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton
        $blocked.Disposition | Should -BeExactly 'Blocked'
        $blocked.Reason | Should -BeExactly 'StickyLoss'
        $blocked.OpenState.Loss | Should -BeTrue
        $blocked.OpenState.StopObserved | Should -BeTrue
        $cliLaunch = @($blocked.OpenState.Launches | Where-Object { $_.Binding.Role -ceq 'Client' })
        $cliLaunch.Count | Should -Be 1
        $cliLaunch[0].Start | Should -Not -BeExactly ([guid]::Empty.ToString('D'))
        $cliLaunch[0].ChildPin | Should -BeExactly ([guid]::Empty.ToString('D'))
        $cliLaunch[0].PositiveExit | Should -BeFalse
        $blocked.ReconciliationPreview.EligibleForReconciliation | Should -BeTrue
        $blocked.ReconciliationPreview.OutstandingLaunches.Count | Should -Be 0

        $rec = Invoke-CtsPilotConnectedReconciliation -Signer $reg.Signer -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton
        $rec.Status | Should -BeExactly 'Reconciled'
        (Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton).Disposition | Should -BeExactly 'Idle'
    }

    It 'rejects guardian-result.json fallback with missing StartId key even when ResultHmacSha256 is valid fail-closed' {
        $srvVmId = [guid]::NewGuid()
        $cliVmId = [guid]::NewGuid()
        $global:CtsTestConnectedMockState.VmIds = @{
            'ctsRel-MissingKeyS' = $srvVmId
            'ctsRel-MissingKeyC' = $cliVmId
        }
        $global:CtsTestConnectedMockState.MachineIds = @{
            'ctsRel-MissingKeyS' = [guid]::NewGuid().ToString('D')
            'ctsRel-MissingKeyC' = [guid]::NewGuid().ToString('D')
        }
        $global:CtsTestConnectedMockState.ServerVmName = 'ctsRel-MissingKeyS'
        $global:CtsTestConnectedMockState.ServerVmId = $srvVmId
        $global:CtsTestConnectedMockState.ServerSecretBytes = $null
        $global:CtsTestConnectedMockState.InterruptedChildPid = $null
        $global:CtsTestConnectedMockState.StopChildOrShutdownFaults = 0
        $global:CtsTestConnectedMockState.FallbackReadPaths = [Collections.Generic.List[string]]::new()
        $global:CtsTestConnectedMockState.TamperedMissingKeyCount = 0
        $global:CtsTestConnectedMockState.RoleRunspaces = @{}
        foreach ($roleName in @('Server', 'Client')) {
            $rs = [runspacefactory]::CreateRunspace()
            $rs.Open()
            $global:CtsTestConnectedMockState.RoleRunspaces[$roleName] = $rs
            $case.Runspaces.Add($rs)
        }

        Mock New-CtsPilotGuardianSecret {
            param([guid]$VmId, [guid]$GuardianPin)
            $sec = [Cts.Pilot.TransportAuth.Engine]::NewGuardianSecret($VmId, $GuardianPin)
            if ($VmId -eq $global:CtsTestConnectedMockState.ServerVmId) {
                $global:CtsTestConnectedMockState.ServerSecretBytes = $sec.Secret
            }
            return $sec
        }
        Mock Get-VM {
            param($Name)
            $vmKey = [string]@($Name)[0]
            [pscustomobject]@{ Name = $vmKey; Id = $global:CtsTestConnectedMockState.VmIds[$vmKey] }
        }
        Mock New-CtsGuestSession {
            param($VMName, $Channel, $Credential, $LogPath)
            $role = if ($VMName -ceq $global:CtsTestConnectedMockState.ServerVmName) { 'Server' } else { 'Client' }
            [pscustomobject]@{
                Channel = $Channel
                VMName  = $VMName
                Target  = $VMName
                LogPath = $LogPath
                Session = [pscustomobject]@{
                    Role     = $role
                    VMName   = $VMName
                    Runspace = $global:CtsTestConnectedMockState.RoleRunspaces[$role]
                }
            }
        }
        Mock Invoke-CtsGuestCommand {
            param($GuestSession, $ScriptBlock, $ArgumentList, $Operation)
            if ($Operation -ceq 'ProbeBootIdentity') {
                return [pscustomobject]@{
                    ComputerName = $GuestSession.VMName
                    MachineGuid  = $global:CtsTestConnectedMockState.MachineIds[$GuestSession.VMName]
                    BootUtc      = '2026-12-23T00:00:00.0000000Z'
                }
            }
            throw "Unexpected Invoke-CtsGuestCommand operation: $Operation"
        }
        Mock Invoke-Command -RemoveParameterType Session {
            param($Session, $ScriptBlock, $ArgumentList, [switch]$AsJob)
            $argsCopy = @($ArgumentList)
            if ($argsCopy.Count -eq 11 -and $argsCopy[2] -is [hashtable] -and $argsCopy[2].ContainsKey('PilotConnectedGuardian.ps1')) {
                $argsCopy[0] = Join-Path ([string]$argsCopy[0]) $Session.Role
            }
            elseif ($argsCopy.Count -eq 2 -and ($argsCopy[1] -is [string]) -and $argsCopy[1].EndsWith('guardian-result.json', [StringComparison]::OrdinalIgnoreCase)) {
                $global:CtsTestConnectedMockState.FallbackReadPaths.Add([string]$argsCopy[1])
                if ($Session.Role -ceq 'Server' -and [IO.File]::Exists($argsCopy[1])) {
                    $tamperMap = ConvertFrom-CtsConnectedJson -Value (Get-Content -LiteralPath $argsCopy[1] -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop)
                    $origStartId = [string]$tamperMap['StartId']
                    $null = $tamperMap.Remove('StartId')

                    $inv = [System.Globalization.CultureInfo]::InvariantCulture
                    $sbMap = $tamperMap['StartedBinding']
                    $bMap = $sbMap['Binding']
                    $canonicalResult = "CTS-FINAL-RESULT/1|$($tamperMap['RunId'])|$($tamperMap['AttemptId'])|$(([long]$tamperMap['Epoch']).ToString($inv))|$($tamperMap['Role'])|$origStartId|$($tamperMap['ChildPin'])|$(([long]$tamperMap['ChildProcessId']).ToString($inv))|$($tamperMap['ChildStartFileTime'])|$(([long]$tamperMap['ChildExitCode']).ToString($inv))|$($tamperMap['Reason'])|$(([long]$sbMap['Created']).ToString($inv))|$($bMap['SpecHash'])"
                    $hmac = [System.Security.Cryptography.HMACSHA256]::new([byte[]]$global:CtsTestConnectedMockState.ServerSecretBytes)
                    try {
                        $macBytes = $hmac.ComputeHash([Text.Encoding]::UTF8.GetBytes($canonicalResult))
                        $tamperMap['ResultHmacSha256'] = ([BitConverter]::ToString($macBytes)).Replace('-', '').ToUpperInvariant()
                    }
                    finally {
                        $hmac.Dispose()
                    }
                    [IO.File]::WriteAllText($argsCopy[1], ($tamperMap | ConvertTo-Json -Compress -Depth 10), [Text.UTF8Encoding]::new($false))
                    $global:CtsTestConnectedMockState.TamperedMissingKeyCount++
                }
            }
            $ps = [powershell]::Create()
            $ps.Runspace = $Session.Runspace
            $null = $ps.AddScript($ScriptBlock.ToString())
            foreach ($a in $argsCopy) { $null = $ps.AddArgument($a) }
            return [TestPilotConnectedJob]::new($ps, 'MockInvokeCommand')
        }
        Mock Remove-PSSession -RemoveParameterType Session { }
        Mock Send-CtsPilotConnectedAuthFrameRpc {
            param(
                [Parameter(Mandatory)][object]$HostAuthSession,
                [Parameter(Mandatory)][string]$FrameType,
                [Parameter(Mandatory)][hashtable]$Body,
                [Parameter(Mandatory)][string]$Token,
                [Parameter(Mandatory)][int]$TimeoutSeconds,
                [AllowNull()][object]$GuestSession = $null,
                [AllowNull()][object]$LocalConnection = $null,
                [AllowNull()][object]$HostMonitor = $null
            )
            if ($FrameType -ceq 'StopChild' -or $FrameType -ceq 'Shutdown') {
                $global:CtsTestConnectedMockState.StopChildOrShutdownFaults++
                throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
                    [CtsReliability.PilotConnected.ConnectedLaunchError]::TransportFailed,
                    'PilotConnectedLaunchAuthFailed',
                    "Simulated SequenceMismatch on $FrameType closeout RPC.")
            }
            $payloadBytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $Body -Compress -Depth 15))
            $frame = Protect-CtsPilotAuthenticatedFrame -Session $HostAuthSession -FrameType $FrameType -Payload $payloadBytes
            $respMsg = Invoke-CtsPilotConnectedGuardianRpc -Token $Token -RequestMessage @{ type = 'AuthFrame'; frame = $frame } `
                -TimeoutSeconds $TimeoutSeconds -GuestSession $GuestSession -LocalConnection $LocalConnection -HostMonitor $HostMonitor
            if (-not ($respMsg -is [hashtable]) -or $respMsg['type'] -cne 'AuthFrame' -or -not $respMsg.ContainsKey('frame')) {
                throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
                    [CtsReliability.PilotConnected.ConnectedLaunchError]::TransportFailed,
                    'PilotConnectedLaunchAuthFailed',
                    'Guardian returned unauthenticated or malformed response.')
            }
            $rawFrame = $respMsg['frame']
            if ($rawFrame.ContainsKey('FrameType') -and [string]$rawFrame['FrameType'] -ceq 'LeaseRenewalChallenge') {
                return @{
                    FrameType = 'LeaseRenewalChallenge'
                    RawFrame  = $rawFrame
                }
            }
            $unprotected = Unprotect-CtsPilotAuthenticatedFrame -Session $HostAuthSession -Frame $rawFrame
            $respBody = ConvertFrom-CtsConnectedJson -Value (ConvertFrom-Json -InputObject ([Text.Encoding]::UTF8.GetString([byte[]]$unprotected['Payload'])) -ErrorAction Stop)
            if ($FrameType -ceq 'SpendAndLaunch') {
                $global:CtsTestConnectedMockState.InterruptedChildPid = [uint32]$respBody['childProcessId']
                throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
                    [CtsReliability.PilotConnected.ConnectedLaunchError]::WatchdogLost,
                    'PilotConnectedLaunchWatchdogLost',
                    'Simulated in-flight SpendAndLaunch WatchdogLost interruption before returning ChildStarted.')
            }
            return @{
                FrameType = [string]$unprotected['FrameType']
                Seq       = [long]$unprotected['Seq']
                Body      = $respBody
            }
        }

        $storeDir = Join-Path $case.Work 'host-store-missingkey'
        $hostRunDir = Join-Path $case.Work 'host-run-missingkey'
        $guestRunDir = Join-Path $case.Work 'guest-run-missingkey'
        $null = [IO.Directory]::CreateDirectory($guestRunDir)
        Set-TestProtectedDirAcl -Path $guestRunDir

        $kn = 'ctsPilotAuth-' + [guid]::NewGuid().ToString('N')
        $case.KeyNames.Add($kn)
        $case.Singletons.Add($case.Singleton)
        $reg = Register-CtsPilotConnectedHost `
            -HostStoreDirectory $storeDir `
            -RequireMachineScope $false `
            -EnrollmentRegistryPath $case.Singleton `
            -AuthorityKeyName $kn
        $case.AnchorPaths.Add($reg.RegistryAnchorPath)
        $case.Disposables.Add($reg.Signer)

        $port = Get-FreeLoopbackPort
        $approval = New-CtsPilotConnectedExecutionApproval `
            -Signer $reg.Signer -Stage 'BinaryCutoff' -Channel 'Direct' `
            -RunId ([guid]::NewGuid()) -AttemptId ([guid]::NewGuid()) -Epoch 1L `
            -ServerVMName 'ctsRel-MissingKeyS' -ClientVMName 'ctsRel-MissingKeyC' `
            -ServerAddress '127.0.0.1' -ClientAddress '127.0.0.2' `
            -Executable $script:WorkerExePath -ExpectedSha256 $script:WorkerSha256 `
            -ServerArguments @('--listen', '127.0.0.1', "$port", '--sleep-ms', '60000', '--ignore-ctrl-break') `
            -ClientArguments @('--sleep-ms', '60000', '--ignore-ctrl-break') `
            -HostRunDirectory $hostRunDir -GuestRunDirectory $guestRunDir

        $cred = [pscredential]::new('offline', (ConvertTo-SecureString 'offline' -AsPlainText -Force))
        try {
            $res = Invoke-CtsPilotConnectedLaunch `
                -Approval $approval -Credential $cred -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton `
                -ServerPort $port -ClientProbePort $port `
                -LeaseDurationMs 30000 -MaxLeaseMs 50000 -MaxListenerAgeMs 12000 `
                -MonitorTimeoutMs 25000 -PollIntervalMs 150 -GracefulStopTimeoutMs 250 `
                -PowerShellPath $script:CurrentEditionExe
        }
        finally {
            if ($null -ne $global:CtsTestConnectedMockState.ServerSecretBytes) {
                [Array]::Clear($global:CtsTestConnectedMockState.ServerSecretBytes, 0, $global:CtsTestConnectedMockState.ServerSecretBytes.Length)
                $global:CtsTestConnectedMockState.ServerSecretBytes = $null
            }
        }

        if ($null -ne $global:CtsTestConnectedMockState.InterruptedChildPid) {
            $case.Pids.Add([uint32]$global:CtsTestConnectedMockState.InterruptedChildPid)
            Assert-TestProcessNotRunning -ProcessId ([uint32]$global:CtsTestConnectedMockState.InterruptedChildPid)
        }

        $srvResultPath = Join-Path $guestRunDir 'Server\bundle\guardian-result.json'
        $global:CtsTestConnectedMockState.StopChildOrShutdownFaults | Should -Be 2
        $global:CtsTestConnectedMockState.TamperedMissingKeyCount | Should -Be 1
        $global:CtsTestConnectedMockState.FallbackReadPaths | Should -Contain $srvResultPath
        $diskSrv = Get-Content -LiteralPath $srvResultPath -Raw | ConvertFrom-Json
        $diskSrv.PSObject.Properties.Name | Should -Not -Contain 'StartId'
        $diskSrv.ResultHmacSha256 | Should -MatchExactly '\A[0-9A-F]{64}\z'

        $res.Outcome | Should -BeExactly 'Blocked'
        $res.LossLatched | Should -BeTrue
        $res.Server | Should -BeNullOrEmpty

        $blocked = Get-CtsPilotConnectedHostState -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton
        $blocked.Disposition | Should -BeExactly 'Blocked'
        $blocked.ReconciliationPreview.EligibleForReconciliation | Should -BeFalse
        $blocked.ReconciliationPreview.OutstandingLaunches.Count | Should -Be 1
        Assert-ThrowsCode {
            Invoke-CtsPilotConnectedReconciliation -Signer $reg.Signer -RequireMachineScope $false -EnrollmentRegistryPath $case.Singleton
        } 'PilotConnectedHostUnresolvedBlock'
    }
}
}
