Describe 'Standalone offline pipe fixture' -Skip:([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    BeforeAll {
        $script:fixture = Join-Path (Split-Path -Parent $PSScriptRoot) 'offline\Invoke-PilotOfflinePipeFixture.ps1'
        $script:scratch = Join-Path $PSScriptRoot ('.pilot-offline-pipe-' + [guid]::NewGuid().ToString('N'))
        $script:unresolvedCustody = $false
        $script:oldTemp, $script:oldTmp = $env:TEMP, $env:TMP
        if ($env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK) { throw 'Earlier integrated actor custody is unconfirmed; no further fixture started.' }
        $null = [IO.Directory]::CreateDirectory($script:scratch)
        $env:TEMP = $env:TMP = $script:scratch
        $self = [Diagnostics.Process]::GetCurrentProcess()
        try {
            $script:image = $self.MainModule.FileName
            $script:selfPin = '{0}|{1}' -f $self.Id, $self.StartTime.ToUniversalTime().ToFileTimeUtc()
        }
        finally { $self.Dispose() }
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try {
            $script:sid = $identity.User.Value
            $principal = [Security.Principal.WindowsPrincipal]::new($identity)
            $script:unsupportedToken = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
                $identity.IsSystem -or $identity.User.IsWellKnown([Security.Principal.WellKnownSidType]::LocalServiceSid) -or
                $identity.User.IsWellKnown([Security.Principal.WellKnownSidType]::NetworkServiceSid)
        }
        finally { $identity.Dispose() }

        $tokens = $parseErrors = $null
        $script:fixtureAst = [Management.Automation.Language.Parser]::ParseFile($script:fixture, [ref]$tokens, [ref]$parseErrors)
        if ($parseErrors.Count) { throw "Cannot parse the fixture launcher: $parseErrors" }

        function Get-LauncherFunction([string]$Name) {
            $definitions = @($script:fixtureAst.EndBlock.Statements | Where-Object {
                $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq $Name
            })
            if ($definitions.Count -ne 1) { throw "Expected one launcher function named $Name." }
            $definitions[0].Extent.Text
        }

        function Get-LauncherTry {
            $blocks = @($script:fixtureAst.EndBlock.Statements | Where-Object {
                $_ -is [Management.Automation.Language.TryStatementAst] -and $_.CatchClauses.Count -and $_.Finally
            })
            if ($blocks.Count -ne 1) { throw 'Expected one launcher try/catch/finally.' }
            $blocks[0]
        }

        # A local test peer with explicit client-only access and bounded reads, independent of production interop.
        if (-not ('PilotPipeTestPeer' -as [type])) {
            Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Threading;
using Microsoft.Win32.SafeHandles;

public sealed class PilotPipeTestPeer : IDisposable
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr security,
        uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetNamedPipeHandleState(SafeFileHandle pipe, ref uint mode, IntPtr count, IntPtr time);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeInfo(SafeFileHandle pipe, out uint flags, IntPtr output, IntPtr input,
        out uint instances);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeServerProcessId(SafeFileHandle pipe, out uint pid);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool PeekNamedPipe(SafeFileHandle pipe, IntPtr data, uint capacity, IntPtr read,
        out uint available, out uint remaining);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadFile(SafeFileHandle pipe, byte[] data, uint capacity, out uint read, IntPtr overlapped);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool WriteFile(SafeFileHandle pipe, byte[] data, uint size, out uint wrote, IntPtr overlapped);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetKernelObjectSecurity(SafeFileHandle handle, uint information, byte[] descriptor,
        uint capacity, out uint needed);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool WaitNamedPipe(string name, uint milliseconds);

    private readonly SafeFileHandle pipe;
    private static string Name(Guid locator) { return @"\\.\pipe\cts-pilot-offline-" + locator.ToString("N"); }
    private static Win32Exception Error(string operation) {
        int error = Marshal.GetLastWin32Error();
        return new Win32Exception(error, operation + ": " + error);
    }

    public PilotPipeTestPeer(Guid locator) {
        pipe = CreateFile(Name(locator), 0x00120183, 0, IntPtr.Zero, 3, 0x00110000, IntPtr.Zero);
        if (pipe.IsInvalid) {
            var error = Error("Open local test peer");
            pipe.Dispose();
            throw error;
        }
    }

    public uint ServerPid() {
        uint pid;
        if (!GetNamedPipeServerProcessId(pipe, out pid)) throw Error("Query server PID");
        return pid;
    }

    public uint[] PipeInfo() {
        uint flags, instances;
        if (!GetNamedPipeInfo(pipe, out flags, IntPtr.Zero, IntPtr.Zero, out instances))
            throw Error("Query pipe info");
        return new uint[] { flags, instances };
    }

    public RawSecurityDescriptor Security() {
        byte[] descriptor = new byte[512];
        uint needed;
        if (!GetKernelObjectSecurity(pipe, 5, descriptor, (uint)descriptor.Length, out needed))
            throw Error("Query owner and DACL");
        return new RawSecurityDescriptor(descriptor, 0);
    }

    public void Send(byte[] data) {
        uint wrote;
        if (!WriteFile(pipe, data, (uint)data.Length, out wrote, IntPtr.Zero)) throw Error("Send test message");
        if (wrote != data.Length) throw new InvalidOperationException("Partial test peer write.");
    }

    public void AwaitMessage() {
        var clock = Stopwatch.StartNew();
        while (clock.ElapsedMilliseconds < 5000) {
            uint available, message;
            if (!PeekNamedPipe(pipe, IntPtr.Zero, 0, IntPtr.Zero, out available, out message))
                throw Error("Peek test message");
            if (available == 24) return;
            if (available != 0) throw new InvalidOperationException("Unexpected available response length.");
            Thread.Sleep(20);
        }
        throw new TimeoutException("Test peer received no response.");
    }

    public byte[] Receive() {
        uint mode = 2;
        if (!SetNamedPipeHandleState(pipe, ref mode, IntPtr.Zero, IntPtr.Zero))
            throw Error("Set test peer message mode");
        AwaitMessage();
        byte[] frame = new byte[24];
        uint read;
        if (!ReadFile(pipe, frame, (uint)frame.Length, out read, IntPtr.Zero))
            throw Error("Read test message");
        if (read != frame.Length) throw new InvalidOperationException("Partial response.");
        return frame;
    }

    public static bool IsGone(Guid locator) {
        return !WaitNamedPipe(Name(locator), 1) && Marshal.GetLastWin32Error() == 2;
    }

    public void Dispose() { pipe.Dispose(); }
}
'@
        }

        if (-not ('PilotFixtureTestJob' -as [type])) {
            # C# and native layouts shared by Windows PowerShell 5.1 and PowerShell Core.
            Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32.SafeHandles;

public sealed class PilotFixtureTestJob : IDisposable
{
    [StructLayout(LayoutKind.Sequential)]
    private struct BasicLimits {
        public long PerProcessTime, PerJobTime;
        public uint Flags;
        public UIntPtr MinWorkingSet, MaxWorkingSet;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass, SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ExtendedLimits {
        public BasicLimits Basic;
        public ulong ReadOperations, WriteOperations, OtherOperations, ReadBytes, WriteBytes, OtherBytes;
        public UIntPtr ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BasicAccounting {
        public long TotalUserTime, TotalKernelTime, ThisPeriodUserTime, ThisPeriodKernelTime;
        public uint PageFaults, TotalProcesses, ActiveProcesses, TerminatedProcesses;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateJobObject(IntPtr attributes, string name);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetInformationJobObject(SafeFileHandle job, int informationClass,
        ref ExtendedLimits limits, int length);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(SafeFileHandle job, SafeHandle process);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool IsProcessInJob(SafeHandle process, SafeFileHandle job, out bool member);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateJobObject(SafeFileHandle job, uint exitCode);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool QueryInformationJobObject(SafeFileHandle job, int informationClass,
        out BasicAccounting accounting, int length, IntPtr returnedLength);

    private readonly SafeFileHandle job;

    private static Win32Exception Error(string operation) {
        int error = Marshal.GetLastWin32Error();
        return new Win32Exception(error, operation + ": Win32 " + error);
    }

    public PilotFixtureTestJob() {
        job = CreateJobObject(IntPtr.Zero, null); // Unnamed and noninheritable.
        try {
            if (job.IsInvalid) throw Error("Create test fixture job");
            var limits = new ExtendedLimits();
            limits.Basic.Flags = 0x2000; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE; no breakaway flags.
            if (!SetInformationJobObject(job, 9, ref limits, Marshal.SizeOf(typeof(ExtendedLimits))))
                throw Error("Set kill-on-close for test fixture job");
        }
        catch { job.Dispose(); throw; }
    }

    public void Add(Process process) {
        if (!AssignProcessToJobObject(job, process.SafeHandle))
            throw Error("Enroll gated test child (the host job may prevent nesting)");
    }

    public bool Contains(Process process) {
        bool member;
        if (!IsProcessInJob(process.SafeHandle, job, out member)) throw Error("Query owned fixture job membership");
        return member;
    }

    private uint ActiveProcesses() {
        BasicAccounting accounting;
        if (!QueryInformationJobObject(job, 1, out accounting, Marshal.SizeOf(typeof(BasicAccounting)),
                IntPtr.Zero))
            throw Error("Query active test fixture job members");
        return accounting.ActiveProcesses;
    }

    public void Stop() {
        if (ActiveProcesses() == 0) return;
        if (!TerminateJobObject(job, 1)) throw Error("Terminate owned test fixture job");
        var clock = Stopwatch.StartNew();
        while (ActiveProcesses() != 0) {
            if (clock.ElapsedMilliseconds >= 5000)
                throw new TimeoutException("Owned test fixture job did not become empty.");
            Thread.Sleep(20);
        }
    }

    public void Dispose() { job.Dispose(); }
}
'@
        }

        function Start-TestChild([string]$Command) {
            # Read raw bytes without bootstrap read-ahead. Desktop's redirected writer may emit a preamble.
            $gate = '$gateInput = [Console]::OpenStandardInput(); $gateByte = $gateInput.ReadByte();'
            $preamble = [Console]::InputEncoding.GetPreamble()
            if ($preamble.Length) {
                $gate += 'if ($gateByte -ne 71) { foreach ($expected in @(' + ($preamble -join ',') +
                    ')) { if ($gateByte -ne $expected) { exit 1 }; $gateByte = $gateInput.ReadByte() } };'
            }
            $gate += 'if ($gateByte -ne 71) { exit 1 };'
            $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($gate + $Command))
            $start = [Diagnostics.ProcessStartInfo]::new()
            $start.FileName = $script:image
            $start.Arguments = "-NoLogo -NoProfile -NonInteractive -EncodedCommand $encoded"
            $start.WorkingDirectory = $script:scratch
            $start.UseShellExecute = $false
            $start.CreateNoWindow = $true
            $start.RedirectStandardInput = $true
            $start.RedirectStandardOutput = $true
            $start.RedirectStandardError = $true
            $process = [Diagnostics.Process]::new()
            $started = $false
            $launchAttempted = $false
            try {
                $process.StartInfo = $start
                $launchAttempted = $true
                if (-not $process.Start()) { throw 'Fixture child failed to start.' }
                $started = $true
                $script:job.Add($process)
                $script:children.Add($process)
            }
            catch {
                $launchError = $_
                try {
                    if ($started -and -not $process.HasExited) {
                        # Enrollment failed: only this still-gated, directly owned process can exist.
                        $process.StandardInput.BaseStream.Close()
                        if (-not $process.WaitForExit(5000)) { $process.Kill() }
                        if (-not $process.WaitForExit(5000)) { throw 'Gated test child did not terminate.' }
                    }
                    elseif ($launchAttempted -and -not $started) {
                        throw 'Fixture launch did not return an owned process handle.'
                    }
                }
                catch {
                    $script:unresolvedCustody = $true
                    throw "Gated test child termination unverified; retaining '$script:scratch': $_ (launch: $launchError)"
                }
                finally { $process.Dispose() }
                throw
            }
            $inputStream = $process.StandardInput.BaseStream
            $inputStream.WriteByte(71)
            $inputStream.Flush()
            $process
        }

        function Start-ReportedChild([string]$Command) {
            $report = '$ProgressPreference = "SilentlyContinue"; ' +
                '[Console]::WriteLine("ENGINE|$($PSVersionTable.PSEdition)|$($PSVersionTable.PSVersion)");'
            $process = Start-TestChild ($report + $Command)
            (Read-TestLine $process) | Should -BeExactly "ENGINE|$($PSVersionTable.PSEdition)|$($PSVersionTable.PSVersion)"
            Write-Host "Child: $($PSVersionTable.PSEdition) $($PSVersionTable.PSVersion)"
            $process
        }

        function Read-TestLine($Process) {
            $line = $Process.StandardOutput.ReadLineAsync()
            if (-not $line.Wait(15000)) { throw 'Timed out awaiting fixture child stdout.' }
            $line.Result
        }

        function Read-TestExit($Process, [int]$Budget = 5000) {
            $output = $Process.StandardOutput.ReadToEndAsync()
            $errorOutput = $Process.StandardError.ReadToEndAsync()
            if (-not $Process.WaitForExit($Budget) -or -not $output.Wait(2000) -or -not $errorOutput.Wait(2000)) {
                throw 'Fixture child did not exit and close redirected streams within the test budget.'
            }
            [pscustomobject]@{ Code = $Process.ExitCode; Output = $output.Result.Trim(); Error = $errorOutput.Result.Trim() }
        }

        function Start-TestServer([string]$ExpectedPeer = $script:selfPin) {
            $process = Start-TestEndpoint
            Send-TestBootstrap $process (New-TestBootstrap $process $ExpectedPeer)
            $ready = Read-TestLine $process
            if ($ready -cne 'READY') {
                $failure = Read-TestExit $process
                throw "Expected READY; exit=$($failure.Code): $($failure.Error)"
            }
            $process
        }

        function Start-TestEndpoint {
            $command = "& '$($script:fixture.Replace("'", "''"))' -Endpoint Server; exit `$LASTEXITCODE"
            Start-ReportedChild $command
        }

        function New-TestBootstrap($Process, [string]$ExpectedPeer = $script:selfPin) {
            $serverPin = '{0}|{1}' -f $Process.Id, $Process.StartTime.ToUniversalTime().ToFileTimeUtc()
            "V1|$($script:locator.ToString('N'))|$($script:session.ToString('N'))|$serverPin|$ExpectedPeer|$script:sid`n"
        }

        function Send-TestBootstrap($Process, [string]$Line) {
            $bytes = [Text.Encoding]::ASCII.GetBytes($Line)
            $stream = $Process.StandardInput.BaseStream
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Close()
        }

        function Invoke-TestLauncher([string]$Prelude = '') {
            $fixturePath = $script:fixture.Replace("'", "''")
            $scratchPath = $script:scratch.Replace("'", "''")
            $command = "try { & '$fixturePath' -ScratchDirectory '$scratchPath' | ConvertTo-Json -Compress; exit 0 } " +
                'catch { [Console]::Error.WriteLine($_.Exception.GetBaseException().Message); exit 1 }'
            $launcher = Start-ReportedChild ($Prelude + $command)
            Read-TestExit $launcher 40000
        }

        function New-TestFrame([byte]$Kind, [byte]$Direction, [byte]$Sequence, [guid]$Session = $script:session) {
            [byte[]]$bytes = 0x43, 0x54, 0x50, 0x46, 1, $Kind, $Direction, $Sequence
            , [byte[]]($bytes + $Session.ToByteArray())
        }

        function Assert-Response($Peer, [byte]$Kind, [byte]$Sequence) {
            [Convert]::ToBase64String($Peer.Receive()) |
                Should -BeExactly ([Convert]::ToBase64String((New-TestFrame $Kind 2 $Sequence)))
        }

        function Assert-Failure($Process, [string]$Message, [int]$Budget = 5000) {
            $result = Read-TestExit $Process $Budget
            $result.Code | Should -Be 22
            $result.Output | Should -BeNullOrEmpty
            $result.Error | Should -BeExactly $Message
        }

        function Assert-PipeGone {
            [PilotPipeTestPeer]::IsGone($script:locator) | Should -BeTrue
        }
    }

    BeforeEach {
        $script:children = [Collections.Generic.List[Diagnostics.Process]]::new()
        $script:job = $null
        $script:peer = $null
        $script:locator = [guid]::NewGuid()
        $script:session = [guid]::NewGuid()
        $script:job = [PilotFixtureTestJob]::new()
    }

    AfterEach {
        try { if ($null -ne $script:peer) { $script:peer.Dispose() } }
        finally {
            try { if ($null -ne $script:job) { $script:job.Stop() } }
            catch {
                $script:unresolvedCustody = $true
                throw "Test fixture job termination unverified; retaining '$script:scratch': $_"
            }
            finally {
                if ($null -ne $script:job) { $script:job.Dispose() }
                foreach ($child in $script:children) {
                    try { $child.StandardInput.BaseStream.Dispose() }
                    finally { $child.Dispose() }
                }
            }
        }
    }

    AfterAll {
        $env:TEMP, $env:TMP = $script:oldTemp, $script:oldTmp
        if (-not $script:unresolvedCustody -and $script:scratch -and (Test-Path -LiteralPath $script:scratch)) {
            Remove-Item -LiteralPath $script:scratch -Recurse -Force
        }
    }

    It 'reports the actual launcher engine and refuses an unsupported token before Add-Type' {
        if (-not $script:unsupportedToken) { Set-ItResult -Skipped -Because 'requires an unsupported user token'; return }
        $trapCompilation = 'function Add-Type { [Console]::WriteLine("COMPILE-ATTEMPT"); throw "Unexpected compilation." };'
        $result = Invoke-TestLauncher $trapCompilation
        $result.Code | Should -Be 1
        $result.Output | Should -BeNullOrEmpty
        $result.Error | Should -BeExactly 'The offline fixture requires an unelevated user token.'
    }

    It 'reports unknown exit for a failed association and still terminates the second child' {
        . ([scriptblock]::Create((Get-LauncherFunction 'Close-FixtureEndpoint')))
        $cleanup = [scriptblock]::Create((((Get-LauncherTry).Finally.Statements) |
            ForEach-Object { $_.Extent.Text }) -join "`n")
        $server = [Diagnostics.Process]::new()
        $client = Start-ReportedChild '$null = [Console]::OpenStandardInput().ReadByte(); exit 0'
        $attempted = [Collections.Generic.HashSet[Diagnostics.Process]]::new()
        $null = $attempted.Add($server)
        $null = $attempted.Add($client)
        $cleanupErrors = [Collections.Generic.List[string]]::new()
        $oldTemp, $oldTmp = $env:TEMP, $env:TMP
        $stdin = $client.StandardInput.BaseStream
        $observer = [Diagnostics.Process]::GetProcessById($client.Id)
        try {
            $null = $observer.Handle
            $observer.HasExited | Should -BeFalse
            . $cleanup
            $cleanupErrors.Count | Should -Be 1
            $cleanupErrors[0] | Should -BeLike 'Fixture Server exit unknown: *'
            $observer.WaitForExit(5000) | Should -BeTrue
        }
        finally {
            $null = $script:children.Remove($client)
            $stdin.Dispose()
            $client.Dispose()
            $observer.Dispose()
            $server.Dispose()
        }
    }

    It 'rejects completed results at the deadline and when the wait crosses it' {
        foreach ($name in 'Get-FixtureTimeRemaining', 'Wait-FixtureTask') {
            . ([scriptblock]::Create((Get-LauncherFunction $name)))
        }
        $done = [Threading.Tasks.TaskCompletionSource[string]]::new()
        $done.SetResult('already complete')
        $budget = [pscustomobject]@{ ElapsedMilliseconds = 29999 }
        (Wait-FixtureTask $done.Task) | Should -BeExactly 'already complete'
        $budget.ElapsedMilliseconds = 30000
        { Wait-FixtureTask $done.Task } | Should -Throw -ExpectedMessage 'Offline pipe fixture timed out.'
        $budget = [pscustomobject]@{ Reads = 0 }
        $budget | Add-Member ScriptProperty ElapsedMilliseconds {
            $this.Reads++
            if ($this.Reads -eq 1) { 29999 } else { 30000 }
        }
        { Wait-FixtureTask $done.Task } | Should -Throw -ExpectedMessage 'Offline pipe fixture timed out.'
        $budget.Reads | Should -Be 2
    }

    It 'writes exact bootstrap bytes under Desktop managed CP65001 and restores the encoding' {
        if ($PSVersionTable.PSEdition -ne 'Desktop') { Set-ItResult -Skipped -Because 'requires .NET Framework redirected input'; return }
        $encodingSteps = @((Get-LauncherTry).Body.Statements | Where-Object {
            $_.Extent.Text -match '\A\$encodingField\s*=' -or
            ($_ -is [Management.Automation.Language.IfStatementAst] -and $_.Extent.Text -match '\$oldInputEncoding\s*=') -or
            ($_ -is [Management.Automation.Language.TryStatementAst] -and $_.Extent.Text -match 'Start-FixtureEndpoint')
        })
        $encodingSteps.Count | Should -Be 3
        $worker = @'
$ErrorActionPreference = 'Stop'
__FUNCTIONS__
function Start-InertCapture($Process) {
    $capture = '$inputBytes = [Console]::OpenStandardInput(); $buffer = [IO.MemoryStream]::new(); $inputBytes.CopyTo($buffer); [Console]::WriteLine("$($PSVersionTable.PSEdition)|$($PSVersionTable.PSVersion)|$([BitConverter]::ToString($buffer.ToArray()))")'
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($capture))
    $Process.StartInfo.FileName = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
    $Process.StartInfo.Arguments = "-NoLogo -NoProfile -NonInteractive -EncodedCommand $encoded"
    $Process.StartInfo.UseShellExecute = $false
    $Process.StartInfo.CreateNoWindow = $true
    $Process.StartInfo.RedirectStandardInput = $true
    $Process.StartInfo.RedirectStandardOutput = $true
    if (-not $Process.Start()) { throw 'Inert capture process did not start.' }
}
function Start-FixtureEndpoint($Process, $Role) {
    Start-InertCapture $Process
    if ($Role -eq 'Server') { '101|201' } else { '102|202' }
}
function Report-Capture($Process, $Label) {
    $line = $Process.StandardOutput.ReadLineAsync()
    if (-not $line.Wait(5000) -or -not $Process.WaitForExit(5000) -or $Process.ExitCode -ne 0) {
        throw 'Inert capture failed to exit.'
    }
    [Console]::WriteLine("$Label|$($line.Result)")
}
$field = [Console].GetField('_inputEncoding', [Reflection.BindingFlags]'Static,NonPublic')
$original = [Console]::InputEncoding
$cp65001 = [Text.UTF8Encoding]::new($true, $true)
$control = [Diagnostics.Process]::new()
$server = [Diagnostics.Process]::new()
$client = [Diagnostics.Process]::new()
$probe = [byte[]](0x56,0x31,0x0A)
try {
    $field.SetValue($null, $cp65001)
    if ([Console]::InputEncoding.CodePage -ne 65001) { throw 'Managed CP65001 test setup failed.' }
    Start-InertCapture $control
    $control.StandardInput.BaseStream.Write($probe, 0, $probe.Length)
    $control.StandardInput.BaseStream.Close()
    Report-Capture $control 'CONTROL'

    $bootstrapEncoding = [Text.Encoding]::GetEncoding(20127, [Text.EncoderFallback]::ExceptionFallback, [Text.DecoderFallback]::ExceptionFallback)
    $cleanupErrors = [Collections.Generic.List[string]]::new()
    __ENCODING_STEPS__
    if ($cleanupErrors.Count -or -not [object]::ReferenceEquals([Console]::InputEncoding, $cp65001)) {
        throw 'Launcher did not restore the original managed CP65001 encoding.'
    }
    $locator, $session, $sid = 'locator', 'session', 'SID'
    Send-FixtureBootstrap $server $serverPin $clientPin
    $client.StandardInput.BaseStream.Write($probe, 0, $probe.Length)
    $client.StandardInput.BaseStream.Close()
    Report-Capture $server 'SERVER'
    Report-Capture $client 'CORRECTED'
}
finally {
    $field.SetValue($null, $original)
    foreach ($process in $control, $server, $client) { $process.Dispose() }
}
'@
        $functions = foreach ($name in 'Get-FixtureTimeRemaining', 'Wait-FixtureTask', 'Send-FixtureBootstrap') {
            Get-LauncherFunction $name
        }
        $worker = $worker.Replace('__FUNCTIONS__', ($functions -join "`n")).Replace('__ENCODING_STEPS__',
            (($encodingSteps | ForEach-Object { $_.Extent.Text }) -join "`n"))
        $result = Read-TestExit (Start-ReportedChild $worker) 25000
        $result.Code | Should -Be 0 -Because $result.Error
        $result.Error | Should -BeNullOrEmpty
        $engine = "Desktop|$($PSVersionTable.PSVersion)"
        $serverBytes = [BitConverter]::ToString([Text.Encoding]::ASCII.GetBytes("V1|locator|session|101|201|102|202|SID`n"))
        (($result.Output -split '\r?\n') -join "`n") |
            Should -BeExactly "CONTROL|$engine|EF-BB-BF-56-31-0A`nSERVER|$engine|$serverBytes`nCORRECTED|$engine|56-31-0A"
    }

    It 'enrolls an inert descendant in the same fixture job and drains it at teardown' {
        $descendantCommand = '[Console]::WriteLine("DESCENDANT|$($PSVersionTable.PSEdition)|$($PSVersionTable.PSVersion)"); $null = [Console]::OpenStandardInput().ReadByte()'
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($descendantCommand))
        $parentCommand = @'
$p = [Diagnostics.Process]::new()
$p.StartInfo.FileName = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
$p.StartInfo.Arguments = '-NoLogo -NoProfile -NonInteractive -EncodedCommand __CHILD__'
$p.StartInfo.UseShellExecute = $false
$p.StartInfo.CreateNoWindow = $true
$p.StartInfo.RedirectStandardInput = $true
$p.StartInfo.RedirectStandardOutput = $true
if (-not $p.Start()) { exit 1 }
[Console]::WriteLine("$($p.Id)|$($p.StartTime.ToUniversalTime().ToFileTimeUtc())")
[Console]::WriteLine($p.StandardOutput.ReadLine())
$null = [Console]::OpenStandardInput().ReadByte()
'@
        $parent = Start-ReportedChild ($parentCommand.Replace('__CHILD__', $encoded))
        $id, $created = (Read-TestLine $parent) -split '\|'
        $engine = Read-TestLine $parent
        $engine | Should -BeExactly "DESCENDANT|$($PSVersionTable.PSEdition)|$($PSVersionTable.PSVersion)"
        Write-Host $engine
        $descendant = [Diagnostics.Process]::GetProcessById([int]$id)
        try {
            $descendant.StartTime.ToUniversalTime().ToFileTimeUtc() | Should -Be ([long]$created)
            $script:job.Contains($parent) | Should -BeTrue
            $script:job.Contains($descendant) | Should -BeTrue
            $descendant.HasExited | Should -BeFalse
            $script:job.Stop()
            $parent.WaitForExit(5000) | Should -BeTrue
            $descendant.WaitForExit(5000) | Should -BeTrue
        }
        finally { $descendant.Dispose() }
    }

    It 'reports the actual launcher engine and accepts when both real endpoints succeed' {
        if ($script:unsupportedToken) { Set-ItResult -Skipped -Because 'requires an unelevated user token'; return }
        $result = Invoke-TestLauncher
        $result.Code | Should -Be 0 -Because $result.Error
        $result.Error | Should -BeNullOrEmpty
        $acceptance = $result.Output | ConvertFrom-Json
        $acceptance.Result | Should -BeExactly 'FixtureAccepted'
        $acceptance.ServerPowerShell | Should -BeExactly $PSVersionTable.PSVersion.ToString()
        $acceptance.ClientPowerShell | Should -BeExactly $PSVersionTable.PSVersion.ToString()
        $acceptance.ElapsedMilliseconds | Should -BeLessOrEqual 30000
    }

    It 'rejects a complete bootstrap line with additional data before pipe setup' {
        if ($script:unsupportedToken) {
            $control = Start-TestEndpoint
            Send-TestBootstrap $control (New-TestBootstrap $control)
            Assert-Failure $control 'The offline fixture requires an unelevated user token.'
        }
        $server = Start-TestEndpoint
        Send-TestBootstrap $server ((New-TestBootstrap $server) + 'X')
        $result = Read-TestExit $server
        $result.Code | Should -Be 21
        $result.Output | Should -BeNullOrEmpty
        $result.Error | Should -BeNullOrEmpty
        Assert-PipeGone
    }

    It 'completes exactly one inert exchange with an independently inspected local pipe' {
        if ($script:unsupportedToken) { Set-ItResult -Skipped -Because 'requires an unelevated user token'; return }
        $server = Start-TestServer
        $script:peer = [PilotPipeTestPeer]::new($script:locator)
        $script:peer.ServerPid() | Should -Be $server.Id
        $info = $script:peer.PipeInfo()
        ($info[0] -band 5) | Should -Be 4 # Message-type client endpoint.
        $info[1] | Should -Be 1
        $descriptor = $script:peer.Security()
        $descriptor.Owner.Value | Should -BeExactly $script:sid
        ($descriptor.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected) |
            Should -Be ([Security.AccessControl.ControlFlags]::DiscretionaryAclProtected)
        $acl = $descriptor.DiscretionaryAcl
        $acl.Count | Should -Be 2
        foreach ($index in 0, 1) {
            $acl[$index].AceType | Should -Be ([Security.AccessControl.AceType]::AccessAllowed)
            $acl[$index].AceFlags | Should -Be ([Security.AccessControl.AceFlags]::None)
        }
        $acl[0].SecurityIdentifier.Value | Should -BeExactly $script:sid
        $acl[0].AccessMask | Should -Be 0x00120183
        $acl[1].SecurityIdentifier.Value | Should -BeExactly 'S-1-3-4' # Owner Rights.
        $acl[1].AccessMask | Should -Be 0x00020000

        $script:peer.Send((New-TestFrame 1 1 1))
        Assert-Response $script:peer 2 2
        $script:peer.Send((New-TestFrame 3 1 3))
        Assert-Response $script:peer 4 4
        $server.HasExited | Should -BeFalse
        $script:peer.Dispose()
        $result = Read-TestExit $server
        $result.Code | Should -Be 0 -Because $result.Error
        $result.Output | Should -BeExactly "OK|Server|$($PSVersionTable.PSVersion)"
        $result.Error | Should -BeNullOrEmpty
        Assert-PipeGone
    }

    It 'rejects a benign incorrect configured peer <PinPart> before any dialogue' -ForEach @(
        @{ PinPart = 'PID'; Message = 'Unexpected pipe peer PID.' }
        @{ PinPart = 'creation time'; Message = 'Unexpected pipe peer creation time.' }
    ) {
        if ($script:unsupportedToken) { Set-ItResult -Skipped -Because 'requires an unelevated user token'; return }
        $id, $creation = $script:selfPin -split '\|'
        # The sentinel is only a configured expectation, never a process we open.
        $expected = if ($PinPart -eq 'PID') { "$([uint32]::MaxValue)|$creation" } else { "$id|$([long]$creation + 1)" }
        $server = Start-TestServer $expected
        $script:peer = [PilotPipeTestPeer]::new($script:locator)
        Assert-Failure $server $Message
        $script:peer.Dispose()
        Assert-PipeGone
    }

    It 'rejects a <Fault> message from the correctly pinned local peer' -ForEach @(
        @{ Fault = 'short'; Message = 'Incomplete fixture message.' }
        @{ Fault = 'oversized'; Message = 'Read failed (Win32 234).' }
        @{ Fault = 'wrong-sequence'; Message = 'Unexpected fixture frame.' }
        @{ Fault = 'wrong-session'; Message = 'Unexpected fixture frame.' }
    ) {
        if ($script:unsupportedToken) { Set-ItResult -Skipped -Because 'requires an unelevated user token'; return }
        $server = Start-TestServer
        $script:peer = [PilotPipeTestPeer]::new($script:locator)
        $script:peer.Send((New-TestFrame 1 1 1))
        Assert-Response $script:peer 2 2
        $frame = New-TestFrame 3 1 3
        switch ($Fault) {
            'short'          { $frame = [byte[]]$frame[0..22] }
            'oversized'      { $frame = [byte[]]($frame + 0) }
            'wrong-sequence' { $frame[7] = 4 }
            'wrong-session'  { $frame[8] = $frame[8] -bxor 1 }
        }
        $script:peer.Send($frame)
        Assert-Failure $server $Message
        $script:peer.Dispose()
        Assert-PipeGone
    }

    It 'rejects a second dialogue on the same connection after the last response' {
        if ($script:unsupportedToken) { Set-ItResult -Skipped -Because 'requires an unelevated user token'; return }
        $server = Start-TestServer
        $script:peer = [PilotPipeTestPeer]::new($script:locator)
        $script:peer.Send((New-TestFrame 1 1 1))
        Assert-Response $script:peer 2 2
        $script:peer.Send((New-TestFrame 3 1 3))
        Assert-Response $script:peer 4 4
        $script:peer.Send((New-TestFrame 1 1 1))
        Assert-Failure $server 'Unexpected data after fixture exchange.'
        $script:peer.Dispose()
        Assert-PipeGone
    }

    It 'fails on disconnect before the request despite the peer process remaining alive' {
        if ($script:unsupportedToken) { Set-ItResult -Skipped -Because 'requires an unelevated user token'; return }
        $server = Start-TestServer
        $script:peer = [PilotPipeTestPeer]::new($script:locator)
        $script:peer.Send((New-TestFrame 1 1 1))
        Assert-Response $script:peer 2 2
        $script:peer.Dispose()
        Assert-Failure $server 'Read failed (Win32 109).'
        Assert-PipeGone
    }

    It 'bounds a live <PeerBehavior> peer and removes the pipe' -ForEach @(
        @{ PeerBehavior = 'silent'; SendHello = $false }
        @{ PeerBehavior = 'non-reading after Hello'; SendHello = $true }
    ) {
        if ($script:unsupportedToken) { Set-ItResult -Skipped -Because 'requires an unelevated user token'; return }
        $server = Start-TestServer
        $timer = [Diagnostics.Stopwatch]::StartNew()
        $script:peer = [PilotPipeTestPeer]::new($script:locator)
        if ($SendHello) {
            $script:peer.Send((New-TestFrame 1 1 1))
            $script:peer.AwaitMessage() # Confirm the response was queued without consuming it.
        }
        Assert-Failure $server 'Fixture Read did not complete in budget.' 16000
        $timer.ElapsedMilliseconds | Should -BeGreaterOrEqual 9000
        $timer.ElapsedMilliseconds | Should -BeLessThan 16000
        $script:peer.Dispose()
        Assert-PipeGone
    }
}
