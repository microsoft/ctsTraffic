# pester:no-parallel
[CmdletBinding()]
param(
    [ValidateSet('Tests', 'Helpers', 'Both', 'Run', 'Provision', 'ReadEvidence')]
    [string]$Mode = 'Tests',
    [string]$Scratch,
    [string]$PesterManifest
)

function Get-AdmissionSources {
    $offline = Join-Path (Split-Path -Parent $PSScriptRoot) 'offline'
    foreach ($inputFile in @(
        @{ Name = 'PilotOfflineActivationAnchor.cs'; Hash = '558FDF3DC62C9A40C6866ED4FED83D4E69718E206A260FDD6206E8772477980E' }
        @{ Name = 'PilotOfflineAdmission.cs'; Hash = '5C3C8890157BAB125EDF41B4DA0691594E09E6CA4298D9B31D6E4C2243E5EE18' }
    )) {
        $bytes = [IO.File]::ReadAllBytes((Join-Path $offline $inputFile.Name))
        $hasher = [Security.Cryptography.SHA256]::Create()
        try { $hash = [BitConverter]::ToString($hasher.ComputeHash($bytes)).Replace('-', '') }
        finally { $hasher.Dispose() }
        if ($hash -cne $inputFile.Hash) { throw "Source pin mismatch: $($inputFile.Name)" }
        @{ Name = $inputFile.Name; Hash = $hash; Text = [Text.Encoding]::UTF8.GetString($bytes).TrimStart([char]0xfeff) }
    }
}

function New-AdmissionPathApi {
    # Read-only, in-memory Win32 interop: Desktop Add-Type can write compiler temporary files.
    $name = [Reflection.AssemblyName]::new('CtsAdmissionPathPreflight')
    $access = [Reflection.Emit.AssemblyBuilderAccess]::Run
    $assembly = if ($PSVersionTable.PSEdition -eq 'Desktop') {
        [AppDomain]::CurrentDomain.DefineDynamicAssembly($name, $access)
    } else {
        [Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly($name, $access)
    }
    $type = $assembly.DefineDynamicModule($name.Name).DefineType('AdmissionDirectoryPaths',
        [Reflection.TypeAttributes]'Public, Abstract, Sealed')
    foreach ($method in @(
        @{ Name = 'CreateFile'; Return = [Microsoft.Win32.SafeHandles.SafeFileHandle]
           Args = [type[]]@([string], [uint32], [uint32], [IntPtr], [uint32], [uint32], [IntPtr]) }
        @{ Name = 'GetFinalPathNameByHandle'; Return = [uint32]
           Args = [type[]]@([Microsoft.Win32.SafeHandles.SafeFileHandle], [Text.StringBuilder], [uint32], [uint32]) }
        @{ Name = 'QueryDosDevice'; Return = [uint32]; Args = [type[]]@([string], [Text.StringBuilder], [uint32]) }
    )) {
        $pinvoke = $type.DefinePInvokeMethod($method.Name, 'kernel32.dll',
            [Reflection.MethodAttributes]'Public, Static, PinvokeImpl',
            [Reflection.CallingConventions]::Standard, $method.Return, $method.Args,
            [Runtime.InteropServices.CallingConvention]::Winapi, [Runtime.InteropServices.CharSet]::Unicode)
        $pinvoke.SetImplementationFlags($pinvoke.GetMethodImplementationFlags() -bor
            [Reflection.MethodImplAttributes]::PreserveSig)
    }
    $type.CreateType()
}

function Get-AdmissionPhysicalDirectory([type]$Api, [string]$Directory) {
    if ($Directory -notmatch '\A[A-Z]:[\\/]') { throw "Expected an absolute local directory: $Directory" }
    $full = [IO.Path]::GetFullPath($Directory.Replace('/', '\'))
    if ($full.Length -gt 3) { $full = $full.TrimEnd('\') }
    if (-not [IO.Directory]::Exists($full)) { throw "Expected an existing directory: $full" }

    # Resolve exclusion paths through aliases; VOLUME_NAME_NT compares the underlying volume.
    $handle = $Api::CreateFile($full, 0, 7, [IntPtr]::Zero, 3, 0x02000000, [IntPtr]::Zero)
    try {
        if ($handle.IsInvalid) { throw "Cannot open directory for preflight: $full" }
        $name = [Text.StringBuilder]::new(32768)
        $length = $Api::GetFinalPathNameByHandle($handle, $name, $name.Capacity, 2)
        if (-not $length -or $length -ge $name.Capacity -or
            $name.ToString() -notmatch '\A\\Device\\HarddiskVolume[0-9]+(?:\\|\z)') {
            throw "Cannot establish a canonical local directory: $full"
        }
        $name.ToString().TrimEnd('\') + '\'
    }
    finally { $handle.Dispose() }
}

function Get-AdmissionScratch([string]$Path) {
    if ($Path -notmatch '\A[A-Z]:\\(?:[A-Z0-9_-][A-Z0-9_. -]{0,62}\\)*cts-admission-[a-f0-9]{12}\z' -or
        $Path.Length -gt 140 -or [IO.DriveInfo]::new($Path.Substring(0, 3)).DriveType -ne 'Fixed') {
        throw 'Use a short, dedicated fixed-drive scratch directory named cts-admission-<12 hex digits>.'
    }
    foreach ($part in $Path.Substring(3).Split('\')) {
        if ($part -match '(?:[. ]\z|\A(?:ctsReliability\z|(?:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])(?: *\.|\z)))') {
            throw "Unsupported scratch path component: $part"
        }
    }
    for ($ancestor = $Path; $ancestor; $ancestor = [IO.Path]::GetDirectoryName($ancestor)) {
        $attributes = [IO.File]::GetAttributes($ancestor)
        if (($attributes -band [IO.FileAttributes]'Device, ReparsePoint') -or
            -not ($attributes -band [IO.FileAttributes]::Directory)) {
            throw "Unsafe scratch ancestor: $ancestor"
        }
    }
    $api = New-AdmissionPathApi
    $mapping = [Text.StringBuilder]::new(32768)
    if (-not $api::QueryDosDevice($Path.Substring(0, 2), $mapping, $mapping.Capacity) -or
        $mapping.ToString().Split([char]0)[0] -notmatch '\A\\Device\\HarddiskVolume[0-9]+\z') {
        throw 'Scratch requires a direct local fixed drive, not an alias or unverified mapping.'
    }
    $comparison = [StringComparison]::OrdinalIgnoreCase
    $scratchPhysical = Get-AdmissionPhysicalDirectory $api $Path
    if (-not $scratchPhysical.Equals(($mapping.ToString().Split([char]0)[0] + $Path.Substring(2) + '\'), $comparison)) {
        throw 'Scratch path is not canonical for the opened directory.'
    }
    # Resolve aliases before ascending; lexical parents can belong to another tree.
    $scriptPhysical = Get-AdmissionPhysicalDirectory $api $PSScriptRoot
    $scriptLayout = '\TestScripts\Reliability\Tests\'
    if (-not $scriptPhysical.EndsWith($scriptLayout, $comparison)) {
        throw 'Cannot establish the physical checkout from the script directory.'
    }
    $worktreePhysical = $scriptPhysical.Substring(0, $scriptPhysical.Length - $scriptLayout.Length + 1)
    if ($worktreePhysical.StartsWith($scratchPhysical, $comparison) -or
        $scratchPhysical.StartsWith($worktreePhysical, $comparison)) {
        throw "Scratch overlaps the physical checkout: $worktreePhysical"
    }
    $processTemp = [IO.Path]::GetTempPath()
    if (-not $processTemp) { throw 'Cannot resolve effective process temp.' }
    foreach ($forbidden in @($env:TEMP, $env:TMP, $processTemp)) {
        if (-not $forbidden) { continue }
        $physical = Get-AdmissionPhysicalDirectory $api $forbidden
        if ($physical.StartsWith($scratchPhysical, $comparison) -or $scratchPhysical.StartsWith($physical, $comparison)) {
            throw "Scratch overlaps the checkout or a temporary directory: $forbidden"
        }
    }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $ownerSection = [Security.AccessControl.AccessControlSections]::Owner
        $security = if ($PSVersionTable.PSEdition -eq 'Desktop') {
            [IO.Directory]::GetAccessControl($Path, $ownerSection)
        } else {
            [IO.FileSystemAclExtensions]::GetAccessControl([IO.DirectoryInfo]::new($Path), $ownerSection)
        }
        $owner = $security.GetOwner([Security.Principal.SecurityIdentifier])
        if (-not $owner.Equals($identity.User)) {
            # Some tokens give new directories a group owner. Only accept that owner inside this tester's profile.
            $profilePath = [Environment]::GetFolderPath([Environment+SpecialFolder]::UserProfile)
            if (-not $owner.Equals($identity.Owner) -or
                -not $scratchPhysical.StartsWith((Get-AdmissionPhysicalDirectory $api $profilePath), $comparison)) {
                throw 'Use a dedicated, unshared scratch directory controlled by the current tester.'
            }
        }
    }
    finally { $identity.Dispose() }
    $Path
}

function Test-AdmissionMarker([string]$Root, [string]$Layer) {
    try { $null = [IO.File]::GetAttributes((Join-Path $Root "$Layer-inflight")); $true }
    catch [IO.FileNotFoundException] { $false }
}

function Assert-AdmissionTeardown([string]$Root, [hashtable]$Custody, [string[]]$ActiveLayers = @()) {
    if ($Custody.Denied) { throw "BH-05: teardown unverified; preserve $Root." }
    foreach ($layer in 'run', 'fixture', 'probe', 'race') {
        $present = Test-AdmissionMarker $Root $layer
        if ($layer -in $ActiveLayers) {
            if (-not $present) { throw "$layer custody record missing; preserve $Root." }
        }
        elseif ($present) {
            throw "BH-05: $layer teardown unverified; preserve $Root."
        }
    }
}

function New-AdmissionMarker([string]$Root, [string]$Layer, [string]$Activity) {
    $path = Join-Path $Root "$Layer-inflight"
    $stream = [IO.File]::Open($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes("$Activity pending; owning PID $PID`n")
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush($true)
    }
    finally { $stream.Dispose() }
    $path
}

function Write-AdmissionCustodyDiagnostic([string]$Path, [string]$Message) {
    [IO.File]::AppendAllText($Path, "$Message`n")
}

function New-AdmissionProcess($StartInfo) {
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $StartInfo
    $process
}

function Stop-AdmissionProcess($Process, $Stdout, $Stderr) {
    # Try every bounded teardown step even if diagnostics, kill, wait, or one stream fails.
    try { $Process.Kill() } catch {}
    try { $null = $Process.WaitForExit(5000) } catch {}
    try {
        if (-not $Stdout) { $Stdout = $Process.StandardOutput.ReadToEndAsync() }
        $null = $Stdout.Wait(3000)
    } catch {}
    try {
        if (-not $Stderr) { $Stderr = $Process.StandardError.ReadToEndAsync() }
        $null = $Stderr.Wait(3000)
    } catch {}
}

function Invoke-AdmissionProcess([string]$Executable, [ValidateSet('Run', 'Provision', 'ReadEvidence')][string]$Role,
    [string]$Root, [string]$Script, [hashtable]$Custody, [string]$Request = '', [int]$WaitMs = 20000,
    [hashtable]$ChildEnvironment = @{}) {
    $isRun = $Role -eq 'Run'
    $layer = if ($isRun) { 'run' } else { 'probe' }
    $activeLayers = @()
    if (-not $isRun) { $activeLayers = @('run', 'fixture') }
    Assert-AdmissionTeardown $Root $Custody $activeLayers
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $Executable
    $start.Arguments = '-NoLogo -NoProfile -NonInteractive -File "{0}" -Mode {1}' -f $Script, $Role
    $start.WorkingDirectory = $Root
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.EnvironmentVariables['CTS_ADMISSION_REQUEST'] = $Request
    foreach ($key in $ChildEnvironment.Keys) { $start.EnvironmentVariables[$key] = $ChildEnvironment[$key] }
    $process = New-AdmissionProcess $start
    $launchAttempted = $settled = $false
    $stdout = $stderr = $childId = $null
    try {
        $Custody.Denied = $true
        $pending = New-AdmissionMarker $Root $layer $Role
        $launchAttempted = $true
        if (-not $process.Start()) { throw "Could not start $Role." }
        $childId = $process.Id
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit($WaitMs) -or -not $stdout.Wait(3000) -or -not $stderr.Wait(3000)) {
            throw "$Role process $childId did not settle before its deadline."
        }
        $settled = $true
        if ($isRun) {
            # Host exit does not settle its descendants or prove its fixture cleanup.
            Assert-AdmissionTeardown $Root @{} @('run')
        }
        [IO.File]::Delete($pending)
        $Custody.Denied = $false
        if ($process.ExitCode -ne 0 -or $stderr.Result) {
            throw "$Role process $childId exited $($process.ExitCode): $($stderr.Result)"
        }
        $report = ConvertFrom-Json -InputObject $stdout.Result -ErrorAction Stop
        if ($report.PID -ne $childId -or $report.PID -eq $PID) { throw "Wrong process report for $Role." }
        @{ Report = $report; ExitCode = $process.ExitCode }
    }
    finally {
        try {
            if ($launchAttempted -and -not $settled) {
                try { Write-AdmissionCustodyDiagnostic $pending "$Role PID $childId did not settle." } catch {}
                finally { Stop-AdmissionProcess $process $stdout $stderr }
            }
        }
        finally { $process.Dispose() }
    }
}

function New-AdmissionAssembly([string]$Root, $Sources) {
    # Use in-process Roslyn against Framework assemblies; Desktop never spawns CodeDOM/csc.
    $framework = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319'
    $references = [Collections.Generic.List[Microsoft.CodeAnalysis.MetadataReference]]::new()
    foreach ($reference in 'mscorlib.dll', 'System.dll', 'System.Core.dll') {
        $references.Add([Microsoft.CodeAnalysis.MetadataReference]::CreateFromFile((Join-Path $framework $reference)))
    }
    $trees = [Collections.Generic.List[Microsoft.CodeAnalysis.SyntaxTree]]::new()
    foreach ($source in $Sources) {
        $trees.Add([Microsoft.CodeAnalysis.CSharp.CSharpSyntaxTree]::ParseText($source.Text, $null, $source.Name))
    }
    $trees.Add([Microsoft.CodeAnalysis.CSharp.CSharpSyntaxTree]::ParseText(@'
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32.SafeHandles;
using CtsReliability;

public static class AdmissionFixture
{
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int kind,
        [Out] byte[] id, uint size);

    public static string CreateAnchor(string path, byte[] genesis)
    {
        using (var file = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
        {
            file.Write(genesis, 0, genesis.Length);
            file.Flush(true);
            var id = new byte[24];
            if (!GetFileInformationByHandleEx(file.SafeFileHandle, 18, id, (uint)id.Length))
                throw new Win32Exception();
            return BitConverter.ToString(id).Replace("-", "");
        }
    }

    public static string[] Race(PilotOfflineAdmission handoff, Guid installation, Guid run, Guid attempt)
    {
        var ready = new CountdownEvent(2);
        var release = new ManualResetEventSlim(false);
        var workers = new Thread[2];
        var results = new string[2];
        Exception setupFailure = null;
        try
        {
            for (int i = 0; i < workers.Length; i++)
            {
                int index = i;
                var thread = new Thread(() =>
                {
                    try
                    {
                        ready.Signal();
                        if (!release.Wait(5000)) throw new TimeoutException("Race release timed out.");
                        results[index] = PilotOfflineAdmission.Admit(handoff, installation, run, attempt).ToString();
                    }
                    catch (Exception e) { results[index] = e.ToString(); }
                });
                thread.IsBackground = true;
                workers[i] = thread;
                thread.Start();
            }
            if (!ready.Wait(4000)) throw new TimeoutException("Both contenders did not reach the gate.");
        }
        catch (Exception e) { setupFailure = e; }
        finally
        {
            try { release.Set(); }
            finally
            {
                bool settled = true;
                foreach (Thread worker in workers)
                {
                    if (worker == null) continue;
                    try { if (!worker.Join(5000)) settled = false; }
                    catch (Exception) { settled = false; }
                }
                if (!settled) throw new TimeoutException("Admission race worker join unverified.");
                release.Dispose();
                ready.Dispose();
            }
        }
        return setupFailure == null ? results : new[] { setupFailure.ToString() };
    }
}
'@))
    $options = [Microsoft.CodeAnalysis.CSharp.CSharpCompilationOptions]::new(
        [Microsoft.CodeAnalysis.OutputKind]::DynamicallyLinkedLibrary).WithDeterministic($true)
    $compilation = [Microsoft.CodeAnalysis.CSharp.CSharpCompilation]::Create(
        'PilotOfflineAdmissionFixture', $trees, $references, $options)
    $output = Join-Path $Root 'admission-fixture.dll'
    $stream = [IO.File]::Open($output, [IO.FileMode]::CreateNew)
    try {
        $result = $compilation.Emit($stream)
        if (-not $result.Success) { throw "Fixture compile failed: $($result.Diagnostics -join '; ')" }
    }
    finally { $stream.Dispose() }
    $output
}

function Invoke-AdmissionRaceWork($Handoff, $Fixture) {
    [AdmissionFixture]::Race($Handoff, $Fixture.Installation, $Fixture.Run, $Fixture.Attempt)
}

function Invoke-AdmissionRace([string]$Root, [hashtable]$Custody, $Handoff, [hashtable]$Fixture) {
    Assert-AdmissionTeardown $Root $Custody @('run', 'fixture')
    $Custody.Denied = $true
    $pending = New-AdmissionMarker $Root 'race' 'Synchronized admission contenders'
    try { $outcomes = Invoke-AdmissionRaceWork $Handoff $Fixture }
    catch {
        try { Write-AdmissionCustodyDiagnostic $pending 'Admission race worker join unverified.' } catch {}
        throw
    }
    [IO.File]::Delete($pending)
    $Custody.Denied = $false
    $outcomes
}

function Import-AdmissionAssembly([string]$Root) {
    if ('CtsReliability.PilotOfflineAdmission' -as [type] -or
        'CtsReliability.PilotOfflineActivationAnchor' -as [type]) {
        throw 'Use a fresh PowerShell process: admission/anchor types already loaded.'
    }
    $null = Get-AdmissionSources
    $bytes = [IO.File]::ReadAllBytes((Join-Path $Root 'admission-fixture.dll'))
    $hasher = [Security.Cryptography.SHA256]::Create()
    try { $hash = [BitConverter]::ToString($hasher.ComputeHash($bytes)).Replace('-', '') }
    finally { $hasher.Dispose() }
    if ($hash -cne $env:CTS_ADMISSION_ASSEMBLY_HASH) { throw 'Fixture assembly pin mismatch.' }
    $null = [Reflection.Assembly]::Load($bytes)
}

function Get-AdmissionBytes([string]$Path) {
    [Convert]::ToBase64String([IO.File]::ReadAllBytes($Path))
}

function Get-AdmissionProcessReport {
    @{ PID = $PID; Edition = $PSVersionTable.PSEdition; Version = $PSVersionTable.PSVersion.ToString()
       AssemblyHash = $env:CTS_ADMISSION_ASSEMBLY_HASH }
}

if ($Mode -ne 'Tests') {
    if ($Mode -eq 'Helpers') { return }
    $ErrorActionPreference = 'Stop'
    if ($Mode -eq 'Both') {
        $root = Get-AdmissionScratch $Scratch
        if (@(Get-ChildItem -LiteralPath $root -Force).Count) { throw 'Scratch must be empty at startup.' }
        if ($PSVersionTable.PSEdition -ne 'Core' -or $PSVersionTable.PSVersion -lt [System.Management.Automation.SemanticVersion]'7.6.0') {
            throw 'Run the launcher from PowerShell 7.6.0 or later (Core; a 7.6 prerelease is below the floor); the actual version is recorded in the report.'
        }
        $manifest = (Resolve-Path -LiteralPath $PesterManifest).ProviderPath
        if ((Import-PowerShellDataFile -LiteralPath $manifest).ModuleVersion -ne '6.2.0') {
            throw 'Provide the installed Pester 6.2.0 manifest.'
        }
        $sources = @(Get-AdmissionSources)
        $assembly = New-AdmissionAssembly $root $sources
        $assemblyHash = (Get-FileHash -LiteralPath $assembly).Hash
        $childEnvironment = @{ CTS_ADMISSION_SCRATCH = $root; CTS_ADMISSION_PESTER = $manifest
                               CTS_ADMISSION_ASSEMBLY_HASH = $assemblyHash }
        $desktop = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $core = Join-Path $PSHOME 'pwsh.exe'
        $custody = @{ Denied = $false }
        try {
            $failedEditions = @()
            foreach ($hostSpec in @(@{ Path = $desktop; Version = '5.1.*'; Edition = 'Desktop' },
                    @{ Path = $core; Version = '7.*'; Edition = 'Core' })) {
                $probe = Invoke-AdmissionProcess $hostSpec.Path Run $root $PSCommandPath $custody `
                    -WaitMs 120000 -ChildEnvironment $childEnvironment
                $report = $probe.Report
                $report | ConvertTo-Json -Compress -Depth 6
                Assert-AdmissionTeardown $root $custody
                if ($report.Version -notlike $hostSpec.Version -or $report.Edition -cne $hostSpec.Edition -or
                    $report.AssemblyHash -cne $assemblyHash -or $report.Pester -cne '6.2.0') {
                    throw 'Unexpected PowerShell host, fixture assembly, or Pester version.'
                }
                if ($report.Result -ne 'Passed' -or $report.Total -ne 6 -or $report.Passed -ne 6 -or
                    $report.Failed -ne 0 -or $report.Skipped -ne 0 -or $report.NotRun -ne 0) {
                    $failedEditions += $report.Edition
                }
            }
            if ($failedEditions) { throw "Pester did not pass all six selected tests: $($failedEditions -join ', ')." }
        }
        finally {
            Assert-AdmissionTeardown $root $custody
            Remove-Item -LiteralPath $assembly -ErrorAction Stop
        }
        return
    }

    $root = Get-AdmissionScratch $env:CTS_ADMISSION_SCRATCH
    $layers = if ($Mode -eq 'Run') { @('run') } else { @('run', 'fixture', 'probe') }
    Assert-AdmissionTeardown $root @{} $layers
    $report = Get-AdmissionProcessReport
    if ($Mode -eq 'Run') {
        Import-Module -Name $env:CTS_ADMISSION_PESTER -RequiredVersion 6.2.0 -ErrorAction Stop
        $config = New-PesterConfiguration
        $config.Run.Path = $PSCommandPath
        $config.Run.PassThru = $true
        $config.Output.Verbosity = 'None'
        $config.TestDrive.Enabled = $false
        $config.TestRegistry.Enabled = $false
        $run = Invoke-Pester -Configuration $config
        $report.Pester = (Get-Module Pester).Version.ToString()
        $report.Path = $PSCommandPath
        $report.Sources = @(Get-AdmissionSources | ForEach-Object { @{ Name = $_.Name; Hash = $_.Hash } })
        $report.Result = [string]$run.Result
        $report.Total = $run.TotalCount
        $report.Passed = $run.PassedCount
        $report.Failed = $run.FailedCount
        $report.Skipped = $run.SkippedCount
        $report.NotRun = $run.NotRunCount
        $report.Tests = @($run.Tests | ForEach-Object { "$($_.Result): $($_.ExpandedName)" })
        $report.Errors = @(@($run.Failed) + @($run.FailedBlocks) + @($run.FailedContainers) |
            ForEach-Object { $_.ErrorRecord | ForEach-Object { "$_" } })
        Assert-AdmissionTeardown $root @{} @('run')
    }
    else {
        Import-AdmissionAssembly $root
        $request = ConvertFrom-Json -InputObject $env:CTS_ADMISSION_REQUEST
        $leaf = Join-Path $request.Root 'activation.pilot-anchor'
        $report.Before = Get-AdmissionBytes $leaf
        if ($Mode -eq 'Provision') {
            $handoff = [CtsReliability.PilotOfflineAdmission+FixtureProvisioner]::ProvisionScratch(
                $request.Root, $request.Identity, $request.Installation, $request.Run, $request.Attempt, 'None')
            $report.Outcome = [string][CtsReliability.PilotOfflineAdmission]::Admit(
                $handoff, $request.Installation, $request.Run, $request.Attempt)
            $report.Binding = $request
            $report.Occupied = Get-AdmissionBytes $leaf
        }
        else {
            $copied = $request.Evidence.Report
            $report.CopiedProducer = $copied.PID
            $report.CopiedIdentity = $copied.Binding.Identity
            $report.CopiedOutcome = $copied.Outcome
            $report.CopiedExit = $request.Evidence.ExitCode
            $report.CopiedOccupied = $copied.Occupied
            # This checks the ordinary API contract, not isolation from nested provisioning or reflection.
            $api = [CtsReliability.PilotOfflineAdmission]
            $report.PublicConstructors = @($api.GetConstructors()).Count
            $report.PublicMethods = @($api.GetMethods([Reflection.BindingFlags]'Public,Instance,Static,DeclaredOnly') |
                ForEach-Object Name)
            $report.Original = [string]$api::Admit($null, $copied.Binding.Installation, $copied.Binding.Run,
                $copied.Binding.Attempt)
            $report.AfterOriginal = Get-AdmissionBytes $leaf
            $report.Changed = [string]$api::Admit($null, $copied.Binding.Installation, $request.NewRun,
                $request.NewAttempt)
            $report.AfterChanged = Get-AdmissionBytes $leaf
        }
    }
    ConvertTo-Json -InputObject $report -Compress -Depth 8
    return
}

Describe 'Offline activation admission' -Tag 'OfflineAdmission' -Skip:(-not $env:CTS_ADMISSION_SCRATCH) {
    BeforeAll {
        . $PSCommandPath -Mode Helpers
        $root = Get-AdmissionScratch $env:CTS_ADMISSION_SCRATCH
        Import-AdmissionAssembly $root
        $testScript = $PSCommandPath
        $exe = (Get-Process -Id $PID).Path
        $custody = @{ Denied = $false }
        $fixture = @{}

        function Get-ExpectedResidue([int]$Length) {
            $suffix = ('CTSO1|{0:N}|{1:N}|{2:N}|{3}' -f
                $fixture.Installation, $fixture.Run, $fixture.Attempt, ('0' * 22)) + "`n"
            [Convert]::ToBase64String([byte[]]($fixture.Genesis +
                [Text.Encoding]::ASCII.GetBytes($suffix.Substring(0, $Length - 64))))
        }

        function Invoke-FixtureMint([string]$Fault, [guid]$Run = $fixture.Run,
            [guid]$Attempt = $fixture.Attempt) {
            $items = [Collections.Generic.List[object]]::new()
            $errorType = $reason = $null
            try {
                [CtsReliability.PilotOfflineAdmission+FixtureProvisioner]::ProvisionScratch(
                    $fixture.Directory, $fixture.Identity, $fixture.Installation, $Run, $Attempt,
                    [CtsReliability.PilotOfflineActivationAnchor+Interruption]$Fault) |
                    ForEach-Object { $items.Add($_) }
            }
            catch {
                $cause = $_.Exception.GetBaseException()
                $errorType = $cause.GetType().FullName
                $reason = $cause.Message
            }
            @{ Items = $items; ErrorType = $errorType; Reason = $reason }
        }

        function Assert-NoHandoff($Mint, [string]$Reason) {
            $Mint.Items.Count | Should -Be 0
            $Mint.ErrorType | Should -BeExactly 'System.IO.IOException'
            $Mint.Reason | Should -BeExactly $Reason
        }
    }

    BeforeEach {
        $fixture.Clear()
        Assert-AdmissionTeardown $root $custody @('run')
        $fixture.Installation = [guid]::NewGuid()
        $fixture.Run = [guid]::NewGuid()
        $fixture.Attempt = [guid]::NewGuid()
        $fixture.Directory = Join-Path $root "cts-pilot-offline-anchor-$($fixture.Installation.ToString('N'))"
        $fixture.Leaf = Join-Path $fixture.Directory 'activation.pilot-anchor'
        try { $fixture.Marker = New-AdmissionMarker $root 'fixture' 'Fixture setup and cleanup' }
        catch { $custody.Denied = $true; throw }
        $null = New-Item -ItemType Directory -Path $fixture.Directory -ErrorAction Stop
        $fixture.Owned = $true
        $fixture.Genesis = [Text.Encoding]::ASCII.GetBytes(
            ('CTSA1|{0:N}{1}' -f $fixture.Installation, ('0' * 25)) + "`n")
        $fixture.Identity = [AdmissionFixture]::CreateAnchor($fixture.Leaf, $fixture.Genesis)
        $fixture.Identity | Should -MatchExactly '\A[0-9A-F]{48}\z'
        $fixture.Identity | Should -Not -BeExactly ('0' * 48)
        (Get-AdmissionBytes $fixture.Leaf) | Should -BeExactly (Get-ExpectedResidue 64)
    }

    AfterEach {
        $layers = if ($fixture.Marker) { @('run', 'fixture') } else { @('run') }
        Assert-AdmissionTeardown $root $custody $layers
        if ($fixture.Owned) {
            if ([IO.File]::Exists($fixture.Leaf)) { Remove-Item -LiteralPath $fixture.Leaf -ErrorAction Stop }
            [IO.Directory]::Delete($fixture.Directory)
        }
        elseif ($fixture.Marker) { throw 'Could not verify fixture setup; preserve scratch.' }
        if ($fixture.Marker) { [IO.File]::Delete($fixture.Marker) }
    }

    It 'returns a live handoff after exact readback; independently mismatched fields do not consume it' {
        $mint = Invoke-FixtureMint None
        $mint.ErrorType | Should -BeNullOrEmpty
        $mint.Items.Count | Should -Be 1
        $handoff = $mint.Items[0]
        $handoff | Should -BeOfType ([CtsReliability.PilotOfflineAdmission])
        $expected = Get-ExpectedResidue 192
        (Get-AdmissionBytes $fixture.Leaf) | Should -BeExactly $expected
        $api = [CtsReliability.PilotOfflineAdmission]
        [string]$api::Admit($handoff, [guid]::NewGuid(), $fixture.Run, $fixture.Attempt) | Should -BeExactly 'Denied'
        [string]$api::Admit($handoff, $fixture.Installation, [guid]::NewGuid(), $fixture.Attempt) | Should -BeExactly 'Denied'
        [string]$api::Admit($handoff, $fixture.Installation, $fixture.Run, [guid]::NewGuid()) | Should -BeExactly 'Denied'
        [string]$api::Admit($handoff, $fixture.Installation, $fixture.Run, $fixture.Attempt) |
            Should -BeExactly 'ActivationRecorded'
        [string]$api::Admit($handoff, $fixture.Installation, $fixture.Run, $fixture.Attempt) | Should -BeExactly 'Denied'
        $remint = Invoke-FixtureMint None ([guid]::NewGuid()) ([guid]::NewGuid())
        Assert-NoHandoff $remint 'Activation anchor attempt already made in this process.'
        (Get-AdmissionBytes $fixture.Leaf) | Should -BeExactly $expected
    }

    It 'allows exactly one consumption under two bounded, gate-synchronized contenders and denies replay' {
        $mint = Invoke-FixtureMint None
        $mint.ErrorType | Should -BeNullOrEmpty
        $mint.Items.Count | Should -Be 1
        $expected = Get-ExpectedResidue 192
        (Get-AdmissionBytes $fixture.Leaf) | Should -BeExactly $expected
        $outcomes = Invoke-AdmissionRace $root $custody $mint.Items[0] $fixture
        ($outcomes | Sort-Object) -join ',' | Should -BeExactly 'ActivationRecorded,Denied'
        [string][CtsReliability.PilotOfflineAdmission]::Admit(
            $mint.Items[0], $fixture.Installation, $fixture.Run, $fixture.Attempt) | Should -BeExactly 'Denied'
        (Get-AdmissionBytes $fixture.Leaf) | Should -BeExactly $expected
    }

    It 'emits no handoff on <Fault> and burns the same identity in the same process at <Length> bytes' -ForEach @(
        @{ Fault = 'BeforeWrite'; Length = 64; Reason = 'Fixture interrupted before writing.' }
        @{ Fault = 'TornWrite'; Length = 128; Reason = 'Fixture interrupted after flushing the exact prefix.' }
        @{ Fault = 'AfterReadBack'; Length = 192; Reason = 'Fixture interrupted after readback; no reservation returned.' }
    ) {
        Assert-NoHandoff (Invoke-FixtureMint $Fault) $Reason
        $expected = Get-ExpectedResidue $Length
        (Get-AdmissionBytes $fixture.Leaf) | Should -BeExactly $expected
        $burned = 'Activation anchor attempt already made in this process.'
        Assert-NoHandoff (Invoke-FixtureMint None) $burned
        (Get-AdmissionBytes $fixture.Leaf) | Should -BeExactly $expected
        Assert-NoHandoff (Invoke-FixtureMint None ([guid]::NewGuid()) ([guid]::NewGuid())) $burned
        (Get-AdmissionBytes $fixture.Leaf) | Should -BeExactly $expected
    }

    It 'denies original and new bindings in fresh ordinary admission with copied producer evidence' {
        $binding = @{
            Root = $fixture.Directory; Identity = $fixture.Identity; Installation = [string]$fixture.Installation
            Run = [string]$fixture.Run; Attempt = [string]$fixture.Attempt
        } | ConvertTo-Json -Compress
        $producer = Invoke-AdmissionProcess $exe Provision $root $testScript $custody $binding
        $expected = Get-ExpectedResidue 192
        $producer.ExitCode | Should -Be 0
        $producer.Report.Outcome | Should -BeExactly 'ActivationRecorded'
        $producer.Report.Before | Should -BeExactly (Get-ExpectedResidue 64)
        $producer.Report.Occupied | Should -BeExactly $expected
        (Get-AdmissionBytes $fixture.Leaf) | Should -BeExactly $expected

        $request = @{
            Root = $fixture.Directory; Evidence = $producer
            NewRun = [string][guid]::NewGuid(); NewAttempt = [string][guid]::NewGuid()
        } | ConvertTo-Json -Compress -Depth 8
        $fresh = (Invoke-AdmissionProcess $exe ReadEvidence $root $testScript $custody $request).Report
        $fresh.PID | Should -Not -Be $producer.Report.PID
        foreach ($probe in @($producer.Report, $fresh)) {
            $probe.Edition | Should -BeExactly $PSVersionTable.PSEdition
            $probe.Version | Should -BeExactly $PSVersionTable.PSVersion.ToString()
            $probe.AssemblyHash | Should -BeExactly $env:CTS_ADMISSION_ASSEMBLY_HASH
        }
        $fresh.CopiedProducer | Should -Be $producer.Report.PID
        $fresh.CopiedIdentity | Should -BeExactly $fixture.Identity
        $fresh.CopiedOutcome | Should -BeExactly 'ActivationRecorded'
        $fresh.CopiedExit | Should -Be 0
        $fresh.CopiedOccupied | Should -BeExactly $expected
        $fresh.PublicConstructors | Should -Be 0
        ($fresh.PublicMethods -join ',') | Should -BeExactly 'Admit'
        $fresh.Original | Should -BeExactly 'Denied'
        $fresh.Changed | Should -BeExactly 'Denied'
        $fresh.Before | Should -BeExactly $expected
        $fresh.AfterOriginal | Should -BeExactly $expected
        $fresh.AfterChanged | Should -BeExactly $expected
        (Get-AdmissionBytes $fixture.Leaf) | Should -BeExactly $expected
    }
}
