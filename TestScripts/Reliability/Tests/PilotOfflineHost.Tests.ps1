<#
Purpose:
    Pester 5 opt-in offline regression suite (`-Tag OfflineHost`) for the
    standalone offline pilot host (`..\offline\Invoke-PilotOfflineHost.ps1`),
    covering server handoff and client listener lease boundaries, post-pin
    initialization failure (`exit 6`), decision cutoff `Steps` bracketing,
    reservation persistence before release, writer/coordinator holds, crash
    barriers and refused original-pin restarts, journal target rejections, and
    redirected-output drain failure custody latching (`BH-05`).

Preconditions:
    - Windows PowerShell 5.1 or PowerShell 7+ on Windows with Pester >= 5.0
      (the nested `BH-05` child inherits the caller's loaded Pester >= 5.0
      manifest/version when present, or falls back to `-MinimumVersion 5.0`).
    - Opt-in directories `CTS_PILOT_OFFLINE_EVIDENCE` and
      `CTS_PILOT_OFFLINE_SCRATCH` exist, are owned without reparse points in
      their ancestry, and `CTS_PILOT_OFFLINE_SCRATCH` fits the offline journal
      path grammar (`<= 190` chars, direct fixed-drive path);
      `CTS_PILOT_INTEGRATED_CUSTODY_BLOCK` is unset.
    - Sibling `PilotHarnessFixture.ps1`, `..\offline\Invoke-PilotOfflineHost.ps1`,
      `..\offline\PilotOfflineJournal.ps1`, `..\offline\PilotOfflineSupervisor.ps1`,
      and `..\src\PilotSupervisorRehearsal.ps1` exist.

Post-conditions:
    - Skips the `Describe` block cleanly when `CTS_PILOT_OFFLINE_EVIDENCE` or
      `CTS_PILOT_OFFLINE_SCRATCH` is unset.
    - Writes per-case evidence artifacts under `$env:CTS_PILOT_OFFLINE_EVIDENCE\host-*`.
    - Terminates spawned child/grandchild processes via `Complete-PilotHarnessProcess`
      and removes each per-test scratch folder in `AfterEach`, except when
      redirected output fails to drain or `CTS_PILOT_INTEGRATED_CUSTODY_BLOCK`
      is set (in which case custody is latched and scratch is preserved).
#>
# Opt in with the existing, dedicated CTS_PILOT_OFFLINE_EVIDENCE and
# CTS_PILOT_OFFLINE_SCRATCH directories. Scratch must have a direct fixed-drive
# path accepted by the host; evidence need not satisfy the journal path grammar.
Describe 'Standalone offline pilot host' -Tag 'OfflineHost' -Skip:(-not ($env:CTS_PILOT_OFFLINE_EVIDENCE -and $env:CTS_PILOT_OFFLINE_SCRATCH)) {
    BeforeAll {
        . (Join-Path $PSScriptRoot 'PilotHarnessFixture.ps1')
        Assert-PilotHarnessCustody
        Initialize-PilotHarnessProcessInterop
        if ($env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK) { throw 'Earlier integrated actor custody is unconfirmed; no further fixture started.' }
        $evidenceRoot = (Resolve-Path -LiteralPath $env:CTS_PILOT_OFFLINE_EVIDENCE -ErrorAction Stop).ProviderPath
        $scratchRoot = (Resolve-Path -LiteralPath $env:CTS_PILOT_OFFLINE_SCRATCH -ErrorAction Stop).ProviderPath
        foreach ($root in $evidenceRoot, $scratchRoot) {
            for ($dir = $root; $dir; $dir = [IO.Path]::GetDirectoryName($dir)) {
                $attributes = [IO.File]::GetAttributes($dir)
                if (($attributes -band [IO.FileAttributes]::ReparsePoint) -or
                    -not ($attributes -band [IO.FileAttributes]::Directory)) { throw "Unsafe fixture directory: $dir" }
            }
        }
        if ($scratchRoot -cnotmatch '\A[A-Za-z]:\\(?:[A-Za-z0-9_-][A-Za-z0-9_. -]{0,62}\\)*[A-Za-z0-9_-][A-Za-z0-9_. -]{0,62}\z' -or
            $scratchRoot.Length -gt 190) {
            throw "Scratch directory does not fit the offline journal's path grammar: $scratchRoot"
        }
        $offlinePath = Join-Path (Split-Path -Parent $PSScriptRoot) 'offline'
        $hostPath = Join-Path $offlinePath 'Invoke-PilotOfflineHost.ps1'
        . (Join-Path $offlinePath 'PilotOfflineJournal.ps1')
        $buildScratch = Join-Path $scratchRoot ('interop-' + [guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $buildScratch -ErrorAction Stop
        $oldTemp, $oldTmp = $env:TEMP, $env:TMP
        try {
            $env:TEMP = $env:TMP = $buildScratch
            Initialize-CtsPilotOfflineJournalInterop
        }
        finally {
            $env:TEMP, $env:TMP = $oldTemp, $oldTmp
            [IO.Directory]::Delete($buildScratch, $true)
        }
        $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
        $volume = [CtsReliability.OfflineJournalIdentity]::DirectVolume([IO.Path]::GetPathRoot($scratchRoot))
        $store = 'c1556aa344314ab8bfc5def1d0f62526'
        $empty = [guid]::Empty.ToString('N')
        $scale = 50
        # 2.5 seconds of real scheduling allowance, not a hard real-time claim.
        $deadlineSlack = 125000

        function New-ExpectedFrame([string]$Payload) {
            $bytes = [byte[]]::new(512)
            $text = [Text.Encoding]::ASCII.GetBytes($Payload)
            [Array]::Copy($text, $bytes, $text.Length)
            $sha = [Security.Cryptography.SHA256]::Create()
            try { [Array]::Copy($sha.ComputeHash($bytes, 0, 480), 0, $bytes, 480, 32) }
            finally { $sha.Dispose() }
            return ,$bytes
        }

        function Set-FixtureAcl($Path, [switch]$Directory) {
            $acl = if ($Directory) { [Security.AccessControl.DirectorySecurity]::new() }
                else { [Security.AccessControl.FileSecurity]::new() }
            $acl.SetOwner($sid)
            $acl.SetAccessRuleProtection($true, $false)
            $rule = if ($Directory) {
                # The runtime compiler's child scratch must also be removable after Environment.Exit.
                [Security.AccessControl.FileSystemAccessRule]::new(
                    $sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')
            } else { [Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', 'Allow') }
            $acl.AddAccessRule($rule)
            Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop
        }

        function Get-FixtureFileId($Path) {
            $stream = [IO.File]::OpenRead($Path)
            try { [CtsReliability.OfflineJournalIdentity]::FileId($stream.SafeFileHandle) }
            finally { $stream.Dispose() }
        }

        function Get-FixtureAclDigest($Path) {
            Get-CtsPilotOfflineCustodyDigest (Get-Acl -LiteralPath $Path -ErrorAction Stop).GetSecurityDescriptorBinaryForm() $sid.Value
        }

        function Invoke-FixtureHost($Fixture, [string]$Label, [string[]]$Fault = @(),
                [string]$OriginalBootstrap, [string]$Path = $Fixture.Path,
                [string]$Script = $hostPath, [switch]$AllowStderr,
                [int]$Lease = 250000, [int]$ListenerLease = 150000,
                [int]$DrainTimeoutMilliseconds = 5000) {
            $runId = [guid]::NewGuid()
            $start = [Diagnostics.ProcessStartInfo]::new()
            $start.FileName = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
            $childFileVersion = (Get-Item -LiteralPath $start.FileName -ErrorAction Stop).VersionInfo.FileVersion
            # Windows argument quoting requires doubling the volume's trailing backslash.
            $start.Arguments = '-NoLogo -NoProfile -NonInteractive -File "{0}" -JournalPath "{1}" -FixtureId {2} -RunId {3} -Volume "{4}\" -FileId {5} -ExpectedSid {6} -ParentAcl {7} -FileAcl {8} -FixtureClockScale {9} -LeaseMilliseconds {10} -ListenerLeaseMilliseconds {11} {12}' -f
                $Script, $Path, $Fixture.Id, $runId, $volume, $Fixture.FileId, $sid.Value, $Fixture.ParentAcl, $Fixture.FileAcl, $scale, $Lease, $ListenerLease, ($Fault -join ' ')
            $start.WorkingDirectory = $Fixture.Scratch
            $start.UseShellExecute = $false
            $start.CreateNoWindow = $true
            $start.RedirectStandardInput = $true
            $start.RedirectStandardOutput = $true
            $start.RedirectStandardError = $true
            $start.EnvironmentVariables['TEMP'] = $Fixture.Scratch
            $start.EnvironmentVariables['TMP'] = $Fixture.Scratch
            $start.EnvironmentVariables['CTS_OFFLINE_TEST_OBSERVATIONS'] = Join-Path $Fixture.Evidence "$Label-observations.jsonl"
            $process = [Diagnostics.Process]::new()
            $process.StartInfo = $start
            $timer = [Diagnostics.Stopwatch]::StartNew()
            Assert-PilotHarnessCustody
            $handle = $null
            $started = $false
            $timedOut = $false
            $streamsSettled = $false
            try {
                $started = $process.Start()
                if (-not $started) { throw 'Fixture host did not start.' }
                $handle = $process.SafeHandle
                $actualBootstrap = '{0}|{1}' -f $process.Id, [CtsPilotHarnessProcess]::Created($handle)
                $bootstrap = if ($OriginalBootstrap) { $OriginalBootstrap } else { $actualBootstrap }
                $stdout = $process.StandardOutput.ReadToEndAsync()
                $stderr = $process.StandardError.ReadToEndAsync()
                $process.StandardInput.WriteLine($bootstrap)
                $process.StandardInput.Close()
                $timedOut = -not $process.WaitForExit(55000)
                if ($timedOut -and -not [CtsPilotHarnessProcess]::Wait($handle, 0)) { [CtsPilotHarnessProcess]::Terminate($handle) }
                if (-not $process.WaitForExit(5000) -or -not $stdout.Wait($DrainTimeoutMilliseconds) -or -not $stderr.Wait($DrainTimeoutMilliseconds)) {
                    throw "Fixture host did not exit or close redirected streams: $Label"
                }
                $streamsSettled = $true
                $result = @{
                    ExitCode = $process.ExitCode; RunId = $runId; ActualBootstrap = $actualBootstrap
                    SentBootstrap = $bootstrap; ElapsedMilliseconds = $timer.ElapsedMilliseconds
                    TimedOut = $timedOut; HarnessVersion = $PSVersionTable.PSVersion.ToString()
                    ChildLaunchImage = $start.FileName; ChildFileVersion = $childFileVersion
                }
                $result | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $Fixture.Evidence "$Label-process.json")
                [IO.File]::WriteAllText((Join-Path $Fixture.Evidence "$Label-stdout.json"), $stdout.Result)
                [IO.File]::WriteAllText((Join-Path $Fixture.Evidence "$Label-stderr.txt"), $stderr.Result)
                if ($timedOut) { throw "Fixture host exceeded 55 seconds: $Label" }
                $result.Report = if ($stdout.Result.Trim()) {
                    $stdout.Result | ConvertFrom-Json -ErrorAction Stop
                } else { $null }
                if (-not $AllowStderr) { $stderr.Result | Should -BeNullOrEmpty }
                return $result
            }
            finally {
                try {
                    if ($started) { Complete-PilotHarnessProcess $process $handle $Fixture.Scratch 5000 }
                    else { $process.Dispose() }
                }
                finally {
                    if ($started -and -not $streamsSettled -and -not $env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK) {
                        Set-PilotHarnessCustodyBlock $Fixture.Scratch
                    }
                }
            }
        }

        function Edit-CheckedHostText([string]$Text, [string]$Anchor, [string]$Replacement) {
            $index = $Text.IndexOf($Anchor, [StringComparison]::Ordinal)
            if ($index -lt 0 -or $Text.IndexOf($Anchor, $index + $Anchor.Length, [StringComparison]::Ordinal) -ge 0) {
                throw "Expected one scratch transformation anchor: $Anchor"
            }
            return $Text.Remove($index, $Anchor.Length).Insert($index, $Replacement)
        }

        function New-InstrumentedHost($Fixture,
                [ValidateSet('Handoff', 'Initialization', 'ClientListener', 'Decision')][string]$Probe, [int]$Delta) {
            $root = Join-Path $Fixture.Scratch 'probe'
            $offline = Join-Path $root 'offline'
            $src = Join-Path $root 'src'
            Assert-PilotHarnessScratch $Fixture.Scratch $offline $scratchRoot
            Assert-PilotHarnessScratch $Fixture.Scratch $src $scratchRoot
            $null = New-Item -ItemType Directory -Path $offline, $src -ErrorAction Stop
            foreach ($name in 'PilotOfflineJournal.ps1', 'PilotOfflineSupervisor.ps1') {
                Copy-PilotHarnessWritableFile (Join-Path $offlinePath $name) (Join-Path $offline $name) $Fixture.Scratch $scratchRoot
            }
            $helper = Join-Path (Split-Path -Parent $offlinePath) 'src\PilotSupervisorRehearsal.ps1'
            Copy-PilotHarnessWritableFile $helper (Join-Path $src 'PilotSupervisorRehearsal.ps1') $Fixture.Scratch $scratchRoot
            $script = Join-Path $offline 'Invoke-PilotOfflineHost.ps1'
            $hostBytes = [IO.File]::ReadAllBytes($hostPath)
            $hostText = [Text.Encoding]::UTF8.GetString($hostBytes).TrimStart([char]0xfeff)
            $sourceHash = (Get-FileHash -LiteralPath $hostPath).Hash
            if ($Probe -eq 'Initialization') {
                $hostText = Edit-CheckedHostText $hostText 'Initialize-CtsPilotOfflineJournalInterop' @'
[IO.File]::AppendAllText($env:CTS_OFFLINE_TEST_OBSERVATIONS, '{"Phase":"PostValidPinInitialization"}' + [Environment]::NewLine)
throw 'Test-only post-bootstrap initialization failure.'
'@
            }
            else {
                $clockSeam = @'
Add-Type -TypeDefinition @"
using System;
using System.Diagnostics;

public sealed class CtsTestHandoffClock {
    private readonly Stopwatch timer = new Stopwatch();
    private readonly object sync = new object();
    private long offset, frozen = -1;
    public void Start() { timer.Start(); }
    public long ElapsedTicks {
        get { lock (sync) { return frozen >= 0 ? frozen : timer.ElapsedTicks + offset; } }
    }
    public void FreezeAt(long milliseconds, int scale) {
        lock (sync) {
            long tick = (long)Math.Ceiling(milliseconds * (double)Stopwatch.Frequency / (1000.0 * scale));
            if (tick < timer.ElapsedTicks + offset) throw new InvalidOperationException("Probe would move the clock backwards.");
            frozen = tick;
        }
    }
    public void Resume() {
        lock (sync) {
            offset = frozen - timer.ElapsedTicks;
            frozen = -1;
        }
    }
}
"@
$clock = [CtsTestHandoffClock]::new()
$testFrozen = $false
$testInjected = $false
$testStep = @{ LastInput = $null; Captured = $false }
function Write-CtsTestObservation($Observation) {
    [IO.File]::AppendAllText($env:CTS_OFFLINE_TEST_OBSERVATIONS,
        ($Observation | ConvertTo-Json -Compress) + [Environment]::NewLine)
}
function Add-CtsTestRoutedEffect($Queue, $Effect) {
    $ok = $Queue.TryAdd($Effect, 0)
    if ($testFrozen -and $ok) { Write-CtsTestObservation @{ Phase = 'Enqueued'; Id = $Effect.Id } }
    return $ok
}
'@
                if ($Probe -eq 'Decision') {
                    $clockSeam += [Environment]::NewLine + @'
$testOriginalStep = (Get-Command Step-CtsPilotOfflineOwner -CommandType Function -ErrorAction Stop).ScriptBlock
function Step-CtsPilotOfflineOwner($Owner, [long]$NowMilliseconds) {
    & $testOriginalStep $Owner $NowMilliseconds
    $completed = $clock.ElapsedTicks
    if ($testInjected -and -not $testStep.Captured -and $Owner.DispatchAt -ge 0 -and
            $NowMilliseconds - $Owner.DispatchAt -ge 900000) {
        Write-CtsTestObservation @{
            Phase = 'DecisionStep'; PreviousInput = $testStep.LastInput; Input = $NowMilliseconds
            ActualCompletionTicks = $completed; Outcome = $Owner.Outcome
        }
        $testStep.Captured = $true
    }
    $testStep.LastInput = $NowMilliseconds
}
'@
                }
                $hostText = Edit-CheckedHostText $hostText '$clock = [Diagnostics.Stopwatch]::new()' $clockSeam
                $hostText = Edit-CheckedHostText $hostText '$effect = Receive-CtsPilotOfflineEffect $owner' @'
if ($testFrozen) { $clock.Resume(); $testFrozen = $false }
            $effect = Receive-CtsPilotOfflineEffect $owner
'@
                $atHandoff = @'
$kind = [string]$effect.Kind
            if (-not $testInjected -and $effect.Role -eq '__ROLE__' -and $kind -ceq '__KIND__') {
                $testProgressAt = [Math]::Max($owner.Server.SubmittedAt, $owner.Server.LastProgress)
                $clock.FreezeAt((__BOUNDARY__ + __DELTA__), $FixtureClockScale)
                $testInjected = $testFrozen = $true
                Write-CtsTestObservation @{
                    Phase = 'AtGate'; Id = $effect.Id; ProgressAt = $testProgressAt; Lease = $owner.Lease
                    StepAt = $now; GateAt = [long][Math]::Floor(1000.0 * $clock.ElapsedTicks * $FixtureClockScale / $frequency)
                    ListenerAt = $owner.Server.ListenerAt; ListenerLease = $owner.ListenerLease
                    DispatchAt = $owner.DispatchAt; Edition = $PSVersionTable.PSEdition
                    PSVersion = $PSVersionTable.PSVersion.ToString()
                }
            }
'@
                $target = switch ($Probe) {
                    Handoff { @('Server', 'StartMockChild', '$testProgressAt + $owner.Lease') }
                    ClientListener { @('Client', 'SubmitMock', '$owner.Server.ListenerAt + $owner.ListenerLease') }
                    Decision { @('Client', 'SubmitMock', '$owner.DispatchAt + 900000') }
                }
                $hostText = Edit-CheckedHostText $hostText '$kind = [string]$effect.Kind' (
                    $atHandoff.Replace('__ROLE__', $target[0]).Replace('__KIND__', $target[1]).
                        Replace('__BOUNDARY__', $target[2]).Replace('__DELTA__', [string]$Delta))
                $hostText = Edit-CheckedHostText $hostText '$route.TryAdd($effect, 0)' '(Add-CtsTestRoutedEffect $route $effect)'
            }
            [IO.File]::WriteAllText($script, $hostText, [Text.UTF8Encoding]::new($true))
            $null = Get-FileHash -LiteralPath $script, (Join-Path $offline 'PilotOfflineJournal.ps1'),
                (Join-Path $offline 'PilotOfflineSupervisor.ps1'), (Join-Path $src 'PilotSupervisorRehearsal.ps1') |
                Select-Object @{ Name = 'File'; Expression = { [IO.Path]::GetFileName($_.Path) } }, Hash |
                ConvertTo-Json | Set-Content -LiteralPath (Join-Path $Fixture.Evidence 'fixture-hashes.json')
            Set-Content -LiteralPath (Join-Path $Fixture.Evidence 'original-host-sha256.txt') -Value $sourceHash
            return $script
        }

        function Read-FixtureBytes($Fixture, [string]$Label, [string]$Path = $Fixture.Path) {
            $bytes = [IO.File]::ReadAllBytes($Path)
            [IO.File]::WriteAllBytes((Join-Path $Fixture.Evidence "$Label.bin"), $bytes)
            return ,$bytes
        }

        function Assert-ExactBytes([byte[]]$Actual, [byte[]]$Expected) {
            [Convert]::ToBase64String($Actual) | Should -BeExactly ([Convert]::ToBase64String($Expected))
        }

        function Assert-JournalPrefix($Fixture, $Run, [byte[]]$Bytes, [int]$Records) {
            $report = $Run.Report
            [guid]$report.FixtureId | Should -Be $Fixture.Id
            [guid]$report.RunId | Should -Be $Run.RunId
            $attempt = ([guid]$report.AttemptId).ToString('N')
            $attempt | Should -Not -Be $empty
            $Bytes.Length | Should -Be (512 * (1 + $Records))
            Assert-ExactBytes $Bytes[0..511] $Fixture.Genesis
            $persist = @($report.Effects | Where-Object Kind -like 'Persist*')
            $kinds = @('PersistAttempt', 'PersistDispatch', 'PersistFinalStart', 'PersistDispatch', 'PersistFinalStart')
            $roles = @('None', 'Server', 'Server', 'Client', 'Client')
            $ids = @()
            for ($i = 0; $i -lt $Records; $i++) {
                $entry = $persist[$i]
                $entry.Kind | Should -BeExactly $kinds[$i]
                $entry.Role | Should -BeExactly $roles[$i]
                $entry.Epoch | Should -Be 1
                $id = ([guid]$entry.Id).ToString('N')
                $id | Should -Not -Be $empty
                $id | Should -Not -BeIn $ids
                $parent = if ($kinds[$i] -eq 'PersistFinalStart') { $ids[$i - 1] } else { $empty }
                ([guid]$entry.ParentId).ToString('N') | Should -BeExactly $parent
                $ids += $id
                $sequence = $i + 1
                $binding = switch ($roles[$i]) {
                    Server { '|c1556aa344314ab8bfc5def1d0f62527|c1556aa344314ab8bfc5def1d0f62528|' + ('a' * 64) }
                    Client { '|c1556aa344314ab8bfc5def1d0f62529|c1556aa344314ab8bfc5def1d0f6252a|' + ('b' * 64) }
                    default { '' }
                }
                $payload = "CTS-OFFLINE/1|$sequence|$($kinds[$i])|$($Fixture.Id.ToString('N'))|$store|$($Run.RunId.ToString('N'))|$attempt|1|$($roles[$i])|$id|$parent$binding"
                $offset = $sequence * 512
                Assert-ExactBytes $Bytes[$offset..($offset + 511)] (New-ExpectedFrame $payload)
            }
        }

        function Assert-NoRelease($Run, [string[]]$Reason) {
            $Run.ExitCode | Should -Be 4
            $Run.Report.Outcome | Should -BeExactly 'Blocked'
            $Run.Report.AbortReason | Should -BeIn $Reason
            $Run.Report.DispatchAtMilliseconds | Should -Be -1
            @($Run.Report.Effects | Where-Object Kind -in @('SubmitMock', 'StartMockChild')).Count | Should -Be 0
        }

        function Read-ProbeObservations($Fixture, [string]$Label) {
            Get-Content -LiteralPath (Join-Path $Fixture.Evidence "$Label-observations.jsonl") -ErrorAction Stop |
                ForEach-Object { $_ | ConvertFrom-Json -ErrorAction Stop }
        }

        function Assert-ClientProposal($Run, $Observations, [int]$Expected) {
            $gate = @($Observations | Where-Object Phase -eq 'AtGate')
            $gate.Count | Should -Be 1
            $gate[0].Edition | Should -BeExactly 'Desktop'
            $gate[0].PSVersion | Should -Match '^5\.1\.'
            $Run.ExitCode | Should -Be 0
            $server = @($Run.Report.Effects | Where-Object { $_.Role -eq 'Server' -and $_.Kind -eq 'SubmitMock' })
            $server.Count | Should -Be 1
            $gate[0].DispatchAt | Should -Be $Run.Report.DispatchAtMilliseconds
            $gate[0].DispatchAt | Should -BeGreaterOrEqual 0
            $gate[0].ListenerAt | Should -BeGreaterThan $gate[0].DispatchAt
            $gate[0].ListenerAt | Should -BeLessOrEqual $gate[0].StepAt
            $client = @($Run.Report.Effects | Where-Object { $_.Role -eq 'Client' -and $_.Kind -eq 'SubmitMock' })
            $enqueued = @($Observations | Where-Object Phase -eq 'Enqueued')
            foreach ($effect in $client + $enqueued) { $effect.Id | Should -BeExactly $gate[0].Id }
            $enqueued.Count | Should -Be $Expected
            $client.Count | Should -Be $Expected
            return $gate[0]
        }
    }

    BeforeEach {
        Assert-PilotHarnessCustody
        $caseName = 'host-' + [guid]::NewGuid().ToString('N').Substring(0, 16)
        $caseDir = Join-Path $evidenceRoot $caseName
        $null = New-Item -ItemType Directory -Path $caseDir -ErrorAction Stop
        $scratch = Join-Path $scratchRoot $caseName
        Assert-PilotHarnessScratch $scratchRoot $scratch $scratchRoot
        $null = New-Item -ItemType Directory -Path $scratch -ErrorAction Stop
        Set-FixtureAcl $scratch -Directory
        $path = Join-Path $scratch 'state.pilot-journal'
        $fixtureId = [guid]::NewGuid()
        $genesis = New-ExpectedFrame "CTS-OFFLINE/1|0|Genesis|$($fixtureId.ToString('N'))|$store"
        [IO.File]::WriteAllBytes($path, $genesis)
        Set-FixtureAcl $path
        $fixture = @{
            Path = $path; Id = $fixtureId; Scratch = $scratch; Evidence = $caseDir; Genesis = $genesis
            FileId = Get-FixtureFileId $path; ParentAcl = Get-FixtureAclDigest $scratch; FileAcl = Get-FixtureAclDigest $path
        }
        $null = Read-FixtureBytes $fixture 'provisioned'
    }

    AfterEach {
        if (-not $env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK -and $scratch -and [IO.Directory]::Exists($scratch)) {
            $resolved = (Resolve-Path -LiteralPath $scratch -ErrorAction Stop).ProviderPath
            if ($resolved -cne (Join-Path $scratchRoot $caseName) -or
                [IO.Path]::GetDirectoryName($resolved) -cne $scratchRoot -or
                ([IO.File]::GetAttributes($resolved) -band [IO.FileAttributes]::ReparsePoint)) {
                throw "Refusing to delete unverified scratch: $resolved"
            }
            Remove-PilotHarnessScratchTree $resolved $scratchRoot
        }
    }

    It 'rejects the server final-start handoff only at expiry (boundary delta <Delta> ms)' -Skip:($env:CTS_PILOT_OFFLINE_REGRESSIONS_ONLY -eq 'R3') -ForEach @(
        @{ Delta = -1; Expected = 1; Label = 'handoff-live' }
        @{ Delta = 0; Expected = 0; Label = 'handoff-expired' }
    ) {
        $script = New-InstrumentedHost $fixture Handoff $Delta
        $run = Invoke-FixtureHost $fixture $Label -Script $script
        $observations = @(Get-Content -LiteralPath (Join-Path $fixture.Evidence "$Label-observations.jsonl") -ErrorAction Stop |
            ForEach-Object { $_ | ConvertFrom-Json -ErrorAction Stop })
        $gate = @($observations | Where-Object Phase -eq 'AtGate')
        $gate.Count | Should -Be 1
        $gate[0].StepAt | Should -BeGreaterOrEqual $gate[0].ProgressAt
        ($gate[0].StepAt - $gate[0].ProgressAt) | Should -BeLessThan $gate[0].Lease
        ($gate[0].GateAt - $gate[0].ProgressAt) | Should -Be ($gate[0].Lease + $Delta)
        $run.ExitCode | Should -Be 0
        $serverTrace = @($run.Report.Effects | Where-Object { $_.Role -eq 'Server' -and $_.Kind -eq 'StartMockChild' })
        $enqueued = @($observations | Where-Object Phase -eq 'Enqueued')
        foreach ($observation in $enqueued + $serverTrace) { $observation.Id | Should -BeExactly $gate[0].Id }
        $enqueued.Count | Should -Be $Expected -Because 'this measures successful coordinator queue insertion'
        $serverTrace.Count | Should -Be $Expected -Because 'the trace must describe only actual handoffs'
    }

    It 'returns exit 6 without touching the journal when post-valid-pin initialization throws' -Skip:($env:CTS_PILOT_OFFLINE_REGRESSIONS_ONLY -eq 'R3') {
        $script = New-InstrumentedHost $fixture Initialization
        $run = Invoke-FixtureHost $fixture 'initialization-failure' -Script $script -AllowStderr
        $marker = Get-Content -LiteralPath (Join-Path $fixture.Evidence 'initialization-failure-observations.jsonl') -Raw -ErrorAction Stop |
            ConvertFrom-Json -ErrorAction Stop
        $marker.Phase | Should -BeExactly 'PostValidPinInitialization'
        $run.Report | Should -BeNullOrEmpty
        Assert-ExactBytes (Read-FixtureBytes $fixture 'initialization-failure-after') $fixture.Genesis
        (Get-FixtureFileId $fixture.Path) | Should -BeExactly $fixture.FileId
        $run.ExitCode | Should -Be 6
    }

    It 'does not attribute client stop or preservation to a listener-expired proposal (boundary delta <Delta> ms)' -Skip:($env:CTS_PILOT_OFFLINE_REGRESSIONS_ONLY -eq '1') -ForEach @(
        @{ Delta = -1; Expected = 1; Label = 'listener-live' }
        @{ Delta = 0; Expected = 0; Label = 'listener-expired' }
    ) {
        $script = New-InstrumentedHost $fixture ClientListener $Delta
        $run = Invoke-FixtureHost $fixture $Label -Script $script
        $gate = Assert-ClientProposal $run @(Read-ProbeObservations $fixture $Label) $Expected
        ($gate.StepAt - $gate.ListenerAt) | Should -BeLessThan $gate.ListenerLease
        ($gate.GateAt - $gate.ListenerAt) | Should -Be ($gate.ListenerLease + $Delta)
        ($gate.GateAt - $gate.ProgressAt) | Should -BeLessThan $gate.Lease
        if ($Expected -eq 0) {
            $run.Report.AbortReason | Should -BeExactly 'ListenerExpiredBeforeHandoff'
            $closeout = @($run.Report.Effects | Where-Object Kind -in @('StopIntent', 'StopUnavailable', 'PreserveEvidence'))
            $server = @($run.Report.Effects | Where-Object Role -eq 'Server')
            (($closeout | Where-Object Role -eq 'Server' | ForEach-Object Kind) -join ',') |
                Should -BeExactly 'StopIntent,PreserveEvidence'
            foreach ($effect in $closeout | Where-Object Role -eq 'Server') {
                $effect.Id | Should -BeExactly ($server | Where-Object Kind -eq 'SubmitMock').Id
                $effect.ParentId | Should -BeExactly ($server | Where-Object Kind -eq 'StartMockChild').Id
            }
            @($closeout | Where-Object Role -eq 'Client').Count |
                Should -Be 0 -Because 'an untransferred client cannot have stop or preservation evidence'
        }
    }

    It 'reports the actual Steps bracketing the decision cutoff after rejecting an untransferred client proposal' -Skip:($env:CTS_PILOT_OFFLINE_REGRESSIONS_ONLY -eq '1') {
        $label = 'decision-cutoff'
        $script = New-InstrumentedHost $fixture Decision 0
        $run = Invoke-FixtureHost $fixture $label -Script $script -Lease 899999 -ListenerLease 899999
        $observations = @(Read-ProbeObservations $fixture $label)
        $gate = Assert-ClientProposal $run $observations 0
        ($gate.GateAt - $gate.DispatchAt) | Should -Be 900000
        ($gate.GateAt - $gate.ListenerAt) | Should -BeLessThan $gate.ListenerLease
        ($gate.GateAt - $gate.ProgressAt) | Should -BeLessThan $gate.Lease
        $run.Report.AbortReason | Should -BeExactly 'DecisionDeadline'
        $crossing = @($observations | Where-Object Phase -eq 'DecisionStep')
        $crossing.Count | Should -Be 1
        $crossing[0].PreviousInput | Should -Be $gate.StepAt
        $crossing[0].Outcome | Should -Be $run.Report.Outcome
        $previousAge = $crossing[0].PreviousInput - $gate.DispatchAt
        $previousAge | Should -BeLessThan 900000
        $sample = $run.Report.Decision
        $sample.PreviousMilliseconds | Should -Be $previousAge -Because 'only a real Step input can be the previous sample'
        $sample.InputMilliseconds | Should -Be ($crossing[0].Input - $gate.DispatchAt)
        $sample.InputMilliseconds | Should -BeGreaterOrEqual 900000
        $actualCompletionAge = [math]::Floor(
            1000.0 * $crossing[0].ActualCompletionTicks * $run.Report.ClockScale / $run.Report.ClockFrequency) -
                $gate.DispatchAt
        $actualCompletionAge | Should -BeGreaterOrEqual $sample.InputMilliseconds
        $sample.CompletionTicks | Should -BeGreaterOrEqual $crossing[0].ActualCompletionTicks
        $sample.CompletionTicks | Should -BeGreaterOrEqual $sample.InputTicks
        $sample.CompletionMilliseconds | Should -Be (
            [math]::Floor(1000.0 * $sample.CompletionTicks * $run.Report.ClockScale / $run.Report.ClockFrequency) -
                $gate.DispatchAt)
        $sample.CompletionMilliseconds | Should -BeGreaterOrEqual $sample.InputMilliseconds
    }

    It 'persists and verifies both reservations before each data-only release' -Skip:($env:CTS_PILOT_OFFLINE_REGRESSIONS_ONLY -in '1', 'R3') {
        $run = Invoke-FixtureHost $fixture 'normal'
        $run.ExitCode | Should -Be 0
        $run.Report.Authentication | Should -BeExactly 'NotImplemented'
        Assert-JournalPrefix $fixture $run (Read-FixtureBytes $fixture 'normal-after') 5
        $effects = @($run.Report.Effects | Where-Object Kind -in @(
            'PersistAttempt', 'PersistDispatch', 'DispatchReady', 'SubmitMock', 'PersistFinalStart', 'FinalStartReady', 'StartMockChild'))
        ($effects | ForEach-Object { "$($_.Role):$($_.Kind)" }) -join ',' | Should -BeExactly (
            'None:PersistAttempt,Server:PersistDispatch,Server:DispatchReady,Server:SubmitMock,' +
            'Server:PersistFinalStart,Server:FinalStartReady,Server:StartMockChild,' +
            'Client:PersistDispatch,Client:DispatchReady,Client:SubmitMock,' +
            'Client:PersistFinalStart,Client:FinalStartReady,Client:StartMockChild')
        foreach ($offset in 1, 4, 7, 10) {
            foreach ($released in $effects[($offset + 1)..($offset + 2)]) {
                $released.Id | Should -BeExactly $effects[$offset].Id
                $released.ParentId | Should -BeExactly $effects[$offset].ParentId
                $released.Epoch | Should -Be $effects[$offset].Epoch
            }
        }
        $run.Report.DispatchAtMilliseconds | Should -Be $effects[3].AtMilliseconds
    }

    It 'withholds the first release while dispatch persistence is held' -Skip:($env:CTS_PILOT_OFFLINE_REGRESSIONS_ONLY -in '1', 'R3') {
        $run = Invoke-FixtureHost $fixture 'held-first-write' @('-HoldWriterAt', 'PersistDispatch')
        Assert-NoRelease $run @('ArmingDeadline', 'JournalDeadline')
        @($run.Report.HoldEnteredTicks | Where-Object Key -eq 'Writer').Count | Should -Be 1
        ($run.Report.Effects | Where-Object Kind -in @('PersistAttempt', 'PersistDispatch', 'DispatchReady') |
            ForEach-Object Kind) -join ',' | Should -BeExactly 'PersistAttempt,PersistDispatch'
        Assert-JournalPrefix $fixture $run (Read-FixtureBytes $fixture 'held-first-write-after') 1
    }

    It 'retains exact attempt and dispatch bytes while the coordinator holds the first ready token' -Skip:($env:CTS_PILOT_OFFLINE_REGRESSIONS_ONLY -in '1', 'R3') {
        $run = Invoke-FixtureHost $fixture 'held-first-ready' @('-HoldCoordinatorAt', 'DispatchReady')
        Assert-NoRelease $run 'ArmingDeadline'
        @($run.Report.HoldEnteredTicks | Where-Object Key -eq 'Coordinator').Count | Should -Be 1
        ($run.Report.Effects | Where-Object Kind -in @('PersistAttempt', 'PersistDispatch', 'DispatchReady') |
            ForEach-Object Kind) -join ',' | Should -BeExactly 'PersistAttempt,PersistDispatch,DispatchReady'
        ($run.Report.Effects | Where-Object Kind -eq 'DispatchReady').Id |
            Should -BeExactly ($run.Report.Effects | Where-Object Kind -eq 'PersistDispatch').Id
        Assert-JournalPrefix $fixture $run (Read-FixtureBytes $fixture 'held-first-ready-after') 2
    }

    It 'completes T+15 decision and T+25 closeout with both adapters held' -Skip:($env:CTS_PILOT_OFFLINE_REGRESSIONS_ONLY -in '1', 'R3') {
        $run = Invoke-FixtureHost $fixture 'held-both' @('-HoldWriterAt', 'ClientDispatch', '-HoldCoordinatorAt', 'AfterListener')
        $run.ExitCode | Should -Be 0
        $report = $run.Report
        $report.Outcome | Should -BeExactly 'Unknown'
        $report.AbortReason | Should -BeIn @('ProgressDeadline', 'JournalDeadline')
        $report.ClockScale | Should -Be $scale
        $report.ClockFrequency | Should -Be ([Diagnostics.Stopwatch]::Frequency)
        $report.DispatchAtMilliseconds | Should -BeGreaterOrEqual 0
        (@($report.HoldEnteredTicks | Sort-Object Key | ForEach-Object Key) -join ',') | Should -BeExactly 'Coordinator,Writer'
        foreach ($entry in $report.HoldEnteredTicks) {
            $entry.Value | Should -BeGreaterThan 0
            $entry.Value | Should -BeLessThan $report.Decision.InputTicks
        }
        $report.Closeout.InputTicks | Should -BeGreaterThan $report.Decision.CompletionTicks
        foreach ($point in 'Decision', 'Closeout') {
            $sample = $report.$point
            $deadline = if ($point -eq 'Decision') { 900000 } else { 1500000 }
            $sample.PreviousMilliseconds | Should -BeLessThan $deadline
            $sample.InputMilliseconds | Should -BeGreaterOrEqual $deadline
            $sample.CompletionTicks | Should -BeGreaterOrEqual $sample.InputTicks
            foreach ($stage in 'Input', 'Completion') {
                $sample."${stage}Milliseconds" | Should -Be (
                    [math]::Floor(1000.0 * $sample."${stage}Ticks" * $scale / $report.ClockFrequency) -
                        $report.DispatchAtMilliseconds)
            }
            $sample.CompletionMilliseconds | Should -BeLessOrEqual ($deadline + $deadlineSlack)
        }
        ($report.Effects | Where-Object Kind -in @('SubmitMock', 'StartMockChild', 'Decision', 'CloseoutEnded') |
            ForEach-Object { "$($_.Role):$($_.Kind)" }) -join ',' |
            Should -BeExactly 'Server:SubmitMock,Server:StartMockChild,None:Decision,None:CloseoutEnded'
        Assert-JournalPrefix $fixture $run (Read-FixtureBytes $fixture 'held-both-after') 3
    }

    It 'retains <Length> bytes at <Barrier> and refuses restart with the original bootstrap' -Skip:($env:CTS_PILOT_OFFLINE_REGRESSIONS_ONLY -in '1', 'R3') -ForEach @(
        @{ Barrier = 'BeforeAttempt'; Length = 512 }
        @{ Barrier = 'TornAttempt'; Length = 768 }
        @{ Barrier = 'AfterAttemptReadBack'; Length = 1024 }
    ) {
        $first = Invoke-FixtureHost $fixture $Barrier @('-CrashWriterAt', $Barrier)
        $first.ExitCode | Should -Be 7
        $first.Report | Should -BeNullOrEmpty
        $retained = Read-FixtureBytes $fixture 'interrupted'
        $retained.Length | Should -Be $Length
        Assert-ExactBytes $retained[0..511] $fixture.Genesis
        if ($Length -gt 512) {
            $payload = [Text.Encoding]::ASCII.GetString($retained, 512, 256).TrimEnd([char]0)
            $prefix = "CTS-OFFLINE/1|1|PersistAttempt|$($fixture.Id.ToString('N'))|$store|$($first.RunId.ToString('N'))"
            $payload | Should -MatchExactly ('\A' + [regex]::Escape($prefix) + '\|[0-9a-f]{32}\|1\|None\|[0-9a-f]{32}\|' + $empty + '\z')
            $fields = $payload.Split('|')
            $fields[6] | Should -Not -Be $empty
            $fields[9] | Should -Not -Be $empty
            $expected = New-ExpectedFrame $payload
            Assert-ExactBytes $retained[512..($Length - 1)] $expected[0..($Length - 513)]
        }
        $restart = Invoke-FixtureHost $fixture 'restart-with-original-pin' -OriginalBootstrap $first.ActualBootstrap
        $restart.RunId | Should -Not -Be $first.RunId
        $restart.ActualBootstrap | Should -Not -BeExactly $first.ActualBootstrap
        $restart.SentBootstrap | Should -BeExactly $first.ActualBootstrap
        $restart.ExitCode | Should -Be 3
        $restart.Report | Should -BeNullOrEmpty
        Assert-ExactBytes (Read-FixtureBytes $fixture 'after-refused-restart') $retained
    }

    It 'refuses <Condition> without creating, changing, or adopting any journal target' -Skip:($env:CTS_PILOT_OFFLINE_REGRESSIONS_ONLY -in '1', 'R3') -ForEach @(
        @{ Condition = 'wrong-file-identity' }
        @{ Condition = 'contention' }
        @{ Condition = 'dirty-same-length' }
        @{ Condition = 'short' }
        @{ Condition = 'missing' }
    ) {
        $target = $fixture.Path
        $other = Join-Path $fixture.Scratch 'other.pilot-journal'
        [IO.File]::WriteAllBytes($other, $fixture.Genesis)
        Set-FixtureAcl $other
        switch ($Condition) {
            'wrong-file-identity' {
                (Get-FixtureFileId $other) | Should -Not -BeExactly $fixture.FileId
                (Get-FixtureAclDigest $other) | Should -BeExactly $fixture.FileAcl
                $target = $other
            }
            'dirty-same-length' {
                $dirty = [byte[]]$fixture.Genesis.Clone()
                $dirty[511] = $dirty[511] -bxor 1
                [IO.File]::WriteAllBytes($target, $dirty)
            }
            'short' { [IO.File]::WriteAllBytes($target, $fixture.Genesis[0..510]) }
            'missing' { [IO.File]::Move($target, (Join-Path $fixture.Scratch 'original.pilot-journal')) }
        }
        $before = @{}
        foreach ($journal in $fixture.Path, $other, (Join-Path $fixture.Scratch 'original.pilot-journal')) {
            if ([IO.File]::Exists($journal)) {
                $before[$journal] = @{
                    Bytes = Read-FixtureBytes $fixture ('before-' + [IO.Path]::GetFileNameWithoutExtension($journal)) $journal
                    Id = Get-FixtureFileId $journal
                    Acl = Get-FixtureAclDigest $journal
                    LastWrite = [IO.File]::GetLastWriteTimeUtc($journal)
                }
            } else { $before[$journal] = $null }
        }
        $lock = $null
        try {
            if ($Condition -eq 'contention') {
                $lock = [IO.File]::Open($target, 'Open', 'Read', 'None')
            }
            $run = Invoke-FixtureHost $fixture $Condition -Path $target
            Assert-NoRelease $run 'JournalRejected'
            @($run.Report.Effects | Where-Object Kind -eq 'ClaimPristine').Count | Should -Be 1
            @($run.Report.Effects | Where-Object Kind -like 'Persist*').Count | Should -Be 0
        }
        finally { if ($null -ne $lock) { $lock.Dispose() } }
        foreach ($journal in $before.Keys) {
            if ($null -eq $before[$journal]) { [IO.File]::Exists($journal) | Should -BeFalse }
            else {
                $after = Read-FixtureBytes $fixture ('after-' + [IO.Path]::GetFileNameWithoutExtension($journal)) $journal
                Assert-ExactBytes $after $before[$journal].Bytes
                (Get-FixtureFileId $journal) | Should -BeExactly $before[$journal].Id
                (Get-FixtureAclDigest $journal) | Should -BeExactly $before[$journal].Acl
                [IO.File]::GetLastWriteTimeUtc($journal) | Should -Be $before[$journal].LastWrite
            }
        }
    }

    It 'latches custody, preserves scratch, and blocks further actor launches when redirected output fails to drain after host exit (BH-05)' -Skip:($env:CTS_PILOT_OFFLINE_REGRESSIONS_ONLY -eq 'R3') {
        if ($env:CTS_PILOT_OFFLINE_HOST_BH05_INNER -eq '1') {
            $handoffPath = $env:CTS_PILOT_OFFLINE_HOST_BH05_HANDOFF
            $statePath = $env:CTS_PILOT_OFFLINE_HOST_BH05_STATE
            $syntheticHost = Join-Path $fixture.Evidence 'bh05-synthetic-host.ps1'
            [IO.File]::WriteAllText($syntheticHost, @"
`$null = [Console]::In.ReadLine()
`$psi = [Diagnostics.ProcessStartInfo]::new(
    (Join-Path `$env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'),
    '-NoLogo -NoProfile -NonInteractive -Command "Start-Sleep -Seconds 60"')
`$psi.UseShellExecute = `$false
`$psi.CreateNoWindow = `$true
`$grandchild = [Diagnostics.Process]::Start(`$psi)
try {
    [IO.File]::WriteAllText('$($handoffPath.Replace("'", "''"))',
        ('{0}|{1}' -f `$grandchild.Id, `$grandchild.StartTime.ToUniversalTime().ToFileTimeUtc()))
}
finally { `$grandchild.Dispose() }
exit 0
"@)
            $caughtMessage = ''
            $sw = [Diagnostics.Stopwatch]::StartNew()
            try {
                $null = Invoke-FixtureHost $fixture 'bh05-drain-timeout' -Script $syntheticHost -AllowStderr
            }
            catch { $caughtMessage = $_.Exception.Message }
            $sw.Stop()
            [ordered]@{
                ScratchPath = $fixture.Scratch
                JournalPath = $fixture.Path
                CaughtMessage = $caughtMessage
                ElapsedMilliseconds = $sw.ElapsedMilliseconds
                EnvBlockAfterInvoke = $env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK
            } | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath $statePath -Encoding UTF8
            return
        }

        $nestedScratchRoot = Join-Path $fixture.Scratch 'bh05-scratch'
        $nestedEvidenceRoot = Join-Path $fixture.Evidence 'bh05-evidence'
        $null = New-Item -ItemType Directory -Path $nestedScratchRoot, $nestedEvidenceRoot -ErrorAction Stop
        Set-FixtureAcl $nestedScratchRoot -Directory
        $handoffPath = Join-Path $fixture.Evidence 'bh05-grandchild.pin'
        $statePath = Join-Path $fixture.Evidence 'bh05-state.json'
        $reportPath = Join-Path $fixture.Evidence 'bh05-report.json'
        $markerPath = Join-Path $fixture.Evidence 'bh05.custody-block'
        $selfPath = $PSCommandPath
        $fixtureHelper = Join-Path $PSScriptRoot 'PilotHarnessFixture.ps1'
        $image = Join-Path $PSHOME $(if ($PSVersionTable.PSEdition -eq 'Desktop') { 'powershell.exe' } else { 'pwsh.exe' })
        $loadedPester = Get-Module -Name Pester |
            Where-Object { $_.Version -ge [version]'5.0' } |
            Sort-Object Version -Descending |
            Select-Object -First 1
        $pesterImport = if ($null -ne $loadedPester) {
            $pesterManifest = Join-Path $loadedPester.ModuleBase 'Pester.psd1'
            $pesterModulePath = if (Test-Path -LiteralPath $pesterManifest -PathType Leaf) { $pesterManifest } else { $loadedPester.Path }
            "Import-Module '$($pesterModulePath -replace "'", "''")' -RequiredVersion '$($loadedPester.Version.ToString() -replace "'", "''")' -ErrorAction Stop"
        }
        else {
            'Import-Module Pester -MinimumVersion 5.0'
        }

        $inner = @"
`$ErrorActionPreference = 'Stop'
$pesterImport
. '$($fixtureHelper.Replace("'", "''"))'
`$grandchildTerminated = `$false
`$grandchildPid = 0
try {
    `$c = New-PesterConfiguration
    `$c.Run.Path = '$($selfPath.Replace("'", "''"))'
    `$c.Run.PassThru = `$true
    `$c.Filter.FullName = '*fails to drain after host exit (BH-05)*'
    `$c.Output.Verbosity = 'None'
    `$r = Invoke-Pester -Configuration `$c
    `$state = Get-Content -LiteralPath '$($statePath.Replace("'", "''"))' -Raw | ConvertFrom-Json
    `$nextBlocked = `$false
    `$nextError = ''
    try { Assert-PilotHarnessCustody }
    catch {
        `$nextBlocked = `$true
        `$nextError = `$_.Exception.Message
    }
    `$scratchPreserved = [IO.Directory]::Exists(`$state.ScratchPath)
    `$journalPreserved = [IO.File]::Exists(`$state.JournalPath)
    `$markerExists = [IO.File]::Exists('$($markerPath.Replace("'", "''"))')
    `$markerContent = if (`$markerExists) { (Get-Content -LiteralPath '$($markerPath.Replace("'", "''"))' -Raw).Trim() } else { '' }
    `$envBlockAfter = `$env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK
}
finally {
    if ([IO.File]::Exists('$($handoffPath.Replace("'", "''"))')) {
        `$pin = (Get-Content -LiteralPath '$($handoffPath.Replace("'", "''"))' -Raw).Trim().Split('|')
        `$grandchildPid = [int]`$pin[0]
        `$expectedCreated = [long]`$pin[1]
        try {
            `$gp = [Diagnostics.Process]::GetProcessById(`$grandchildPid)
            try {
                if (`$gp.StartTime.ToUniversalTime().ToFileTimeUtc() -eq `$expectedCreated) {
                    if (-not `$gp.HasExited) { `$gp.Kill() }
                    `$grandchildTerminated = `$gp.WaitForExit(5000)
                }
            }
            finally { `$gp.Dispose() }
        }
        catch [ArgumentException] { `$grandchildTerminated = `$true }
    }
}
[ordered]@{
    ScratchPath = `$state.ScratchPath
    JournalPath = `$state.JournalPath
    CaughtMessage = `$state.CaughtMessage
    ElapsedMilliseconds = `$state.ElapsedMilliseconds
    EnvBlockAfterInvoke = `$state.EnvBlockAfterInvoke
    EnvBlockAfterAfterEach = `$envBlockAfter
    ScratchPreserved = `$scratchPreserved
    JournalPreserved = `$journalPreserved
    MarkerExists = `$markerExists
    MarkerContent = `$markerContent
    NextActorBlocked = `$nextBlocked
    NextActorError = `$nextError
    GrandchildPid = `$grandchildPid
    GrandchildTerminated = `$grandchildTerminated
} | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath '$($reportPath.Replace("'", "''"))' -Encoding UTF8
exit 0
"@
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($inner))
        $start = [Diagnostics.ProcessStartInfo]::new($image, "-NoProfile -NonInteractive -EncodedCommand $encoded")
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        $start.WorkingDirectory = $fixture.Evidence
        $start.EnvironmentVariables['CTS_PILOT_OFFLINE_HOST_BH05_INNER'] = '1'
        $start.EnvironmentVariables['CTS_PILOT_OFFLINE_HOST_BH05_HANDOFF'] = $handoffPath
        $start.EnvironmentVariables['CTS_PILOT_OFFLINE_HOST_BH05_STATE'] = $statePath
        $start.EnvironmentVariables['CTS_PILOT_OFFLINE_SCRATCH'] = $nestedScratchRoot
        $start.EnvironmentVariables['CTS_PILOT_OFFLINE_EVIDENCE'] = $nestedEvidenceRoot
        $start.EnvironmentVariables['CTS_PILOT_HARNESS_SCRATCH'] = $nestedScratchRoot
        $start.EnvironmentVariables['CTS_PILOT_HARNESS_CUSTODY_MARKER'] = $markerPath
        $start.EnvironmentVariables.Remove('CTS_PILOT_INTEGRATED_CUSTODY_BLOCK')
        $child = [Diagnostics.Process]::Start($start)
        $handle = $null
        try {
            $handle = $child.SafeHandle
            $stdout = $child.StandardOutput.ReadToEndAsync()
            $stderr = $child.StandardError.ReadToEndAsync()
            if (-not $child.WaitForExit(60000) -or -not $stdout.Wait(2000) -or -not $stderr.Wait(2000)) {
                throw 'BH-05 nested host drain-timeout test did not settle.'
            }
            $child.ExitCode | Should -Be 0 -Because "nested BH-05 harness must complete cleanly; stderr: $($stderr.Result)"
            $report = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
            $report.GrandchildPid | Should -BeGreaterThan 0
            $report.GrandchildTerminated | Should -BeTrue -Because 'synthetic inert grandchild must be deterministically terminated with zero leak'
            $report.ElapsedMilliseconds | Should -BeGreaterOrEqual 4500 -Because 'original host exited immediately while stdout drain waited the full timeout'
            $report.CaughtMessage | Should -Match 'Fixture custody unconfirmed'
            $report.EnvBlockAfterInvoke | Should -BeExactly $report.ScratchPath
            $report.EnvBlockAfterAfterEach | Should -BeExactly $report.ScratchPath
            $report.MarkerExists | Should -BeTrue
            $report.MarkerContent | Should -BeExactly $report.ScratchPath
            $report.ScratchPreserved | Should -BeTrue -Because 'AfterEach must preserve scratch when redirected output fails to drain'
            $report.JournalPreserved | Should -BeTrue
            $report.NextActorBlocked | Should -BeTrue -Because 'further actor launches must be blocked by Assert-PilotHarnessCustody'
            $report.NextActorError | Should -Match 'Earlier fixture custody is unconfirmed'
        }
        finally { Complete-PilotHarnessProcess $child $handle $fixture.Evidence }
    }
}
