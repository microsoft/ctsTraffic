#Requires -Version 5.1

<#
.SYNOPSIS
    Offline regression tests for TestScripts\ctsTraffic_TwoVmPhase3to5.ps1.

.DESCRIPTION
    Purpose:
        Standalone offline regression test suite for TestScripts\ctsTraffic_TwoVmPhase3to5.ps1.
        Dot-sources the target script with -Library and invokes -List CLI dry-runs plus
        scoped in-memory Hyper-V/PS-Direct stubs to verify:
        - -List dry-run matrix counts (65 deterministic cases for -Phase all without ASan;
          48 cases for -Phase 5 -IncludeAsan) and -AcceptExConnections range validation
          (default 1024; rejects < 1000 or > 4096).
        - Provenance validation (Test-TwoVmBuildProvenance, Get-Phase3to5FlavorExeInfo): valid
          staged manifests with and without -IncludeAsan (AsanTierStatus/TierCoverage,
          clang_rt.asan*.dll + vcruntime140*.dll sorted/deduplicated staging and PE64 0x8664
          enforcement rejecting x86 0x014c DLLs), canonical guest-only -Debugger paths
          absent on host, rejection of noncanonical or nonlocal -Debugger paths,
          ConvertTo-Json | ConvertFrom-Json [PSCustomObject] Builds round-trip for Release,
          Debug, and ReleaseVerifier, tampered SHA-256, and missing compat or ASan binaries
          failing closed.
        - WER configuration, dump snapshot diffing, and guest folder probing (Get-VmWerConfiguration,
          Compare-VmWerDumpSnapshots, and Get-VmWerDumpSnapshot): svchost.exe, ctsTraffic.exe, and
          ctstraffic_verifier.exe DumpType=2 + protected DumpFolder validation, unchanged pass,
          new dump, changed size/timestamp/hash, and inaccessible folder failure.
        - Protected path and debugger log/echo-sanitization contracts: unstubbed Assert-ProtectedPath
          under StrictMode in an isolated clean runspace (without $script:operatorSid or
          Get-FileSystemAccessControl), $script:TwoVmResumeMarker alignment with
          CtsDuplex.OwnedJob (CTS_DUPLEX_INITIAL_BREAK_RESUME), Remove-KnownTwoVmCdbEchoes, and
          Test-TwoVmDebuggerLog passing authentic non-ChaosMode sxd/sxe and ChaosMode
          CommandLine: CDB echoes while failing on standalone dump markers, real exceptions, and
          embedded/spoofed failure tokens on CommandLine: or sx* lines (SEC-1).
        - Phase 3 evaluators, dual-stream summary checks, and worker evidence
          (Get-TwoVmConnectionSummaryFromText, Read-GuestSmallTextFile,
          Test-Phase3aCompatResult, Test-Phase3bIsbResult, Test-Phase3cAcceptExResult,
          Receive-Phase3to5WorkerEvidence): 2.0.4.0 compat, nonzero debuggee exit with CDB
          exit 0, byte mismatch, ISB MULTI_UPDATE_REARM vs STEADY_STATE_SINGLE vs zero/CSV
          mismatch, AcceptEx ReleaseVerifier verifier.dll ModLoad + connection count checks,
          dual ConnectionsText + StdoutText agreement/mismatch/duplicate rejection,
          Read-GuestSmallTextFile missing/empty/whitespace/locked handling under StrictMode,
          empty-stdout null-summary StrictMode handling, and ${prefix}_hang_cdb.log alignment.
        - Phase 4 matrix, evaluators, and vNIC isolation (Get-Phase3to5Matrix -Phase 4,
          Test-Phase4aUdpCleanResult, Test-Phase4bUdpStartupOutageResult,
          Test-Phase4cUdpMidStreamOutageResult, Resolve-TwoVmPrivateTestNic,
          Set-TwoVmTestNicState, Get-Phase3to5GuestIncidents): 4a/4d UDP Connections=1
          with -JitterFilename vs 4c Connections=4 without -JitterFilename, 4a legacy
          ServerEngine='legacy' Q22 fixed-point QPF (ServerMeasuredQpf * 65536L) vs
          'template' exact ServerMeasuredQpf, 4b ServerVMId disconnect + client-only launch
          + finally restore, [guid]$VmId + aliases,
          Set-TwoVmTestNicState re-querying and passing the live adapter to both
          Disconnect-VMNetworkAdapter and Connect-VMNetworkAdapter (including two-cycle
          Disconnected->Connected->Disconnected->Connected transitions on the same $Nic
          with SwitchName cleared after cycle 1, while rejecting non-private/empty/ambiguous
          live adapters on both Disconnected and Connected), Get-Phase3to5GuestIncidents
          heartbeat fallback under StrictMode, and Phase 4c pre-outage active-traffic gating.
        - Phase 5 deterministic schedule, scenario spec generator, chaos outcome evaluator,
          and failure bundle preservation (New-Phase5DeterministicSchedule, New-Phase5ScenarioSpec,
          Test-TwoVmChaosPeerOutcome, Invoke-Phase3to5Controller): T1-T6 across template/legacy,
          ReadWriteFile -MsgWaitAll:off, RioIocp -Buffer:65536, KnownWs5 ERROR_NETNAME_DELETED
          isolation without masking crashes/verifier/hangs, Remove-KnownTwoVmCdbEchoes ignoring
          authentic ChaosMode CommandLine: echoes in CdbText/HangCdbText while failing on
          standalone crash markers, real exceptions, and embedded/spoofed failure tokens on
          CommandLine: or sx* lines (SEC-1), and copying server/client worker logs, result.json,
          and dumps into isolated server\ and client\ subdirectories alongside failure.json.
        - Custody, partial-result preservation, and admission fail-closed behavior
          (Invoke-TwoVmPhase3to5 and Invoke-Phase3to5Controller): pre-blocked
          twovm-phase3to5-admission.json blocks launch before workers start, controller/reconnect
          failure transitions admission to Blocked with ExitCode 3 / Cleanup != CONFIRMED, and
          Invoke-Phase3to5Controller finally preserves partial PhaseResults and WerDumpChecks
          (in both returned object and controller-result.json) on later failure while safely
          handling pre-initialization failures.
        - WorkerPrerequisites guest checks (Invoke-Phase3to5Preflight and
          Invoke-Phase3to5Controller): executes the received WorkerPrerequisites
          ScriptBlock in an isolated clean runspace (verifying ErrorActionPreference='Stop',
          execution policy query/rejection of Restricted/AllSigned, guest
          Assert-ProtectedPath on <root>\runs and -Debugger, and guest Assert-PeMachine
          0x8664) and rejects missing, non-AMD64 (0x014c), or untrusted-ACL debuggers
          before staging.
        - Guest worker ASAN_OPTIONS scoping (Invoke-Phase3to5Guest with mocked
          CtsDuplex.OwnedJob and Get-CimInstance): sets ASAN_OPTIONS for Asan, removes it
          for non-Asan, and restores or removes prior ASAN_OPTIONS in finally (including
          on fault).

    Preconditions:
        - Windows PowerShell 5.1 or PowerShell 7+; completely offline (no Hyper-V VMs,
          PS-Direct sessions, HKLM mutations, ctsTraffic.exe, or cdb.exe execution).
        - Target script present at -ScriptPath (default: sibling
          TestScripts\ctsTraffic_TwoVmPhase3to5.ps1) along with its dot-sourced siblings
          ctsTraffic_DuplexVm.ps1 and ctsTraffic_AcceptancePeer.ps1.
        - Write access to create and remove an ephemeral child directory under -FixtureRoot
          (default: [IO.Path]::GetTempPath()).

    Post-conditions:
        - Prints per-case PASS/FAIL lines and a summary line; exits 0 when all cases pass
          or 1 on any failure (throws on missing target script or invalid -FixtureRoot).
        - Cleans up only the ephemeral child directory created under -FixtureRoot in a
          finally block (never deleting -FixtureRoot itself); leaves zero VMs, registry
          keys, or external processes behind.
#>
[CmdletBinding()]
param(
    [string] $ScriptPath = '',
    [string] $FixtureRoot = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($ScriptPath)) {
    $ScriptPath = Join-Path $PSScriptRoot 'ctsTraffic_TwoVmPhase3to5.ps1'
}
if (-not (Test-Path -LiteralPath $ScriptPath -PathType Leaf)) {
    throw "Target script not found: $ScriptPath"
}
$fixtureParent = if ([string]::IsNullOrWhiteSpace($FixtureRoot)) { [IO.Path]::GetTempPath() } else { $FixtureRoot }
if (Test-Path -LiteralPath $fixtureParent -PathType Leaf) {
    throw "FixtureRoot is a file, not a directory: $fixtureParent"
}
if (-not (Test-Path -LiteralPath $fixtureParent -PathType Container)) {
    $null = New-Item -ItemType Directory -Path $fixtureParent
}

. $ScriptPath -Library

$passed = 0
$failed = 0

function Assert-True {
    param([bool] $Condition, [string] $Message)
    if (-not $Condition) { throw $Message }
}

function Assert-Equal {
    param($Expected, $Actual, [string] $Message)
    if ($Expected -ne $Actual) { throw "$Message (expected: '$Expected', actual: '$Actual')" }
}

function Assert-ThrowsLike {
    param([scriptblock] $Action, [string] $Pattern, [string] $Message)
    $threw = $false
    try {
        & $Action
    } catch {
        $threw = $true
        if ($Pattern -and $_.Exception.Message -notmatch $Pattern) {
            throw "$Message (threw '$($_.Exception.Message)', expected pattern '$Pattern')"
        }
    }
    if (-not $threw) { throw "$Message (expected exception matching '$Pattern' but succeeded)" }
}

function Invoke-TestCase {
    param([string] $Name, [scriptblock] $Body)
    try {
        & $Body
        $script:passed++
        Write-Host "PASS $Name"
    } catch {
        $script:failed++
        Write-Host "FAIL $Name :: $($_.Exception.Message)"
    }
}

function Invoke-ListCli {
    param([string[]] $CliArgs)
    $hostExe = (Get-Process -Id $PID).Path
    $psi = [Diagnostics.ProcessStartInfo]::new($hostExe)
    $argList = @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $ScriptPath, '-List') + $CliArgs
    $psi.Arguments = (($argList | ForEach-Object { '"' + $_ + '"' }) -join ' ')
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $proc = [Diagnostics.Process]::Start($psi)
    $out = $proc.StandardOutput.ReadToEnd()
    $err = $proc.StandardError.ReadToEnd()
    $proc.WaitForExit()
    return [pscustomobject]@{ ExitCode = $proc.ExitCode; Stdout = $out; Stderr = $err }
}

function New-Pe64StubFile {
    param([string] $Path)
    $bytes = New-Object byte[] 96
    $bytes[0] = 0x4D; $bytes[1] = 0x5A # MZ
    $bytes[0x3C] = 0x40                 # e_lfanew = 0x40
    $bytes[0x40] = 0x50; $bytes[0x41] = 0x45 # PE\0\0
    $bytes[0x44] = 0x64; $bytes[0x45] = 0x86 # AMD64 (0x8664)
    [IO.File]::WriteAllBytes($Path, $bytes)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
}

function New-Pe32StubFile {
    param([string] $Path)
    $bytes = New-Object byte[] 96
    $bytes[0] = 0x4D; $bytes[1] = 0x5A # MZ
    $bytes[0x3C] = 0x40                 # e_lfanew = 0x40
    $bytes[0x40] = 0x50; $bytes[0x41] = 0x45 # PE\0\0
    $bytes[0x44] = 0x4C; $bytes[0x45] = 0x01 # I386 (0x014c)
    [IO.File]::WriteAllBytes($Path, $bytes)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
}

function Invoke-WorkerPrerequisitesInCleanRunspace {
    param(
        [Parameter(Mandatory)][scriptblock] $ScriptBlock,
        [Parameter(Mandatory)][object[]] $ArgumentList
    )
    $iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    $rs = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace($iss)
    $ps = [PowerShell]::Create()
    try {
        $rs.Open()
        $ps.Runspace = $rs
        $null = $ps.AddScript({
            param([string] $SbText, [object[]] $ArgsList)
            if ($ErrorActionPreference -ne 'Continue') {
                throw "Expected clean runspace default ErrorActionPreference='Continue', got '$ErrorActionPreference'"
            }
            if ($null -ne (Get-Command -Name Assert-ProtectedPath -ErrorAction SilentlyContinue) -or
                $null -ne (Get-Command -Name Assert-PeMachine -ErrorAction SilentlyContinue)) {
                throw 'Clean runspace unexpectedly pre-defined host Assert-ProtectedPath or Assert-PeMachine'
            }
            $sb = [scriptblock]::Create($SbText)
            & $sb @ArgsList
        }).AddArgument($ScriptBlock.ToString()).AddArgument($ArgumentList)
        try {
            $output = $ps.Invoke()
        } catch {
            if ($_.Exception -is [System.Management.Automation.MethodInvocationException] -and $_.Exception.InnerException) {
                throw $_.Exception.InnerException
            }
            throw
        }
        if ($ps.Streams.Error.Count -gt 0) {
            throw $ps.Streams.Error[0].Exception
        }
        if ($output.Count -eq 1) { return $output[0] }
        return @($output)
    } finally {
        $ps.Dispose()
        $rs.Dispose()
    }
}

function New-Sha256TextFile {
    param([string] $Path, [string] $Content)
    [IO.File]::WriteAllText($Path, $Content, [Text.UTF8Encoding]::new($false))
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
}

function New-ProvenanceFixture {
    param([string] $Dir, [switch] $IncludeAsan)
    $null = New-Item -ItemType Directory -Path $Dir -Force
    $helpersRoot = Join-Path $Dir 'helpers'
    $helpersSrc = Join-Path $helpersRoot 'src'
    $evRoot = Join-Path $Dir 'evidence'
    $labRoot = Join-Path $Dir 'lab'
    $null = New-Item -ItemType Directory -Path $helpersSrc, $evRoot, $labRoot -Force

    $labScript = @'
function Get-CtsLabDefinition {
    param([string]$Path, [string]$LocalPath)
    return [pscustomobject]@{
        namePrefix = 'ctsRel'
        labRoot    = (Split-Path -Parent $LocalPath)
        vm         = [pscustomobject]@{ count = 2 }
        test       = [pscustomobject]@{ ctsTrafficPort = 4444 }
        guest      = [pscustomobject]@{ credentialTarget = 'ctsRel-test'; rootPath = 'C:\ctsLab' }
    }
}
'@
    $null = New-Sha256TextFile (Join-Path $helpersSrc 'Lab.ps1') $labScript
    $null = New-Sha256TextFile (Join-Path $helpersSrc 'Credential.ps1') 'function Get-CtsStoredCredential { "stub" }'
    $null = New-Sha256TextFile (Join-Path $helpersSrc 'Transport.ps1') 'function New-CtsGuestSession { $null }'

    $dbgPath = Join-Path $Dir 'cdb.exe'
    $dbgHash = New-Pe64StubFile $dbgPath
    $compatPath = Join-Path $Dir 'compat2040.exe'
    $compatHash = New-Pe64StubFile $compatPath

    $labDefPath = Join-Path $Dir 'lab.json'
    $labDefHash = New-Sha256TextFile $labDefPath (@{ labRoot = $labRoot } | ConvertTo-Json)
    $localCfgPath = Join-Path $labRoot 'lab.local.json'
    $localCfgHash = New-Sha256TextFile $localCfgPath (@{ local = $true } | ConvertTo-Json)

    $repoRoot = (Get-Item -LiteralPath $ScriptPath).Directory.Parent.FullName
    $trackedRel = 'TestScripts/ctsTraffic_TwoVmPhase3to5.ps1'
    $trackedAbs = Join-Path $repoRoot 'TestScripts\ctsTraffic_TwoVmPhase3to5.ps1'
    $trackedHash = (Get-FileHash -LiteralPath $trackedAbs -Algorithm SHA256).Hash
    $trackedSize = [long](Get-Item -LiteralPath $trackedAbs).Length
    $srcEntries = @([ordered]@{ path = $trackedRel; sha256 = $trackedHash; size = $trackedSize })
    $canon = @($srcEntries) | ConvertTo-Json -Compress -Depth 3
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $manifestDigest = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($canon))).Replace('-', '') }
    finally { $sha.Dispose() }

    $beforePath = Join-Path $Dir 'src-before.json'
    $afterPath = Join-Path $Dir 'src-after.json'
    $snapObj = [ordered]@{ revision = 'rev-test'; source_manifest_sha256 = $manifestDigest; files = $srcEntries }
    $null = New-Sha256TextFile $beforePath ($snapObj | ConvertTo-Json -Depth 5)
    $null = New-Sha256TextFile $afterPath ($snapObj | ConvertTo-Json -Depth 5)

    $builds = foreach ($cfg in 'Release', 'Debug') {
        $bDir = Join-Path $Dir $cfg
        $null = New-Item -ItemType Directory -Path $bDir -Force
        $exe = Join-Path $bDir 'ctsTraffic.exe'; $pdb = Join-Path $bDir 'ctsTraffic.pdb'; $log = Join-Path $bDir 'build.log'
        $exeHash = New-Pe64StubFile $exe
        $pdbHash = New-Sha256TextFile $pdb 'PDB'
        $logHash = New-Sha256TextFile $log 'OK'
        [ordered]@{
            configuration = $cfg; platform = 'x64'; errors = 0; pdb_pairing_verified = $true
            execution = @{ exit_code = 0; arguments = @('/t:ctsTraffic:Rebuild') }
            exe = @{ path = $exe; sha256 = $exeHash; machine = 'AMD64'; codeview = @{ guid = '1111'; age = 1 } }
            pdb = @{ path = $pdb; sha256 = $pdbHash; identity = @{ guid = '1111'; age = 1 } }
            log = @{ path = $log; sha256 = $logHash }
        }
    }

    $manifestPath = Join-Path $Dir 'build-manifest.json'
    $manifestHash = New-Sha256TextFile $manifestPath ([ordered]@{
        schema = 'ctsTraffic-build-receipt/v1'
        repository = $repoRoot
        revision = 'rev-test'
        source_manifest_sha256 = $manifestDigest
        source_and_pinned_dependencies_unchanged = $true
        product_clean_vs_HEAD = $true
        release_appverifier_uses_same_release_bytes = $true
        source_before = $beforePath
        source_after = $afterPath
        builds = $builds
    } | ConvertTo-Json -Depth 8)

    $asanExePath = ''; $asanExeHash = ''; $asanPdbHash = ''
    if ($IncludeAsan) {
        $asanDir = Join-Path $Dir 'Asan'
        $null = New-Item -ItemType Directory -Path $asanDir -Force
        $asanExePath = Join-Path $asanDir 'ctsTraffic.exe'
        $asanExeHash = New-Pe64StubFile $asanExePath
        $asanPdbHash = New-Sha256TextFile (Join-Path $asanDir 'ctsTraffic.pdb') 'ASAN-PDB'
        $null = New-Pe64StubFile (Join-Path $asanDir 'clang_rt.asan_dynamic-x86_64.dll')
        $null = New-Pe64StubFile (Join-Path $asanDir 'vcruntime140.dll')
        $null = New-Pe64StubFile (Join-Path $asanDir 'vcruntime140_1.dll')
    }

    $opts = [pscustomobject]@{
        Phase                       = 'all'
        List                        = $false
        Preflight                   = $false
        BuildManifest               = $manifestPath
        ExpectedBuildManifestSha256 = $manifestHash
        LabDefinitionPath           = $labDefPath
        ExpectedLabDefinitionSha256 = $labDefHash
        ExpectedLocalConfigSha256   = $localCfgHash
        LabHelpersRoot              = $helpersRoot
        EvidenceRoot                = $evRoot
        Debugger                    = $dbgPath
        ExpectedDebuggerSha256      = $dbgHash
        CompatClientPath            = $compatPath
        ExpectedCompatClientSha256  = $compatHash
        AsanExePath                 = $asanExePath
        ExpectedAsanExeSha256       = $asanExeHash
        ExpectedAsanPdbSha256       = $asanPdbHash
        IncludeAsan                 = $IncludeAsan.IsPresent
        ServerVMId                  = [guid]'11111111-1111-1111-1111-111111111111'
        ClientVMId                  = [guid]'22222222-2222-2222-2222-222222222222'
        ExpectedVerifierFlags       = [uint32]2170827239
        AcceptExConnections         = 1024
        AcceptExIterations          = 4
        Phase5DurationMinutes       = 0.1
        Phase5Seed                  = 19643
        Phase5MaxFailures           = 5
        MinFreeGiB                  = 1
    }
    return [pscustomobject]@{ Options = $opts; LabRoot = $labRoot; EvidenceRoot = $evRoot; ManifestPath = $manifestPath }
}

function New-PeerEvidence {
    param(
        [uint32] $TargetExit = 0,
        [long] $CdbExit = 0,
        [bool] $ExpectVerifier = $false,
        [bool] $IncludeVerifier = $false,
        [bool] $ExpectPrivatePdb = $true,
        [bool] $IncludePrivatePdb = $true,
        [string] $ResumeMarker = $script:TwoVmResumeMarker,
        [string] $ExtraStdout = '',
        [string] $StderrText = '',
        [string] $ErrorsText = '',
        [string] $ConnectionsText = '',
        [object[]] $ConnectionCsvRows = @(),
        [object[]] $JitterCsvRows = @()
    )
    $lines = [Collections.Generic.List[string]]::new()
    $lines.Add('(1a2c.104): Break instruction exception - code 80000003 (first chance)')
    $lines.Add($ResumeMarker)
    if ($IncludeVerifier) {
        $lines.Add('ModLoad: 00007ffb12340000 00007ffb123b0000   C:\WINDOWS\System32\verifier.dll')
    }
    if ($IncludePrivatePdb) {
        $lines.Add('ctsTraffic.pdb   (private pdb symbols)')
    }
    if ($ExtraStdout) { $lines.Add($ExtraStdout) }
    $lines.Add(('Last event: 1a2c.104: Exit process 0:1a2c, code {0:x}' -f $TargetExit))
    $stdout = ($lines -join "`r`n") + "`r`n"
    $dbg = Test-TwoVmDebuggerLog -StdoutText $stdout -StderrText $StderrText -ExpectedPid 0x1a2c `
        -ExpectVerifier:$ExpectVerifier -ExpectedPdbName 'ctsTraffic.pdb' -ExpectPrivatePdb:$ExpectPrivatePdb -CdbExit $CdbExit
    return [pscustomobject]@{
        Debugger          = $dbg
        StdoutText        = $stdout
        StderrText        = $StderrText
        ErrorsText        = $ErrorsText
        ConnectionsText   = $ConnectionsText
        ConnectionCsvRows = $ConnectionCsvRows
        JitterCsvRows     = $JitterCsvRows
    }
}

function New-TcpConnectionsBlock {
    param([int] $Count, [long] $SendBytes, [long] $RecvBytes)
    $rows = for ($i = 1; $i -le $Count; $i++) {
        $g = '11111111-2222-3333-4444-{0:x12}' -f $i
        "[0.100] TCP connection succeeded : [192.168.1.2:50000 -> 192.168.1.1:4444] [$g]: SendBytes[$SendBytes]  SendBps[1000]  RecvBytes[$RecvBytes]  RecvBps[1000]  Time[10 ms]"
    }
    return (($rows -join "`r`n") + "`r`n    SuccessfulConnections [$Count] NetworkErrors [0] ProtocolErrors [0]`r`n")
}

$runFixtureDir = Join-Path $fixtureParent (".twovm-p3to5-test-$([guid]::NewGuid().ToString('N'))")
$null = New-Item -ItemType Directory -Path $runFixtureDir

try {
    $caseIdx = 0
    $nextDir = { $script:caseIdx++; Join-Path $runFixtureDir ("c{0:D2}" -f $script:caseIdx) }

    # --- 1. -List dry-runs & parameter validation ---
    Invoke-TestCase 'List_PhaseAllDefaultCountsAndPlan' {
        $cli = Invoke-ListCli -CliArgs @('-Phase', 'all')
        Assert-Equal 0 $cli.ExitCode "-List -Phase all failed: $($cli.Stderr)"
        Assert-True ($cli.Stdout -match 'Phase 3: 18 total \(3a=12, 3b=2, 3c=4\)') 'Expected 18 Phase 3 cases'
        Assert-True ($cli.Stdout -match 'Phase 4: 11 total \(4a=6, 4b=1, 4c=2, 4d=2\)') 'Expected 11 Phase 4 cases'
        Assert-True ($cli.Stdout -match 'Phase 5: 36 deterministic minimum coverage cases across \[ReleaseVerifier, Debug, Release\]') 'Expected 36 Phase 5 cases without ASan'
        Assert-True ($cli.Stdout -match 'Total Deterministic Cases Planned: 65') 'Expected 65 total planned cases'
        Assert-True ($cli.Stdout -match 'AsanTierStatus=NOT_RUN \| TierCoverage=PARTIAL') 'Expected NOT_RUN / PARTIAL'
        $meta = (Get-Command $ScriptPath).Parameters['AcceptExConnections']
        Assert-Equal 1024 $script:TwoVmPhase3to5Invocation.AcceptExConnections 'Default AcceptExConnections must be 1024'
        Assert-True ($cli.Stdout -match 'Conns=1024x4=4096') 'Expected 1024x4=4096 in Phase 3c plan'
    }

    Invoke-TestCase 'List_Phase5IncludeAsanCounts' {
        $cli = Invoke-ListCli -CliArgs @('-Phase', '5', '-IncludeAsan')
        Assert-Equal 0 $cli.ExitCode "-List -Phase 5 -IncludeAsan failed: $($cli.Stderr)"
        Assert-True ($cli.Stdout -match 'Phase 3: 0 total') 'Expected 0 Phase 3 cases'
        Assert-True ($cli.Stdout -match 'Phase 4: 0 total') 'Expected 0 Phase 4 cases'
        Assert-True ($cli.Stdout -match 'Phase 5: 48 deterministic minimum coverage cases across \[ReleaseVerifier, Debug, Release, Asan\]') 'Expected 48 Phase 5 cases with ASan'
        Assert-True ($cli.Stdout -match 'Total Deterministic Cases Planned: 48') 'Expected 48 total planned cases'
        Assert-True ($cli.Stdout -match 'AsanTierStatus=PLANNED \| TierCoverage=COMPLETE') 'Expected PLANNED / COMPLETE'
    }

    Invoke-TestCase 'Param_AcceptExConnectionsRejectsOutOfRange' {
        Assert-ThrowsLike { & $ScriptPath -List -AcceptExConnections 999 } '999|1000|range|ValidateRange' 'AcceptExConnections < 1000 must be rejected'
        Assert-ThrowsLike { & $ScriptPath -List -AcceptExConnections 4097 } '4097|4096|range|ValidateRange' 'AcceptExConnections > 4096 must be rejected'
        $m = Get-Phase3to5Matrix -Phase '3' -AcceptExConnections 1000 -AcceptExIterations 4
        Assert-Equal 4000 $m.Phase3c[0].ExpectedTotalConnections 'AcceptExConnections=1000 must be accepted'
    }

    Invoke-TestCase 'List_RejectsCombinedListAndPreflight' {
        Assert-ThrowsLike { Invoke-TwoVmPhase3to5 ([pscustomobject]@{ List = $true; Preflight = $true }) } 'Choose either -List or -Preflight' 'Combined -List and -Preflight must throw'
    }

    # --- 2. Provenance (Test-TwoVmBuildProvenance) ---
    Invoke-TestCase 'Provenance_ValidManifestWithoutAsanMarksPartial' {
        $fix = New-ProvenanceFixture (& $nextDir)
        $res = & {
            function Assert-ProtectedPath { param([string]$Path, [switch]$SearchDirectory) }
            Test-TwoVmBuildProvenance $fix.Options
        }
        Assert-Equal 'NOT_RUN' $res.AsanTierStatus 'Omitted -IncludeAsan must mark AsanTierStatus=NOT_RUN'
        Assert-Equal 'PARTIAL' $res.TierCoverage 'Omitted -IncludeAsan must mark TierCoverage=PARTIAL'
        Assert-Equal $null $res.Asan 'Asan info must be null when -IncludeAsan omitted'
    }

    Invoke-TestCase 'Provenance_ValidManifestWithAsanMarksComplete' {
        $fix = New-ProvenanceFixture (& $nextDir) -IncludeAsan
        $res = & {
            function Assert-ProtectedPath { param([string]$Path, [switch]$SearchDirectory) }
            Test-TwoVmBuildProvenance $fix.Options
        }
        Assert-Equal 'PLANNED' $res.AsanTierStatus '-IncludeAsan must mark AsanTierStatus=PLANNED'
        Assert-Equal 'COMPLETE' $res.TierCoverage '-IncludeAsan must mark TierCoverage=COMPLETE'
        $expectedSorted = (@('clang_rt.asan_dynamic-x86_64.dll', 'vcruntime140.dll', 'vcruntime140_1.dll') | Sort-Object) -join ','
        Assert-Equal 3 $res.Asan.ExtraFiles.Count 'Expected clang_rt.asan and vcruntime140 DLLs captured in ExtraFiles'
        Assert-Equal $expectedSorted (($res.Asan.ExtraFiles | ForEach-Object { $_.Name }) -join ',') 'Expected sorted ASan companion DLLs'
    }

    Invoke-TestCase 'Provenance_AsanExtraDllsSortedDeduplicatedAndRejectsX86' {
        $fix = New-ProvenanceFixture (& $nextDir) -IncludeAsan
        $asanDir = Split-Path -Parent $fix.Options.AsanExePath
        $null = New-Pe64StubFile (Join-Path $asanDir 'unrelated.dll')
        $res = & {
            function Assert-ProtectedPath { param([string]$Path, [switch]$SearchDirectory) }
            Test-TwoVmBuildProvenance $fix.Options
        }
        $names = @($res.Asan.ExtraFiles | ForEach-Object { $_.Name })
        $paths = @($res.Asan.ExtraFiles | ForEach-Object { $_.Path })
        $expectedSorted = (@('clang_rt.asan_dynamic-x86_64.dll', 'vcruntime140.dll', 'vcruntime140_1.dll') | Sort-Object) -join ','
        Assert-Equal 3 $names.Count 'Expected exactly 3 ASan/vcruntime140 DLLs (unrelated.dll excluded and no duplicates)'
        Assert-Equal $expectedSorted ($names -join ',') 'ExtraFiles must be sorted by Name'
        Assert-Equal 3 (@($paths | Select-Object -Unique).Count) 'ExtraFiles paths must be deduplicated'
        foreach ($ef in $res.Asan.ExtraFiles) {
            $expectedHash = (Get-FileHash -LiteralPath $ef.Path -Algorithm SHA256).Hash
            Assert-Equal $expectedHash $ef.Sha256 "ExtraFile $($ef.Name) SHA-256 mismatch"
        }

        foreach ($x86Target in 'vcruntime140.dll', 'clang_rt.asan_dynamic-x86_64.dll') {
            $fixX86 = New-ProvenanceFixture (& $nextDir) -IncludeAsan
            $x86DllPath = Join-Path (Split-Path -Parent $fixX86.Options.AsanExePath) $x86Target
            $null = New-Pe32StubFile $x86DllPath
            Assert-ThrowsLike {
                & {
                    function Assert-ProtectedPath { param([string]$Path, [switch]$SearchDirectory) }
                    Test-TwoVmBuildProvenance $fixX86.Options
                }
            } 'Expected PE machine 8664' "x86 (0x014c) $x86Target must be rejected"
        }
    }

    Invoke-TestCase 'Provenance_TamperedManifestSha256FailsClosed' {
        $fix = New-ProvenanceFixture (& $nextDir)
        [IO.File]::AppendAllText($fix.ManifestPath, ' ')
        Assert-ThrowsLike {
            & {
                function Assert-ProtectedPath { param([string]$Path, [switch]$SearchDirectory) }
                Test-TwoVmBuildProvenance $fix.Options
            }
        } 'Artifact pin mismatch' 'Tampered manifest SHA-256 must fail closed'
    }

    Invoke-TestCase 'Provenance_MissingCompatOrAsanBinaryFailsClosed' {
        $fix1 = New-ProvenanceFixture (& $nextDir)
        Remove-Item -LiteralPath $fix1.Options.CompatClientPath -Force
        Assert-ThrowsLike {
            & {
                function Assert-ProtectedPath { param([string]$Path, [switch]$SearchDirectory) }
                Test-TwoVmBuildProvenance $fix1.Options
            }
        } 'Could not find|Cannot find path|Artifact pin mismatch|Missing required binary' 'Missing compat binary must fail closed'

        $fix2 = New-ProvenanceFixture (& $nextDir) -IncludeAsan
        Remove-Item -LiteralPath $fix2.Options.AsanExePath -Force
        Assert-ThrowsLike {
            & {
                function Assert-ProtectedPath { param([string]$Path, [switch]$SearchDirectory) }
                Test-TwoVmBuildProvenance $fix2.Options
            }
        } 'Could not find|Cannot find path|Artifact pin mismatch|Missing required binary' 'Missing ASan binary must fail closed'
    }

    Invoke-TestCase 'Provenance_GuestOnlyDebuggerAcceptsCanonicalAbsentAndRejectsInvalid' {
        $fix = New-ProvenanceFixture (& $nextDir)
        $guestOnlyDbg = "C:\__guest_only_cdb_$([guid]::NewGuid().ToString('N'))\cdb.exe"
        Assert-True (-not (Test-Path -LiteralPath $guestOnlyDbg)) 'Guest-only -Debugger path must not exist on host'
        $fix.Options.Debugger = $guestOnlyDbg
        $res = & {
            function Assert-ProtectedPath {
                param([string]$Path, [switch]$SearchDirectory)
                if ($Path -eq $guestOnlyDbg) {
                    throw "Host Assert-ProtectedPath must not be called on guest-only -Debugger: $Path"
                }
            }
            Test-TwoVmBuildProvenance $fix.Options
        }
        Assert-Equal 'NOT_RUN' $res.AsanTierStatus 'Canonical guest-only -Debugger path absent on host must pass provenance'

        $badDebuggers = @(
            @{ Path = ''; Pattern = 'Absolute local path required for -Debugger' },
            @{ Path = '   '; Pattern = 'Absolute local path required for -Debugger' },
            @{ Path = 'debuggers\cdb.exe'; Pattern = 'Absolute local path required for -Debugger' },
            @{ Path = '\\server\share\cdb.exe'; Pattern = 'Absolute local path required for -Debugger' },
            @{ Path = 'C:/debuggers/cdb.exe'; Pattern = 'Absolute local path required for -Debugger' },
            @{ Path = 'C:\debuggers/cdb.exe'; Pattern = 'Noncanonical or nonlocal path for -Debugger' },
            @{ Path = 'C:\debuggers\..\tools\cdb.exe'; Pattern = 'Noncanonical or nonlocal path for -Debugger' },
            @{ Path = 'C:\debuggers\.\cdb.exe'; Pattern = 'Noncanonical or nonlocal path for -Debugger' },
            @{ Path = 'C:\debuggers\\cdb.exe'; Pattern = 'Noncanonical or nonlocal path for -Debugger' },
            @{ Path = 'C:\debuggers\'; Pattern = 'Noncanonical or nonlocal path for -Debugger' },
            @{ Path = 'C:\'; Pattern = 'Noncanonical or nonlocal path for -Debugger' },
            @{ Path = 'C:\debuggers\cdb.exe.'; Pattern = 'Noncanonical or nonlocal path for -Debugger' },
            @{ Path = 'C:\debuggers\cdb.exe '; Pattern = 'Noncanonical or nonlocal path for -Debugger' },
            @{ Path = 'C:\debuggers \cdb.exe'; Pattern = 'Noncanonical or nonlocal path for -Debugger' },
            @{ Path = 'C:\debuggers.\cdb.exe'; Pattern = 'Noncanonical or nonlocal path for -Debugger' },
            @{ Path = 'C:\PROGRA~1\cdb.exe'; Pattern = 'Noncanonical or nonlocal path for -Debugger' },
            @{ Path = 'C:\debuggers\cdb.exe:stream'; Pattern = 'Noncanonical or nonlocal path for -Debugger|format is not supported' }
        )
        foreach ($bad in $badDebuggers) {
            $fix.Options.Debugger = $bad.Path
            Assert-ThrowsLike {
                & {
                    function Assert-ProtectedPath { param([string]$Path, [switch]$SearchDirectory) }
                    Test-TwoVmBuildProvenance $fix.Options
                }
            } $bad.Pattern "Noncanonical or nonlocal -Debugger path '$($bad.Path)' must fail"
        }
    }

    Invoke-TestCase 'Provenance_JsonRoundTripFlavorExeInfoSupportsPsCustomObjectBuilds' {
        $fix = New-ProvenanceFixture (& $nextDir)
        $prov = & {
            function Assert-ProtectedPath { param([string]$Path, [switch]$SearchDirectory) }
            Test-TwoVmBuildProvenance $fix.Options
        }
        $roundTripped = ($prov | ConvertTo-Json -Depth 20) | ConvertFrom-Json
        Assert-True ($roundTripped.Builds -is [pscustomobject]) 'JSON-deserialized Provenance.Builds must be [PSCustomObject]'
        Assert-True (-not ($roundTripped.Builds -is [Collections.IDictionary])) 'JSON-deserialized Provenance.Builds must not be IDictionary'

        $rel = Get-Phase3to5FlavorExeInfo -Flavor 'Release' -Provenance $roundTripped
        Assert-Equal 'Release' $rel.Flavor 'Expected Release flavor'
        Assert-Equal 'ctsTraffic.exe' $rel.Image 'Expected ctsTraffic.exe image for Release'
        Assert-Equal $false $rel.Verifier 'Release must have Verifier = $false'
        Assert-Equal $false $rel.IsAsan 'Release must have IsAsan = $false'
        Assert-Equal $prov.Builds.Release.exe.path $rel.ExePath 'Release ExePath must survive JSON round-trip'
        Assert-Equal $prov.Builds.Release.exe.sha256 $rel.ExeSha256 'Release ExeSha256 must survive JSON round-trip'
        Assert-Equal $prov.Builds.Release.pdb.path $rel.PdbPath 'Release PdbPath must survive JSON round-trip'
        Assert-Equal $prov.Builds.Release.pdb.sha256 $rel.PdbSha256 'Release PdbSha256 must survive JSON round-trip'

        $dbg = Get-Phase3to5FlavorExeInfo -Flavor 'Debug' -Provenance $roundTripped
        Assert-Equal 'Debug' $dbg.Flavor 'Expected Debug flavor'
        Assert-Equal 'ctsTraffic.exe' $dbg.Image 'Expected ctsTraffic.exe image for Debug'
        Assert-Equal $false $dbg.Verifier 'Debug must have Verifier = $false'
        Assert-Equal $false $dbg.IsAsan 'Debug must have IsAsan = $false'
        Assert-Equal $prov.Builds.Debug.exe.path $dbg.ExePath 'Debug ExePath must survive JSON round-trip'
        Assert-Equal $prov.Builds.Debug.exe.sha256 $dbg.ExeSha256 'Debug ExeSha256 must survive JSON round-trip'
        Assert-Equal $prov.Builds.Debug.pdb.path $dbg.PdbPath 'Debug PdbPath must survive JSON round-trip'
        Assert-Equal $prov.Builds.Debug.pdb.sha256 $dbg.PdbSha256 'Debug PdbSha256 must survive JSON round-trip'

        $ver = Get-Phase3to5FlavorExeInfo -Flavor 'ReleaseVerifier' -Provenance $roundTripped
        Assert-Equal 'ReleaseVerifier' $ver.Flavor 'Expected ReleaseVerifier flavor'
        Assert-Equal 'ctstraffic_verifier.exe' $ver.Image 'Expected ctstraffic_verifier.exe image for ReleaseVerifier'
        Assert-Equal $true $ver.Verifier 'ReleaseVerifier must have Verifier = $true'
        Assert-Equal $false $ver.IsAsan 'ReleaseVerifier must have IsAsan = $false'
        Assert-Equal $prov.Builds.Release.exe.path $ver.ExePath 'ReleaseVerifier ExePath must match Release build'
        Assert-Equal $prov.Builds.Release.exe.sha256 $ver.ExeSha256 'ReleaseVerifier ExeSha256 must match Release build'
        Assert-Equal $prov.Builds.Release.pdb.path $ver.PdbPath 'ReleaseVerifier PdbPath must match Release build'
        Assert-Equal $prov.Builds.Release.pdb.sha256 $ver.PdbSha256 'ReleaseVerifier PdbSha256 must match Release build'

        $missingDebugProv = [pscustomobject]@{ Builds = [pscustomobject]@{ Release = $roundTripped.Builds.Release } }
        Assert-ThrowsLike {
            Get-Phase3to5FlavorExeInfo -Flavor 'Debug' -Provenance $missingDebugProv
        } 'missing' 'Missing configuration on PSCustomObject Builds must throw'
    }

    # --- 3. WER dump diff ---
    Invoke-TestCase 'WerSnapshot_UnchangedPasses' {
        $base = @([pscustomobject]@{ FullName = 'C:\Dumps\a.dmp'; Length = 1024L; LastWriteTimeUtc = '2026-12-28T00:00:00.0000000Z'; SHA256 = 'AA' })
        $after = @([pscustomobject]@{ FullName = 'c:\dumps\a.dmp'; Length = 1024L; LastWriteTimeUtc = '2026-12-28T00:00:00.0000000Z'; SHA256 = 'AA' })
        $d = Compare-VmWerDumpSnapshots -Before $base -After $after
        Assert-True $d.Clean 'Unchanged snapshot must pass'
        Assert-Equal 0 $d.NewDumps.Count 'Zero new dumps expected'
        Assert-Equal 0 $d.ModifiedDumps.Count 'Zero modified dumps expected'
    }

    Invoke-TestCase 'WerSnapshot_NewDumpFails' {
        $base = @()
        $after = @([pscustomobject]@{ FullName = 'C:\Dumps\crash.dmp'; Length = 4096L; LastWriteTimeUtc = '2026-12-28T01:00:00.0000000Z'; SHA256 = 'BB' })
        $d = Compare-VmWerDumpSnapshots -Before $base -After $after
        Assert-True (-not $d.Clean) 'New .dmp must fail'
        Assert-Equal 1 $d.NewDumps.Count 'Expected 1 new dump'
    }

    Invoke-TestCase 'WerSnapshot_ChangedLengthTimestampOrHashFails' {
        $base = @([pscustomobject]@{ FullName = 'C:\Dumps\a.dmp'; Length = 1024L; LastWriteTimeUtc = '2026-12-28T00:00:00Z'; SHA256 = 'AA' })
        foreach ($mut in @(
            [pscustomobject]@{ FullName = 'C:\Dumps\a.dmp'; Length = 2048L; LastWriteTimeUtc = '2026-12-28T00:00:00Z'; SHA256 = 'AA' },
            [pscustomobject]@{ FullName = 'C:\Dumps\a.dmp'; Length = 1024L; LastWriteTimeUtc = '2026-12-28T00:05:00Z'; SHA256 = 'AA' },
            [pscustomobject]@{ FullName = 'C:\Dumps\a.dmp'; Length = 1024L; LastWriteTimeUtc = '2026-12-28T00:00:00Z'; SHA256 = 'CC' }
        )) {
            $d = Compare-VmWerDumpSnapshots -Before $base -After @($mut)
            Assert-True (-not $d.Clean) 'Modified .dmp size/timestamp/hash must fail'
            Assert-Equal 1 $d.ModifiedDumps.Count 'Expected 1 modified dump'
        }
    }

    Invoke-TestCase 'WerSnapshot_InaccessibleFolderFails' {
        $missingDir = Join-Path (& $nextDir) 'does-not-exist'
        Assert-ThrowsLike {
            & {
                function Invoke-CtsGuestCommand { param($GuestSession, $Operation, $ArgumentList, $ScriptBlock) & $ScriptBlock @ArgumentList }
                Get-VmWerDumpSnapshot -Session 'stub' -Folders @($missingDir)
            }
        } 'missing or inaccessible' 'Inaccessible WER dump folder must fail'
    }

    # --- 4. Phase 3 evaluators ---
    Invoke-TestCase 'Phase3a_CompatValidPasses' {
        $c = [pscustomobject]@{ Pattern = 'Push'; Connections = 8; Transfer = 1048576L }
        $srv = New-PeerEvidence -ExpectPrivatePdb $true -IncludePrivatePdb $true -ConnectionsText (New-TcpConnectionsBlock 8 0 1048576)
        $cli = New-PeerEvidence -ExpectPrivatePdb $false -IncludePrivatePdb $false -ConnectionsText (New-TcpConnectionsBlock 8 1048576 0)
        $ev = Test-Phase3aCompatResult -Case $c -ServerEvidence $srv -ClientEvidence $cli
        Assert-True $ev.Passed "Valid 3a compat must pass: $($ev.Reason)"
    }

    Invoke-TestCase 'Phase3a_CompatNonzeroDebuggeeExitEvenWithCdbZeroFails' {
        $c = [pscustomobject]@{ Pattern = 'Push'; Connections = 8; Transfer = 1048576L }
        $srv = New-PeerEvidence -TargetExit 1 -CdbExit 0 -ConnectionsText (New-TcpConnectionsBlock 8 0 1048576)
        $cli = New-PeerEvidence -ExpectPrivatePdb $false -IncludePrivatePdb $false -ConnectionsText (New-TcpConnectionsBlock 8 1048576 0)
        $ev = Test-Phase3aCompatResult -Case $c -ServerEvidence $srv -ClientEvidence $cli
        Assert-True (-not $ev.Passed) 'Nonzero debuggee exit with CDB exit 0 must fail'
        Assert-True ($ev.Reason -match 'exited with 1') "Unexpected reason: $($ev.Reason)"
    }

    Invoke-TestCase 'Phase3a_CompatByteMismatchFails' {
        $c = [pscustomobject]@{ Pattern = 'Push'; Connections = 8; Transfer = 1048576L }
        $srv = New-PeerEvidence -ConnectionsText (New-TcpConnectionsBlock 8 0 1048576)
        $cli = New-PeerEvidence -ExpectPrivatePdb $false -IncludePrivatePdb $false -ConnectionsText (New-TcpConnectionsBlock 8 1048575 0)
        $ev = Test-Phase3aCompatResult -Case $c -ServerEvidence $srv -ClientEvidence $cli
        Assert-True (-not $ev.Passed) 'Payload byte mismatch must fail'
        Assert-True ($ev.Reason -match 'payload byte mismatch') "Unexpected reason: $($ev.Reason)"
    }

    Invoke-TestCase 'Phase3b_IsbMultiUpdateAndSingleNotificationClassifyCorrectly' {
        $c = [pscustomobject]@{ Connections = 4; Transfer = 67108864L }
        $ids = 1..4 | ForEach-Object { "id-$_" }
        $cliCsv = $ids | ForEach-Object { [pscustomobject]@{ ConnectionId = $_; Result = 'Succeeded'; SendBytes = '67108864'; RecvBytes = '0' } }
        $srvCsv = $ids | ForEach-Object { [pscustomobject]@{ ConnectionId = $_; Result = 'Succeeded'; SendBytes = '0'; RecvBytes = '67108864' } }
        $summary = '    SuccessfulConnections [4] NetworkErrors [0] ProtocolErrors [0]'

        $multiIsb = "ctsSocket::process_isb_notification : setting ISB to 1048576 bytes`r`nctsSocket::process_isb_notification : setting ISB to 2097152 bytes`r`n$summary"
        $evMulti = Test-Phase3bIsbResult -Case $c `
            -ServerEvidence (New-PeerEvidence -ExtraStdout $summary -ConnectionCsvRows $srvCsv) `
            -ClientEvidence (New-PeerEvidence -ExtraStdout $multiIsb -ConnectionCsvRows $cliCsv)
        Assert-True $evMulti.Passed "Multi ISB must pass: $($evMulti.Reason)"
        Assert-Equal 'MULTI_UPDATE_REARM' $evMulti.IsbReArmProof 'Expected MULTI_UPDATE_REARM'

        $singleIsb = "ctsSocket::process_isb_notification : setting ISB to 1048576 bytes`r`n$summary"
        $evSingle = Test-Phase3bIsbResult -Case $c `
            -ServerEvidence (New-PeerEvidence -ExtraStdout $summary -ConnectionCsvRows $srvCsv) `
            -ClientEvidence (New-PeerEvidence -ExtraStdout $singleIsb -ConnectionCsvRows $cliCsv)
        Assert-True $evSingle.Passed "Single ISB must pass: $($evSingle.Reason)"
        Assert-Equal 'STEADY_STATE_SINGLE' $evSingle.IsbReArmProof 'Expected STEADY_STATE_SINGLE'
    }

    Invoke-TestCase 'Phase3b_IsbZeroNotificationsOrWrongCsvBytesFails' {
        $c = [pscustomobject]@{ Connections = 4; Transfer = 67108864L }
        $ids = 1..4 | ForEach-Object { "id-$_" }
        $cliCsv = $ids | ForEach-Object { [pscustomobject]@{ ConnectionId = $_; Result = 'Succeeded'; SendBytes = '67108864'; RecvBytes = '0' } }
        $srvCsv = $ids | ForEach-Object { [pscustomobject]@{ ConnectionId = $_; Result = 'Succeeded'; SendBytes = '0'; RecvBytes = '67108864' } }
        $summary = '    SuccessfulConnections [4] NetworkErrors [0] ProtocolErrors [0]'

        $evZero = Test-Phase3bIsbResult -Case $c `
            -ServerEvidence (New-PeerEvidence -ExtraStdout $summary -ConnectionCsvRows $srvCsv) `
            -ClientEvidence (New-PeerEvidence -ExtraStdout $summary -ConnectionCsvRows $cliCsv)
        Assert-True (-not $evZero.Passed) '0 ISB notifications must fail'

        $badCliCsv = $ids | ForEach-Object { [pscustomobject]@{ ConnectionId = $_; Result = 'Succeeded'; SendBytes = '67108863'; RecvBytes = '0' } }
        $isb = "ctsSocket::process_isb_notification : setting ISB to 1048576 bytes`r`n$summary"
        $evBadCsv = Test-Phase3bIsbResult -Case $c `
            -ServerEvidence (New-PeerEvidence -ExtraStdout $summary -ConnectionCsvRows $srvCsv) `
            -ClientEvidence (New-PeerEvidence -ExtraStdout $isb -ConnectionCsvRows $badCliCsv)
        Assert-True (-not $evBadCsv.Passed) 'Wrong per-connection CSV bytes must fail'
    }

    Invoke-TestCase 'Phase3c_AcceptExReleaseVerifierValidPasses' {
        $c = [pscustomobject]@{ ExpectedTotalConnections = 4096L }
        $sum = '    SuccessfulConnections [4096] NetworkErrors [0] ProtocolErrors [0]'
        $srv = New-PeerEvidence -ExpectVerifier $true -IncludeVerifier $true -ConnectionsText $sum
        $cli = New-PeerEvidence -ExpectVerifier $true -IncludeVerifier $true -ConnectionsText $sum
        $ev = Test-Phase3cAcceptExResult -Case $c -ServerEvidence $srv -ClientEvidence $cli
        Assert-True $ev.Passed "Valid 3c ReleaseVerifier must pass: $($ev.Reason)"
    }

    Invoke-TestCase 'Phase3c_AcceptExMissingVerifierOrShortCountFails' {
        $c = [pscustomobject]@{ ExpectedTotalConnections = 4096L }
        $sumOk = '    SuccessfulConnections [4096] NetworkErrors [0] ProtocolErrors [0]'
        $srvNoVer = New-PeerEvidence -ExpectVerifier $true -IncludeVerifier $false -ConnectionsText $sumOk
        $cliOk = New-PeerEvidence -ExpectVerifier $true -IncludeVerifier $true -ConnectionsText $sumOk
        $ev1 = Test-Phase3cAcceptExResult -Case $c -ServerEvidence $srvNoVer -ClientEvidence $cliOk
        Assert-True (-not $ev1.Passed) 'Missing verifier.dll ModLoad must fail'

        $sumShort = '    SuccessfulConnections [4095] NetworkErrors [0] ProtocolErrors [0]'
        $srvOk = New-PeerEvidence -ExpectVerifier $true -IncludeVerifier $true -ConnectionsText $sumOk
        $cliShort = New-PeerEvidence -ExpectVerifier $true -IncludeVerifier $true -ConnectionsText $sumShort
        $ev2 = Test-Phase3cAcceptExResult -Case $c -ServerEvidence $srvOk -ClientEvidence $cliShort
        Assert-True (-not $ev2.Passed) 'Short SuccessfulConnections must fail'
    }

    Invoke-TestCase 'Summary_DualStreamMatchingPassesAndMismatchOrDuplicateReturnsNull' {
        $sum8 = '    SuccessfulConnections [8] NetworkErrors [0] ProtocolErrors [0]'
        $matchRes = Get-TwoVmConnectionSummaryFromText -Text $sum8 -SecondaryText "prefix`r`n$sum8`r`nsuffix"
        Assert-True ($null -ne $matchRes) 'Matching primary and secondary streams must return summary'
        Assert-Equal 8L $matchRes.SuccessfulConnections 'Expected SuccessfulConnections=8'
        Assert-Equal 0L $matchRes.NetworkErrors 'Expected NetworkErrors=0'
        Assert-Equal 0L $matchRes.ProtocolErrors 'Expected ProtocolErrors=0'
        Assert-Equal 0L $matchRes.Failures 'Expected Failures=0'

        $sum7 = '    SuccessfulConnections [7] NetworkErrors [0] ProtocolErrors [0]'
        Assert-Equal $null (Get-TwoVmConnectionSummaryFromText -Text $sum8 -SecondaryText $sum7) 'Disagreeing SuccessfulConnections across streams must return $null'

        $errNet = '    SuccessfulConnections [7] NetworkErrors [1] ProtocolErrors [0]'
        $errProt = '    SuccessfulConnections [7] NetworkErrors [0] ProtocolErrors [1]'
        Assert-Equal $null (Get-TwoVmConnectionSummaryFromText -Text $errNet -SecondaryText $errProt) 'Disagreeing NetworkErrors vs ProtocolErrors across streams must return $null'

        $dup = "$sum8`r`n$sum8"
        Assert-Equal $null (Get-TwoVmConnectionSummaryFromText -Text $dup -SecondaryText '') 'Duplicate summary lines in primary stream must return $null'
        Assert-Equal $null (Get-TwoVmConnectionSummaryFromText -Text $sum8 -SecondaryText $dup) 'Duplicate summary lines in secondary stream must return $null'
    }

    Invoke-TestCase 'Evaluators_DualStreamAgreementPassesAndDisagreementOrDuplicatesFail' {
        $sum8 = '    SuccessfulConnections [8] NetworkErrors [0] ProtocolErrors [0]'
        $sum7 = '    SuccessfulConnections [7] NetworkErrors [0] ProtocolErrors [0]'
        $c3a = [pscustomobject]@{ Pattern = 'Push'; Connections = 8; Transfer = 1048576L }
        $srv3aOk = New-PeerEvidence -ExtraStdout $sum8 -ConnectionsText (New-TcpConnectionsBlock 8 0 1048576)
        $cli3aOk = New-PeerEvidence -ExpectPrivatePdb $false -IncludePrivatePdb $false -ExtraStdout $sum8 -ConnectionsText (New-TcpConnectionsBlock 8 1048576 0)
        $res3aOk = Test-Phase3aCompatResult -Case $c3a -ServerEvidence $srv3aOk -ClientEvidence $cli3aOk
        Assert-True $res3aOk.Passed "3a dual-stream matching summary must pass: $($res3aOk.Reason)"

        $cli3aDisagree = New-PeerEvidence -ExpectPrivatePdb $false -IncludePrivatePdb $false -ExtraStdout $sum7 -ConnectionsText (New-TcpConnectionsBlock 8 1048576 0)
        $res3aDisagree = Test-Phase3aCompatResult -Case $c3a -ServerEvidence $srv3aOk -ClientEvidence $cli3aDisagree
        Assert-True (-not $res3aDisagree.Passed) '3a must FAIL when ConnectionsText and StdoutText disagree'

        $srv3aDup = New-PeerEvidence -ExtraStdout "$sum8`r`n$sum8" -ConnectionsText (New-TcpConnectionsBlock 8 0 1048576)
        $res3aDup = Test-Phase3aCompatResult -Case $c3a -ServerEvidence $srv3aDup -ClientEvidence $cli3aOk
        Assert-True (-not $res3aDup.Passed) '3a must FAIL when a single stream contains duplicate summaries'

        $sum4096 = '    SuccessfulConnections [4096] NetworkErrors [0] ProtocolErrors [0]'
        $sum4095 = '    SuccessfulConnections [4095] NetworkErrors [0] ProtocolErrors [0]'
        $c3c = [pscustomobject]@{ ExpectedTotalConnections = 4096L }
        $srv3cOk = New-PeerEvidence -ExpectVerifier $true -IncludeVerifier $true -ExtraStdout $sum4096 -ConnectionsText $sum4096
        $cli3cOk = New-PeerEvidence -ExpectVerifier $true -IncludeVerifier $true -ExtraStdout $sum4096 -ConnectionsText $sum4096
        $res3cOk = Test-Phase3cAcceptExResult -Case $c3c -ServerEvidence $srv3cOk -ClientEvidence $cli3cOk
        Assert-True $res3cOk.Passed "3c dual-stream matching summary must pass: $($res3cOk.Reason)"

        $cli3cDisagree = New-PeerEvidence -ExpectVerifier $true -IncludeVerifier $true -ExtraStdout $sum4095 -ConnectionsText $sum4096
        $res3cDisagree = Test-Phase3cAcceptExResult -Case $c3c -ServerEvidence $srv3cOk -ClientEvidence $cli3cDisagree
        Assert-True (-not $res3cDisagree.Passed) '3c must FAIL when ConnectionsText and StdoutText disagree'

        $srv3cDup = New-PeerEvidence -ExpectVerifier $true -IncludeVerifier $true -ExtraStdout $sum4096 -ConnectionsText "$sum4096`r`n$sum4096"
        $res3cDup = Test-Phase3cAcceptExResult -Case $c3c -ServerEvidence $srv3cDup -ClientEvidence $cli3cOk
        Assert-True (-not $res3cDup.Passed) '3c must FAIL when ConnectionsText contains duplicate summaries'

        $sum1 = '    SuccessfulConnections [1] NetworkErrors [0] ProtocolErrors [0]'
        $sum0 = '    SuccessfulConnections [0] NetworkErrors [0] ProtocolErrors [0]'
        $c4a = [pscustomobject]@{ Connections = 1 }
        $udpOut = "Total Successful Frames : 900 (0%)`r`nTotal Dropped Frames : 0 (0%)`r`nTotal Error Frames : 0 (0%)"
        $jitter = @([pscustomobject]@{ SenderQpf = '24000000'; ReceiverQpf = '3579545'; RelativeInFlightTimeMs = '0.25'; PrevToCurrentInFlightTimeJitter = '0.05' })
        $srv4aOk = New-PeerEvidence -ExtraStdout $sum1 -ConnectionsText $sum1
        $cli4aOk = New-PeerEvidence -ExtraStdout "$udpOut`r`n$sum1" -ConnectionsText $sum1 -JitterCsvRows $jitter
        $res4aOk = Test-Phase4aUdpCleanResult -Case $c4a -ServerEvidence $srv4aOk -ClientEvidence $cli4aOk -ServerMeasuredQpf 24000000L -ClientMeasuredQpf 3579545L
        Assert-True $res4aOk.Passed "4a dual-stream matching summary must pass: $($res4aOk.Reason)"

        $cli4aDisagree = New-PeerEvidence -ExtraStdout "$udpOut`r`n$sum0" -ConnectionsText $sum1 -JitterCsvRows $jitter
        $res4aDisagree = Test-Phase4aUdpCleanResult -Case $c4a -ServerEvidence $srv4aOk -ClientEvidence $cli4aDisagree -ServerMeasuredQpf 24000000L -ClientMeasuredQpf 3579545L
        Assert-True (-not $res4aDisagree.Passed) '4a must FAIL when ConnectionsText and StdoutText disagree'

        $cli4aDup = New-PeerEvidence -ExtraStdout "$udpOut`r`n$sum1`r`n$sum1" -ConnectionsText $sum1 -JitterCsvRows $jitter
        $res4aDup = Test-Phase4aUdpCleanResult -Case $c4a -ServerEvidence $srv4aOk -ClientEvidence $cli4aDup -ServerMeasuredQpf 24000000L -ClientMeasuredQpf 3579545L
        Assert-True (-not $res4aDup.Passed) '4a must FAIL when StdoutText contains duplicate summaries'
    }

    Invoke-TestCase 'GuestTextFile_ReadHandlesEmptyWhitespaceLockedAndValidUnderStrictMode' {
        Set-StrictMode -Version Latest
        $txtDir = & $nextDir
        $null = New-Item -ItemType Directory -Path $txtDir -Force

        Assert-Equal '' (Read-GuestSmallTextFile (Join-Path $txtDir 'missing.txt')) 'Missing file must return empty string'

        $zeroPath = Join-Path $txtDir 'zero.pid'
        [IO.File]::WriteAllBytes($zeroPath, [byte[]]@())
        Assert-Equal '' (Read-GuestSmallTextFile $zeroPath) '0-byte file must return empty string without InvokeMethodOnNull'

        $wsPath = Join-Path $txtDir 'whitespace.txt'
        [IO.File]::WriteAllText($wsPath, "  `t`r`n  ", [Text.UTF8Encoding]::new($false))
        Assert-Equal '' (Read-GuestSmallTextFile $wsPath) 'Whitespace-only file must return empty string'

        $lockedPath = Join-Path $txtDir 'locked.pid'
        $lockStream = [IO.File]::Open($lockedPath, 'Create', 'ReadWrite', [IO.FileShare]::None)
        try {
            $bytes = [Text.Encoding]::UTF8.GetBytes("4321`r`n")
            $lockStream.Write($bytes, 0, $bytes.Length)
            $lockStream.Flush()
            Assert-Equal '' (Read-GuestSmallTextFile $lockedPath) 'Exclusively locked file must return empty string'
        } finally {
            $lockStream.Dispose()
        }

        $pidPath = Join-Path $txtDir 'valid.pid'
        [IO.File]::WriteAllText($pidPath, "  4321 `r`n", [Text.UTF8Encoding]::new($false))
        Assert-Equal '4321' (Read-GuestSmallTextFile $pidPath) 'Valid PID file must trim surrounding whitespace'

        $exitPath = Join-Path $txtDir 'valid_exit.txt'
        [IO.File]::WriteAllText($exitPath, "`t-1073741510`r`n ", [Text.UTF8Encoding]::new($false))
        Assert-Equal '-1073741510' (Read-GuestSmallTextFile $exitPath) 'Valid exit code file must trim surrounding whitespace'
    }

    # --- 5. Phase 4 evaluators & vNIC safety ---
    Invoke-TestCase 'Phase4a_UdpCleanNon10MhzQpfMatchesAndPasses' {
        $c = [pscustomobject]@{ Connections = 4 }
        $conn = '    SuccessfulConnections [4] NetworkErrors [0] ProtocolErrors [0]'
        $udpOut = "Total Successful Frames : 3600 (0%)`r`nTotal Dropped Frames : 0 (0%)`r`nTotal Error Frames : 0 (0%)"
        $jitter = @([pscustomobject]@{ SenderQpf = '24000000'; ReceiverQpf = '3579545'; RelativeInFlightTimeMs = '0.25'; PrevToCurrentInFlightTimeJitter = '0.05' })
        $ev = Test-Phase4aUdpCleanResult -Case $c `
            -ServerEvidence (New-PeerEvidence -ConnectionsText $conn) `
            -ClientEvidence (New-PeerEvidence -ConnectionsText $conn -ExtraStdout $udpOut -JitterCsvRows $jitter) `
            -ServerMeasuredQpf 24000000L -ClientMeasuredQpf 3579545L
        Assert-True $ev.Passed "Matching non-10MHz QPF UDP clean must pass: $($ev.Reason)"
    }

    Invoke-TestCase 'Phase4a_UdpCleanQpfMismatchOrDroppedFramesFails' {
        $c = [pscustomobject]@{ Connections = 4 }
        $conn = '    SuccessfulConnections [4] NetworkErrors [0] ProtocolErrors [0]'
        $udpOk = "Total Successful Frames : 3600 (0%)`r`nTotal Dropped Frames : 0 (0%)`r`nTotal Error Frames : 0 (0%)"
        $badQpf = @([pscustomobject]@{ SenderQpf = '10000000'; ReceiverQpf = '3579545'; RelativeInFlightTimeMs = '0.25'; PrevToCurrentInFlightTimeJitter = '0.05' })
        $ev1 = Test-Phase4aUdpCleanResult -Case $c `
            -ServerEvidence (New-PeerEvidence -ConnectionsText $conn) `
            -ClientEvidence (New-PeerEvidence -ConnectionsText $conn -ExtraStdout $udpOk -JitterCsvRows $badQpf) `
            -ServerMeasuredQpf 24000000L -ClientMeasuredQpf 3579545L
        Assert-True (-not $ev1.Passed) 'QPF mismatch must fail'

        $udpDrop = "Total Successful Frames : 3599 (0%)`r`nTotal Dropped Frames : 1 (0%)`r`nTotal Error Frames : 0 (0%)"
        $goodQpf = @([pscustomobject]@{ SenderQpf = '24000000'; ReceiverQpf = '3579545'; RelativeInFlightTimeMs = '0.25'; PrevToCurrentInFlightTimeJitter = '0.05' })
        $ev2 = Test-Phase4aUdpCleanResult -Case $c `
            -ServerEvidence (New-PeerEvidence -ConnectionsText $conn) `
            -ClientEvidence (New-PeerEvidence -ConnectionsText $conn -ExtraStdout $udpDrop -JitterCsvRows $goodQpf) `
            -ServerMeasuredQpf 24000000L -ClientMeasuredQpf 3579545L
        Assert-True (-not $ev2.Passed) 'DroppedFrames > 0 must fail'
    }

    Invoke-TestCase 'Phase4a_UdpCleanLegacyServerEngineUsesQ22QpfAndTemplateUsesExact' {
        $srvQpf = 24000000L
        $cliQpf = 3579545L
        $legacyQ22Qpf = $srvQpf * 65536L
        $conn = '    SuccessfulConnections [1] NetworkErrors [0] ProtocolErrors [0]'
        $udpOk = "Total Successful Frames : 900 (100%)`r`nTotal Dropped Frames : 0 (0%)`r`nTotal Error Frames : 0 (0%)"
        $srvEv = New-PeerEvidence -ConnectionsText $conn

        $q22Jitter = @([pscustomobject]@{ SenderQpf = [string]$legacyQ22Qpf; ReceiverQpf = [string]$cliQpf; RelativeInFlightTimeMs = '0.25'; PrevToCurrentInFlightTimeJitter = '0.05' })
        $exactJitter = @([pscustomobject]@{ SenderQpf = [string]$srvQpf; ReceiverQpf = [string]$cliQpf; RelativeInFlightTimeMs = '0.25'; PrevToCurrentInFlightTimeJitter = '0.05' })

        $legacyCase = [pscustomobject]@{ Connections = 1; ServerEngine = 'legacy' }
        $legacyPass = Test-Phase4aUdpCleanResult -Case $legacyCase -ServerEvidence $srvEv `
            -ClientEvidence (New-PeerEvidence -ConnectionsText $conn -ExtraStdout $udpOk -JitterCsvRows $q22Jitter) `
            -ServerMeasuredQpf $srvQpf -ClientMeasuredQpf $cliQpf
        Assert-True $legacyPass.Passed "Phase 4a ServerEngine='legacy' must accept ServerMeasuredQpf * 65536L ($legacyQ22Qpf): $($legacyPass.Reason)"

        $legacyUnscaledFail = Test-Phase4aUdpCleanResult -Case $legacyCase -ServerEvidence $srvEv `
            -ClientEvidence (New-PeerEvidence -ConnectionsText $conn -ExtraStdout $udpOk -JitterCsvRows $exactJitter) `
            -ServerMeasuredQpf $srvQpf -ClientMeasuredQpf $cliQpf
        Assert-True (-not $legacyUnscaledFail.Passed) "Phase 4a ServerEngine='legacy' must reject unscaled ServerMeasuredQpf ($srvQpf)"
        Assert-True ($legacyUnscaledFail.Reason -match [string]$legacyQ22Qpf) "Expected legacy failure reason to cite Q22 QPF $legacyQ22Qpf, got '$($legacyUnscaledFail.Reason)'"

        $templateCase = [pscustomobject]@{ Connections = 1; ServerEngine = 'template' }
        $templatePass = Test-Phase4aUdpCleanResult -Case $templateCase -ServerEvidence $srvEv `
            -ClientEvidence (New-PeerEvidence -ConnectionsText $conn -ExtraStdout $udpOk -JitterCsvRows $exactJitter) `
            -ServerMeasuredQpf $srvQpf -ClientMeasuredQpf $cliQpf
        Assert-True $templatePass.Passed "Phase 4a ServerEngine='template' must accept exact ServerMeasuredQpf ($srvQpf): $($templatePass.Reason)"

        $templateScaledFail = Test-Phase4aUdpCleanResult -Case $templateCase -ServerEvidence $srvEv `
            -ClientEvidence (New-PeerEvidence -ConnectionsText $conn -ExtraStdout $udpOk -JitterCsvRows $q22Jitter) `
            -ServerMeasuredQpf $srvQpf -ClientMeasuredQpf $cliQpf
        Assert-True (-not $templateScaledFail.Passed) "Phase 4a ServerEngine='template' must reject Q22-scaled QPF ($legacyQ22Qpf)"
        Assert-True ($templateScaledFail.Reason -match [string]$srvQpf) "Expected template failure reason to cite exact QPF $srvQpf, got '$($templateScaledFail.Reason)'"
    }

    Invoke-TestCase 'Phase4b_UdpStartupOutageFatalAbortPasses' {
        $c = [pscustomobject]@{ Connections = 2 }
        $fatal = 'ctsIOPatternMediaStreamClient - issuing a FATALABORT to close the connection - have received nothing from the server'
        $udpOut = "Total Successful Frames : 0 (0%)`r`nTotal Dropped Frames : 2400 (100%)`r`nTotal Error Frames : 0 (0%)"
        $conn = '    SuccessfulConnections [0] NetworkErrors [0] ProtocolErrors [2]'
        $cli = New-PeerEvidence -TargetExit 2 -CdbExit 2 -ErrorsText $fatal -ExtraStdout $udpOut -ConnectionsText $conn
        $ev = Test-Phase4bUdpStartupOutageResult -Case $c -ClientEvidence $cli -ExpectedFinalFrame 1200
        Assert-True $ev.Passed "4b FATALABORT must pass: $($ev.Reason)"
        Assert-Equal 2400L $ev.DroppedFrames 'Expected 2400 dropped frames'
    }

    Invoke-TestCase 'Phase4b_UdpStartupOutageMissingFatalAbortFails' {
        $c = [pscustomobject]@{ Connections = 2 }
        $udpOut = "Total Successful Frames : 0 (0%)`r`nTotal Dropped Frames : 2400 (100%)`r`nTotal Error Frames : 0 (0%)"
        $conn = '    SuccessfulConnections [0] NetworkErrors [0] ProtocolErrors [2]'
        $cli = New-PeerEvidence -TargetExit 2 -CdbExit 2 -ErrorsText '' -ExtraStdout $udpOut -ConnectionsText $conn
        $ev = Test-Phase4bUdpStartupOutageResult -Case $c -ClientEvidence $cli -ExpectedFinalFrame 1200
        Assert-True (-not $ev.Passed) 'Missing FATALABORT must fail'
    }

    Invoke-TestCase 'Phase4c_UdpMidStreamOutageBoundedRecoveryPasses' {
        $c = [pscustomobject]@{ Connections = 4 }
        $srv = New-PeerEvidence
        $udpOut = "Total Successful Frames : 5700 (95%)`r`nTotal Dropped Frames : 300 (5%)`r`nTotal Error Frames : 0 (0%)"
        $cli = New-PeerEvidence -ExtraStdout $udpOut
        $ev = Test-Phase4cUdpMidStreamOutageResult -Case $c -ServerEvidence $srv -ClientEvidence $cli -MaxPossibleFrames 1500
        Assert-True $ev.Passed "4c bounded recovery must pass: $($ev.Reason)"
    }

    Invoke-TestCase 'Phase4c_UdpMidStreamOutageUnconfirmedTrafficOrAllDroppedFails' {
        $c = [pscustomobject]@{ Connections = 4 }
        $srv = New-PeerEvidence
        $udpAllDropped = "Total Successful Frames : 0 (0%)`r`nTotal Dropped Frames : 6000 (100%)`r`nTotal Error Frames : 0 (0%)"
        $ev1 = Test-Phase4cUdpMidStreamOutageResult -Case $c -ServerEvidence $srv `
            -ClientEvidence (New-PeerEvidence -ExtraStdout $udpAllDropped) -MaxPossibleFrames 1500
        Assert-True (-not $ev1.Passed) '4c with 0 successful frames / all dropped must fail'

        # Verify controller 4c pre-outage hook refuses to inject disconnect when active frame receipt is unconfirmed.
        $fix = New-ProvenanceFixture (& $nextDir)
        $fix.Options.Phase = '4'
        $ctrlRes = & {
            $script:disconnCalls = 0
            $request = [pscustomobject]@{
                RunId = 'run-4c-unconfirmed'; RunRoot = $fix.EvidenceRoot; Options = $fix.Options
                Provenance = [pscustomobject]@{
                    Builds = @{}; CompatClient = [pscustomobject]@{ Path = $fix.Options.CompatClientPath; Sha256 = $fix.Options.ExpectedCompatClientSha256 }
                    AsanTierStatus = 'NOT_RUN'; TierCoverage = 'PARTIAL'
                }
                Definition = [pscustomobject]@{ namePrefix = 'ctsRel'; guest = @{ credentialTarget = 't'; rootPath = 'C:\ctsLab' } }
                Helper = $ScriptPath; DuplexVmHelper = (Join-Path $PSScriptRoot 'ctsTraffic_DuplexVm.ps1')
                PeerHelper = (Join-Path $PSScriptRoot 'ctsTraffic_AcceptancePeer.ps1'); BlockFile = (Join-Path $fix.EvidenceRoot 'block.json')
            }
            $script:request = $request
            function Update-Phase3to5ControllerHeartbeat { param($PhaseLabel, $SubPhaseLabel, $CaseId, $CompletedCount) }
            function Write-VmJson { param($Path, $Value) }
            function Import-VmLabHelpers { param($Options) }
            function Get-CtsStoredCredential { param($Target) 'cred' }
            function Get-Phase3to5Matrix {
                [pscustomobject]@{
                    Phase3a = @(); Phase3b = @(); Phase3c = @(); Phase4a = @(); Phase4b = @(); Phase4d = @()
                    Phase5Deterministic = @(); ActivePhase5Tiers = @(); AsanTierStatus = 'NOT_RUN'; TierCoverage = 'PARTIAL'
                    Phase4c = @([pscustomobject]@{ Phase = '4'; SubPhase = '4c'; Id = 'p4c-test'; ServerFlavor = 'Release'; ClientFlavor = 'Release'
                        BitsPerSecond = 1048576L; FrameRate = 60; BufferDepth = 1; StreamLength = 25; Connections = 4; ExpectedFinalFrame = 1500; OutageMilliseconds = 100 })
                }
            }
            function Resolve-TwoVmPrivateTestNic {
                param(
                    [Parameter(Mandatory)][Alias('ClientVmId', 'ServerVmId')][guid] $VmId,
                    [string] $ExpectedSwitchName = 'ctsRel-Private-AB'
                )
                [pscustomobject]@{ Name = 'Private'; SwitchName = $ExpectedSwitchName; VMId = $VmId; Id = "n-$VmId"; MacAddress = '00155D010203' }
            }
            function Assert-VmIdentity { param($Endpoint) }
            function Assert-VmBoot { param($Endpoint) }
            function New-CtsGuestSession { param($VMName, $Channel, $Credential) @{ Session = 's'; VMName = $VMName } }
            function Remove-PSSession { param($Session, $ErrorAction) }
            function Get-VmGuestObservation { [pscustomobject]@{ Boot = 'b1'; GuestUtc = '2026-12-28T00:00:00Z'; Frequency = 24000000L; Qpc = 100L } }
            function Get-VmWerConfiguration { [pscustomobject]@{ Compliant = $true; Issues = @(); MonitoredFolders = @('C:\Dumps') } }
            function Get-VmWerDumpSnapshot { @() }
            function Invoke-CtsGuestCommand { param($GuestSession, $Operation, $ArgumentList, $ScriptBlock) if ($Operation -eq 'QueryGuestRss') { $false } }
            function Copy-CtsToGuest { param($GuestSession, $Path, $Destination) }
            function Get-Phase3to5FlavorExeInfo { param($Flavor, $Provenance) [pscustomobject]@{ ExePath = $fix.Options.CompatClientPath; ExeSha256 = $fix.Options.ExpectedCompatClientSha256; PdbPath = ''; PdbSha256 = ''; Image = 'ctsTraffic.exe'; ExtraFiles = @() } }
            function Wait-VmPortFree { param($ServerSession, $Address, $Port, $Protocol, $TimeoutSeconds) }
            function Start-Phase3to5GuestWorker { param($Endpoint, $StageRoot, $Flavor, $Role, $PhaseLabel, $SubPhaseLabel, $CaseId, $Arguments, $HardMs, [switch]$ChaosMode, [switch]$IsCompatClient) @{ Id = $Role; Role = $Role; Endpoint = $Endpoint; Directory = $fix.EvidenceRoot; LocalDirectory = $fix.EvidenceRoot; Last = [pscustomobject]@{ State = 'Running'; Crash = $false; Cleanup = 'CONFIRMED' } } }
            function Wait-Phase3to5Listener { param($ServerWorker, $Protocol, $TimeoutSeconds) }
            function Send-Phase3to5WorkerHeartbeat { param($Worker, [switch]$Stop, [switch]$TimedOut, [switch]$CaptureHangDump, [string]$Action) $Worker.Last = [pscustomobject]@{ State = 'Exited'; Crash = $false; Cleanup = 'CONFIRMED'; Reason = 'early exit' }; return $Worker.Last }
            function Stop-Phase3to5ActiveWorkers { param([switch]$TimedOut, [switch]$CaptureHangDump) $true }
            function Set-TwoVmTestNicState {
                param($Nic, [Alias('ClientSession', 'ServerSession')]$GuestSession, $TargetState, $ExpectedIpAddress)
                if ($TargetState -eq 'Disconnected') { $script:disconnCalls++ }
                [pscustomobject]@{ TargetState = $TargetState }
            }
            function Get-Phase3to5GuestIncidents { param($Credential) @() }
            $r = Invoke-Phase3to5Controller
            [pscustomobject]@{ Result = $r; DisconnCalls = $script:disconnCalls }
        }
        Assert-True ($ctrlRes.Result.StopReason -match 'before active frame receipt') "Expected pre-outage active traffic stop reason, got '$($ctrlRes.Result.StopReason)'"
        Assert-Equal 0 $ctrlRes.DisconnCalls '4c hook must never disconnect vNIC without confirmed active traffic'
    }

    Invoke-TestCase 'Debugger_ResumeMarkerMatchesOwnedJobContract' {
        Assert-Equal 'CTS_DUPLEX_INITIAL_BREAK_RESUME' $script:TwoVmResumeMarker 'Resume marker must match CtsDuplex.OwnedJob'
        $peerPath = Join-Path $PSScriptRoot 'ctsTraffic_AcceptancePeer.ps1'
        $peerText = [IO.File]::ReadAllText($peerPath)
        Assert-True ($peerText -match '\.echo CTS_DUPLEX_INITIAL_BREAK_RESUME; g') 'CtsDuplex.OwnedJob.ResumeDebuggee must emit CTS_DUPLEX_INITIAL_BREAK_RESUME'

        $okEv = New-PeerEvidence
        Assert-True $okEv.Debugger.Passed "Debugger log with canonical marker must pass: $($okEv.Debugger.Reason)"
        $staleEv = New-PeerEvidence -ResumeMarker 'CTS_TWOVM_PHASE3TO5_INITIAL_BREAK_RESUME'
        Assert-True (-not $staleEv.Debugger.Passed) 'Stale resume marker must fail debugger log validation'
    }

    Invoke-TestCase 'Debugger_NonChaosEchoedCommandsPassWhileStandaloneMarkersAndExceptionsFail' {
        $dumpCmd = ".echo $($script:TwoVmDumpStartMarker); .lastevent; .dump /ma crash.dmp; .echo $($script:TwoVmDumpEndMarker); k; q"
        $cleanLines = @(
            'Microsoft (R) Windows Debugger Version 10.0.26100.1 AMD64'
            'CommandLine: C:\debuggers\cdb.exe -snul -sins -failinc -noshell -nosqm -netsyms:no -o -y C:\sym -cf C:\run\debugger.txt C:\run\ctsTraffic.exe -Listen:*'
            'ModLoad: 00007ffb`12340000 00007ffb`123b0000   C:\WINDOWS\System32\verifier.dll'
            '(1a2c.104): Break instruction exception - code 80000003 (first chance)'
            '0:000> sxe -c ".lastevent; q" epr'
            ('0:000> sxd -c2 "{0}" *' -f $dumpCmd)
            ('0:000> sxd -c2 "{0}" av' -f $dumpCmd)
            ('0:000> sxe -c "{0}" -c2 "{0}" 0xc0000409' -f $dumpCmd)
            '0:000> sxi 0x40010008'
            '0:000> sxn av'
            '0:000> .symopt-0x40'
            '0:000> .reload /f ctsTraffic.exe'
            'ctsTraffic.pdb   (private pdb symbols)'
            "0:000> $($script:TwoVmResumeMarker)"
            'Last event: 1a2c.104: Exit process 0:1a2c, code 0'
        )
        $cleanLog = ($cleanLines -join "`r`n") + "`r`n"
        $ok = Test-TwoVmDebuggerLog -StdoutText $cleanLog -StderrText '' -ExpectedPid 0x1a2c `
            -ExpectVerifier $true -ExpectedPdbName 'ctsTraffic.pdb' -ExpectPrivatePdb $true -CdbExit 0
        Assert-True $ok.Passed "Realistic non-ChaosMode echoed sxd/sxe/CommandLine log must pass: $($ok.Reason)"
        Assert-True (-not $ok.CrashDetected) 'Echoed sxd/sxe/CommandLine must not set CrashDetected'

        foreach ($markerLine in @("0:000> $($script:TwoVmDumpStartMarker)", $script:TwoVmDumpStartMarker)) {
            $withMarker = $cleanLog.Replace('Last event:', "$markerLine`r`nLast event:")
            $failMarker = Test-TwoVmDebuggerLog -StdoutText $withMarker -StderrText '' -ExpectedPid 0x1a2c `
                -ExpectVerifier $true -ExpectedPdbName 'ctsTraffic.pdb' -ExpectPrivatePdb $true -CdbExit 0
            Assert-True (-not $failMarker.Passed) "Standalone dump marker '$markerLine' must fail"
            Assert-True $failMarker.CrashDetected "Standalone dump marker '$markerLine' must set CrashDetected"
        }

        foreach ($crashLine in @(
            '(1a2c.104): Security check failure or stack buffer overrun - code c0000409 (!!! second chance !!!)',
            'VERIFIER STOP 00000010: pid 0x1a2c: Corrupted start stamp for heap block',
            'Assertion failed: conn != nullptr, file ctsTraffic.cpp, line 42'
        )) {
            $withCrash = $cleanLog.Replace('Last event:', "$crashLine`r`nLast event:")
            $failCrash = Test-TwoVmDebuggerLog -StdoutText $withCrash -StderrText '' -ExpectedPid 0x1a2c `
                -ExpectVerifier $true -ExpectedPdbName 'ctsTraffic.pdb' -ExpectPrivatePdb $true -CdbExit 0
            Assert-True (-not $failCrash.Passed) "Real crash line '$crashLine' must fail"
            Assert-True $failCrash.CrashDetected "Real crash line '$crashLine' must set CrashDetected"
        }
    }

    Invoke-TestCase 'Debugger_ChaosModeEchoedCommandLinePassesWhileStandaloneMarkersAndExceptionsFail' {
        $chaosCmd = ".echo $($script:TwoVmChaosCrashStartMarker); .lastevent; .dump /ma crash.dmp; .echo $($script:TwoVmDumpEndMarker); .ecxr; ~*kp; q"
        $cleanChaosLines = @(
            'Microsoft (R) Windows Debugger Version 10.0.26100.1 AMD64'
            ('CommandLine: C:\debuggers\cdb.exe -g -G -o -snul -sins -failinc -noshell -nosqm -netsyms:no -y C:\sym -logo C:\run\server-cdb.log -xi 0x40010008 -xi 0x40010005 -xd cc -xd eh -xd av -xe bpe -xe asrt -xe sbo -xe vs -xe 0xc0000409 -xe 0xc0000374 -xe 0xc0000602 -c "{0}" C:\run\LaunchTarget.exe' -f $chaosCmd)
            '0:000> sxi 0x40010008'
            '0:000> sxn av'
            'ModLoad: 00007ffb`12340000 00007ffb`123b0000   C:\WINDOWS\System32\verifier.dll'
            'ctsTraffic.pdb   (private pdb symbols)'
        )
        $cleanChaosLog = ($cleanChaosLines -join "`r`n") + "`r`n"
        $ok = Test-TwoVmDebuggerLog -StdoutText $cleanChaosLog -StderrText '' -ExpectedPid 0x1a2c `
            -ExpectVerifier $true -ExpectedPdbName 'ctsTraffic.pdb' -ExpectPrivatePdb $true -CdbExit 0 -ChaosMode
        Assert-True $ok.Passed "Realistic ChaosMode CommandLine log must pass: $($ok.Reason)"
        Assert-True (-not $ok.CrashDetected) 'Authentic ChaosMode CommandLine must not set CrashDetected'

        foreach ($markerLine in @("0:000> $($script:TwoVmChaosCrashStartMarker)", $script:TwoVmChaosCrashStartMarker)) {
            $failMarker = Test-TwoVmDebuggerLog -StdoutText "$cleanChaosLog$markerLine`r`n" -StderrText '' -ExpectedPid 0x1a2c `
                -ExpectVerifier $true -ExpectedPdbName 'ctsTraffic.pdb' -ExpectPrivatePdb $true -CdbExit 0 -ChaosMode
            Assert-True (-not $failMarker.Passed) "Standalone ChaosMode marker '$markerLine' must fail"
            Assert-True $failMarker.CrashDetected "Standalone ChaosMode marker '$markerLine' must set CrashDetected"
        }

        foreach ($crashLine in @(
            '(1a2c.104): Access violation - code c0000005 (second chance)',
            'VERIFIER STOP 00000010: pid 0x1a2c: Corrupted start stamp for heap block',
            'AddressSanitizer: heap-use-after-free on address 0x00000000',
            'Assertion failed: ok',
            'FAIL_FAST_FATAL_APP_EXIT'
        )) {
            $failCrash = Test-TwoVmDebuggerLog -StdoutText "$cleanChaosLog$crashLine`r`n" -StderrText '' -ExpectedPid 0x1a2c `
                -ExpectVerifier $true -ExpectedPdbName 'ctsTraffic.pdb' -ExpectPrivatePdb $true -CdbExit 0 -ChaosMode
            Assert-True (-not $failCrash.Passed) "Real ChaosMode failure '$crashLine' must fail"
            Assert-True $failCrash.CrashDetected "Real ChaosMode failure '$crashLine' must set CrashDetected"
        }
    }

    Invoke-TestCase 'Debugger_Sec1SpoofedEchoesOnCommandLineAndSxLinesFailClosed' {
        Assert-Equal '' (Remove-KnownTwoVmCdbEchoes -Text '') 'Empty non-Chaos input must return empty string'
        Assert-Equal '' (Remove-KnownTwoVmCdbEchoes -Text '' -ChaosMode) 'Empty ChaosMode input must return empty string'

        # 1. Authentic CDB echoes pass (non-ChaosMode and ChaosMode, with/without -xi 0x40010005, quoted tokens)
        $dumpCmd = ".echo $($script:TwoVmDumpStartMarker); .lastevent; .dump /ma crash.dmp; .echo $($script:TwoVmDumpEndMarker); k; q"
        $nonChaosBase = (@(
            'Microsoft (R) Windows Debugger Version 10.0.26100.1 AMD64'
            'CommandLine: C:\debuggers\cdb.exe -snul -sins -failinc -noshell -nosqm -netsyms:no -o -y C:\sym -cf C:\run\debugger.txt C:\run\ctsTraffic.exe -Listen:*'
            'ModLoad: 00007ffb`12340000 00007ffb`123b0000   C:\WINDOWS\System32\verifier.dll'
            '(1a2c.104): Break instruction exception - code 80000003 (first chance)'
            '0:000> sxe -c ".lastevent; q" epr'
            ('0:000> sxd -c2 "{0}" 0xc000008e' -f $dumpCmd)
            ('0:000> sxd -c2 "{0}" clrn' -f $dumpCmd)
            ('0:000> sxe -c "{0}" -c2 "{0}" bpe' -f $dumpCmd)
            ('0:000> sxe -c "{0}" -c2 "{0}" 0xc0000602' -f $dumpCmd)
            'ctsTraffic.pdb   (private pdb symbols)'
            "0:000> $($script:TwoVmResumeMarker)"
            'Last event: 1a2c.104: Exit process 0:1a2c, code 0'
        ) -join "`r`n") + "`r`n"
        $nonChaosOk = Test-TwoVmDebuggerLog -StdoutText $nonChaosBase -StderrText '' -ExpectedPid 0x1a2c `
            -ExpectVerifier $true -ExpectedPdbName 'ctsTraffic.pdb' -ExpectPrivatePdb $true -CdbExit 0
        Assert-True $nonChaosOk.Passed "Authentic non-ChaosMode log must pass: $($nonChaosOk.Reason)"

        $chaosCmd = ".echo $($script:TwoVmChaosCrashStartMarker); .lastevent; .dump /ma crash.dmp; .echo $($script:TwoVmDumpEndMarker); .ecxr; ~*kp; q"
        $quotedChaosCmdLine = ('CommandLine: C:\debuggers\cdb.exe -g -G -o -y C:\sym "-xi" "0x40010008" "-xd" "cc" "-xd" "eh" "-xd" "av" "-xe" "bpe" "-xe" "asrt" "-xe" "sbo" "-xe" "vs" "-xe" "0xc0000409" "-xe" "0xc0000374" "-xe" "0xc0000602" "-c" "{0}" C:\run\LaunchTarget.exe' -f $chaosCmd)
        $quotedChaosLog = (@(
            $quotedChaosCmdLine
            'ModLoad: 00007ffb`12340000 00007ffb`123b0000   C:\WINDOWS\System32\verifier.dll'
            'ctsTraffic.pdb   (private pdb symbols)'
        ) -join "`r`n") + "`r`n"
        $quotedChaosOk = Test-TwoVmDebuggerLog -StdoutText $quotedChaosLog -StderrText '' -ExpectedPid 0x1a2c `
            -ExpectVerifier $true -ExpectedPdbName 'ctsTraffic.pdb' -ExpectPrivatePdb $true -CdbExit 0 -ChaosMode
        Assert-True $quotedChaosOk.Passed "Authentic ChaosMode quoted CommandLine without -xi 0x40010005 must pass: $($quotedChaosOk.Reason)"

        # 2. Non-ChaosMode SEC-1 bypass checks: spoofed tokens on CommandLine: and sx* lines must fail
        foreach ($tok in @('VERIFIER STOP', 'AddressSanitizer', '(second chance)', 'Assertion failed', 'FAIL_FAST', 'code 0xc0000409')) {
            $nonChaosSpoofedLines = @(
                ("CommandLine: C:\debuggers\cdb.exe -cf C:\run\debugger.txt C:\run\ctsTraffic.exe -Note `"$tok`""),
                ('0:000> sxe -c ".echo {0}" vs' -f $tok),
                ('0:000> sxd -c2 ".echo {0}" av' -f $tok),
                ('0:000> sxi {0}' -f $tok)
            )
            foreach ($spoofLine in $nonChaosSpoofedLines) {
                $withSpoof = $nonChaosBase.Replace('Last event:', "$spoofLine`r`nLast event:")
                $res = Test-TwoVmDebuggerLog -StdoutText $withSpoof -StderrText '' -ExpectedPid 0x1a2c `
                    -ExpectVerifier $true -ExpectedPdbName 'ctsTraffic.pdb' -ExpectPrivatePdb $true -CdbExit 0
                Assert-True (-not $res.Passed) "Non-ChaosMode SEC-1 spoof '$spoofLine' must fail"
                Assert-True $res.CrashDetected "Non-ChaosMode SEC-1 spoof '$spoofLine' must set CrashDetected"
            }
        }

        $tamperedNonChaosSxdLine = "0:000> sxd -c2 `".echo $($script:TwoVmDumpStartMarker)`" av"
        $tamperedSanitized = Remove-KnownTwoVmCdbEchoes -Text $tamperedNonChaosSxdLine
        Assert-True ($tamperedSanitized.IndexOf($script:TwoVmDumpStartMarker, [StringComparison]::Ordinal) -ge 0) `
            'Non-ChaosMode tampered sxd must not be stripped by Remove-KnownTwoVmCdbEchoes'

        $tamperedNonChaosSxe = $nonChaosBase.Replace('Last event:', "0:000> sxe -c `".echo VERIFIER STOP`" 0xc0000409`r`nLast event:")
        $resTampered = Test-TwoVmDebuggerLog -StdoutText $tamperedNonChaosSxe -StderrText '' -ExpectedPid 0x1a2c `
            -ExpectVerifier $true -ExpectedPdbName 'ctsTraffic.pdb' -ExpectPrivatePdb $true -CdbExit 0
        Assert-True (-not $resTampered.Passed -and $resTampered.CrashDetected) 'Non-ChaosMode tampered sxe on 0xc0000409 must not be stripped'

        # 3. ChaosMode SEC-1 bypass checks: all 7 tokens on CommandLine: and sx* lines must fail
        $authenticChaosPrefix = ('CommandLine: C:\debuggers\cdb.exe -g -G -o -y C:\sym -xi 0x40010008 -xi 0x40010005 -xd cc -xd eh -xd av -xe bpe -xe asrt -xe sbo -xe vs -xe 0xc0000409 -xe 0xc0000374 -xe 0xc0000602 -c "{0}" C:\run\LaunchTarget.exe' -f $chaosCmd)
        $chaosBaseBody = "ModLoad: 00007ffb``12340000 00007ffb``123b0000   C:\WINDOWS\System32\verifier.dll`r`nctsTraffic.pdb   (private pdb symbols)`r`n"
        $sec1Tokens = @('VERIFIER STOP', 'AddressSanitizer', '(second chance)', 'Assertion failed', 'FAIL_FAST', '0xc0000409', '0xc0000374')
        foreach ($tok in $sec1Tokens) {
            $sanitizedTrailing = Remove-KnownTwoVmCdbEchoes -Text "$authenticChaosPrefix -Tag `"$tok`"" -ChaosMode
            Assert-True ($sanitizedTrailing.IndexOf($tok, [StringComparison]::OrdinalIgnoreCase) -ge 0) `
                "Remove-KnownTwoVmCdbEchoes -ChaosMode must preserve trailing token '$tok' on CommandLine:"

            $chaosSpoofVectors = @(
                ("$authenticChaosPrefix -Tag `"$tok`"`r`n$chaosBaseBody")
                ("CommandLine: C:\debuggers\cdb.exe -c `".echo $tok`" C:\run\LaunchTarget.exe`r`n$chaosBaseBody")
                ("{0}`r`n{1}0:000> sxe -c `".echo {2}`" vs`r`n" -f $authenticChaosPrefix, $chaosBaseBody, $tok)
                ("{0}`r`n{1}0:000> sxd -c2 `".echo {2}`" av`r`n" -f $authenticChaosPrefix, $chaosBaseBody, $tok)
                ("{0}`r`n{1}0:000> sxi {2}`r`n" -f $authenticChaosPrefix, $chaosBaseBody, $tok)
                ("{0}`r`n{1}0:000> sxn {2}`r`n" -f $authenticChaosPrefix, $chaosBaseBody, $tok)
            )
            Assert-Equal 6 $chaosSpoofVectors.Count 'Expected 6 ChaosMode spoof vector strings'
            foreach ($vec in $chaosSpoofVectors) {
                $resChaos = Test-TwoVmDebuggerLog -StdoutText $vec -StderrText '' -ExpectedPid 0x1a2c `
                    -ExpectVerifier $true -ExpectedPdbName 'ctsTraffic.pdb' -ExpectPrivatePdb $true -CdbExit 0 -ChaosMode
                Assert-True (-not $resChaos.Passed) "ChaosMode SEC-1 spoof vector for '$tok' must fail: $vec"
                Assert-True $resChaos.CrashDetected "ChaosMode SEC-1 spoof vector for '$tok' must set CrashDetected"
            }
        }
    }

    Invoke-TestCase 'ProtectedPath_StrictModeCleanRunspacePassesAndRejectsUntrustedAcl' {
        $baseDir = & $nextDir
        New-TwoVmPrivateDirectory -Path $baseDir
        $privFile = Join-Path $baseDir 'sample.txt'
        [IO.File]::WriteAllText($privFile, 'ok', [Text.UTF8Encoding]::new($false))
        $assertBody = ${function:Assert-ProtectedPath}.ToString()

        $runInCleanScope = {
            param([string]$Body, [string]$TargetPath, [bool]$SearchDir)
            $iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
            $rs = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace($iss)
            $ps = [PowerShell]::Create()
            try {
                $rs.Open()
                $ps.Runspace = $rs
                $null = $ps.AddScript({
                    param($fnBody, $p, $isDir)
                    Set-StrictMode -Version Latest
                    $ErrorActionPreference = 'Stop'
                    if ($null -ne (Get-Variable -Name operatorSid -Scope Script -ErrorAction SilentlyContinue)) {
                        throw 'Clean runspace unexpectedly pre-defined $script:operatorSid'
                    }
                    if ($null -ne (Get-Command -Name Get-FileSystemAccessControl -ErrorAction SilentlyContinue)) {
                        throw 'Clean runspace unexpectedly pre-defined Get-FileSystemAccessControl'
                    }
                    $fn = [scriptblock]::Create($fnBody)
                    if ($isDir) { & $fn -Path $p -SearchDirectory } else { & $fn -Path $p }
                }).AddArgument($Body).AddArgument($TargetPath).AddArgument($SearchDir)
                $null = $ps.Invoke()
                if ($ps.Streams.Error.Count -gt 0) {
                    throw $ps.Streams.Error[0].Exception
                }
            } finally {
                $ps.Dispose()
                $rs.Dispose()
            }
        }

        & $runInCleanScope $assertBody $baseDir $true
        & $runInCleanScope $assertBody $privFile $false

        $aclSections = [Security.AccessControl.AccessControlSections]'Owner, Access'
        $aclExt = 'System.IO.FileSystemAclExtensions' -as [type]
        $dirItem = Get-Item -LiteralPath $baseDir -Force
        $acl = if ($aclExt) { $aclExt::GetAccessControl($dirItem, $aclSections) } else { $dirItem.GetAccessControl($aclSections) }
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]'S-1-1-0', 'Modify', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
        if ($aclExt) { $aclExt::SetAccessControl($dirItem, $acl) } else { $dirItem.SetAccessControl($acl) }

        Assert-ThrowsLike {
            & $runInCleanScope $assertBody $baseDir $true
        } 'Path not protected from untrusted modification' 'Clean runspace Assert-ProtectedPath must reject untrusted Everyone Modify ACE'
    }

    Invoke-TestCase 'Matrix_Phase4ConnectionsAndJitterContract' {
        $m = Get-Phase3to5Matrix -Phase '4'
        Assert-Equal 6 $m.Phase4a.Count 'Phase 4a must have 6 cases'
        foreach ($c in $m.Phase4a) {
            Assert-Equal 1 $c.Connections "Phase 4a case $($c.Id) must have Connections == 1 for -JitterFilename compatibility"
        }
        Assert-Equal 2 $m.Phase4c.Count 'Phase 4c must have 2 cases'
        foreach ($c in $m.Phase4c) {
            Assert-Equal 4 $c.Connections "Phase 4c case $($c.Id) must have Connections == 4"
        }
        $p4dUdp = @($m.Phase4d | Where-Object { $_.Protocol -eq 'udp' })
        Assert-Equal 1 $p4dUdp.Count 'Phase 4d must have 1 UDP case'
        Assert-Equal 1 $p4dUdp[0].Connections 'Phase 4d UDP case must have Connections == 1 for -JitterFilename compatibility'
        $p4dTcp = @($m.Phase4d | Where-Object { $_.Protocol -eq 'tcp' })
        Assert-Equal 1 $p4dTcp.Count 'Phase 4d must have 1 TCP case'
        Assert-Equal 8 $p4dTcp[0].Connections 'Phase 4d TCP case must have Connections == 8'

        # Verify controller arg wiring passes -JitterFilename only on Connections==1 (4a, 4d UDP) and never on 4c (Connections==4).
        $fix = New-ProvenanceFixture (& $nextDir)
        $fix.Options.Phase = '4'
        $launched = [Collections.Generic.List[object]]::new()
        $ctrlArgsOut = & {
            $request = [pscustomobject]@{
                RunId = 'run-p4-jitter'; RunRoot = $fix.EvidenceRoot; Options = $fix.Options
                Provenance = [pscustomobject]@{
                    Builds = @{ Release = @{ exe = @{ path = $fix.Options.CompatClientPath; sha256 = $fix.Options.ExpectedCompatClientSha256 }; pdb = @{ path = ''; sha256 = '' } }
                                Debug = @{ exe = @{ path = $fix.Options.CompatClientPath; sha256 = $fix.Options.ExpectedCompatClientSha256 }; pdb = @{ path = ''; sha256 = '' } } }
                    CompatClient = [pscustomobject]@{ Path = $fix.Options.CompatClientPath; Sha256 = $fix.Options.ExpectedCompatClientSha256 }
                    AsanTierStatus = 'NOT_RUN'; TierCoverage = 'PARTIAL'
                }
                Definition = [pscustomobject]@{ namePrefix = 'ctsRel'; guest = @{ credentialTarget = 't'; rootPath = 'C:\ctsLab' } }
                Helper = $ScriptPath; DuplexVmHelper = (Join-Path $PSScriptRoot 'ctsTraffic_DuplexVm.ps1')
                PeerHelper = (Join-Path $PSScriptRoot 'ctsTraffic_AcceptancePeer.ps1'); BlockFile = (Join-Path $fix.EvidenceRoot 'block.json')
            }
            $script:request = $request
            function Update-Phase3to5ControllerHeartbeat { param($PhaseLabel, $SubPhaseLabel, $CaseId, $CompletedCount) }
            function Write-VmJson { param($Path, $Value) }
            function Import-VmLabHelpers { param($Options) }
            function Get-CtsStoredCredential { param($Target) 'cred' }
            function Get-Phase3to5Matrix {
                [pscustomobject]@{
                    Phase3a = @(); Phase3b = @(); Phase3c = @(); Phase4b = @()
                    Phase5Deterministic = @(); ActivePhase5Tiers = @(); AsanTierStatus = 'NOT_RUN'; TierCoverage = 'PARTIAL'
                    Phase4a = @([pscustomobject]@{ Phase = '4'; SubPhase = '4a'; Id = 'p4a-1'; ServerFlavor = 'Release'; ClientFlavor = 'Release'; ServerEngine = 'template'; ClientEngine = 'template'; Protocol = 'udp'; BitsPerSecond = 1048576L; FrameRate = 60; BufferDepth = 1; StreamLength = 15; Connections = 1; ExpectedFinalFrame = 900 })
                    Phase4c = @([pscustomobject]@{ Phase = '4'; SubPhase = '4c'; Id = 'p4c-1'; ServerFlavor = 'Release'; ClientFlavor = 'Release'; ServerEngine = 'template'; ClientEngine = 'template'; Protocol = 'udp'; BitsPerSecond = 1048576L; FrameRate = 60; BufferDepth = 1; StreamLength = 25; Connections = 4; ExpectedFinalFrame = 1500; OutageMilliseconds = 1 })
                    Phase4d = @([pscustomobject]@{ Phase = '4'; SubPhase = '4d'; Id = 'p4d-udp'; ServerFlavor = 'Release'; ClientFlavor = 'Release'; ServerEngine = 'template'; ClientEngine = 'template'; Protocol = 'udp'; BitsPerSecond = 1048576L; FrameRate = 60; BufferDepth = 1; StreamLength = 15; Connections = 1; ExpectedFinalFrame = 900 })
                }
            }
            function Resolve-TwoVmPrivateTestNic { param([Parameter(Mandatory)][Alias('ClientVmId', 'ServerVmId')][guid]$VmId, [string]$ExpectedSwitchName) [pscustomobject]@{ Name = 'Private'; SwitchName = 'ctsRel-Private-AB'; VMId = $VmId; Id = "n-$VmId"; MacAddress = '00155D010203' } }
            function Assert-VmIdentity { param($Endpoint) }
            function Assert-VmBoot { param($Endpoint) }
            function New-CtsGuestSession { param($VMName, $Channel, $Credential) @{ Session = 's'; VMName = $VMName } }
            function Remove-PSSession { param($Session, $ErrorAction) }
            function Get-VmGuestObservation { [pscustomobject]@{ Boot = 'b1'; GuestUtc = '2026-12-28T00:00:00Z'; Frequency = 24000000L; Qpc = 100L } }
            function Get-VmWerConfiguration { [pscustomobject]@{ Compliant = $true; Issues = @(); MonitoredFolders = @('C:\Dumps') } }
            function Get-VmWerDumpSnapshot { @() }
            function Invoke-CtsGuestCommand {
                param($GuestSession, $Operation, $ArgumentList, $ScriptBlock)
                if ($Operation -eq 'QueryGuestRss') { return $false }
                if ($Operation -eq 'ReadClientUdpStatus') { return $true }
            }
            function Copy-CtsToGuest { param($GuestSession, $Path, $Destination) }
            function Get-Phase3to5FlavorExeInfo { param($Flavor, $Provenance) [pscustomobject]@{ ExePath = $fix.Options.CompatClientPath; ExeSha256 = $fix.Options.ExpectedCompatClientSha256; PdbPath = ''; PdbSha256 = ''; Image = 'ctsTraffic.exe'; ExtraFiles = @() } }
            function Wait-VmPortFree { param($ServerSession, $Address, $Port, $Protocol, $TimeoutSeconds) }
            function Start-Phase3to5GuestWorker {
                param($Endpoint, $StageRoot, $Flavor, $Role, $PhaseLabel, $SubPhaseLabel, $CaseId, $Arguments, $HardMs, [switch]$ChaosMode, [switch]$IsCompatClient)
                $launched.Add([pscustomobject]@{ SubPhase = $SubPhaseLabel; Role = $Role; Arguments = @($Arguments) })
                @{ Id = "$Role-$CaseId"; Role = $Role; Endpoint = $Endpoint; Directory = $fix.EvidenceRoot; LocalDirectory = $fix.EvidenceRoot; Polls = 0; Last = [pscustomobject]@{ State = 'Running'; Crash = $false; Cleanup = 'CONFIRMED'; Reason = '' } }
            }
            function Wait-Phase3to5Listener { param($ServerWorker, $Protocol, $TimeoutSeconds) }
            function Send-Phase3to5WorkerHeartbeat {
                param($Worker, [switch]$Stop, [switch]$TimedOut, [switch]$CaptureHangDump, [string]$Action)
                $Worker.Polls++
                if ($Stop -or $Worker.Polls -ge 2) { $Worker.Last.State = 'Exited' }
                $Worker.Last
            }
            function Stop-Phase3to5ActiveWorkers {
                param([switch]$TimedOut, [switch]$CaptureHangDump)
                foreach ($w in $script:activeWorkers) { $w.Last.State = 'Exited' }
                $true
            }
            function Receive-Phase3to5WorkerEvidence {
                param($Worker, [switch]$ChaosMode, [switch]$IsCompatClient)
                $conn1 = '    SuccessfulConnections [1] NetworkErrors [0] ProtocolErrors [0]'
                $udpClean = "Total Successful Frames : 900 (100%)`r`nTotal Dropped Frames : 0 (0%)`r`nTotal Error Frames : 0 (0%)"
                $udpDrop = "Total Successful Frames : 5700 (95%)`r`nTotal Dropped Frames : 300 (5%)`r`nTotal Error Frames : 0 (0%)"
                $jitter = @([pscustomobject]@{ SenderQpf = '24000000'; ReceiverQpf = '24000000'; RelativeInFlightTimeMs = '0.25'; PrevToCurrentInFlightTimeJitter = '0.05' })
                if ($Worker.Id -like '*p4c*') { return (New-PeerEvidence -ExtraStdout $udpDrop) }
                return (New-PeerEvidence -ConnectionsText $conn1 -ExtraStdout $udpClean -JitterCsvRows $jitter)
            }
            function Set-TwoVmTestNicState { param($Nic, [Alias('ClientSession', 'ServerSession')]$GuestSession, $TargetState, $ExpectedIpAddress) [pscustomobject]@{ TargetState = $TargetState } }
            function Get-Phase3to5GuestIncidents { param($Credential) @() }
            Invoke-Phase3to5Controller
        }
        Assert-Equal 'PASS' $ctrlArgsOut.Result "Expected PASS on simulated 4a/4c/4d run, got $($ctrlArgsOut.Result): $($ctrlArgsOut.StopReason)"
        $cli4a = @($launched | Where-Object { $_.SubPhase -eq '4a' -and $_.Role -eq 'client' })[0]
        $cli4c = @($launched | Where-Object { $_.SubPhase -eq '4c' -and $_.Role -eq 'client' })[0]
        $cli4d = @($launched | Where-Object { $_.SubPhase -eq '4d' -and $_.Role -eq 'client' })[0]
        Assert-True ('-JitterFilename:client-jitter.csv' -in $cli4a.Arguments) 'Phase 4a (Connections=1) must pass -JitterFilename:client-jitter.csv'
        Assert-True ('-JitterFilename:client-jitter.csv' -notin $cli4c.Arguments) 'Phase 4c (Connections=4) must NOT pass -JitterFilename'
        Assert-True ('-JitterFilename:client-jitter.csv' -in $cli4d.Arguments) 'Phase 4d UDP (Connections=1) must pass -JitterFilename:client-jitter.csv'
    }

    Invoke-TestCase 'Phase4b_ControllerDisconnectsServerOnlyAndRestoresInFinally' {
        $runPhase4b = {
            param([bool]$ThrowOnLaunch)
            $fix = New-ProvenanceFixture (& $nextDir)
            $fix.Options.Phase = '4'
            $nicCalls = [Collections.Generic.List[object]]::new()
            $workerLaunches = [Collections.Generic.List[object]]::new()
            $ctrlRes = & {
                $request = [pscustomobject]@{
                    RunId = 'run-4b-ctrl'; RunRoot = $fix.EvidenceRoot; Options = $fix.Options
                    Provenance = [pscustomobject]@{
                        Builds = @{ Release = @{ exe = @{ path = $fix.Options.CompatClientPath; sha256 = $fix.Options.ExpectedCompatClientSha256 }; pdb = @{ path = ''; sha256 = '' } }
                                    Debug = @{ exe = @{ path = $fix.Options.CompatClientPath; sha256 = $fix.Options.ExpectedCompatClientSha256 }; pdb = @{ path = ''; sha256 = '' } } }
                        CompatClient = [pscustomobject]@{ Path = $fix.Options.CompatClientPath; Sha256 = $fix.Options.ExpectedCompatClientSha256 }
                        AsanTierStatus = 'NOT_RUN'; TierCoverage = 'PARTIAL'
                    }
                    Definition = [pscustomobject]@{ namePrefix = 'ctsRel'; guest = @{ credentialTarget = 't'; rootPath = 'C:\ctsLab' } }
                    Helper = $ScriptPath; DuplexVmHelper = (Join-Path $PSScriptRoot 'ctsTraffic_DuplexVm.ps1')
                    PeerHelper = (Join-Path $PSScriptRoot 'ctsTraffic_AcceptancePeer.ps1'); BlockFile = (Join-Path $fix.EvidenceRoot 'block.json')
                }
                $script:request = $request
                function Update-Phase3to5ControllerHeartbeat { param($PhaseLabel, $SubPhaseLabel, $CaseId, $CompletedCount) }
                function Write-VmJson { param($Path, $Value) }
                function Import-VmLabHelpers { param($Options) }
                function Get-CtsStoredCredential { param($Target) 'cred' }
                function Get-Phase3to5Matrix {
                    [pscustomobject]@{
                        Phase3a = @(); Phase3b = @(); Phase3c = @(); Phase4a = @(); Phase4c = @(); Phase4d = @()
                        Phase5Deterministic = @(); ActivePhase5Tiers = @(); AsanTierStatus = 'NOT_RUN'; TierCoverage = 'PARTIAL'
                        Phase4b = @([pscustomobject]@{ Phase = '4'; SubPhase = '4b'; Id = 'p4b-test'; ServerFlavor = 'Release'; ClientFlavor = 'Release'
                            BitsPerSecond = 1048576L; FrameRate = 60; BufferDepth = 1; StreamLength = 20; Connections = 2; ExpectedFinalFrame = 1200 })
                    }
                }
                function Resolve-TwoVmPrivateTestNic {
                    param([Parameter(Mandatory)][Alias('ClientVmId', 'ServerVmId')][guid]$VmId, [string]$ExpectedSwitchName)
                    [pscustomobject]@{ Name = "Priv-$VmId"; SwitchName = 'ctsRel-Private-AB'; VMId = $VmId; Id = "n-$VmId"; MacAddress = '00155D010203' }
                }
                function Assert-VmIdentity { param($Endpoint) }
                function Assert-VmBoot { param($Endpoint) }
                function New-CtsGuestSession { param($VMName, $Channel, $Credential) [pscustomobject]@{ Session = "s-$VMName"; VMName = $VMName } }
                function Remove-PSSession { param($Session, $ErrorAction) }
                function Get-VmGuestObservation { [pscustomobject]@{ Boot = 'b1'; GuestUtc = '2026-12-28T00:00:00Z'; Frequency = 24000000L; Qpc = 100L } }
                function Get-VmWerConfiguration { [pscustomobject]@{ Compliant = $true; Issues = @(); MonitoredFolders = @('C:\Dumps') } }
                function Get-VmWerDumpSnapshot { @() }
                function Invoke-CtsGuestCommand { param($GuestSession, $Operation, $ArgumentList, $ScriptBlock) if ($Operation -eq 'QueryGuestRss') { $false } }
                function Copy-CtsToGuest { param($GuestSession, $Path, $Destination) }
                function Get-Phase3to5FlavorExeInfo { param($Flavor, $Provenance) [pscustomobject]@{ ExePath = $fix.Options.CompatClientPath; ExeSha256 = $fix.Options.ExpectedCompatClientSha256; PdbPath = ''; PdbSha256 = ''; Image = 'ctsTraffic.exe'; ExtraFiles = @() } }
                function Set-TwoVmTestNicState {
                    param($Nic, [Alias('ClientSession', 'ServerSession')]$GuestSession, $TargetState, $ExpectedIpAddress)
                    $nicCalls.Add([pscustomobject]@{ VMId = [guid]$Nic.VMId; SessionVm = $GuestSession.VMName; TargetState = $TargetState; ExpectedIp = $ExpectedIpAddress })
                    [pscustomobject]@{ TargetState = $TargetState }
                }
                function Start-Phase3to5GuestWorker {
                    param($Endpoint, $StageRoot, $Flavor, $Role, $PhaseLabel, $SubPhaseLabel, $CaseId, $Arguments, $HardMs, [switch]$ChaosMode, [switch]$IsCompatClient)
                    $workerLaunches.Add([pscustomobject]@{ Role = $Role; VmName = $Endpoint.Name; VmId = $Endpoint.VmId; Arguments = @($Arguments) })
                    if ($ThrowOnLaunch) { throw 'Simulated 4b client launch fault' }
                    @{ Id = 'w-4b'; Role = $Role; Endpoint = $Endpoint; Directory = $fix.EvidenceRoot; LocalDirectory = $fix.EvidenceRoot; Last = [pscustomobject]@{ State = 'Exited'; Crash = $false; Cleanup = 'CONFIRMED' } }
                }
                function Send-Phase3to5WorkerHeartbeat { param($Worker, [switch]$Stop, [switch]$TimedOut, [switch]$CaptureHangDump, [string]$Action) $Worker.Last }
                function Stop-Phase3to5ActiveWorkers { param([switch]$TimedOut, [switch]$CaptureHangDump) $true }
                function Receive-Phase3to5WorkerEvidence {
                    param($Worker, [switch]$ChaosMode, [switch]$IsCompatClient)
                    $fatal = 'ctsIOPatternMediaStreamClient - issuing a FATALABORT to close the connection - have received nothing from the server'
                    $udpOut = "Total Successful Frames : 0 (0%)`r`nTotal Dropped Frames : 2400 (100%)`r`nTotal Error Frames : 0 (0%)"
                    $conn = '    SuccessfulConnections [0] NetworkErrors [0] ProtocolErrors [2]'
                    New-PeerEvidence -TargetExit 2 -CdbExit 2 -ErrorsText $fatal -ExtraStdout $udpOut -ConnectionsText $conn
                }
                function Get-Phase3to5GuestIncidents { param($Credential) @() }
                Invoke-Phase3to5Controller
            }
            return [pscustomobject]@{ Controller = $ctrlRes; NicCalls = @($nicCalls); Launches = @($workerLaunches); ServerVmId = $fix.Options.ServerVMId; ClientVmId = $fix.Options.ClientVMId }
        }

        $ok4b = & $runPhase4b $false
        Assert-Equal 'PASS' $ok4b.Controller.Result "4b controller must pass: $($ok4b.Controller.StopReason)"
        Assert-Equal 2 $ok4b.NicCalls.Count '4b must perform exactly Disconnect then Connect on ServerVMId'
        Assert-Equal $ok4b.ServerVmId $ok4b.NicCalls[0].VMId '4b disconnect must target ServerVMId'
        Assert-Equal 'ctsRel-A' $ok4b.NicCalls[0].SessionVm '4b disconnect must target ctsRel-A session'
        Assert-Equal 'Disconnected' $ok4b.NicCalls[0].TargetState 'First 4b vNIC op must be Disconnected'
        Assert-Equal '192.168.1.1' $ok4b.NicCalls[0].ExpectedIp '4b disconnect must expect server IP 192.168.1.1'
        Assert-Equal $ok4b.ServerVmId $ok4b.NicCalls[1].VMId '4b restore must target ServerVMId'
        Assert-Equal 'Connected' $ok4b.NicCalls[1].TargetState 'Finally 4b vNIC op must restore Connected'
        Assert-Equal '192.168.1.1' $ok4b.NicCalls[1].ExpectedIp '4b restore must verify server IP 192.168.1.1'
        Assert-Equal 0 @($ok4b.NicCalls | Where-Object { $_.VMId -eq $ok4b.ClientVmId }).Count 'ClientVMId (ctsRel-B) must remain Connected/Preferred untouched'
        Assert-Equal 1 $ok4b.Launches.Count '4b must launch only 1 worker (client)'
        Assert-Equal 'client' $ok4b.Launches[0].Role '4b must launch only client role'
        Assert-Equal 'ctsRel-B' $ok4b.Launches[0].VmName '4b client worker must launch on ctsRel-B'

        $fault4b = & $runPhase4b $true
        Assert-Equal 'BLOCKED' $fault4b.Controller.Result '4b fault before completion must fail closed'
        Assert-True (@($fault4b.NicCalls | Where-Object { $_.VMId -eq $fault4b.ServerVmId -and $_.TargetState -eq 'Connected' }).Count -ge 1) '4b finally block must restore ServerVMId (ctsRel-A) to Connected even on worker launch failure'
    }

    Invoke-TestCase 'Nic_ResolveRejectsMgmtOnlyAndAmbiguousAdapters' {
        $vmId = [guid]'22222222-2222-2222-2222-222222222222'
        $srvId = [guid]'11111111-1111-1111-1111-111111111111'
        $stubAdapters = {
            function Get-VM {
                [CmdletBinding()]
                param([Parameter(Mandatory)][guid]$Id)
                [pscustomobject]@{ Id = $Id }
            }
            function Get-VMNetworkAdapter {
                [CmdletBinding()]
                param([Parameter(Mandatory)]$VM)
                @(
                    [pscustomobject]@{ Name = 'Mgmt'; SwitchName = 'ctsRel-Mgmt'; VMId = $VM.Id; Id = '1'; MacAddress = '00155D000001' },
                    [pscustomobject]@{ Name = 'Test'; SwitchName = 'ctsRel-Private-AB'; VMId = $VM.Id; Id = '2'; MacAddress = '00155D000002' }
                )
            }
        }
        $okDirect = & { . $stubAdapters; Resolve-TwoVmPrivateTestNic -VmId $vmId }
        Assert-Equal 'ctsRel-Private-AB' $okDirect.SwitchName 'Expected private adapter resolved via -VmId'
        $okClientAlias = & { . $stubAdapters; Resolve-TwoVmPrivateTestNic -ClientVmId $vmId }
        Assert-Equal 'ctsRel-Private-AB' $okClientAlias.SwitchName 'Expected private adapter resolved via -ClientVmId alias'
        $okServerAlias = & { . $stubAdapters; Resolve-TwoVmPrivateTestNic -ServerVmId $srvId }
        Assert-Equal 'ctsRel-Private-AB' $okServerAlias.SwitchName 'Expected private adapter resolved via -ServerVmId alias'

        Assert-ThrowsLike {
            & {
                function Get-VM {
                    [CmdletBinding()]
                    param([Parameter(Mandatory)][guid]$Id)
                    [pscustomobject]@{ Id = $Id }
                }
                function Get-VMNetworkAdapter {
                    [CmdletBinding()]
                    param([Parameter(Mandatory)]$VM)
                    @([pscustomobject]@{ Name = 'Mgmt'; SwitchName = 'ctsRel-Mgmt'; VMId = $VM.Id; Id = '1' })
                }
                Resolve-TwoVmPrivateTestNic -VmId $vmId
            }
        } 'Expected exactly 1 VM adapter on switch' 'Missing private adapter must throw updated error message'

        Assert-ThrowsLike {
            & {
                function Get-VM {
                    [CmdletBinding()]
                    param([Parameter(Mandatory)][guid]$Id)
                    [pscustomobject]@{ Id = $Id }
                }
                function Get-VMNetworkAdapter {
                    [CmdletBinding()]
                    param([Parameter(Mandatory)]$VM)
                    @([pscustomobject]@{ SwitchName = 'ctsRel-Private-AB'; Id = '1' }, [pscustomobject]@{ SwitchName = 'ctsRel-Private-AB'; Id = '2' })
                }
                Resolve-TwoVmPrivateTestNic -ServerVmId $srvId
            }
        } 'Expected exactly 1 VM adapter on switch' 'Ambiguous private adapters must throw updated error message'
    }

    Invoke-TestCase 'Nic_SetStateRejectsMgmtAndFailedReconnectVerification' {
        $mgmtNic = [pscustomobject]@{ SwitchName = 'ctsRel-Mgmt'; VMId = [guid]'22222222-2222-2222-2222-222222222222'; Id = '1'; MacAddress = '00155D000001' }
        Assert-ThrowsLike { Set-TwoVmTestNicState -Nic $mgmtNic -GuestSession 's' -TargetState Disconnected } 'Refusing vNIC mutation on non-private switch' 'Mgmt vNIC mutation must be refused via -GuestSession'

        $privNic = [pscustomobject]@{ SwitchName = 'ctsRel-Private-AB'; VMId = [guid]'22222222-2222-2222-2222-222222222222'; Id = '2'; MacAddress = '00155D000002' }
        $connectConfirm = [Collections.Generic.List[object]]::new()
        foreach ($aliasName in 'GuestSession', 'ClientSession', 'ServerSession') {
            Assert-ThrowsLike {
                & {
                    function Get-VM {
                        [CmdletBinding()]
                        param([Parameter(Mandatory)][guid]$Id)
                        [pscustomobject]@{ Id = $Id }
                    }
                    function Connect-VMNetworkAdapter {
                        [CmdletBinding(SupportsShouldProcess = $true)]
                        param([Parameter(Mandatory)]$VMNetworkAdapter, [Parameter(Mandatory)][string]$SwitchName)
                        $connectConfirm.Add([pscustomobject]@{
                            HasConfirm = $PSBoundParameters.ContainsKey('Confirm')
                            Confirm    = if ($PSBoundParameters.ContainsKey('Confirm')) { [bool]$PSBoundParameters['Confirm'] } else { $null }
                        })
                    }
                    function Disconnect-VMNetworkAdapter {
                        [CmdletBinding(SupportsShouldProcess = $true)]
                        param([Parameter(Mandatory)]$VMNetworkAdapter)
                    }
                    function Get-VMNetworkAdapter {
                        [CmdletBinding()]
                        param([Parameter(Mandatory)]$VM)
                        @([pscustomobject]@{ Id = '2'; SwitchName = ''; Connected = $true; VMId = $VM.Id })
                    }
                    function Invoke-CtsGuestCommand { param($GuestSession, $Operation, $ArgumentList, $ScriptBlock) throw 'Guest vNIC state Connected not confirmed within 15s' }
                    $p = @{ Nic = $privNic; TargetState = 'Connected'; $aliasName = 's' }
                    Set-TwoVmTestNicState @p
                }
            } 'not confirmed' "Failed reconnect verification via -$aliasName must fail closed"
        }
        Assert-Equal 3 $connectConfirm.Count 'Connect-VMNetworkAdapter must be invoked for all 3 session aliases'
        Assert-True (@($connectConfirm | Where-Object { $_.HasConfirm -and $_.Confirm -eq $false }).Count -eq 3) 'Connect-VMNetworkAdapter must be called with -Confirm:$false'

        $disconnectConfirm = [Collections.Generic.List[object]]::new()
        $discLiveState = @{ SwitchName = 'ctsRel-Private-AB'; Connected = $true }
        $discRes = & {
            function Get-VM {
                [CmdletBinding()]
                param([Parameter(Mandatory)][guid]$Id)
                [pscustomobject]@{ Id = $Id }
            }
            function Connect-VMNetworkAdapter {
                [CmdletBinding(SupportsShouldProcess = $true)]
                param([Parameter(Mandatory)]$VMNetworkAdapter, [Parameter(Mandatory)][string]$SwitchName)
            }
            function Disconnect-VMNetworkAdapter {
                [CmdletBinding(SupportsShouldProcess = $true)]
                param([Parameter(Mandatory)]$VMNetworkAdapter)
                $disconnectConfirm.Add([pscustomobject]@{
                    AdapterTag = if ($VMNetworkAdapter.PSObject.Properties['Tag']) { [string]$VMNetworkAdapter.Tag } else { '' }
                    HasConfirm = $PSBoundParameters.ContainsKey('Confirm')
                    Confirm    = if ($PSBoundParameters.ContainsKey('Confirm')) { [bool]$PSBoundParameters['Confirm'] } else { $null }
                })
                $discLiveState.SwitchName = ''
                $discLiveState.Connected = $false
            }
            function Get-VMNetworkAdapter {
                [CmdletBinding()]
                param([Parameter(Mandatory)]$VM)
                @([pscustomobject]@{ Id = '2'; SwitchName = $discLiveState.SwitchName; Connected = $discLiveState.Connected; VMId = $VM.Id; Tag = 'live' })
            }
            function Invoke-CtsGuestCommand { param($GuestSession, $Operation, $ArgumentList, $ScriptBlock) [pscustomobject]@{ Status = 'Disconnected'; AddressState = 'Disconnected' } }
            Set-TwoVmTestNicState -Nic $privNic -GuestSession 's' -TargetState Disconnected
        }
        Assert-Equal 'Disconnected' $discRes.TargetState 'Set-TwoVmTestNicState Disconnected must succeed with mocked Get-VM and Disconnect-VMNetworkAdapter'
        Assert-Equal 1 $disconnectConfirm.Count 'Disconnect-VMNetworkAdapter must be invoked once'
        Assert-Equal 'live' $disconnectConfirm[0].AdapterTag 'Disconnect-VMNetworkAdapter must receive the freshly queried live adapter'
        Assert-True ($disconnectConfirm[0].HasConfirm -and $disconnectConfirm[0].Confirm -eq $false) 'Disconnect-VMNetworkAdapter must be called with -Confirm:$false'
    }

    Invoke-TestCase 'Nic_SetStateReconnectsAfterDisconnectClearsSwitchNameAndValidatesLiveAdapter' {
        $vmId = [guid]'22222222-2222-2222-2222-222222222222'

        # 1) Disconnect queries and passes the freshly queried live adapter (clearing its SwitchName
        #    and Hyper-V live state to ''); subsequent Connected call re-queries Get-VMNetworkAdapter
        #    and passes the live adapter object to Connect-VMNetworkAdapter with -Confirm:$false.
        $liveState = @{ SwitchName = 'ctsRel-Private-AB'; Connected = $true }
        $disconnectCalls = [Collections.Generic.List[object]]::new()
        $connectCalls = [Collections.Generic.List[object]]::new()
        $privNic = [pscustomobject]@{
            Name       = 'Test'
            SwitchName = 'ctsRel-Private-AB'
            VMId       = $vmId
            Id         = '2'
            MacAddress = '00155D000002'
            Connected  = $true
            Tag        = 'input'
        }
        $roundTrip = & {
            function Get-VM {
                [CmdletBinding()]
                param([Parameter(Mandatory)][guid]$Id)
                [pscustomobject]@{ Id = $Id }
            }
            function Get-VMNetworkAdapter {
                [CmdletBinding()]
                param([Parameter(Mandatory)]$VM)
                @(
                    [pscustomobject]@{ Name = 'Mgmt'; SwitchName = 'ctsRel-Mgmt'; VMId = $VM.Id; Id = '1'; Connected = $true; Tag = 'mgmt' },
                    [pscustomobject]@{ Name = 'Test'; SwitchName = $liveState.SwitchName; VMId = $VM.Id; Id = '2'; MacAddress = '00155D000002'; Connected = $liveState.Connected; Tag = 'live' }
                )
            }
            function Disconnect-VMNetworkAdapter {
                [CmdletBinding(SupportsShouldProcess = $true)]
                param([Parameter(Mandatory)]$VMNetworkAdapter)
                $disconnectCalls.Add([pscustomobject]@{
                    AdapterId           = [string]$VMNetworkAdapter.Id
                    AdapterTag          = [string]$VMNetworkAdapter.Tag
                    PreDisconnectSwitch = [string]$VMNetworkAdapter.SwitchName
                    PreDisconnectState  = [bool]$VMNetworkAdapter.Connected
                    HasConfirm          = $PSBoundParameters.ContainsKey('Confirm')
                    Confirm             = if ($PSBoundParameters.ContainsKey('Confirm')) { [bool]$PSBoundParameters['Confirm'] } else { $null }
                })
                $VMNetworkAdapter.SwitchName = ''
                $VMNetworkAdapter.Connected = $false
                $liveState.SwitchName = ''
                $liveState.Connected = $false
            }
            function Connect-VMNetworkAdapter {
                [CmdletBinding(SupportsShouldProcess = $true)]
                param([Parameter(Mandatory)]$VMNetworkAdapter, [Parameter(Mandatory)][string]$SwitchName)
                $connectCalls.Add([pscustomobject]@{
                    AdapterId          = [string]$VMNetworkAdapter.Id
                    AdapterTag         = [string]$VMNetworkAdapter.Tag
                    PreConnectSwitch   = [string]$VMNetworkAdapter.SwitchName
                    PreConnectState    = [bool]$VMNetworkAdapter.Connected
                    TargetSwitch       = $SwitchName
                    HasConfirm         = $PSBoundParameters.ContainsKey('Confirm')
                    Confirm            = if ($PSBoundParameters.ContainsKey('Confirm')) { [bool]$PSBoundParameters['Confirm'] } else { $null }
                })
                $liveState.SwitchName = $SwitchName
                $liveState.Connected = $true
            }
            function Invoke-CtsGuestCommand {
                param($GuestSession, $Operation, $ArgumentList, $ScriptBlock)
                if ($ArgumentList[1] -eq 'Disconnected') {
                    return [pscustomobject]@{ Status = 'Disconnected'; AddressState = 'Disconnected' }
                }
                [pscustomobject]@{ Status = 'Up'; AddressState = 'Preferred' }
            }
            $disc = Set-TwoVmTestNicState -Nic $privNic -GuestSession 's' -TargetState Disconnected -ExpectedIpAddress '192.168.1.1'
            $conn = Set-TwoVmTestNicState -Nic $privNic -GuestSession 's' -TargetState Connected -ExpectedIpAddress '192.168.1.1'
            [pscustomobject]@{ Disc = $disc; Conn = $conn }
        }
        Assert-Equal 'ctsRel-Private-AB' $privNic.SwitchName 'Input $privNic must remain unmutated when Disconnect-VMNetworkAdapter receives live adapter'
        Assert-Equal 1 $disconnectCalls.Count 'Disconnect-VMNetworkAdapter must be invoked once'
        Assert-Equal 'live' $disconnectCalls[0].AdapterTag 'Disconnect-VMNetworkAdapter must receive the freshly queried live adapter, not stale input'
        Assert-Equal 'ctsRel-Private-AB' $disconnectCalls[0].PreDisconnectSwitch 'Live adapter pre-disconnect SwitchName must be private switch'
        Assert-Equal $true $disconnectCalls[0].PreDisconnectState 'Live adapter pre-disconnect Connected must be true'
        Assert-True ($disconnectCalls[0].HasConfirm -and $disconnectCalls[0].Confirm -eq $false) 'Disconnect-VMNetworkAdapter must pass -Confirm:$false'
        Assert-Equal 'Disconnected' $roundTrip.Disc.TargetState 'Disconnect step must return Disconnected'
        Assert-Equal 'Connected' $roundTrip.Conn.TargetState 'Reconnect after live disconnect cleared SwitchName must succeed'
        Assert-Equal 'Up' $roundTrip.Conn.GuestStatus 'Reconnect must report guest Up status'
        Assert-Equal 'Preferred' $roundTrip.Conn.AddressState 'Reconnect must report Preferred IP state'
        Assert-Equal 1 $connectCalls.Count 'Connect-VMNetworkAdapter must be invoked once on reconnect'
        Assert-Equal 'live' $connectCalls[0].AdapterTag 'Connect-VMNetworkAdapter must receive the freshly queried live adapter, not stale input'
        Assert-Equal '' $connectCalls[0].PreConnectSwitch 'Live adapter pre-connect SwitchName must be empty after disconnect'
        Assert-Equal $false $connectCalls[0].PreConnectState 'Live adapter pre-connect Connected must be false'
        Assert-Equal 'ctsRel-Private-AB' $connectCalls[0].TargetSwitch 'Connect-VMNetworkAdapter must reconnect to private switch'
        Assert-True ($connectCalls[0].HasConfirm -and $connectCalls[0].Confirm -eq $false) 'Connect-VMNetworkAdapter must pass -Confirm:$false'

        # 2) Stale input with SwitchName='ctsRel-Private-AB' + input omitting SwitchName property must both
        #    re-query live adapter and pass the live object to Connect-VMNetworkAdapter under StrictMode.
        $staleNic = [pscustomobject]@{ SwitchName = 'ctsRel-Private-AB'; VMId = $vmId; Id = '2'; MacAddress = '00155D000002'; Tag = 'stale' }
        $noPropNic = [pscustomobject]@{ VMId = $vmId; Id = '2'; MacAddress = '00155D000002'; Tag = 'noprop' }
        foreach ($inputNic in $staleNic, $noPropNic) {
            $liveState = @{ SwitchName = ''; Connected = $false }
            $connectCalls.Clear()
            $res = & {
                function Get-VM { [CmdletBinding()] param([Parameter(Mandatory)][guid]$Id) [pscustomobject]@{ Id = $Id } }
                function Get-VMNetworkAdapter {
                    [CmdletBinding()] param([Parameter(Mandatory)]$VM)
                    @([pscustomobject]@{ Id = '2'; SwitchName = $liveState.SwitchName; Connected = $liveState.Connected; VMId = $VM.Id; Tag = 'live' })
                }
                function Connect-VMNetworkAdapter {
                    [CmdletBinding(SupportsShouldProcess = $true)]
                    param([Parameter(Mandatory)]$VMNetworkAdapter, [Parameter(Mandatory)][string]$SwitchName)
                    $connectCalls.Add([pscustomobject]@{ AdapterTag = [string]$VMNetworkAdapter.Tag })
                    $liveState.SwitchName = $SwitchName
                    $liveState.Connected = $true
                }
                function Invoke-CtsGuestCommand { param($GuestSession, $Operation, $ArgumentList, $ScriptBlock) [pscustomobject]@{ Status = 'Up'; AddressState = 'Preferred' } }
                Set-TwoVmTestNicState -Nic $inputNic -GuestSession 's' -TargetState Connected -ExpectedIpAddress '192.168.1.2'
            }
            Assert-Equal 'Connected' $res.TargetState "Reconnect must succeed for $($inputNic.Tag) input"
            Assert-Equal 1 $connectCalls.Count "Connect-VMNetworkAdapter must run once for $($inputNic.Tag) input"
            Assert-Equal 'live' $connectCalls[0].AdapterTag "Connect-VMNetworkAdapter must pass live adapter for $($inputNic.Tag) input"
        }

        # 3) Discriminating negative guards:
        #    - Disconnected rejects empty SwitchName
        #    - Connected rejects non-private input SwitchName (OtherSwitch)
        #    - Connected rejects non-private live SwitchName (ctsRel-Mgmt / OtherSwitch) even if input SwitchName is ''
        #    - Connected throws when live Get-VMNetworkAdapter matches 0 or 2 adapters for $nicId
        $emptyDiscNic = [pscustomobject]@{ SwitchName = ''; VMId = $vmId; Id = '2'; MacAddress = '00155D000002' }
        Assert-ThrowsLike {
            & {
                function Get-VM { [CmdletBinding()] param([Parameter(Mandatory)][guid]$Id) [pscustomobject]@{ Id = $Id } }
                function Get-VMNetworkAdapter {
                    [CmdletBinding()] param([Parameter(Mandatory)]$VM)
                    @([pscustomobject]@{ Id = '2'; SwitchName = ''; Connected = $false; VMId = $VM.Id })
                }
                function Disconnect-VMNetworkAdapter { [CmdletBinding(SupportsShouldProcess = $true)] param([Parameter(Mandatory)]$VMNetworkAdapter) throw 'Should not disconnect empty live SwitchName' }
                Set-TwoVmTestNicState -Nic $emptyDiscNic -GuestSession 's' -TargetState Disconnected
            }
        } 'Refusing vNIC mutation on non-private switch' 'Disconnected must refuse when live adapter has empty SwitchName'

        $otherInputNic = [pscustomobject]@{ SwitchName = 'OtherSwitch'; VMId = $vmId; Id = '2'; MacAddress = '00155D000002' }
        Assert-ThrowsLike {
            & {
                function Connect-VMNetworkAdapter { [CmdletBinding(SupportsShouldProcess = $true)] param([Parameter(Mandatory)]$VMNetworkAdapter, [Parameter(Mandatory)][string]$SwitchName) throw 'Should not connect OtherSwitch' }
                Set-TwoVmTestNicState -Nic $otherInputNic -GuestSession 's' -TargetState Connected
            }
        } 'Refusing vNIC mutation on non-private switch' 'Connected must refuse input adapter on OtherSwitch'

        foreach ($badLiveSwitch in 'ctsRel-Mgmt', 'OtherSwitch') {
            Assert-ThrowsLike {
                & {
                    function Get-VM { [CmdletBinding()] param([Parameter(Mandatory)][guid]$Id) [pscustomobject]@{ Id = $Id } }
                    function Get-VMNetworkAdapter {
                        [CmdletBinding()] param([Parameter(Mandatory)]$VM)
                        @([pscustomobject]@{ Id = '2'; SwitchName = $badLiveSwitch; Connected = $true; VMId = $VM.Id })
                    }
                    function Connect-VMNetworkAdapter { [CmdletBinding(SupportsShouldProcess = $true)] param([Parameter(Mandatory)]$VMNetworkAdapter, [Parameter(Mandatory)][string]$SwitchName) throw 'Should not connect bad live switch' }
                    Set-TwoVmTestNicState -Nic $emptyDiscNic -GuestSession 's' -TargetState Connected
                }
            } 'Refusing vNIC mutation on non-private switch' "Connected must refuse live adapter on non-private switch '$badLiveSwitch'"
        }

        foreach ($liveList in @(
            @(),
            @([pscustomobject]@{ Id = '2'; SwitchName = ''; VMId = $vmId }, [pscustomobject]@{ Id = '2'; SwitchName = ''; VMId = $vmId })
        )) {
            Assert-ThrowsLike {
                & {
                    function Get-VM { [CmdletBinding()] param([Parameter(Mandatory)][guid]$Id) [pscustomobject]@{ Id = $Id } }
                    function Get-VMNetworkAdapter { [CmdletBinding()] param([Parameter(Mandatory)]$VM) $liveList }
                    function Connect-VMNetworkAdapter { [CmdletBinding(SupportsShouldProcess = $true)] param([Parameter(Mandatory)]$VMNetworkAdapter, [Parameter(Mandatory)][string]$SwitchName) throw 'Should not connect wrong live count' }
                    Set-TwoVmTestNicState -Nic $emptyDiscNic -GuestSession 's' -TargetState Connected
                }
            } 'Expected exactly 1 live VM adapter with Id' 'Connected must fail when live adapter count != 1'
        }
    }

    Invoke-TestCase 'Nic_SetStateSupportsTwoCycleToggleAndLiveDisconnectedGuards' {
        $vmId = [guid]'22222222-2222-2222-2222-222222222222'

        # 1) Two-cycle Disconnected -> Connected -> Disconnected -> Connected on the same $Nic object
        #    with $Nic.SwitchName cleared to '' after cycle 1 while live adapter is reconnected.
        $liveState = @{ SwitchName = 'ctsRel-Private-AB'; Connected = $true }
        $opLog = [Collections.Generic.List[object]]::new()
        $nic = [pscustomobject]@{
            Name       = 'Test'
            SwitchName = 'ctsRel-Private-AB'
            VMId       = $vmId
            Id         = '2'
            MacAddress = '00155D000002'
            Connected  = $true
            Tag        = 'input'
        }
        $cycles = & {
            function Get-VM {
                [CmdletBinding()]
                param([Parameter(Mandatory)][guid]$Id)
                [pscustomobject]@{ Id = $Id }
            }
            function Get-VMNetworkAdapter {
                [CmdletBinding()]
                param([Parameter(Mandatory)]$VM)
                @(
                    [pscustomobject]@{ Name = 'Mgmt'; SwitchName = 'ctsRel-Mgmt'; VMId = $VM.Id; Id = '1'; Connected = $true; Tag = 'mgmt' },
                    [pscustomobject]@{ Name = 'Test'; SwitchName = $liveState.SwitchName; VMId = $VM.Id; Id = '2'; MacAddress = '00155D000002'; Connected = $liveState.Connected; Tag = 'live' }
                )
            }
            function Disconnect-VMNetworkAdapter {
                [CmdletBinding(SupportsShouldProcess = $true)]
                param([Parameter(Mandatory)]$VMNetworkAdapter)
                $opLog.Add([pscustomobject]@{
                    Op           = 'Disconnect'
                    AdapterTag   = [string]$VMNetworkAdapter.Tag
                    PreSwitch    = [string]$VMNetworkAdapter.SwitchName
                    PreConnected = [bool]$VMNetworkAdapter.Connected
                    HasConfirm   = $PSBoundParameters.ContainsKey('Confirm')
                    Confirm      = if ($PSBoundParameters.ContainsKey('Confirm')) { [bool]$PSBoundParameters['Confirm'] } else { $null }
                })
                $VMNetworkAdapter.SwitchName = ''
                $VMNetworkAdapter.Connected = $false
                $liveState.SwitchName = ''
                $liveState.Connected = $false
            }
            function Connect-VMNetworkAdapter {
                [CmdletBinding(SupportsShouldProcess = $true)]
                param([Parameter(Mandatory)]$VMNetworkAdapter, [Parameter(Mandatory)][string]$SwitchName)
                $opLog.Add([pscustomobject]@{
                    Op           = 'Connect'
                    AdapterTag   = [string]$VMNetworkAdapter.Tag
                    PreSwitch    = [string]$VMNetworkAdapter.SwitchName
                    PreConnected = [bool]$VMNetworkAdapter.Connected
                    TargetSwitch = $SwitchName
                    HasConfirm   = $PSBoundParameters.ContainsKey('Confirm')
                    Confirm      = if ($PSBoundParameters.ContainsKey('Confirm')) { [bool]$PSBoundParameters['Confirm'] } else { $null }
                })
                $liveState.SwitchName = $SwitchName
                $liveState.Connected = $true
            }
            function Invoke-CtsGuestCommand {
                param($GuestSession, $Operation, $ArgumentList, $ScriptBlock)
                if ($ArgumentList[1] -eq 'Disconnected') {
                    return [pscustomobject]@{ Status = 'Disconnected'; AddressState = 'Disconnected' }
                }
                [pscustomobject]@{ Status = 'Up'; AddressState = 'Preferred' }
            }

            $c1Disc = Set-TwoVmTestNicState -Nic $nic -GuestSession 's' -TargetState Disconnected -ExpectedIpAddress '192.168.1.1'
            $nic.SwitchName = ''
            $c1Conn = Set-TwoVmTestNicState -Nic $nic -GuestSession 's' -TargetState Connected -ExpectedIpAddress '192.168.1.1'
            $c2Disc = Set-TwoVmTestNicState -Nic $nic -GuestSession 's' -TargetState Disconnected -ExpectedIpAddress '192.168.1.1'
            $c2Conn = Set-TwoVmTestNicState -Nic $nic -GuestSession 's' -TargetState Connected -ExpectedIpAddress '192.168.1.1'
            @($c1Disc, $c1Conn, $c2Disc, $c2Conn)
        }
        Assert-Equal 'Disconnected' $cycles[0].TargetState 'Cycle 1 Disconnected must succeed'
        Assert-Equal 'Connected' $cycles[1].TargetState 'Cycle 1 Connected with cleared $Nic.SwitchName must succeed'
        Assert-Equal 'Disconnected' $cycles[2].TargetState 'Cycle 2 Disconnected with cleared $Nic.SwitchName and reconnected live adapter must succeed'
        Assert-Equal 'Connected' $cycles[3].TargetState 'Cycle 2 Connected on same $Nic must succeed'
        Assert-Equal '' $nic.SwitchName 'Caller $Nic.SwitchName remains cleared while live adapter tracks reconnects'
        Assert-Equal 'ctsRel-Private-AB' $liveState.SwitchName 'Live adapter must end on private switch'
        Assert-Equal $true $liveState.Connected 'Live adapter must end Connected'
        Assert-Equal 4 $opLog.Count 'Two-cycle toggle must perform 4 adapter mutations'
        Assert-Equal 'Disconnect,Connect,Disconnect,Connect' (($opLog | ForEach-Object { $_.Op }) -join ',') 'Expected Disconnect->Connect->Disconnect->Connect sequence'
        foreach ($entry in $opLog) {
            Assert-Equal 'live' $entry.AdapterTag "$($entry.Op) must receive freshly queried live adapter"
            Assert-True ($entry.HasConfirm -and $entry.Confirm -eq $false) "$($entry.Op) must pass -Confirm:`$false"
        }
        Assert-Equal 'ctsRel-Private-AB' $opLog[0].PreSwitch 'Cycle 1 Disconnect must observe live private switch'
        Assert-Equal '' $opLog[1].PreSwitch 'Cycle 1 Connect must observe empty live switch'
        Assert-Equal 'ctsRel-Private-AB' $opLog[2].PreSwitch 'Cycle 2 Disconnect must observe live reconnected private switch'
        Assert-Equal '' $opLog[3].PreSwitch 'Cycle 2 Connect must observe empty live switch'

        # 2) Disconnected fails closed on invalid live adapter states even when $Nic has valid private SwitchName.
        $stalePrivNic = [pscustomobject]@{ SwitchName = 'ctsRel-Private-AB'; VMId = $vmId; Id = '2'; MacAddress = '00155D000002' }
        foreach ($badLiveSwitch in '', 'ctsRel-Mgmt', 'OtherSwitch') {
            Assert-ThrowsLike {
                & {
                    function Get-VM { [CmdletBinding()] param([Parameter(Mandatory)][guid]$Id) [pscustomobject]@{ Id = $Id } }
                    function Get-VMNetworkAdapter {
                        [CmdletBinding()] param([Parameter(Mandatory)]$VM)
                        @([pscustomobject]@{ Id = '2'; SwitchName = $badLiveSwitch; Connected = ($badLiveSwitch -ne ''); VMId = $VM.Id })
                    }
                    function Disconnect-VMNetworkAdapter { [CmdletBinding(SupportsShouldProcess = $true)] param([Parameter(Mandatory)]$VMNetworkAdapter) throw "Should not disconnect live switch '$badLiveSwitch'" }
                    Set-TwoVmTestNicState -Nic $stalePrivNic -GuestSession 's' -TargetState Disconnected
                }
            } 'Refusing vNIC mutation on non-private switch' "Disconnected must fail closed when live adapter has SwitchName '$badLiveSwitch'"
        }

        foreach ($liveList in @(
            @(),
            @([pscustomobject]@{ Id = '2'; SwitchName = 'ctsRel-Private-AB'; VMId = $vmId }, [pscustomobject]@{ Id = '2'; SwitchName = 'ctsRel-Private-AB'; VMId = $vmId })
        )) {
            Assert-ThrowsLike {
                & {
                    function Get-VM { [CmdletBinding()] param([Parameter(Mandatory)][guid]$Id) [pscustomobject]@{ Id = $Id } }
                    function Get-VMNetworkAdapter { [CmdletBinding()] param([Parameter(Mandatory)]$VM) $liveList }
                    function Disconnect-VMNetworkAdapter { [CmdletBinding(SupportsShouldProcess = $true)] param([Parameter(Mandatory)]$VMNetworkAdapter) throw 'Should not disconnect wrong live count' }
                    Set-TwoVmTestNicState -Nic $stalePrivNic -GuestSession 's' -TargetState Disconnected
                }
            } 'Expected exactly 1 live VM adapter with Id' 'Disconnected must fail closed when live adapter count != 1'
        }
    }

    Invoke-TestCase 'GuestIncidents_StrictModeUsesControllerHeartbeatWhenBootChanges' {
        $incDir = & $nextDir
        $null = New-Item -ItemType Directory -Path $incDir -Force
        $incOut = @(& {
            Set-StrictMode -Version Latest
            $script:p35Seq = 0
            $script:p35Phase = 'Phase3'
            $script:p35SubPhase = '3a'
            $script:p35CaseId = 'case-1'
            $script:p35Completed = 1
            $script:request = [pscustomobject]@{
                RunId     = 'run-incidents'
                RunRoot   = $incDir
                BlockFile = (Join-Path $incDir 'launch-block.json')
                Options   = [pscustomobject]@{ MinFreeGiB = 1 }
            }
            $script:endpoints = @(
                @{ Name = 'ctsRel-A'; VmId = '11111111-1111-1111-1111-111111111111'; Boot = '100'; AdmittedUtc = '2026-12-28T00:00:00Z' }
            )
            function Update-VmController { throw 'Update-VmController must never be called by Get-Phase3to5GuestIncidents' }
            function Assert-VmIdentity { param($Endpoint) }
            function Assert-VmBoot { param($Endpoint) throw 'Guest boot tick mismatch' }
            function New-PSSession { param($VMId, $Credential, $ErrorAction) [pscustomobject]@{ Id = 1 } }
            function Invoke-Command {
                param($Session, $ErrorAction, $ArgumentList, $ScriptBlock)
                [pscustomobject]@{ Boot = '200'; Bugchecks = @(); EventLogError = $null }
            }
            function Remove-PSSession { param($Session, $ErrorAction) }
            @(Get-Phase3to5GuestIncidents 'cred')
        })
        Assert-Equal 1 $incOut.Count 'Expected 1 guest reboot incident'
        Assert-Equal 'REBOOT_UNCLASSIFIED' $incOut[0].Kind "Expected REBOOT_UNCLASSIFIED instead of $($incOut[0].Kind)"
        Assert-Equal '100' $incOut[0].OriginalBoot 'Expected OriginalBoot=100'
        Assert-Equal '200' $incOut[0].ObservedBoot 'Expected ObservedBoot=200'
        Assert-True (Test-Path -LiteralPath (Join-Path $incDir 'controller-heartbeat.json') -PathType Leaf) 'Update-Phase3to5ControllerHeartbeat must write controller-heartbeat.json'
        $hb = Get-Content -LiteralPath (Join-Path $incDir 'controller-heartbeat.json') -Raw | ConvertFrom-Json
        Assert-Equal 1 ([int]$hb.Sequence) 'Controller heartbeat sequence must increment cleanly'
    }

    Invoke-TestCase 'Evaluators_EmptyStdoutNullSummaryFailCleanlyUnderStrictMode' {
        Set-StrictMode -Version Latest
        $dbgPass0 = [pscustomobject]@{ Passed = $true; Reason = ''; TargetExit = 0; VerifierLoaded = $true; PrivatePdbLoaded = $true }
        $dbgPass2 = [pscustomobject]@{ Passed = $true; Reason = ''; TargetExit = 2; VerifierLoaded = $false; PrivatePdbLoaded = $true }
        $evEmpty0 = [pscustomobject]@{ Debugger = $dbgPass0; StdoutText = ''; StderrText = ''; ErrorsText = ''; ConnectionsText = '' }
        $evEmpty4b = [pscustomobject]@{
            Debugger        = $dbgPass2
            StdoutText      = ''
            StderrText      = ''
            ErrorsText      = 'ctsIOPatternMediaStreamClient - issuing a FATALABORT to close the connection - have received nothing from the server'
            ConnectionsText = ''
        }

        $r3c = Test-Phase3cAcceptExResult -Case ([pscustomobject]@{ ExpectedTotalConnections = 4096L }) -ServerEvidence $evEmpty0 -ClientEvidence $evEmpty0
        Assert-True (-not $r3c.Passed) '3c with empty stdout / null summary must fail'
        Assert-True ($r3c.Reason -match 'missing') "3c reason must report missing summary, got '$($r3c.Reason)'"

        $r4b = Test-Phase4bUdpStartupOutageResult -Case ([pscustomobject]@{ Connections = 2 }) -ClientEvidence $evEmpty4b -ExpectedFinalFrame 1200
        Assert-True (-not $r4b.Passed) '4b with empty stdout / null UDP summary must fail'
        Assert-True ($r4b.Reason -match 'Success=missing Dropped=missing') "4b reason must report missing UDP counters, got '$($r4b.Reason)'"

        $r4c = Test-Phase4cUdpMidStreamOutageResult -Case ([pscustomobject]@{ Connections = 4 }) -ServerEvidence $evEmpty0 -ClientEvidence $evEmpty0 -MaxPossibleFrames 1500
        Assert-True (-not $r4c.Passed) '4c with empty stdout / null UDP summary must fail'
        Assert-True ($r4c.Reason -match 'S=missing D=missing E=missing') "4c reason must report missing UDP counters, got '$($r4c.Reason)'"
    }

    Invoke-TestCase 'Evidence_ReceiveReadsHangCdbLogAndHangDump' {
        $evDir = & $nextDir
        $workerDir = Join-Path $evDir 'worker-local'
        $null = New-Item -ItemType Directory -Path $workerDir -Force

        $hangCdbContent = "=== CDB_HANG_DUMP_START ===`r`n~*kp`r`n"
        $artifacts = @()
        foreach ($item in @(
            @{ Name = 'server_hang_cdb.log'; Content = $hangCdbContent },
            @{ Name = 'server_hang.dmp'; Content = 'MDMP-STUB' },
            @{ Name = 'server_target.pid'; Content = '4321' },
            @{ Name = 'server-cdb.log'; Content = '' },
            @{ Name = 'server-stdout.log'; Content = '' },
            @{ Name = 'server-stderr.log'; Content = '' }
        )) {
            $p = Join-Path $workerDir $item.Name
            $h = New-Sha256TextFile $p $item.Content
            $artifacts += [pscustomobject]@{ Name = $item.Name; Bytes = (Get-Item -LiteralPath $p).Length; SHA256 = $h }
        }

        $receiptObj = [ordered]@{
            RunId = 'run-ev'; WorkerId = 'w-srv'; VmId = '11111111-1111-1111-1111-111111111111'; Boot = 'b1'
            Cleanup = 'CONFIRMED'; ProcessIdentity = @{ Pid = 4321 }; CdbExit = 0; Artifacts = $artifacts
        }
        $null = New-Sha256TextFile (Join-Path $workerDir 'result.json') ($receiptObj | ConvertTo-Json -Depth 5)

        $collected = & {
            $script:request = [pscustomobject]@{ RunId = 'run-ev' }
            function Update-Phase3to5ControllerHeartbeat {}
            function Copy-CtsFromGuest { param($GuestSession, $Path, $Destination) }
            $worker = [pscustomobject]@{
                Id             = 'w-srv'
                Role           = 'server'
                Flavor         = 'Release'
                Directory      = 'C:\guest\w-srv'
                LocalDirectory = $workerDir
                Endpoint       = [pscustomobject]@{
                    VmId    = '11111111-1111-1111-1111-111111111111'
                    Boot    = 'b1'
                    Session = 's'
                    Stages  = @{ Release = [pscustomobject]@{ Verifier = $false; Pdb = '' } }
                }
                Last           = [pscustomobject]@{ State = 'Exited'; Cleanup = 'CONFIRMED'; Artifacts = $artifacts }
                Collected      = $null
            }
            Receive-Phase3to5WorkerEvidence -Worker $worker -ChaosMode
        }

        Assert-True ($collected.HangCdbText -match 'CDB_HANG_DUMP_START') "Expected server_hang_cdb.log contents in HangCdbText, got '$($collected.HangCdbText)'"
        Assert-True $collected.HasHangDump 'Expected HasHangDump = $true'
        Assert-True $collected.PidRecorded 'Expected PidRecorded = $true'
    }

    Invoke-TestCase 'WerConfig_ChecksRequiredImagesDumpTypeAndProtectedFolder' {
        $werBase = & $nextDir
        $goodDumpDir = Join-Path $werBase 'good-dumps'
        $badDumpDir = Join-Path $werBase 'bad-dumps'
        New-TwoVmPrivateDirectory -Path $goodDumpDir
        New-TwoVmPrivateDirectory -Path $badDumpDir
        $aclSections = [Security.AccessControl.AccessControlSections]'Owner, Access'
        $aclExt = 'System.IO.FileSystemAclExtensions' -as [type]
        $badItem = Get-Item -LiteralPath $badDumpDir -Force
        $badAcl = if ($aclExt) { $aclExt::GetAccessControl($badItem, $aclSections) } else { $badItem.GetAccessControl($aclSections) }
        $badAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]'S-1-1-0', 'Modify', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
        if ($aclExt) { $aclExt::SetAccessControl($badItem, $badAcl) } else { $badItem.SetAccessControl($badAcl) }

        $invokeWerWithRegistryStub = {
            param([hashtable]$RegMap)
            & {
                function Invoke-CtsGuestCommand {
                    param($GuestSession, $Operation, $ArgumentList, $ScriptBlock)
                    $basePrefix = 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps'
                    function Test-Path {
                        param([string]$LiteralPath, [string]$PathType)
                        if ($LiteralPath.StartsWith($basePrefix, [StringComparison]::OrdinalIgnoreCase)) {
                            return $RegMap.ContainsKey($LiteralPath)
                        }
                        if ($PSBoundParameters.ContainsKey('PathType')) {
                            return (Microsoft.PowerShell.Management\Test-Path -LiteralPath $LiteralPath -PathType $PathType)
                        }
                        return (Microsoft.PowerShell.Management\Test-Path -LiteralPath $LiteralPath)
                    }
                    function Get-ItemProperty {
                        param([string]$LiteralPath, $ErrorAction)
                        if ($LiteralPath.StartsWith($basePrefix, [StringComparison]::OrdinalIgnoreCase)) {
                            if (-not $RegMap.ContainsKey($LiteralPath)) { throw "Missing simulated registry key: $LiteralPath" }
                            return $RegMap[$LiteralPath]
                        }
                        return (Microsoft.PowerShell.Management\Get-ItemProperty -LiteralPath $LiteralPath -ErrorAction:$ErrorAction)
                    }
                    & $ScriptBlock @ArgumentList
                }
                Get-VmWerConfiguration -Session 'stub'
            }
        }

        $baseKey = 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps'
        $validMap = @{
            (Join-Path $baseKey 'svchost.exe')             = [pscustomobject]@{ DumpFolder = $goodDumpDir; DumpType = 2; DumpCount = 10 }
            (Join-Path $baseKey 'ctsTraffic.exe')          = [pscustomobject]@{ DumpFolder = $goodDumpDir; DumpType = 2; DumpCount = 10 }
            (Join-Path $baseKey 'ctstraffic_verifier.exe') = [pscustomobject]@{ DumpFolder = $goodDumpDir; DumpType = 2; DumpCount = 10 }
        }
        $okWer = & $invokeWerWithRegistryStub $validMap
        Assert-True $okWer.Compliant "Valid WER config must be compliant: $($okWer.Issues -join '; ')"
        Assert-Equal 3 $okWer.Images.Count 'Expected 3 WER image entries checked'
        foreach ($expectedImg in 'svchost.exe', 'ctsTraffic.exe', 'ctstraffic_verifier.exe') {
            Assert-True ($expectedImg -in @($okWer.Images | ForEach-Object { $_.Image })) "Expected $expectedImg in WER check"
        }
        Assert-True ($goodDumpDir -in $okWer.MonitoredFolders) 'Protected DumpFolder must be in MonitoredFolders'

        $missingVerifierMap = $validMap.Clone()
        $missingVerifierMap.Remove((Join-Path $baseKey 'ctstraffic_verifier.exe'))
        $rMissing = & $invokeWerWithRegistryStub $missingVerifierMap
        Assert-True (-not $rMissing.Compliant) 'Missing ctstraffic_verifier.exe WER subkey must fail'
        Assert-True (($rMissing.Issues -join '; ') -match 'ctstraffic_verifier\.exe') 'Issues must name missing ctstraffic_verifier.exe'

        $badDumpTypeMap = $validMap.Clone()
        $badDumpTypeMap[(Join-Path $baseKey 'ctsTraffic.exe')] = [pscustomobject]@{ DumpFolder = $goodDumpDir; DumpType = 1 }
        $rBadType = & $invokeWerWithRegistryStub $badDumpTypeMap
        Assert-True (-not $rBadType.Compliant) 'DumpType != 2 must fail'
        Assert-True (($rBadType.Issues -join '; ') -match 'DumpType for ctsTraffic\.exe') 'Issues must report non-2 DumpType'

        $untrustedFolderMap = $validMap.Clone()
        $untrustedFolderMap[(Join-Path $baseKey 'svchost.exe')] = [pscustomobject]@{ DumpFolder = $badDumpDir; DumpType = 2 }
        $rUntrusted = & $invokeWerWithRegistryStub $untrustedFolderMap
        Assert-True (-not $rUntrusted.Compliant) 'Untrusted DumpFolder ACL must fail'
        Assert-True (($rUntrusted.Issues -join '; ') -match 'svchost\.exe.*untrusted') 'Issues must report untrusted DumpFolder on svchost.exe'
    }

    # --- 6. Phase 5 generator, chaos outcome, & failure bundle ---
    Invoke-TestCase 'Phase5_DeterministicScheduleCoversTiersScenariosAndEngines' {
        $sched3 = New-Phase5DeterministicSchedule -Tiers @('ReleaseVerifier', 'Debug', 'Release')
        Assert-Equal 36 $sched3.Count 'Expected 36 cases for 3 tiers'
        $sched4 = New-Phase5DeterministicSchedule -Tiers @('ReleaseVerifier', 'Debug', 'Release', 'Asan')
        Assert-Equal 48 $sched4.Count 'Expected 48 cases for 4 tiers'
        foreach ($sc in 'T1', 'T2', 'T3', 'T4', 'T5', 'T6') {
            foreach ($eng in 'template', 'legacy') {
                $hit = @($sched3 | Where-Object { $_.Scenario -eq $sc -and $_.Engine -eq $eng })
                Assert-Equal 3 $hit.Count "Expected 3 tier entries for $sc/$eng"
            }
        }
    }

    Invoke-TestCase 'Phase5_ScenarioSpecCoversAllEnginesAndConstraints' {
        $rng = [System.Random]::new(19643)
        foreach ($eng in 'template', 'legacy') {
            $t1 = New-Phase5ScenarioSpec -Scenario 'T1' -Tier 'Release' -Engine $eng -Rng $rng
            Assert-Equal 'iocp' $t1.IoFunction "T1/$eng must use iocp"
            $t2 = New-Phase5ScenarioSpec -Scenario 'T2' -Tier 'Release' -Engine $eng -Rng $rng
            Assert-Equal 'ReadWriteFile' $t2.IoFunction "T2/$eng must use ReadWriteFile"
            Assert-True ('-MsgWaitAll:off' -in $t2.ServerArgs) "ReadWriteFile ($eng) must force -MsgWaitAll:off"
            $t3 = New-Phase5ScenarioSpec -Scenario 'T3' -Tier 'Release' -Engine $eng -Rng $rng
            Assert-Equal 'RioIocp' $t3.IoFunction "T3/$eng must use RioIocp"
            Assert-True ('-Buffer:65536' -in $t3.ServerArgs) "RioIocp ($eng) must force -Buffer:65536"
            $t4 = New-Phase5ScenarioSpec -Scenario 'T4' -Tier 'Release' -Engine $eng -Rng $rng -ForcedInterruptMode 'PeerHardKill_Client'
            Assert-True ('-Acc:accept' -in $t4.ServerArgs -and '-Conn:connect' -in $t4.ClientArgs) "T4/$eng must use blocking accept/connect"
            $t5 = New-Phase5ScenarioSpec -Scenario 'T5' -Tier 'Release' -Engine $eng -Rng $rng
            $hasPacing = @($t5.ServerArgs | Where-Object { $_ -like '-RateLimit:*' -or $_ -like '-BurstCount:*' }).Count -gt 0
            Assert-True $hasPacing "T5/$eng must emit RateLimit or BurstCount"
            $t6 = New-Phase5ScenarioSpec -Scenario 'T6' -Tier 'Release' -Engine $eng -Rng $rng
            Assert-Equal 'UDP' $t6.Protocol "T6/$eng must be UDP"
            Assert-True ('-Protocol:udp' -in $t6.ServerArgs) "T6/$eng must pass -Protocol:udp"
        }
        # Also verify T5 respects ReadWriteFile/RioIocp constraints across multiple samples.
        for ($s = 1; $s -le 30; $s++) {
            $t5s = New-Phase5ScenarioSpec -Scenario 'T5' -Tier 'Release' -Engine 'template' -Rng ([System.Random]::new($s))
            if ($t5s.IoFunction -eq 'ReadWriteFile') { Assert-True ('-MsgWaitAll:off' -in $t5s.ServerArgs) 'T5 ReadWriteFile must force -MsgWaitAll:off' }
            if ($t5s.IoFunction -eq 'RioIocp') { Assert-True ('-Buffer:65536' -in $t5s.ServerArgs) 'T5 RioIocp must force -Buffer:65536' }
        }
    }

    Invoke-TestCase 'Phase5_ChaosOutcomeSeparatesKnownWs5OnReadWriteFileServer' {
        $out = Test-TwoVmChaosPeerOutcome -Role 'server' -IoFunction 'ReadWriteFile' -Verifier $false `
            -IntentionallyKilled $false -CtrlBreakSent $false -Hung $false -TargetExitCode 0 `
            -StdoutText 'AcceptEx/ReadWriteFile failed with ERROR_NETNAME_DELETED (64)'
        Assert-True $out.Passed 'KnownWs5 ERROR_NETNAME_DELETED without crash must pass'
        Assert-True $out.HasWs5Netname 'Expected HasWs5Netname = $true'
    }

    Invoke-TestCase 'Phase5_ChaosOutcomeNeverMasksCrashVerifierStopOrHang' {
        $ws5 = 'ERROR_NETNAME_DELETED (64)'
        $rCrash = Test-TwoVmChaosPeerOutcome -Role 'server' -IoFunction 'ReadWriteFile' -Verifier $false `
            -IntentionallyKilled $false -CtrlBreakSent $false -Hung $false -TargetExitCode 0xc0000005 `
            -StdoutText $ws5 -HasCrashDump $true
        Assert-True (-not $rCrash.Passed) 'Crash dump must never be masked by KnownWs5'

        $rVer = Test-TwoVmChaosPeerOutcome -Role 'server' -IoFunction 'ReadWriteFile' -Verifier $true `
            -IntentionallyKilled $false -CtrlBreakSent $false -Hung $false -TargetExitCode 0 `
            -CdbText 'VERIFIER STOP 00000010' -StdoutText $ws5
        Assert-True (-not $rVer.Passed -and $rVer.FailureKind -eq 'VerifierStop') 'VERIFIER STOP must fail closed'

        $rHang = Test-TwoVmChaosPeerOutcome -Role 'server' -IoFunction 'ReadWriteFile' -Verifier $false `
            -IntentionallyKilled $false -CtrlBreakSent $false -Hung $true -TargetExitCode $null `
            -StdoutText $ws5 -HasHangDump $true
        Assert-True (-not $rHang.Passed -and $rHang.FailureKind -eq 'Hang') 'Hang must fail closed'
    }

    Invoke-TestCase 'Phase5_ChaosOutcomeIgnoresEchoedCdbCommandsWhileRealCrashesFail' {
        $chaosCmd = ".echo $($script:TwoVmChaosCrashStartMarker); .lastevent; .dump /ma crash.dmp; .echo $($script:TwoVmDumpEndMarker); .ecxr; ~*kp; q"
        $cleanCdbText = (@(
            'Microsoft (R) Windows Debugger Version 10.0.26100.1 AMD64'
            ('CommandLine: C:\debuggers\cdb.exe -g -G -o -snul -sins -failinc -noshell -nosqm -netsyms:no -y C:\sym -logo C:\run\server-cdb.log -xi 0x40010008 -xi 0x40010005 -xd cc -xd eh -xd av -xe bpe -xe asrt -xe sbo -xe vs -xe 0xc0000409 -xe 0xc0000374 -xe 0xc0000602 -c "{0}" C:\run\LaunchTarget.exe' -f $chaosCmd)
            '0:000> sxi 0x40010008'
            '0:000> sxn av'
            'ModLoad: 00007ffb`12340000 00007ffb`123b0000   C:\WINDOWS\System32\verifier.dll'
        ) -join "`r`n") + "`r`n"
        $cleanHangCdbText = (@(
            'CommandLine: C:\debuggers\cdb.exe -pv -p 4321 -snul -sins -noshell -nosqm -netsyms:no -y C:\sym -logo C:\run\server_hang_cdb.log -c ".echo === CDB_HANG_DUMP_START ===; .dump /ma server_hang.dmp; .echo === CDB_HANG_DUMP_END ===; ~*kp; q"'
        ) -join "`r`n") + "`r`n"

        $ok = Test-TwoVmChaosPeerOutcome -Role 'server' -IoFunction 'iocp' -Verifier $true `
            -IntentionallyKilled $false -CtrlBreakSent $false -Hung $false -TargetExitCode 0 `
            -CdbText $cleanCdbText -HangCdbText $cleanHangCdbText -StdoutText 'Historic Connection Statistics'
        Assert-True $ok.Passed "Realistic Chaos CdbText/HangCdbText with authentic CommandLine and benign sxi/sxn lines must pass: $($ok.Reason)"

        foreach ($markerLine in @("0:000> $($script:TwoVmChaosCrashStartMarker)", $script:TwoVmChaosCrashStartMarker)) {
            $failMarker = Test-TwoVmChaosPeerOutcome -Role 'server' -IoFunction 'iocp' -Verifier $true `
                -IntentionallyKilled $false -CtrlBreakSent $false -Hung $false -TargetExitCode 0 `
                -CdbText "$cleanCdbText$markerLine`r`n" -StdoutText ''
            Assert-True (-not $failMarker.Passed -and $failMarker.FailureKind -eq 'Crash') "Standalone marker '$markerLine' in CdbText must fail as Crash"
        }

        $failExc = Test-TwoVmChaosPeerOutcome -Role 'server' -IoFunction 'iocp' -Verifier $true `
            -IntentionallyKilled $false -CtrlBreakSent $false -Hung $false -TargetExitCode 0 `
            -CdbText ($cleanCdbText + "(1a2c.104): Security check failure or stack buffer overrun - code 0xc0000409 (!!! second chance !!!)`r`n")
        Assert-True (-not $failExc.Passed -and $failExc.FailureKind -eq 'Crash') 'Real exception 0xc0000409 in CdbText must fail as Crash'

        $failVer = Test-TwoVmChaosPeerOutcome -Role 'server' -IoFunction 'iocp' -Verifier $true `
            -IntentionallyKilled $false -CtrlBreakSent $false -Hung $false -TargetExitCode 0 `
            -CdbText ($cleanCdbText + "VERIFIER STOP 00000010`r`n")
        Assert-True (-not $failVer.Passed -and $failVer.FailureKind -eq 'VerifierStop') 'Real VERIFIER STOP in CdbText must fail as VerifierStop'

        $failAsan = Test-TwoVmChaosPeerOutcome -Role 'client' -IoFunction 'iocp' -Verifier $false `
            -IntentionallyKilled $false -CtrlBreakSent $false -Hung $false -TargetExitCode 0 `
            -CdbText $cleanCdbText -StderrText 'AddressSanitizer: heap-buffer-overflow on address 0x00000000'
        Assert-True (-not $failAsan.Passed -and $failAsan.FailureKind -eq 'AsanError') 'Real AddressSanitizer error in StderrText must fail as AsanError'
    }

    Invoke-TestCase 'Phase5_Sec1SpoofedCommandLineAndSxOutcomeBypassAttemptsFailClosed' {
        $chaosCmd = ".echo $($script:TwoVmChaosCrashStartMarker); .lastevent; .dump /ma crash.dmp; .echo $($script:TwoVmDumpEndMarker); .ecxr; ~*kp; q"
        $authCdbLine = ('CommandLine: C:\debuggers\cdb.exe -g -G -o -snul -sins -failinc -noshell -nosqm -netsyms:no -y C:\sym -logo C:\run\client-cdb.log -xi 0x40010008 -xi 0x40010005 -xd cc -xd eh -xd av -xe bpe -xe asrt -xe sbo -xe vs -xe 0xc0000409 -xe 0xc0000374 -xe 0xc0000602 -c "{0}" C:\run\LaunchTarget.exe' -f $chaosCmd)
        $authCdbBase = "$authCdbLine`r`nModLoad: 00007ffb``12340000 00007ffb``123b0000   C:\WINDOWS\System32\verifier.dll`r`n"
        $authHangLine = 'CommandLine: C:\debuggers\cdb.exe -pv -p 4321 -snul -sins -noshell -nosqm -netsyms:no -y C:\sym -logo C:\run\client_hang_cdb.log -c ".echo === CDB_HANG_DUMP_START ===; .dump /ma client_hang.dmp; .echo === CDB_HANG_DUMP_END ===; ~*kp; q"'

        $clientOk = Test-TwoVmChaosPeerOutcome -Role 'client' -IoFunction 'iocp' -Verifier $true `
            -IntentionallyKilled $false -CtrlBreakSent $false -Hung $false -TargetExitCode 0 `
            -CdbText $authCdbBase -HangCdbText "$authHangLine`r`n" -StdoutText 'Historic Connection Statistics'
        Assert-True $clientOk.Passed "Authentic client Chaos CdbText/HangCdbText must pass: $($clientOk.Reason)"

        $cases = @(
            @{ Token = 'VERIFIER STOP'; ExpectedKind = 'VerifierStop' },
            @{ Token = 'AddressSanitizer'; ExpectedKind = 'AsanError' },
            @{ Token = '(second chance)'; ExpectedKind = 'Crash' },
            @{ Token = 'Assertion failed'; ExpectedKind = 'Crash' },
            @{ Token = 'FAIL_FAST'; ExpectedKind = 'Crash' },
            @{ Token = '0xc0000409'; ExpectedKind = 'Crash' },
            @{ Token = '0xc0000374'; ExpectedKind = 'Crash' }
        )

        foreach ($c in $cases) {
            $tok = $c.Token
            $kind = $c.ExpectedKind
            $cdbVectors = @(
                ("$authCdbLine -Tag `"$tok`"`r`nModLoad: 00007ffb``12340000 00007ffb``123b0000   C:\WINDOWS\System32\verifier.dll`r`n")
                ("CommandLine: C:\debuggers\cdb.exe -c `".echo $tok`" C:\run\LaunchTarget.exe`r`nModLoad: 00007ffb``12340000 00007ffb``123b0000   C:\WINDOWS\System32\verifier.dll`r`n")
                ("{0}0:000> sxe -c `".echo {1}`" 0xc0000409`r`n" -f $authCdbBase, $tok)
                ("{0}0:000> sxd -c2 `".echo {1}`" av`r`n" -f $authCdbBase, $tok)
            )
            foreach ($cdbVec in $cdbVectors) {
                $r = Test-TwoVmChaosPeerOutcome -Role 'server' -IoFunction 'iocp' -Verifier $true `
                    -IntentionallyKilled $false -CtrlBreakSent $false -Hung $false -TargetExitCode 0 `
                    -CdbText $cdbVec -StdoutText 'Historic Connection Statistics'
                Assert-True (-not $r.Passed -and $r.FailureKind -eq $kind) "SEC-1 CdbText spoof '$tok' must fail as $kind (got Passed=$($r.Passed), Kind=$($r.FailureKind))"
            }

            $hangVectors = @(
                ("$authHangLine -Extra `"$tok`"`r`n")
                ("CommandLine: C:\debuggers\cdb.exe -pv -p 4321 -c `".echo $tok`"`r`n")
                ("{0}`r`n0:000> sxe -c `".echo {1}`" 0xc0000374`r`n" -f $authHangLine, $tok)
            )
            foreach ($hangVec in $hangVectors) {
                $rHang = Test-TwoVmChaosPeerOutcome -Role 'server' -IoFunction 'iocp' -Verifier $true `
                    -IntentionallyKilled $false -CtrlBreakSent $false -Hung $false -TargetExitCode 0 `
                    -CdbText $authCdbBase -HangCdbText $hangVec -StdoutText 'Historic Connection Statistics'
                Assert-True (-not $rHang.Passed -and $rHang.FailureKind -eq $kind) "SEC-1 HangCdbText spoof '$tok' must fail as $kind (got Passed=$($rHang.Passed), Kind=$($rHang.FailureKind))"
            }
        }

        $stdoutSpoof = Test-TwoVmChaosPeerOutcome -Role 'server' -IoFunction 'iocp' -Verifier $true `
            -IntentionallyKilled $false -CtrlBreakSent $false -Hung $false -TargetExitCode 0 `
            -CdbText $authCdbBase -StdoutText "$authCdbLine`r`n"
        Assert-True (-not $stdoutSpoof.Passed -and $stdoutSpoof.FailureKind -eq 'Crash') `
            'Authentic-looking CommandLine: in target StdoutText must not be sanitized and must fail closed'
    }

    Invoke-TestCase 'Phase5_FailureBundleCopiesWorkerLogsAndDumps' {
        $fix = New-ProvenanceFixture (& $nextDir)
        $fix.Options.Phase = '5'
        $fix.Options.Phase5DurationMinutes = 0
        $fix.Options.Phase5MaxFailures = 1

        $ctrlP5 = & {
            $request = [pscustomobject]@{
                RunId = 'run-p5-fail'; RunRoot = $fix.EvidenceRoot; Options = $fix.Options
                Provenance = [pscustomobject]@{
                    Builds = @{ Release = @{ exe = @{ path = $fix.Options.CompatClientPath; sha256 = $fix.Options.ExpectedCompatClientSha256 }; pdb = @{ path = ''; sha256 = '' } }
                                Debug = @{ exe = @{ path = $fix.Options.CompatClientPath; sha256 = $fix.Options.ExpectedCompatClientSha256 }; pdb = @{ path = ''; sha256 = '' } } }
                    CompatClient = [pscustomobject]@{ Path = $fix.Options.CompatClientPath; Sha256 = $fix.Options.ExpectedCompatClientSha256 }
                    AsanTierStatus = 'NOT_RUN'; TierCoverage = 'PARTIAL'
                }
                Definition = [pscustomobject]@{ namePrefix = 'ctsRel'; guest = @{ credentialTarget = 't'; rootPath = 'C:\ctsLab' } }
                Helper = $ScriptPath; DuplexVmHelper = (Join-Path $PSScriptRoot 'ctsTraffic_DuplexVm.ps1')
                PeerHelper = (Join-Path $PSScriptRoot 'ctsTraffic_AcceptancePeer.ps1'); BlockFile = (Join-Path $fix.EvidenceRoot 'block.json')
            }
            $script:request = $request
            function Update-Phase3to5ControllerHeartbeat { param($PhaseLabel, $SubPhaseLabel, $CaseId, $CompletedCount) }
            function Import-VmLabHelpers { param($Options) }
            function Get-CtsStoredCredential { param($Target) 'cred' }
            function Initialize-TwoVmChaosHelperBinaries {
                param([string]$BinDir)
                [pscustomobject]@{
                    'LaunchTarget.exe'  = [pscustomobject]@{ Path = $fix.Options.CompatClientPath; Sha256 = $fix.Options.ExpectedCompatClientSha256 }
                    'SendCtrlBreak.exe' = [pscustomobject]@{ Path = $fix.Options.CompatClientPath; Sha256 = $fix.Options.ExpectedCompatClientSha256 }
                }
            }
            function Resolve-TwoVmPrivateTestNic { param([Parameter(Mandatory)][Alias('ClientVmId', 'ServerVmId')][guid]$VmId, [string]$ExpectedSwitchName) [pscustomobject]@{ Name = 'Private'; SwitchName = 'ctsRel-Private-AB'; VMId = $VmId; Id = "n-$VmId"; MacAddress = '00155D010203' } }
            function Assert-VmIdentity { param($Endpoint) }
            function Assert-VmBoot { param($Endpoint) }
            function New-CtsGuestSession { param($VMName, $Channel, $Credential) [pscustomobject]@{ Session = 's'; VMName = $VMName } }
            function Remove-PSSession { param($Session, $ErrorAction) }
            function Get-VmGuestObservation { [pscustomobject]@{ Boot = 'b1'; GuestUtc = '2026-12-28T00:00:00Z'; Frequency = 24000000L; Qpc = 100L } }
            function Get-VmWerConfiguration { [pscustomobject]@{ Compliant = $true; Issues = @(); MonitoredFolders = @('C:\Dumps') } }
            function Get-VmWerDumpSnapshot { @() }
            function Invoke-CtsGuestCommand { param($GuestSession, $Operation, $ArgumentList, $ScriptBlock) if ($Operation -eq 'QueryGuestRss') { $false } }
            function Copy-CtsToGuest { param($GuestSession, $Path, $Destination) }
            function Get-Phase3to5FlavorExeInfo { param($Flavor, $Provenance) [pscustomobject]@{ ExePath = $fix.Options.CompatClientPath; ExeSha256 = $fix.Options.ExpectedCompatClientSha256; PdbPath = ''; PdbSha256 = ''; Image = 'ctsTraffic.exe'; ExtraFiles = @() } }
            function Wait-VmPortFree { param($ServerSession, $Address, $Port, $Protocol, $TimeoutSeconds) }
            function Start-Phase3to5GuestWorker {
                param($Endpoint, $StageRoot, $Flavor, $Role, $PhaseLabel, $SubPhaseLabel, $CaseId, $Arguments, $HardMs, [switch]$ChaosMode, [switch]$IsCompatClient)
                $wid = "$Role-$CaseId"
                $wDir = Join-Path $fix.EvidenceRoot $wid
                $null = New-Item -ItemType Directory -Path $wDir -Force
                if ($Role -eq 'server') {
                    [IO.File]::WriteAllText((Join-Path $wDir 'server-cdb.log'), "=== CDB_CRASH_DUMP_START ===`r`nModLoad: C:\WINDOWS\System32\verifier.dll`r`n")
                    [IO.File]::WriteAllText((Join-Path $wDir 'server-stdout.log'), 'server crash output')
                    [IO.File]::WriteAllText((Join-Path $wDir 'crash.dmp'), 'MDMP-CRASH')
                    [IO.File]::WriteAllText((Join-Path $wDir 'result.json'), '{"Role":"server","ExitCode":3221225477}')
                } else {
                    [IO.File]::WriteAllText((Join-Path $wDir 'client-stdout.log'), 'client output')
                    [IO.File]::WriteAllText((Join-Path $wDir 'result.json'), '{"Role":"client","ExitCode":0}')
                }
                @{ Id = $wid; Role = $Role; Endpoint = $Endpoint; Directory = $wDir; LocalDirectory = $wDir; Last = [pscustomobject]@{ State = 'Exited'; Crash = ($Role -eq 'server'); Cleanup = 'CONFIRMED'; ProcessIdentity = [pscustomobject]@{ Pid = 1234 }; Reason = '' } }
            }
            function Wait-Phase3to5Listener { param($ServerWorker, $Protocol, $TimeoutSeconds) }
            function Send-Phase3to5WorkerHeartbeat { param($Worker, [switch]$Stop, [switch]$TimedOut, [switch]$CaptureHangDump, [string]$Action) $Worker.Last }
            function Stop-Phase3to5ActiveWorkers { param([switch]$TimedOut, [switch]$CaptureHangDump) $true }
            function Receive-Phase3to5WorkerEvidence {
                param($Worker, [switch]$ChaosMode, [switch]$IsCompatClient)
                $isSrv = ($Worker.Role -eq 'server')
                [pscustomobject]@{
                    Receipt         = [pscustomobject]@{ WorkerId = $Worker.Id; IntentionallyKilled = $false; CtrlBreakSent = $false; Hung = $false; ExitCode = $(if ($isSrv) { 0xc0000005 } else { 0 }); Dump = $(if ($isSrv) { 'COLLECTED' } else { 'NOT_REQUIRED' }) }
                    CdbText         = $(if ($isSrv) { "=== CDB_CRASH_DUMP_START ===`r`nModLoad: C:\WINDOWS\System32\verifier.dll" } else { "ModLoad: C:\WINDOWS\System32\verifier.dll" })
                    HangCdbText     = ''
                    StdoutText      = $(if ($isSrv) { 'server crash output' } else { 'client output' })
                    StderrText      = ''
                    HasCrashDump    = $isSrv
                    HasHangDump     = $false
                    PidRecorded     = $true
                }
            }
            function Get-Phase3to5GuestIncidents { param($Credential) @() }
            Invoke-Phase3to5Controller
        }

        Assert-Equal 'FAIL' $ctrlP5.Result "Expected FAIL on crashed Phase 5 round, got $($ctrlP5.Result): $($ctrlP5.StopReason)"
        Assert-Equal 1 $ctrlP5.Phase5Summary.FailedRounds 'Expected 1 failed Phase 5 round'
        $failBundleDir = Join-Path $fix.EvidenceRoot 'phase5-failures\fail_001_ReleaseVerifier_T1'
        Assert-True (Test-Path -LiteralPath $failBundleDir -PathType Container) "Expected failure bundle dir at $failBundleDir"
        Assert-True (Test-Path -LiteralPath (Join-Path $failBundleDir 'failure.json') -PathType Leaf) 'Expected failure.json at failure bundle root'
        Assert-True (-not (Test-Path -LiteralPath (Join-Path $failBundleDir 'crash.dmp'))) 'crash.dmp must live under server\ or client\, not bundle root'
        Assert-True (-not (Test-Path -LiteralPath (Join-Path $failBundleDir 'result.json'))) 'result.json must live under server\ or client\, not bundle root'
        foreach ($expectedRel in 'server\crash.dmp', 'server\result.json', 'server\server-cdb.log', 'server\server-stdout.log', 'client\client-stdout.log', 'client\result.json') {
            Assert-True (Test-Path -LiteralPath (Join-Path $failBundleDir $expectedRel) -PathType Leaf) "Expected failure bundle artifact '$expectedRel'"
        }
    }

    Invoke-TestCase 'Phase5_DualCrashFailureBundleIsolatesServerAndClient' {
        $fix = New-ProvenanceFixture (& $nextDir)
        $fix.Options.Phase = '5'
        $fix.Options.Phase5DurationMinutes = 0
        $fix.Options.Phase5MaxFailures = 1

        $ctrlDual = & {
            $request = [pscustomobject]@{
                RunId = 'run-p5-dual-fail'; RunRoot = $fix.EvidenceRoot; Options = $fix.Options
                Provenance = [pscustomobject]@{
                    Builds = @{ Release = @{ exe = @{ path = $fix.Options.CompatClientPath; sha256 = $fix.Options.ExpectedCompatClientSha256 }; pdb = @{ path = ''; sha256 = '' } }
                                Debug = @{ exe = @{ path = $fix.Options.CompatClientPath; sha256 = $fix.Options.ExpectedCompatClientSha256 }; pdb = @{ path = ''; sha256 = '' } } }
                    CompatClient = [pscustomobject]@{ Path = $fix.Options.CompatClientPath; Sha256 = $fix.Options.ExpectedCompatClientSha256 }
                    AsanTierStatus = 'NOT_RUN'; TierCoverage = 'PARTIAL'
                }
                Definition = [pscustomobject]@{ namePrefix = 'ctsRel'; guest = @{ credentialTarget = 't'; rootPath = 'C:\ctsLab' } }
                Helper = $ScriptPath; DuplexVmHelper = (Join-Path $PSScriptRoot 'ctsTraffic_DuplexVm.ps1')
                PeerHelper = (Join-Path $PSScriptRoot 'ctsTraffic_AcceptancePeer.ps1'); BlockFile = (Join-Path $fix.EvidenceRoot 'block.json')
            }
            $script:request = $request
            function Update-Phase3to5ControllerHeartbeat { param($PhaseLabel, $SubPhaseLabel, $CaseId, $CompletedCount) }
            function Import-VmLabHelpers { param($Options) }
            function Get-CtsStoredCredential { param($Target) 'cred' }
            function Initialize-TwoVmChaosHelperBinaries {
                param([string]$BinDir)
                [pscustomobject]@{
                    'LaunchTarget.exe'  = [pscustomobject]@{ Path = $fix.Options.CompatClientPath; Sha256 = $fix.Options.ExpectedCompatClientSha256 }
                    'SendCtrlBreak.exe' = [pscustomobject]@{ Path = $fix.Options.CompatClientPath; Sha256 = $fix.Options.ExpectedCompatClientSha256 }
                }
            }
            function Resolve-TwoVmPrivateTestNic { param([Parameter(Mandatory)][Alias('ClientVmId', 'ServerVmId')][guid]$VmId, [string]$ExpectedSwitchName) [pscustomobject]@{ Name = 'Private'; SwitchName = 'ctsRel-Private-AB'; VMId = $VmId; Id = "n-$VmId"; MacAddress = '00155D010203' } }
            function Assert-VmIdentity { param($Endpoint) }
            function Assert-VmBoot { param($Endpoint) }
            function New-CtsGuestSession { param($VMName, $Channel, $Credential) [pscustomobject]@{ Session = 's'; VMName = $VMName } }
            function Remove-PSSession { param($Session, $ErrorAction) }
            function Get-VmGuestObservation { [pscustomobject]@{ Boot = 'b1'; GuestUtc = '2026-12-28T00:00:00Z'; Frequency = 24000000L; Qpc = 100L } }
            function Get-VmWerConfiguration { [pscustomobject]@{ Compliant = $true; Issues = @(); MonitoredFolders = @('C:\Dumps') } }
            function Get-VmWerDumpSnapshot { @() }
            function Invoke-CtsGuestCommand { param($GuestSession, $Operation, $ArgumentList, $ScriptBlock) if ($Operation -eq 'QueryGuestRss') { $false } }
            function Copy-CtsToGuest { param($GuestSession, $Path, $Destination) }
            function Get-Phase3to5FlavorExeInfo { param($Flavor, $Provenance) [pscustomobject]@{ ExePath = $fix.Options.CompatClientPath; ExeSha256 = $fix.Options.ExpectedCompatClientSha256; PdbPath = ''; PdbSha256 = ''; Image = 'ctsTraffic.exe'; ExtraFiles = @() } }
            function Wait-VmPortFree { param($ServerSession, $Address, $Port, $Protocol, $TimeoutSeconds) }
            function Start-Phase3to5GuestWorker {
                param($Endpoint, $StageRoot, $Flavor, $Role, $PhaseLabel, $SubPhaseLabel, $CaseId, $Arguments, $HardMs, [switch]$ChaosMode, [switch]$IsCompatClient)
                $wid = "$Role-$CaseId"
                $wDir = Join-Path $fix.EvidenceRoot $wid
                $null = New-Item -ItemType Directory -Path $wDir -Force
                [IO.File]::WriteAllText((Join-Path $wDir "$Role-cdb.log"), "=== CDB_CRASH_DUMP_START ===`r`nModLoad: C:\WINDOWS\System32\verifier.dll`r`n")
                [IO.File]::WriteAllText((Join-Path $wDir "$Role-stdout.log"), "$Role crash output")
                [IO.File]::WriteAllText((Join-Path $wDir 'crash.dmp'), "MDMP-$Role-CRASH")
                [IO.File]::WriteAllText((Join-Path $wDir 'result.json'), "{`"Role`":`"$Role`",`"ExitCode`":3221225477}")
                @{ Id = $wid; Role = $Role; Endpoint = $Endpoint; Directory = $wDir; LocalDirectory = $wDir; Last = [pscustomobject]@{ State = 'Exited'; Crash = $true; Cleanup = 'CONFIRMED'; ProcessIdentity = [pscustomobject]@{ Pid = 1234 }; Reason = '' } }
            }
            function Wait-Phase3to5Listener { param($ServerWorker, $Protocol, $TimeoutSeconds) }
            function Send-Phase3to5WorkerHeartbeat { param($Worker, [switch]$Stop, [switch]$TimedOut, [switch]$CaptureHangDump, [string]$Action) $Worker.Last }
            function Stop-Phase3to5ActiveWorkers { param([switch]$TimedOut, [switch]$CaptureHangDump) $true }
            function Receive-Phase3to5WorkerEvidence {
                param($Worker, [switch]$ChaosMode, [switch]$IsCompatClient)
                [pscustomobject]@{
                    Receipt      = [pscustomobject]@{ WorkerId = $Worker.Id; IntentionallyKilled = $false; CtrlBreakSent = $false; Hung = $false; ExitCode = 0xc0000005; Dump = 'COLLECTED' }
                    CdbText      = "=== CDB_CRASH_DUMP_START ===`r`nModLoad: C:\WINDOWS\System32\verifier.dll"
                    HangCdbText  = ''
                    StdoutText   = "$($Worker.Role) crash output"
                    StderrText   = ''
                    HasCrashDump = $true
                    HasHangDump  = $false
                    PidRecorded  = $true
                }
            }
            function Get-Phase3to5GuestIncidents { param($Credential) @() }
            Invoke-Phase3to5Controller
        }

        Assert-Equal 'FAIL' $ctrlDual.Result "Expected FAIL on dual-crash Phase 5 round, got $($ctrlDual.Result): $($ctrlDual.StopReason)"
        $dualBundleDir = Join-Path $fix.EvidenceRoot 'phase5-failures\fail_001_ReleaseVerifier_T1'
        Assert-True (Test-Path -LiteralPath (Join-Path $dualBundleDir 'failure.json') -PathType Leaf) 'Expected failure.json in dual-crash bundle'
        Assert-True (-not (Test-Path -LiteralPath (Join-Path $dualBundleDir 'crash.dmp'))) 'Bundle root must not contain crash.dmp'
        Assert-True (-not (Test-Path -LiteralPath (Join-Path $dualBundleDir 'result.json'))) 'Bundle root must not contain result.json'
        Assert-Equal 'MDMP-server-CRASH' ([IO.File]::ReadAllText((Join-Path $dualBundleDir 'server\crash.dmp'))) 'server\crash.dmp must preserve server dump without overwrite'
        Assert-Equal 'MDMP-client-CRASH' ([IO.File]::ReadAllText((Join-Path $dualBundleDir 'client\crash.dmp'))) 'client\crash.dmp must preserve client dump without overwrite'
        Assert-Equal '{"Role":"server","ExitCode":3221225477}' ([IO.File]::ReadAllText((Join-Path $dualBundleDir 'server\result.json'))) 'server\result.json must preserve server receipt'
        Assert-Equal '{"Role":"client","ExitCode":3221225477}' ([IO.File]::ReadAllText((Join-Path $dualBundleDir 'client\result.json'))) 'client\result.json must preserve client receipt'
        foreach ($expectedRel in 'server\server-cdb.log', 'server\server-stdout.log', 'client\client-cdb.log', 'client\client-stdout.log') {
            Assert-True (Test-Path -LiteralPath (Join-Path $dualBundleDir $expectedRel) -PathType Leaf) "Expected dual-crash artifact '$expectedRel'"
        }
    }

    # --- 7. Custody / Admission block ---
    Invoke-TestCase 'Custody_BlockedAdmissionFailsClosedBeforeWorkerLaunch' {
        $fix = New-ProvenanceFixture (& $nextDir)
        $admPath = Join-Path $fix.LabRoot 'twovm-phase3to5-admission.json'
        $null = New-Sha256TextFile $admPath (@{ RunId = 'prev'; State = 'Blocked'; Cleanup = 'UNKNOWN' } | ConvertTo-Json)
        $script:jobCalled = $false
        $res = & {
            function Assert-ProtectedPath { param([string]$Path, [switch]$SearchDirectory) }
            function Initialize-DuplexJobApi { $script:jobCalled = $true }
            Invoke-TwoVmPhase3to5 $fix.Options
        }
        Assert-True (-not $script:jobCalled) 'Job API must not initialize when admission is blocked'
        Assert-Equal 3 $res.ExitCode 'Blocked admission must return ExitCode 3'
        Assert-Equal 'UNKNOWN' $res.Cleanup 'Blocked admission must keep Cleanup=UNKNOWN'
        Assert-True ($res.StopReason -match 'is blocked') "Expected blocked admission reason, got '$($res.StopReason)'"
        Assert-Equal 0 @(Get-ChildItem -LiteralPath $fix.EvidenceRoot -ErrorAction SilentlyContinue).Count 'No evidence dir may be created when blocked'
    }

    Invoke-TestCase 'Custody_ControllerAndReconnectFailureTransitionsAdmissionToBlocked' {
        $fix = New-ProvenanceFixture (& $nextDir)
        $admPath = Join-Path $fix.LabRoot 'twovm-phase3to5-admission.json'

        # 1) Controller/reconnect exception inside Invoke-Phase3to5Controller produces ExitCode=3 & Cleanup=UNKNOWN.
        $opts4 = $fix.Options.PSObject.Copy(); $opts4.Phase = '4'
        $ctrlOut = & {
            $request = [pscustomobject]@{
                RunId = 'run-custody-ctrl'; RunRoot = $fix.EvidenceRoot; Options = $opts4
                Provenance = [pscustomobject]@{
                    Builds = @{}; CompatClient = [pscustomobject]@{ Path = $fix.Options.CompatClientPath; Sha256 = $fix.Options.ExpectedCompatClientSha256 }
                    AsanTierStatus = 'NOT_RUN'; TierCoverage = 'PARTIAL'
                }
                Definition = [pscustomobject]@{ namePrefix = 'ctsRel'; guest = @{ credentialTarget = 't'; rootPath = 'C:\ctsLab' } }
                Helper = $ScriptPath; DuplexVmHelper = (Join-Path $PSScriptRoot 'ctsTraffic_DuplexVm.ps1')
                PeerHelper = (Join-Path $PSScriptRoot 'ctsTraffic_AcceptancePeer.ps1'); BlockFile = (Join-Path $fix.EvidenceRoot 'block.json')
            }
            $script:request = $request
            function Update-Phase3to5ControllerHeartbeat { param($PhaseLabel, $SubPhaseLabel, $CaseId, $CompletedCount) }
            function Write-VmJson { param($Path, $Value) }
            function Import-VmLabHelpers { param($Options) }
            function Get-CtsStoredCredential { param($Target) 'cred' }
            function Get-Phase3to5Matrix {
                [pscustomobject]@{
                    Phase3a = @(); Phase3b = @(); Phase3c = @(); Phase4a = @(); Phase4c = @(); Phase4d = @()
                    Phase5Deterministic = @(); ActivePhase5Tiers = @(); AsanTierStatus = 'NOT_RUN'; TierCoverage = 'PARTIAL'
                    Phase4b = @([pscustomobject]@{ Phase = '4'; SubPhase = '4b'; Id = 'p4b-test'; ServerFlavor = 'Release'; ClientFlavor = 'Release'
                        BitsPerSecond = 1048576L; FrameRate = 60; BufferDepth = 1; StreamLength = 20; Connections = 2; ExpectedFinalFrame = 1200 })
                }
            }
            function Resolve-TwoVmPrivateTestNic { param([Parameter(Mandatory)][Alias('ClientVmId', 'ServerVmId')][guid]$VmId, [string]$ExpectedSwitchName) [pscustomobject]@{ Name = 'Private'; SwitchName = 'ctsRel-Private-AB'; VMId = $VmId; Id = "n-$VmId"; MacAddress = '00155D010203' } }
            function Assert-VmIdentity { param($Endpoint) }
            function Assert-VmBoot { param($Endpoint) }
            function New-CtsGuestSession { param($VMName, $Channel, $Credential) @{ Session = 's'; VMName = $VMName } }
            function Remove-PSSession { param($Session, $ErrorAction) }
            function Get-VmGuestObservation { [pscustomobject]@{ Boot = 'b1'; GuestUtc = '2026-12-28T00:00:00Z'; Frequency = 24000000L; Qpc = 100L } }
            function Get-VmWerConfiguration { [pscustomobject]@{ Compliant = $true; Issues = @(); MonitoredFolders = @('C:\Dumps') } }
            function Get-VmWerDumpSnapshot { @() }
            function Invoke-CtsGuestCommand { param($GuestSession, $Operation, $ArgumentList, $ScriptBlock) if ($Operation -eq 'QueryGuestRss') { $false } }
            function Copy-CtsToGuest { param($GuestSession, $Path, $Destination) }
            function Get-Phase3to5FlavorExeInfo { param($Flavor, $Provenance) [pscustomobject]@{ ExePath = $fix.Options.CompatClientPath; ExeSha256 = $fix.Options.ExpectedCompatClientSha256; PdbPath = ''; PdbSha256 = ''; Image = 'ctsTraffic.exe'; ExtraFiles = @() } }
            function Set-TwoVmTestNicState { param($Nic, [Alias('ClientSession', 'ServerSession')]$GuestSession, $TargetState, $ExpectedIpAddress) throw 'Simulated vNIC reconnect failure' }
            function Stop-Phase3to5ActiveWorkers { param([switch]$TimedOut, [switch]$CaptureHangDump) $false }
            function Get-Phase3to5GuestIncidents { param($Credential) @() }
            Invoke-Phase3to5Controller
        }
        Assert-Equal 3 $ctrlOut.ExitCode 'Controller failure with unconfirmed cleanup must exit 3'
        Assert-Equal 'UNKNOWN' $ctrlOut.Cleanup 'Controller failure must report Cleanup=UNKNOWN'
        Assert-True ($ctrlOut.StopReason -match 'Simulated vNIC reconnect failure') "Expected simulated vNIC reconnect failure, got '$($ctrlOut.StopReason)'"

        # 2) Post-admission controller exception in Invoke-TwoVmPhase3to5 persists Blocked admission and blocks next run.
        $supOut = & {
            function Assert-ProtectedPath { param([string]$Path, [switch]$SearchDirectory) }
            function New-TwoVmPrivateDirectory { param([string]$Path) $null = New-Item -ItemType Directory -Path $Path -Force }
            function Initialize-DuplexJobApi {}
            function ConvertTo-VmArguments { param($Values) throw 'CleanupUnknown: simulated controller spawn fault' }
            Invoke-TwoVmPhase3to5 $fix.Options
        }
        Assert-Equal 3 $supOut.ExitCode 'Post-admission fault must return ExitCode 3'
        Assert-Equal 'UNKNOWN' $supOut.Cleanup 'Post-admission fault must record Cleanup=UNKNOWN'
        $persisted = Get-Content -LiteralPath $admPath -Raw | ConvertFrom-Json
        Assert-Equal 'Blocked' $persisted.State 'Admission file must transition to State=Blocked'
        Assert-Equal 'UNKNOWN' $persisted.Cleanup 'Admission file must record Cleanup=UNKNOWN'

        $recheck = & {
            function Assert-ProtectedPath { param([string]$Path, [switch]$SearchDirectory) }
            Invoke-TwoVmPhase3to5 $fix.Options
        }
        Assert-Equal 3 $recheck.ExitCode 'Subsequent run after Blocked admission must fail closed'
        Assert-True ($recheck.StopReason -match 'is blocked') 'Subsequent run must cite blocked admission'
    }

    Invoke-TestCase 'Controller_FinallyPreservesPartialPhaseResultsAndWerChecksOnFailure' {
        # 1) When Phase 3a and Phase 4a complete before a later failure (post-Phase 4 WER/Boot check failure),
        #    Invoke-Phase3to5Controller finally block must preserve partial PhaseResults and WerDumpChecks
        #    on both the returned object and controller-result.json.
        $fix = New-ProvenanceFixture (& $nextDir)
        $fix.Options.Phase = 'all'
        $partialOut = & {
            $request = [pscustomobject]@{
                RunId = 'run-partial-finally'; RunRoot = $fix.EvidenceRoot; Options = $fix.Options
                Provenance = [pscustomobject]@{
                    Builds = @{ Release = @{ exe = @{ path = $fix.Options.CompatClientPath; sha256 = $fix.Options.ExpectedCompatClientSha256 }; pdb = @{ path = ''; sha256 = '' } }
                                Debug = @{ exe = @{ path = $fix.Options.CompatClientPath; sha256 = $fix.Options.ExpectedCompatClientSha256 }; pdb = @{ path = ''; sha256 = '' } } }
                    CompatClient = [pscustomobject]@{ Path = $fix.Options.CompatClientPath; Sha256 = $fix.Options.ExpectedCompatClientSha256 }
                    AsanTierStatus = 'NOT_RUN'; TierCoverage = 'PARTIAL'
                }
                Definition = [pscustomobject]@{ namePrefix = 'ctsRel'; guest = @{ credentialTarget = 't'; rootPath = 'C:\ctsLab' } }
                Helper = $ScriptPath; DuplexVmHelper = (Join-Path $PSScriptRoot 'ctsTraffic_DuplexVm.ps1')
                PeerHelper = (Join-Path $PSScriptRoot 'ctsTraffic_AcceptancePeer.ps1'); BlockFile = (Join-Path $fix.EvidenceRoot 'block.json')
            }
            $script:request = $request
            function Update-Phase3to5ControllerHeartbeat { param($PhaseLabel, $SubPhaseLabel, $CaseId, $CompletedCount) }
            function Import-VmLabHelpers { param($Options) }
            function Get-CtsStoredCredential { param($Target) 'cred' }
            function Get-Phase3to5Matrix {
                [pscustomobject]@{
                    Phase3b = @(); Phase3c = @(); Phase4b = @(); Phase4c = @(); Phase4d = @()
                    Phase5Deterministic = @(); ActivePhase5Tiers = @(); AsanTierStatus = 'NOT_RUN'; TierCoverage = 'PARTIAL'
                    Phase3a = @([pscustomobject]@{ Phase = '3'; SubPhase = '3a'; Id = 'p3a-partial-ok'; ServerFlavor = 'Release'; Pattern = 'Push'; Io = 'iocp'; Transfer = 1048576; PrePostSends = 0; Connections = 1; MsgWaitAll = '' })
                    Phase4a = @([pscustomobject]@{ Phase = '4'; SubPhase = '4a'; Id = 'p4a-partial-ok'; ServerFlavor = 'Release'; ClientFlavor = 'Release'; ServerEngine = 'template'; ClientEngine = 'template'; Protocol = 'udp'; BitsPerSecond = 1048576L; FrameRate = 60; BufferDepth = 1; StreamLength = 15; Connections = 1; ExpectedFinalFrame = 900 })
                }
            }
            function Resolve-TwoVmPrivateTestNic { param([Parameter(Mandatory)][Alias('ClientVmId', 'ServerVmId')][guid]$VmId, [string]$ExpectedSwitchName) [pscustomobject]@{ Name = 'Private'; SwitchName = 'ctsRel-Private-AB'; VMId = $VmId; Id = "n-$VmId"; MacAddress = '00155D010203' } }
            function Assert-VmIdentity { param($Endpoint) }
            function Assert-VmBoot { param($Endpoint) }
            function New-CtsGuestSession { param($VMName, $Channel, $Credential) [pscustomobject]@{ Session = "s-$VMName"; VMName = $VMName } }
            function Remove-PSSession { param($Session, $ErrorAction) }
            function Get-VmGuestObservation { [pscustomobject]@{ Boot = 'b1'; GuestUtc = '2026-12-28T00:00:00Z'; Frequency = 24000000L; Qpc = 100L } }
            function Get-VmWerConfiguration { [pscustomobject]@{ Compliant = $true; Issues = @(); MonitoredFolders = @('C:\Dumps') } }
            function Get-VmWerDumpSnapshot { @() }
            function Invoke-CtsGuestCommand { param($GuestSession, $Operation, $ArgumentList, $ScriptBlock) if ($Operation -eq 'QueryGuestRss') { $false } }
            function Copy-CtsToGuest { param($GuestSession, $Path, $Destination) }
            function Get-Phase3to5FlavorExeInfo { param($Flavor, $Provenance) [pscustomobject]@{ ExePath = $fix.Options.CompatClientPath; ExeSha256 = $fix.Options.ExpectedCompatClientSha256; PdbPath = ''; PdbSha256 = ''; Image = 'ctsTraffic.exe'; ExtraFiles = @() } }
            function Initialize-TwoVmChaosHelperBinaries { param($BinDir) @{ 'LaunchTarget.exe' = @{ Path = $fix.Options.CompatClientPath; Sha256 = $fix.Options.ExpectedCompatClientSha256 }; 'SendCtrlBreak.exe' = @{ Path = $fix.Options.CompatClientPath; Sha256 = $fix.Options.ExpectedCompatClientSha256 } } }
            function Wait-VmPortFree { param($ServerSession, $Address, $Port, $Protocol, $TimeoutSeconds) }
            function Start-Phase3to5GuestWorker {
                param($Endpoint, $StageRoot, $Flavor, $Role, $PhaseLabel, $SubPhaseLabel, $CaseId, $Arguments, $HardMs, [switch]$ChaosMode, [switch]$IsCompatClient)
                @{ Id = "$Role-$CaseId"; Role = $Role; Endpoint = $Endpoint; Directory = $fix.EvidenceRoot; LocalDirectory = $fix.EvidenceRoot; Last = [pscustomobject]@{ State = 'Exited'; Crash = $false; Cleanup = 'CONFIRMED'; Reason = '' } }
            }
            function Wait-Phase3to5Listener { param($ServerWorker, $Protocol, $TimeoutSeconds) }
            function Send-Phase3to5WorkerHeartbeat { param($Worker, [switch]$Stop, [switch]$TimedOut, [switch]$CaptureHangDump, [string]$Action) $Worker.Last }
            function Stop-Phase3to5ActiveWorkers { param([switch]$TimedOut, [switch]$CaptureHangDump) $true }
            function Receive-Phase3to5WorkerEvidence { param($Worker, [switch]$ChaosMode, [switch]$IsCompatClient) New-PeerEvidence }
            function Test-Phase3aCompatResult { param($Case, $ServerEvidence, $ClientEvidence) [pscustomobject]@{ Passed = $true; Reason = '' } }
            function Test-Phase4aUdpCleanResult { param($Case, $ServerEvidence, $ClientEvidence, $ServerMeasuredQpf, $ClientMeasuredQpf) [pscustomobject]@{ Passed = $true; Reason = '' } }
            function Test-TwoVmPhaseWerAndBoot {
                param($Endpoints, $Credential, [string]$PhaseTag, $EvidenceRunRoot)
                if ($PhaseTag -eq 'phase4') {
                    return [pscustomobject]@{ Clean = $false; Incidents = @(); WerFindings = @('Simulated phase4 WER finding'); CopiedDumps = @() }
                }
                [pscustomobject]@{ Clean = $true; Incidents = @(); WerFindings = @(); CopiedDumps = @() }
            }
            function Get-Phase3to5GuestIncidents { param($Credential) @() }
            Invoke-Phase3to5Controller
        }
        Assert-Equal 'FAIL' $partialOut.Result "Expected FAIL when post-Phase 4 WER check fails after completed cases, got $($partialOut.Result): $($partialOut.StopReason)"
        Assert-Equal 1 $partialOut.ExitCode 'Expected ExitCode 1 on post-Phase 4 WER failure'
        Assert-True ($partialOut.StopReason -match 'Post-Phase 4 WER/Boot check failed: Simulated phase4 WER finding') "Unexpected StopReason: $($partialOut.StopReason)"
        Assert-Equal 2 @($partialOut.PhaseResults).Count 'finally must preserve both completed PhaseResults (3a and 4a) on later failure'
        Assert-Equal 'p3a-partial-ok' $partialOut.PhaseResults[0].Id 'First preserved PhaseResult must be Phase 3a case'
        Assert-Equal '3a' $partialOut.PhaseResults[0].SubPhase 'First preserved PhaseResult SubPhase must be 3a'
        Assert-Equal 'p4a-partial-ok' $partialOut.PhaseResults[1].Id 'Second preserved PhaseResult must be Phase 4a case'
        Assert-Equal '4a' $partialOut.PhaseResults[1].SubPhase 'Second preserved PhaseResult SubPhase must be 4a'
        Assert-Equal 2 @($partialOut.WerDumpChecks).Count 'finally must preserve both WerDumpChecks (phase3 and phase4) on later failure'
        Assert-Equal 'phase3' $partialOut.WerDumpChecks[0].Tag 'First preserved WerDumpCheck must be phase3'
        Assert-Equal $true $partialOut.WerDumpChecks[0].Check.Clean 'phase3 WerDumpCheck must preserve Clean=true'
        Assert-Equal 'phase4' $partialOut.WerDumpChecks[1].Tag 'Second preserved WerDumpCheck must be phase4'
        Assert-Equal $false $partialOut.WerDumpChecks[1].Check.Clean 'phase4 WerDumpCheck must preserve Clean=false'

        $ctrlJsonPath = Join-Path $fix.EvidenceRoot 'controller-result.json'
        Assert-True (Test-Path -LiteralPath $ctrlJsonPath -PathType Leaf) 'controller-result.json must be written in finally'
        $ctrlJson = Get-Content -LiteralPath $ctrlJsonPath -Raw | ConvertFrom-Json
        Assert-Equal 2 @($ctrlJson.PhaseResults).Count 'controller-result.json must preserve partial PhaseResults on later failure'
        Assert-Equal 'p3a-partial-ok' $ctrlJson.PhaseResults[0].Id 'controller-result.json PhaseResults[0] must be p3a-partial-ok'
        Assert-Equal 'p4a-partial-ok' $ctrlJson.PhaseResults[1].Id 'controller-result.json PhaseResults[1] must be p4a-partial-ok'
        Assert-Equal 2 @($ctrlJson.WerDumpChecks).Count 'controller-result.json must preserve WerDumpChecks on later failure'
        Assert-Equal 'phase3' $ctrlJson.WerDumpChecks[0].Tag 'controller-result.json WerDumpChecks[0] must be phase3'
        Assert-Equal 'phase4' $ctrlJson.WerDumpChecks[1].Tag 'controller-result.json WerDumpChecks[1] must be phase4'

        # 2) Pre-initialization failure before $allResults/$werChecks are constructed must exit cleanly
        #    without null-dereference in finally.
        $fixPre = New-ProvenanceFixture (& $nextDir)
        $fixPre.Options.Phase = '4'
        $preOut = & {
            $request = [pscustomobject]@{
                RunId = 'run-pre-init'; RunRoot = $fixPre.EvidenceRoot; Options = $fixPre.Options
                Provenance = [pscustomobject]@{
                    Builds = @{}; CompatClient = [pscustomobject]@{ Path = $fixPre.Options.CompatClientPath; Sha256 = $fixPre.Options.ExpectedCompatClientSha256 }
                    AsanTierStatus = 'NOT_RUN'; TierCoverage = 'PARTIAL'
                }
                Definition = [pscustomobject]@{ namePrefix = 'ctsRel'; guest = @{ credentialTarget = 't'; rootPath = 'C:\ctsLab' } }
                Helper = $ScriptPath; DuplexVmHelper = (Join-Path $PSScriptRoot 'ctsTraffic_DuplexVm.ps1')
                PeerHelper = (Join-Path $PSScriptRoot 'ctsTraffic_AcceptancePeer.ps1'); BlockFile = (Join-Path $fixPre.EvidenceRoot 'block.json')
            }
            $script:request = $request
            function Update-Phase3to5ControllerHeartbeat { param($PhaseLabel, $SubPhaseLabel, $CaseId, $CompletedCount) }
            function Import-VmLabHelpers { param($Options) }
            function Get-CtsStoredCredential { param($Target) 'cred' }
            function Get-Phase3to5Matrix {
                [pscustomobject]@{
                    Phase3a = @(); Phase3b = @(); Phase3c = @(); Phase4a = @(); Phase4b = @(); Phase4c = @(); Phase4d = @()
                    Phase5Deterministic = @(); ActivePhase5Tiers = @(); AsanTierStatus = 'NOT_RUN'; TierCoverage = 'PARTIAL'
                }
            }
            function Resolve-TwoVmPrivateTestNic { param([Parameter(Mandatory)][Alias('ClientVmId', 'ServerVmId')][guid]$VmId, [string]$ExpectedSwitchName) [pscustomobject]@{ Name = 'Private'; SwitchName = 'ctsRel-Private-AB'; VMId = $VmId; Id = "n-$VmId"; MacAddress = '00155D010203' } }
            function Assert-VmIdentity { param($Endpoint) }
            function New-CtsGuestSession { param($VMName, $Channel, $Credential) throw 'Simulated pre-loop session fault' }
            function Remove-PSSession { param($Session, $ErrorAction) }
            function Set-TwoVmTestNicState { param($Nic, [Alias('ClientSession', 'ServerSession')]$GuestSession, $TargetState, $ExpectedIpAddress) [pscustomobject]@{ TargetState = $TargetState } }
            function Stop-Phase3to5ActiveWorkers { param([switch]$TimedOut, [switch]$CaptureHangDump) $true }
            function Get-Phase3to5GuestIncidents { param($Credential) @() }
            Invoke-Phase3to5Controller
        }
        Assert-Equal 'BLOCKED' $preOut.Result 'Pre-initialization failure must remain BLOCKED'
        Assert-Equal 2 $preOut.ExitCode 'Pre-initialization failure must return ExitCode 2'
        Assert-Equal 0 @($preOut.PhaseResults).Count 'Pre-initialization failure must leave PhaseResults empty'
        Assert-Equal 0 @($preOut.WerDumpChecks).Count 'Pre-initialization failure must leave WerDumpChecks empty'
        Assert-True ($preOut.StopReason -match 'Simulated pre-loop session fault') "Expected pre-loop session fault, got '$($preOut.StopReason)'"
    }

    # --- 8. WorkerPrerequisites (DBGFIX-01) ---
    Invoke-TestCase 'WorkerPrerequisites_PreflightRunsGuestChecksAndRejectsBadDebuggerOrPolicy' {
        $baseDir = & $nextDir
        $evDir = Join-Path $baseDir 'evidence'
        $guestRoot = Join-Path $baseDir 'guest-root'
        $guestRuns = Join-Path $guestRoot 'runs'
        $dbgDir = Join-Path $baseDir 'dbg'
        $null = New-Item -ItemType Directory -Path $baseDir, $evDir -Force
        New-TwoVmPrivateDirectory -Path $guestRoot
        New-TwoVmPrivateDirectory -Path $guestRuns
        New-TwoVmPrivateDirectory -Path $dbgDir

        $amd64Dbg = Join-Path $dbgDir 'cdb-amd64.exe'
        $amd64Hash = New-Pe64StubFile $amd64Dbg
        $x86Dbg = Join-Path $dbgDir 'cdb-x86.exe'
        $x86Hash = New-Pe32StubFile $x86Dbg
        $missingDbg = Join-Path $dbgDir 'cdb-missing.exe'
        $untrustedDbg = Join-Path $dbgDir 'cdb-untrusted.exe'
        $untrustedHash = New-Pe64StubFile $untrustedDbg

        $aclSections = [Security.AccessControl.AccessControlSections]'Owner, Access'
        $aclExt = 'System.IO.FileSystemAclExtensions' -as [type]
        $fileItem = Get-Item -LiteralPath $untrustedDbg -Force
        $acl = if ($aclExt) { $aclExt::GetAccessControl($fileItem, $aclSections) } else { $fileItem.GetAccessControl($aclSections) }
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]'S-1-1-0', 'Modify', 'None', 'None', 'Allow'))
        if ($aclExt) { $aclExt::SetAccessControl($fileItem, $acl) } else { $fileItem.SetAccessControl($acl) }

        $runPreflight = {
            param([string] $DebuggerPath, [string] $DebuggerHash, [string] $PolicyOverride = '')
            $opts = [pscustomobject]@{
                Phase                  = '4'
                EvidenceRoot           = $evDir
                MinFreeGiB             = 1
                ServerVMId             = [guid]'11111111-1111-1111-1111-111111111111'
                ClientVMId             = [guid]'22222222-2222-2222-2222-222222222222'
                Debugger               = $DebuggerPath
                ExpectedDebuggerSha256 = $DebuggerHash
                ExpectedVerifierFlags  = [uint32]2170827239
            }
            $prereqCalls = [Collections.Generic.List[object]]::new()
            $res = & {
                function Test-TwoVmBuildProvenance {
                    param($Options)
                    [pscustomobject]@{
                        AsanTierStatus = 'NOT_RUN'
                        TierCoverage   = 'PARTIAL'
                        Definition     = [pscustomobject]@{
                            namePrefix = 'ctsRel'
                            guest      = [pscustomobject]@{ credentialTarget = 't'; rootPath = $guestRoot }
                        }
                    }
                }
                function Import-VmLabHelpers { param($Options) }
                function Get-CtsStoredCredential { param($Target) 'cred' }
                function Resolve-TwoVmPrivateTestNic {
                    param([Parameter(Mandatory)][guid]$VmId, [string]$ExpectedSwitchName)
                    [pscustomobject]@{ Name = 'Private'; SwitchName = 'ctsRel-Private-AB'; Connected = $true; MacAddress = '00155D010203' }
                }
                function Assert-VmIdentity { param($Endpoint) }
                function New-CtsGuestSession { param($VMName, $Channel, $Credential) [pscustomobject]@{ Session = "s-$VMName"; VMName = $VMName } }
                function Remove-PSSession { param($Session, $ErrorAction) }
                function Get-VmGuestObservation {
                    param($Session, $Lane, $Unused, $Boot)
                    [pscustomobject]@{
                        Boot = 'b1'; Frequency = 24000000L; ReportedOffsetMilliseconds = 0
                        FreeBytes = 20GB; VerifierFlags = $opts.ExpectedVerifierFlags
                    }
                }
                function Get-VmWerConfiguration { param($Session) [pscustomobject]@{ Compliant = $true; Issues = @(); MonitoredFolders = @('C:\Dumps') } }
                function Get-VmWerDumpSnapshot { param($Session, $Folders) @() }
                function Invoke-CtsGuestCommand {
                    param($GuestSession, $Operation, $ArgumentList, $ScriptBlock)
                    if ($Operation -eq 'QueryGuestRss') { return $false }
                    if ($Operation -eq 'WorkerPrerequisites') {
                        $prereqCalls.Add([pscustomobject]@{
                            VmName     = $GuestSession.VMName
                            Args       = @($ArgumentList)
                            ScriptText = $ScriptBlock.ToString()
                        })
                        if (-not [string]::IsNullOrEmpty($PolicyOverride)) { return $PolicyOverride }
                        return (Invoke-WorkerPrerequisitesInCleanRunspace -ScriptBlock $ScriptBlock -ArgumentList $ArgumentList)
                    }
                    throw "Unexpected guest operation in preflight test: $Operation"
                }
                Invoke-Phase3to5Preflight $opts
            }
            return [pscustomobject]@{ Result = $res; PrereqCalls = @($prereqCalls) }
        }

        # Valid AMD64 debugger and protected <root>\runs pass with execution policy & ErrorActionPreference='Stop'
        $ok = & $runPreflight $amd64Dbg $amd64Hash
        Assert-Equal 'PASS' $ok.Result.Result "Expected preflight PASS for valid AMD64 debugger, got $($ok.Result.Result): $($ok.Result.StopReason)"
        Assert-Equal 0 $ok.Result.ExitCode 'Valid preflight must return ExitCode 0'
        Assert-Equal 2 $ok.PrereqCalls.Count 'Preflight must run WorkerPrerequisites on both endpoints'
        Assert-Equal 'ctsRel-A' $ok.PrereqCalls[0].VmName 'First preflight WorkerPrerequisites must target ctsRel-A'
        Assert-Equal 'ctsRel-B' $ok.PrereqCalls[1].VmName 'Second preflight WorkerPrerequisites must target ctsRel-B'
        Assert-True ($ok.PrereqCalls[0].ScriptText -match "\`$ErrorActionPreference\s*=\s*'Stop'") 'WorkerPrerequisites ScriptBlock must set ErrorActionPreference=Stop'
        Assert-True ($ok.PrereqCalls[0].ScriptText -match 'Get-ExecutionPolicy') 'WorkerPrerequisites ScriptBlock must query Get-ExecutionPolicy'
        Assert-True ($ok.PrereqCalls[0].ScriptText -match '0x8664') 'WorkerPrerequisites ScriptBlock must enforce 0x8664'
        Assert-Equal $guestRoot $ok.PrereqCalls[0].Args[0] 'WorkerPrerequisites must receive guest rootPath'
        Assert-Equal $amd64Dbg $ok.PrereqCalls[0].Args[1] 'WorkerPrerequisites must receive debugger path'
        Assert-Equal 2 $ok.Result.Hosts.Count 'Preflight must record both host entries'
        Assert-True (-not [string]::IsNullOrWhiteSpace($ok.Result.Hosts[0].ExecutionPolicy)) 'Preflight must record ExecutionPolicy on host A'
        Assert-True (-not [string]::IsNullOrWhiteSpace($ok.Result.Hosts[1].ExecutionPolicy)) 'Preflight must record ExecutionPolicy on host B'

        # Missing <root>\runs fails inside Assert-ProtectedPath via ErrorActionPreference='Stop' even with valid AMD64 debugger
        Remove-Item -LiteralPath $guestRuns -Force
        try {
            $missingRunsRes = & $runPreflight $amd64Dbg $amd64Hash
            Assert-Equal 'BLOCKED' $missingRunsRes.Result.Result 'Missing <root>\runs must fail preflight'
            Assert-Equal 2 $missingRunsRes.Result.ExitCode 'Missing <root>\runs must return ExitCode 2'
            Assert-True ($missingRunsRes.Result.StopReason -match 'Cannot find path') "Missing <root>\runs must fail in Get-Item under ErrorActionPreference=Stop, got '$($missingRunsRes.Result.StopReason)'"
        } finally {
            New-TwoVmPrivateDirectory -Path $guestRuns
        }

        # Missing debugger fails in Assert-ProtectedPath under ErrorActionPreference='Stop' (before Assert-PeMachine)
        $missingRes = & $runPreflight $missingDbg $amd64Hash
        Assert-Equal 'BLOCKED' $missingRes.Result.Result 'Missing debugger must fail preflight'
        Assert-Equal 2 $missingRes.Result.ExitCode 'Missing debugger must return ExitCode 2'
        Assert-True ($missingRes.Result.StopReason -match 'Cannot find path') "Missing debugger must fail in guest Assert-ProtectedPath via ErrorActionPreference=Stop, got '$($missingRes.Result.StopReason)'"

        # Non-AMD64 (0x014c) debugger fails in guest Assert-PeMachine 0x8664
        $x86Res = & $runPreflight $x86Dbg $x86Hash
        Assert-Equal 'BLOCKED' $x86Res.Result.Result 'Non-AMD64 (0x014c) debugger must fail preflight'
        Assert-Equal 2 $x86Res.Result.ExitCode 'Non-AMD64 debugger must return ExitCode 2'
        Assert-True ($x86Res.Result.StopReason -match 'Expected PE machine 8664') "Expected PE machine 8664 error, got '$($x86Res.Result.StopReason)'"

        # Untrusted-ACL debugger fails in guest Assert-ProtectedPath
        $untrustedRes = & $runPreflight $untrustedDbg $untrustedHash
        Assert-Equal 'BLOCKED' $untrustedRes.Result.Result 'Untrusted-ACL debugger must fail preflight'
        Assert-Equal 2 $untrustedRes.Result.ExitCode 'Untrusted-ACL debugger must return ExitCode 2'
        Assert-True ($untrustedRes.Result.StopReason -match 'Path not protected from untrusted modification') "Expected untrusted ACL error, got '$($untrustedRes.Result.StopReason)'"

        # Restricted / AllSigned execution policy is rejected
        foreach ($badPol in 'Restricted', 'AllSigned') {
            $polRes = & $runPreflight $amd64Dbg $amd64Hash $badPol
            Assert-Equal 'BLOCKED' $polRes.Result.Result "Execution policy $badPol must fail preflight"
            Assert-Equal 2 $polRes.Result.ExitCode "Execution policy $badPol must return ExitCode 2"
            Assert-True ($polRes.Result.StopReason -match "execution policy '$badPol' blocks unsigned guest scripts") "Expected execution policy rejection for $badPol, got '$($polRes.Result.StopReason)'"
        }
    }

    Invoke-TestCase 'WorkerPrerequisites_ControllerRunsGuestChecksAndRejectsBadDebuggerBeforeStaging' {
        $baseDir = & $nextDir
        $evDir = Join-Path $baseDir 'evidence'
        $guestRoot = Join-Path $baseDir 'guest-root'
        $guestRuns = Join-Path $guestRoot 'runs'
        $dbgDir = Join-Path $baseDir 'dbg'
        $compatStub = Join-Path $baseDir 'compat.exe'
        $null = New-Item -ItemType Directory -Path $baseDir, $evDir -Force
        New-TwoVmPrivateDirectory -Path $guestRoot
        New-TwoVmPrivateDirectory -Path $guestRuns
        New-TwoVmPrivateDirectory -Path $dbgDir
        $compatHash = New-Pe64StubFile $compatStub

        $amd64Dbg = Join-Path $dbgDir 'cdb-amd64.exe'
        $amd64Hash = New-Pe64StubFile $amd64Dbg
        $x86Dbg = Join-Path $dbgDir 'cdb-x86.exe'
        $x86Hash = New-Pe32StubFile $x86Dbg
        $missingDbg = Join-Path $dbgDir 'cdb-missing.exe'
        $untrustedDbg = Join-Path $dbgDir 'cdb-untrusted.exe'
        $untrustedHash = New-Pe64StubFile $untrustedDbg

        $aclSections = [Security.AccessControl.AccessControlSections]'Owner, Access'
        $aclExt = 'System.IO.FileSystemAclExtensions' -as [type]
        $fileItem = Get-Item -LiteralPath $untrustedDbg -Force
        $acl = if ($aclExt) { $aclExt::GetAccessControl($fileItem, $aclSections) } else { $fileItem.GetAccessControl($aclSections) }
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]'S-1-1-0', 'Modify', 'None', 'None', 'Allow'))
        if ($aclExt) { $aclExt::SetAccessControl($fileItem, $acl) } else { $fileItem.SetAccessControl($acl) }

        $runController = {
            param([string] $DebuggerPath, [string] $DebuggerHash, [string] $PolicyOverride = '')
            $opts = [pscustomobject]@{
                Phase                      = '4'
                ServerVMId                 = [guid]'11111111-1111-1111-1111-111111111111'
                ClientVMId                 = [guid]'22222222-2222-2222-2222-222222222222'
                Debugger                   = $DebuggerPath
                ExpectedDebuggerSha256     = $DebuggerHash
                CompatClientPath           = $compatStub
                ExpectedCompatClientSha256 = $compatHash
                ExpectedVerifierFlags      = [uint32]2170827239
                IncludeAsan                = $false
                AcceptExConnections        = 1024
                AcceptExIterations         = 4
                Phase5Seed                 = 19643
                Phase5DurationMinutes      = 0.1
                MinFreeGiB                 = 1
            }
            $prereqCalls = [Collections.Generic.List[object]]::new()
            $stagingCalls = [Collections.Generic.List[string]]::new()
            $opSeq = [Collections.Generic.List[string]]::new()
            $ctrlRes = & {
                $script:request = [pscustomobject]@{
                    RunId      = 'run-dbgfix01-ctrl'
                    RunRoot    = $evDir
                    Options    = $opts
                    Provenance = [pscustomobject]@{
                        Builds = @{
                            Release = @{ exe = @{ path = $compatStub; sha256 = $compatHash }; pdb = @{ path = ''; sha256 = '' } }
                            Debug   = @{ exe = @{ path = $compatStub; sha256 = $compatHash }; pdb = @{ path = ''; sha256 = '' } }
                        }
                        CompatClient   = [pscustomobject]@{ Path = $compatStub; Sha256 = $compatHash }
                        AsanTierStatus = 'NOT_RUN'
                        TierCoverage   = 'PARTIAL'
                    }
                    Definition     = [pscustomobject]@{ namePrefix = 'ctsRel'; guest = [pscustomobject]@{ credentialTarget = 't'; rootPath = $guestRoot } }
                    Helper         = $ScriptPath
                    DuplexVmHelper = (Join-Path $PSScriptRoot 'ctsTraffic_DuplexVm.ps1')
                    PeerHelper     = (Join-Path $PSScriptRoot 'ctsTraffic_AcceptancePeer.ps1')
                    BlockFile      = (Join-Path $evDir 'block.json')
                }
                function Update-Phase3to5ControllerHeartbeat { param($PhaseLabel, $SubPhaseLabel, $CaseId, $CompletedCount) }
                function Write-VmJson { param($Path, $Value) }
                function Import-VmLabHelpers { param($Options) }
                function Get-CtsStoredCredential { param($Target) 'cred' }
                function Get-Phase3to5Matrix {
                    [pscustomobject]@{
                        Phase3a = @(); Phase3b = @(); Phase3c = @()
                        Phase4a = @(); Phase4b = @(); Phase4c = @(); Phase4d = @()
                        Phase5Deterministic = @(); ActivePhase5Tiers = @()
                        AsanTierStatus = 'NOT_RUN'; TierCoverage = 'PARTIAL'
                    }
                }
                function Resolve-TwoVmPrivateTestNic {
                    param([Parameter(Mandatory)][Alias('ClientVmId', 'ServerVmId')][guid]$VmId, [string]$ExpectedSwitchName)
                    [pscustomobject]@{ Name = 'Private'; SwitchName = 'ctsRel-Private-AB'; VMId = $VmId; Id = "n-$VmId"; MacAddress = '00155D010203' }
                }
                function Assert-VmIdentity { param($Endpoint) }
                function Assert-VmBoot { param($Endpoint) }
                function New-CtsGuestSession { param($VMName, $Channel, $Credential) [pscustomobject]@{ Session = "s-$VMName"; VMName = $VMName } }
                function Remove-PSSession { param($Session, $ErrorAction) }
                function Get-VmWerConfiguration { param($Session) [pscustomobject]@{ Compliant = $true; Issues = @(); MonitoredFolders = @('C:\Dumps') } }
                function Get-VmWerDumpSnapshot { param($Session, $Folders) @() }
                function Get-VmGuestObservation {
                    param($Session, $Lane, $Unused, $Boot)
                    $stagingCalls.Add('Get-VmGuestObservation')
                    $opSeq.Add('Staging')
                    [pscustomobject]@{ Boot = 'b1'; GuestUtc = '2026-12-28T00:00:00Z'; Frequency = 24000000L; Qpc = 100L }
                }
                function Copy-CtsToGuest {
                    param($GuestSession, $Path, $Destination)
                    $stagingCalls.Add('Copy-CtsToGuest')
                    $opSeq.Add('Staging')
                }
                function Invoke-CtsGuestCommand {
                    param($GuestSession, $Operation, $ArgumentList, $ScriptBlock)
                    if ($Operation -eq 'QueryGuestRss') { return $false }
                    if ($Operation -eq 'WorkerPrerequisites') {
                        $opSeq.Add('WorkerPrerequisites')
                        $prereqCalls.Add([pscustomobject]@{
                            VmName     = $GuestSession.VMName
                            Args       = @($ArgumentList)
                            ScriptText = $ScriptBlock.ToString()
                        })
                        if (-not [string]::IsNullOrEmpty($PolicyOverride)) { return $PolicyOverride }
                        return (Invoke-WorkerPrerequisitesInCleanRunspace -ScriptBlock $ScriptBlock -ArgumentList $ArgumentList)
                    }
                    if ($Operation -in 'ReserveStageDir', 'VerifyStagedPins') {
                        $stagingCalls.Add($Operation)
                        $opSeq.Add('Staging')
                        return $null
                    }
                    throw "Unexpected guest operation in controller test: $Operation"
                }
                function Set-TwoVmTestNicState { param($Nic, [Alias('ClientSession', 'ServerSession')]$GuestSession, $TargetState, $ExpectedIpAddress) [pscustomobject]@{ TargetState = $TargetState } }
                function Stop-Phase3to5ActiveWorkers { param([switch]$TimedOut, [switch]$CaptureHangDump) $true }
                function Get-Phase3to5GuestIncidents { param($Credential) @() }
                Invoke-Phase3to5Controller
            }
            return [pscustomobject]@{
                Result       = $ctrlRes
                PrereqCalls  = @($prereqCalls)
                StagingCalls = @($stagingCalls)
                OpSequence   = @($opSeq)
            }
        }

        # Valid AMD64 debugger passes WorkerPrerequisites on both VMs before any staging
        $ok = & $runController $amd64Dbg $amd64Hash
        Assert-Equal 'PASS' $ok.Result.Result "Expected controller PASS for valid AMD64 debugger, got $($ok.Result.Result): $($ok.Result.StopReason)"
        Assert-Equal 0 $ok.Result.ExitCode 'Valid controller run must return ExitCode 0'
        Assert-Equal 2 $ok.PrereqCalls.Count 'Controller must run WorkerPrerequisites on both endpoints'
        Assert-True ($ok.PrereqCalls[0].ScriptText -match "\`$ErrorActionPreference\s*=\s*'Stop'") 'Controller WorkerPrerequisites must set ErrorActionPreference=Stop'
        Assert-True ($ok.PrereqCalls[0].ScriptText -match '0x8664') 'Controller WorkerPrerequisites must enforce 0x8664'
        Assert-True ($ok.StagingCalls.Count -gt 0) 'Valid controller run must proceed to staging'
        Assert-Equal 'WorkerPrerequisites' $ok.OpSequence[0] 'First WorkerPrerequisites must precede staging'
        Assert-Equal 'WorkerPrerequisites' $ok.OpSequence[1] 'Second WorkerPrerequisites must precede staging'
        Assert-Equal 'Staging' $ok.OpSequence[2] 'Staging must occur only after both WorkerPrerequisites pass'

        # Missing debugger is rejected before any staging
        $missingRes = & $runController $missingDbg $amd64Hash
        Assert-Equal 'BLOCKED' $missingRes.Result.Result 'Missing debugger must block controller'
        Assert-Equal 2 $missingRes.Result.ExitCode 'Missing debugger must return ExitCode 2'
        Assert-Equal 0 $missingRes.StagingCalls.Count 'Missing debugger must prevent all staging calls'
        Assert-True ($missingRes.Result.StopReason -match 'Cannot find path') "Missing debugger must fail in guest Assert-ProtectedPath via ErrorActionPreference=Stop, got '$($missingRes.Result.StopReason)'"

        # Non-AMD64 (0x014c) debugger is rejected before any staging
        $x86Res = & $runController $x86Dbg $x86Hash
        Assert-Equal 'BLOCKED' $x86Res.Result.Result 'Non-AMD64 (0x014c) debugger must block controller'
        Assert-Equal 2 $x86Res.Result.ExitCode 'Non-AMD64 debugger must return ExitCode 2'
        Assert-Equal 0 $x86Res.StagingCalls.Count 'Non-AMD64 debugger must prevent all staging calls'
        Assert-True ($x86Res.Result.StopReason -match 'Expected PE machine 8664') "Expected PE machine 8664 error, got '$($x86Res.Result.StopReason)'"

        # Untrusted-ACL debugger is rejected before any staging
        $untrustedRes = & $runController $untrustedDbg $untrustedHash
        Assert-Equal 'BLOCKED' $untrustedRes.Result.Result 'Untrusted-ACL debugger must block controller'
        Assert-Equal 2 $untrustedRes.Result.ExitCode 'Untrusted-ACL debugger must return ExitCode 2'
        Assert-Equal 0 $untrustedRes.StagingCalls.Count 'Untrusted-ACL debugger must prevent all staging calls'
        Assert-True ($untrustedRes.Result.StopReason -match 'Path not protected from untrusted modification') "Expected untrusted ACL error, got '$($untrustedRes.Result.StopReason)'"

        # Restricted execution policy is rejected before any staging
        $polRes = & $runController $amd64Dbg $amd64Hash 'Restricted'
        Assert-Equal 'BLOCKED' $polRes.Result.Result 'Restricted execution policy must block controller'
        Assert-Equal 2 $polRes.Result.ExitCode 'Restricted execution policy must return ExitCode 2'
        Assert-Equal 0 $polRes.StagingCalls.Count 'Restricted execution policy must prevent all staging calls'
        Assert-True ($polRes.Result.StopReason -match "execution policy 'Restricted' blocks unsigned guest scripts") "Expected execution policy rejection, got '$($polRes.Result.StopReason)'"
    }

    # --- 9. Guest worker ASAN_OPTIONS scoping ---
    Invoke-TestCase 'Guest_AsanOptionsScopedForAsanRemovedForNonAsanAndRestoredInFinally' {
        $ownedJobType = 'CtsDuplex.OwnedJob' -as [type]
        if (-not $ownedJobType) {
            Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Diagnostics;

namespace CtsDuplex {
    public sealed class OwnedJob : IDisposable {
        public static readonly List<string> ObservedAsanOptions = new List<string>();
        public static readonly List<bool> ObservedHasAsanOptions = new List<bool>();
        public static bool ThrowOnConstruct = false;

        public uint Pid { get; private set; }
        public DateTime CreationUtc { get; private set; }
        public bool Empty { get; set; }
        public int ExpiredReason { get; set; }
        public int ExitCode { get; set; }

        public OwnedJob(string exe, string args, string dir, string outPath, string errPath, int hardMs, int hbMs, bool interactive) {
            string val = Environment.GetEnvironmentVariable("ASAN_OPTIONS");
            ObservedHasAsanOptions.Add(val != null);
            ObservedAsanOptions.Add(val != null ? val : string.Empty);
            if (ThrowOnConstruct) {
                throw new InvalidOperationException("Simulated OwnedJob construct failure");
            }
            using (Process p = Process.GetCurrentProcess()) {
                Pid = (uint)p.Id;
                CreationUtc = p.StartTime.ToUniversalTime();
            }
            Empty = true;
            ExpiredReason = 0;
            ExitCode = 0;
        }

        public bool Contains(IntPtr handle) { return true; }
        public void RenewLease() {}
        public void ResumeDebuggee() {}
        public void Complete() {}
        public void Stop() {}
        public void Dispose() {}
    }
}
'@
            $ownedJobType = [CtsDuplex.OwnedJob]
        }
        Assert-True ($null -ne $ownedJobType.GetField('ObservedAsanOptions')) 'Mock CtsDuplex.OwnedJob must be active for offline ASAN_OPTIONS test'

        $baseDir = & $nextDir
        $null = New-Item -ItemType Directory -Path $baseDir -Force
        $hostExe = (Get-Process -Id $PID).Path
        $hostExeHash = (Get-FileHash -LiteralPath $hostExe -Algorithm SHA256).Hash
        $fakeExe = Join-Path $baseDir 'ctsTraffic.exe'
        $fakeExeHash = New-Pe64StubFile $fakeExe
        $bootDt = [DateTime]::SpecifyKind([DateTime]'2026-12-28T00:00:00', 'Utc')
        $bootTicks = $bootDt.ToUniversalTime().Ticks.ToString()

        $invokeGuestCase = {
            param([string]$Flavor, [bool]$ThrowOnConstruct)
            $workDir = & $nextDir
            $null = New-Item -ItemType Directory -Path $workDir -Force
            $markerPath = Join-Path $workDir 'marker.json'
            $null = New-Sha256TextFile $markerPath (@{ Boot = $bootTicks; RunId = 'run-guest-asan' } | ConvertTo-Json)

            [CtsDuplex.OwnedJob]::ObservedHasAsanOptions.Clear()
            [CtsDuplex.OwnedJob]::ObservedAsanOptions.Clear()
            [CtsDuplex.OwnedJob]::ThrowOnConstruct = $ThrowOnConstruct

            & {
                $request = [pscustomobject]@{
                    RunId          = 'run-guest-asan'
                    WorkerId       = "w-$Flavor"
                    Phase          = '5'
                    SubPhase       = '5'
                    CaseId         = 'case-asan-env'
                    Flavor         = $Flavor
                    Role           = 'server'
                    VmId           = '11111111-1111-1111-1111-111111111111'
                    Boot           = $bootTicks
                    ChaosMode      = $false
                    Marker         = $markerPath
                    Directory      = $workDir
                    Pins           = @()
                    LatestStartUtc = [DateTime]::UtcNow.AddMinutes(5).ToString('o')
                    LatestStartQpc = ([Diagnostics.Stopwatch]::GetTimestamp() + ([Diagnostics.Stopwatch]::Frequency * 300L))
                    HardMs         = 60000
                    HeartbeatMs    = 5000
                    Arguments      = @('-Protocol:tcp')
                    Lane           = [pscustomobject]@{
                        Debugger     = $hostExe
                        DebuggerHash = $hostExeHash
                        Exe          = $fakeExe
                        ExeHash      = $fakeExeHash
                        SymbolDir    = $workDir
                        Verifier     = $false
                        Pdb          = ''
                    }
                }
                function Get-CimInstance {
                    param($ClassName, $ErrorAction)
                    [pscustomobject]@{ LastBootUpTime = $bootDt }
                }
                function Assert-ProtectedPath { param([string]$Path, [switch]$SearchDirectory) }
                function Initialize-DuplexJobApi {}
                function Test-TwoVmDebuggerLog {
                    param($StdoutText, $StderrText, $ExpectedPid, [switch]$ExpectVerifier, $ExpectedPdbName, [switch]$ExpectPrivatePdb, $CdbExit)
                    [pscustomobject]@{ Passed = $true; Reason = ''; CrashDetected = $false; VerifierLoaded = $false; TargetExit = 0 }
                }
                Invoke-Phase3to5Guest
            }

            $receipt = Get-Content -LiteralPath (Join-Path $workDir 'result.json') -Raw | ConvertFrom-Json
            return [pscustomobject]@{
                HasObserved = @([CtsDuplex.OwnedJob]::ObservedHasAsanOptions)
                Observed    = @([CtsDuplex.OwnedJob]::ObservedAsanOptions)
                PostHasEnv  = (Test-Path -LiteralPath 'Env:ASAN_OPTIONS')
                PostEnvVal  = $env:ASAN_OPTIONS
                Receipt     = $receipt
            }
        }

        $outerHasAsan = Test-Path -LiteralPath 'Env:ASAN_OPTIONS'
        $outerAsanVal = $env:ASAN_OPTIONS
        try {
            # 1) Asan flavor with ASAN_OPTIONS initially unset sets ASAN_OPTIONS during launch and removes it in finally
            Remove-Item -LiteralPath 'Env:ASAN_OPTIONS' -ErrorAction SilentlyContinue
            $r1 = & $invokeGuestCase 'Asan' $false
            Assert-Equal 1 $r1.HasObserved.Count 'Expected 1 OwnedJob construction for Asan unset case'
            Assert-True $r1.HasObserved[0] 'Asan flavor must define ASAN_OPTIONS before OwnedJob launch'
            Assert-Equal 'abort_on_error=1:handle_segv=1:detect_leaks=0:symbolize=1' $r1.Observed[0] 'Unexpected ASAN_OPTIONS value for Asan flavor'
            Assert-True (-not $r1.PostHasEnv) 'finally must remove ASAN_OPTIONS when it was initially unset'
            Assert-Equal 'Exited' $r1.Receipt.State 'Asan case must record Exited state'
            Assert-Equal 'CONFIRMED' $r1.Receipt.Cleanup 'Asan case must record Cleanup=CONFIRMED'

            # 2) Asan flavor with prior ASAN_OPTIONS overrides during launch and restores prior value in finally
            $env:ASAN_OPTIONS = 'prior_asan=1'
            $r2 = & $invokeGuestCase 'Asan' $false
            Assert-Equal 'abort_on_error=1:handle_segv=1:detect_leaks=0:symbolize=1' $r2.Observed[0] 'Asan flavor must override prior ASAN_OPTIONS during launch'
            Assert-True $r2.PostHasEnv 'finally must keep ASAN_OPTIONS defined when previously set'
            Assert-Equal 'prior_asan=1' $r2.PostEnvVal 'finally must restore prior ASAN_OPTIONS value'

            # 3) Non-Asan flavor removes inherited ASAN_OPTIONS during launch and restores prior value in finally
            $env:ASAN_OPTIONS = 'inherited_leak=1'
            $r3 = & $invokeGuestCase 'Release' $false
            Assert-True (-not $r3.HasObserved[0]) 'Non-Asan flavor must remove inherited ASAN_OPTIONS before OwnedJob launch'
            Assert-True $r3.PostHasEnv 'finally must restore inherited ASAN_OPTIONS after non-Asan launch'
            Assert-Equal 'inherited_leak=1' $r3.PostEnvVal 'finally must restore exact inherited ASAN_OPTIONS value'
            Assert-Equal 'Exited' $r3.Receipt.State 'Non-Asan case must record Exited state'

            # 4) Fault during OwnedJob construction still restores prior ASAN_OPTIONS in finally
            $env:ASAN_OPTIONS = 'restore_after_throw=1'
            $r4 = & $invokeGuestCase 'Asan' $true
            Assert-Equal 'abort_on_error=1:handle_segv=1:detect_leaks=0:symbolize=1' $r4.Observed[0] 'Asan flavor must set ASAN_OPTIONS prior to failing OwnedJob'
            Assert-True $r4.PostHasEnv 'finally must restore ASAN_OPTIONS even when OwnedJob throws'
            Assert-Equal 'restore_after_throw=1' $r4.PostEnvVal 'finally must restore prior ASAN_OPTIONS value on throw'
            Assert-Equal 'Failed' $r4.Receipt.State 'Thrown OwnedJob case must record Failed state'
            Assert-True ($r4.Receipt.Reason -match 'Simulated OwnedJob construct failure') "Thrown OwnedJob case must record exception reason, got '$($r4.Receipt.Reason)'"

            # 5) Fault during non-Asan OwnedJob construction with ASAN_OPTIONS unset leaves it unset in finally
            Remove-Item -LiteralPath 'Env:ASAN_OPTIONS' -ErrorAction SilentlyContinue
            $r5 = & $invokeGuestCase 'Release' $true
            Assert-True (-not $r5.HasObserved[0]) 'Non-Asan fault case must have ASAN_OPTIONS removed before OwnedJob'
            Assert-True (-not $r5.PostHasEnv) 'finally must leave ASAN_OPTIONS unset when initially unset on throw'
            Assert-Equal 'Failed' $r5.Receipt.State 'Thrown non-Asan OwnedJob case must record Failed state'
        } finally {
            [CtsDuplex.OwnedJob]::ThrowOnConstruct = $false
            if ($outerHasAsan) {
                $env:ASAN_OPTIONS = $outerAsanVal
            } else {
                Remove-Item -LiteralPath 'Env:ASAN_OPTIONS' -ErrorAction SilentlyContinue
            }
        }
    }
}
finally {
    if ($runFixtureDir -and (Test-Path -LiteralPath $runFixtureDir)) {
        Remove-Item -LiteralPath $runFixtureDir -Recurse -Force
    }
}

Write-Host "Summary: $passed passed, $failed failed ($($passed + $failed) total)"
if ($failed -gt 0) { exit 1 }
exit 0
