#Requires -Version 5.1

<#
.SYNOPSIS
    Two-VM validation orchestrator for ctsTraffic Phases 3, 4, and 5 across ctsRel-A and ctsRel-B.

.DESCRIPTION
    Purpose:
        Multi-mode Two-VM validation orchestrator (standalone runner and -Library helper)
        covering Phase 3 (3a -ListenCompat vs 2.0.4.0, 3b ISB CSV/notification checks,
        3c AcceptEx churn), Phase 4 (4a clean UDP MediaStream + server-QPF jitter check,
        4b no-frame startup outage FATALABORT oracle, 4c mid-stream outage dropped-frame
        recovery oracle, 4d post-outage TCP/UDP recovery), and Phase 5 (Stage T T1-T6
        chaos with deterministic minimum coverage matrix followed by seeded random budget).
        Reuses shared Two-VM, ACL, job-object, and debugger primitives by dot-sourcing
        ctsTraffic_DuplexVm.ps1 -Library and ctsTraffic_AcceptancePeer.ps1.

    Preconditions:
        - Windows PowerShell 5.1 or PowerShell 7+ for -List and -Library; -Preflight
          validates host and guests read-only in-process (without launching a local
          controller powershell.exe); live runs spawn Windows PowerShell 5.1
          (powershell.exe) for the controller and guest workers. Both -Preflight and
          live runs require Hyper-V and PowerShell Direct access to running ctsRel-A
          (192.168.1.1:4444) and ctsRel-B (192.168.1.2) matching pinned -ServerVMId
          and -ClientVMId.
        - Sibling scripts ctsTraffic_DuplexVm.ps1 and ctsTraffic_AcceptancePeer.ps1 present
          in $PSScriptRoot.
        - Live and -Preflight require pinned BuildManifest (ctsTraffic-build-receipt/v1
          for x64 Release and Debug EXEs/PDBs), pinned LabDefinitionPath + lab.local.json,
          protected LabHelpersRoot (src\Lab.ps1, Credential.ps1, Transport.ps1), guest path
          to pinned Microsoft-signed AMD64 cdb.exe (-Debugger), pinned x64 2.0.4.0
          -CompatClientPath, explicit -ExpectedVerifierFlags, optional pinned -AsanExePath
          + PDB when -IncludeAsan is specified, >= -MinFreeGiB free on host/guests,
          protected non-reparse fixed-drive paths, and read-only compliant WER LocalDumps
          (DumpType=2) with ACL-protected non-reparse DumpFolders for svchost.exe,
          ctsTraffic.exe, and ctstraffic_verifier.exe.
        - Live runs require <labRoot>\twovm-phase3to5-admission.json to be absent or
          State='Completed' with Cleanup='CONFIRMED' (blocked runs fail closed).
        - Phase 4b/4c outage injection requires exactly one ctsRel-A vNIC (Phase 4b) and
          one ctsRel-B vNIC (Phase 4c) attached to ctsRel-Private-AB (never ctsRel-Mgmt).
          Phase 5 requires inbox .NET Framework 4.x csc.exe on the host to compile
          LaunchTarget.exe and SendCtrlBreak.exe.

    Post-conditions:
        - -Library: defines all functions in caller scope with zero disk, process, or VM
          side effects.
        - -List: prints planned Phase 3/4/5 cases and summary counts without touching VMs,
          binaries, or disk, exiting 0.
        - -Preflight: performs read-only host and guest validation in-process (provenance,
          WER LocalDumps + DumpFolder ACLs, IFEO, firewall, clock skew, disk reserve,
          ctsRel-A/ctsRel-B test vNICs, initial WER snapshot) and exits 0 (PASS), 1 (FAIL),
          or 2 (BLOCKED) without staging or mutating HKLM/guest state.
        - Live runs: creates ACL-protected <EvidenceRoot>\phase3to5-<guid>\ with request,
          controller heartbeat, phase results, per-worker logs/CSVs/dumps, WER dump delta
          captures, and supervisor-result.json (recording AsanTierStatus and TierCoverage);
          updates <labRoot>\twovm-phase3to5-admission.json to Completed or Blocked;
          restores ctsRel-A and ctsRel-B test vNIC connections in finally; runs guest
          workers inside CtsDuplex.OwnedJob so host/controller loss self-terminates guest
          processes; exits 0 (PASS), 1 (FAIL or dump failure), 2 (BLOCKED), or
          3 (UNKNOWN/cleanup).
#>
[CmdletBinding()]
param(
    [ValidateSet('all', '3', '4', '5')]
    [string] $Phase = 'all',

    [switch] $List,

    [switch] $Preflight,

    [switch] $Library,

    [string] $LabDefinitionPath = '',

    [string] $ExpectedLabDefinitionSha256 = '',

    [string] $ExpectedLocalConfigSha256 = '',

    [string] $LabHelpersRoot = '',

    [string] $BuildManifest = '',

    [string] $ExpectedBuildManifestSha256 = '',

    [guid] $ServerVMId = [guid]::Empty,

    [guid] $ClientVMId = [guid]::Empty,

    [string] $EvidenceRoot = '',

    [string] $Debugger = 'C:\debuggers\cdb.exe',

    [string] $ExpectedDebuggerSha256 = '',

    [string] $CompatClientPath = '',

    [string] $ExpectedCompatClientSha256 = '',

    [string] $AsanExePath = '',

    [string] $ExpectedAsanExeSha256 = '',

    [string] $ExpectedAsanPdbSha256 = '',

    [switch] $IncludeAsan,

    [uint32] $ExpectedVerifierFlags = [uint32]2170827239,

    [ValidateRange(1000, 4096)]
    [int] $AcceptExConnections = 1024,

    [ValidateRange(1, 16)]
    [int] $AcceptExIterations = 4,

    [ValidateRange(0.1, 1440.0)]
    [double] $Phase5DurationMinutes = 30,

    [int] $Phase5Seed = 19643,

    [ValidateRange(1, 1000)]
    [int] $Phase5MaxFailures = 5,

    [ValidateRange(1, 1024)]
    [int] $MinFreeGiB = 10,

    [ValidateSet('Controller', 'Guest')]
    [string] $Internal,

    [string] $RequestPath = '',

    [string] $RequestSha256 = ''
)

# Capture caller invocation parameters before dot-sourcing ctsTraffic_DuplexVm.ps1 -Library,
# because dot-sourcing another script with matching param names overwrites them in caller scope.
$script:TwoVmPhase3to5Invocation = [pscustomobject]@{
    Phase                      = $Phase
    List                       = $List.IsPresent
    Preflight                  = $Preflight.IsPresent
    Library                    = $Library.IsPresent
    LabDefinitionPath          = $LabDefinitionPath
    ExpectedLabDefinitionSha256 = $ExpectedLabDefinitionSha256
    ExpectedLocalConfigSha256 = $ExpectedLocalConfigSha256
    LabHelpersRoot             = $LabHelpersRoot
    BuildManifest              = $BuildManifest
    ExpectedBuildManifestSha256 = $ExpectedBuildManifestSha256
    ServerVMId                 = $ServerVMId
    ClientVMId                 = $ClientVMId
    EvidenceRoot               = $EvidenceRoot
    Debugger                   = $Debugger
    ExpectedDebuggerSha256     = $ExpectedDebuggerSha256
    CompatClientPath           = $CompatClientPath
    ExpectedCompatClientSha256 = $ExpectedCompatClientSha256
    AsanExePath                = $AsanExePath
    ExpectedAsanExeSha256      = $ExpectedAsanExeSha256
    ExpectedAsanPdbSha256      = $ExpectedAsanPdbSha256
    IncludeAsan                = $IncludeAsan.IsPresent
    ExpectedVerifierFlags      = $ExpectedVerifierFlags
    AcceptExConnections        = $AcceptExConnections
    AcceptExIterations         = $AcceptExIterations
    Phase5DurationMinutes      = $Phase5DurationMinutes
    Phase5Seed                 = $Phase5Seed
    Phase5MaxFailures          = $Phase5MaxFailures
    MinFreeGiB                 = $MinFreeGiB
    Internal                   = $Internal
    RequestPath                = $RequestPath
    RequestSha256              = $RequestSha256
}

. (Join-Path $PSScriptRoot 'ctsTraffic_DuplexVm.ps1') -Library
. (Join-Path $PSScriptRoot 'ctsTraffic_AcceptancePeer.ps1')

$script:TwoVmResumeMarker = 'CTS_DUPLEX_INITIAL_BREAK_RESUME'
$script:TwoVmDumpStartMarker = 'CTS_TWOVM_DUMP_BEGIN'
$script:TwoVmDumpEndMarker = 'CTS_TWOVM_DUMP_END'
$script:TwoVmChaosCrashStartMarker = '=== CDB_CRASH_DUMP_START ==='
$script:TwoVmServerIp = '192.168.1.1'
$script:TwoVmClientIp = '192.168.1.2'
$script:TwoVmPort = 4444
$script:TwoVmPrivateSwitch = 'ctsRel-Private-AB'
$script:TwoVmMgmtSwitch = 'ctsRel-Mgmt'
$script:TwoVmDefaultStartupSec = 30
$script:TwoVmDefaultDrainSec = 15
$script:TwoVmDefaultDumpGraceSec = 120
$script:TwoVmDefaultGraceSec = 60

$script:TwoVmChaosCrashPatterns = @(
    '=== CDB_CRASH_DUMP_START ===',
    'VERIFIER STOP',
    'Second chance',
    'Break instruction',
    'STATUS_STACK_BUFFER_OVERRUN',
    '0xc0000409',
    '0xc0000374',
    '0xc0000005',
    '0xc0000602',
    'AddressSanitizer',
    'Assertion failed',
    'FAIL_FAST',
    'DebugBreak',
    'ctsTraffic failed:',
    'Unhandled exception'
)

$script:TwoVmChaosInvalidArgPatterns = @(
    'Invalid argument specified:',
    'For more information on command line options, specify -Help'
)

function Assert-ProtectedPath {
    param(
        [Parameter(Mandatory)]
        [string] $Path,
        [switch] $SearchDirectory
    )
    Set-StrictMode -Version Latest
    $root = [IO.Path]::GetPathRoot($Path)
    if ($root -notmatch '^[a-zA-Z]:\\$' -or [IO.DriveInfo]::new($root).DriveType -ne 'Fixed' -or
        $Path.Substring($root.Length) -match '[:;"~]|(?:[ .]\\|[ .]$)') {
        throw "Noncanonical or nonlocal path: $Path"
    }
    $opSid = [string](Get-Variable -Name operatorSid -Scope Script -ValueOnly -ErrorAction SilentlyContinue)
    if ([string]::IsNullOrEmpty($opSid)) {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        try { $opSid = $id.User.Value } finally { $id.Dispose() }
        $script:operatorSid = $opSid
    }
    $item = Get-Item -LiteralPath $Path -Force
    $sidType = [Security.Principal.SecurityIdentifier]
    $trusted = @($opSid, 'S-1-5-18', 'S-1-5-32-544',
        'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $restricted = [int][Security.AccessControl.FileSystemRights]'Delete, DeleteSubdirectoriesAndFiles, WriteAttributes, WriteExtendedAttributes, ChangePermissions, TakeOwnership'
    $aclSections = [Security.AccessControl.AccessControlSections]'Owner, Access'
    $aclExt = 'System.IO.FileSystemAclExtensions' -as [type]
    for ($entry = $item; $entry; $entry = $(if ($entry -is [IO.FileInfo]) { $entry.Directory } else { $entry.Parent })) {
        if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Reparse path is not trusted: $($entry.FullName)"
        }
        $mask = $restricted
        if ($entry -is [IO.FileInfo] -or ($entry -eq $item -and $SearchDirectory)) {
            $mask = $mask -bor 6 -bor 0x50000000
        } else {
            $mask = $mask -bor 0x50000000
        }
        $acl = if ($aclExt) {
            $aclExt::GetAccessControl($entry, $aclSections)
        } else {
            $entry.GetAccessControl($aclSections)
        }
        if ($acl.GetOwner($sidType).Value -notin $trusted -or @($acl.GetAccessRules($true, $true, $sidType) |
            Where-Object {
                $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $trusted -and
                -not ($_.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and
                ($_.FileSystemRights -band $mask)
            }).Count -gt 0) {
            throw "Path not protected from untrusted modification: $($entry.FullName)"
        }
    }
}

function New-TwoVmPrivateDirectory {
    param([Parameter(Mandatory)][string] $Path)
    Set-StrictMode -Version Latest
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try { $sid = $identity.User } finally { $identity.Dispose() }
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner($sid)
    $acl.SetAccessRuleProtection($true, $false)
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        $sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
    New-ProtectedDirectory -Path $Path -DirectorySecurity $acl
}

function Resolve-TwoVmCompatClientPath {
    param([string] $CompatClientPath)
    if (-not [string]::IsNullOrWhiteSpace($CompatClientPath)) {
        return [IO.Path]::GetFullPath($CompatClientPath)
    }
    $repoRoot = Split-Path -Parent $PSScriptRoot
    return [IO.Path]::GetFullPath((Join-Path $repoRoot 'Releases\2.0.4.0\x64\ctsTraffic.exe'))
}

function Get-Phase3to5ProvenanceBuildEntry {
    param(
        [Parameter(Mandatory)] $Builds,
        [Parameter(Mandatory)][string] $Configuration
    )
    Set-StrictMode -Version Latest
    if ($null -eq $Builds) { throw "Missing provenance Builds entry for '$Configuration'" }
    if ($Builds -is [Collections.IDictionary]) {
        if (-not $Builds.Contains($Configuration) -or $null -eq $Builds[$Configuration]) {
            throw "Provenance Builds entry '$Configuration' is missing"
        }
        return $Builds[$Configuration]
    }
    $prop = $Builds.PSObject.Properties[$Configuration]
    if (-not $prop -or $null -eq $prop.Value) {
        throw "Provenance Builds entry '$Configuration' is missing"
    }
    return $prop.Value
}

function Get-Phase3to5FlavorExeInfo {
    param(
        [Parameter(Mandatory)][string] $Flavor,
        [Parameter(Mandatory)] $Provenance
    )
    Set-StrictMode -Version Latest
    switch ($Flavor) {
        'Release' {
            $entry = Get-Phase3to5ProvenanceBuildEntry -Builds $Provenance.Builds -Configuration 'Release'
            return [pscustomobject]@{
                Flavor = 'Release'; Image = 'ctsTraffic.exe'; Verifier = $false; IsAsan = $false
                ExePath = $entry.exe.path; ExeSha256 = $entry.exe.sha256
                PdbPath = $entry.pdb.path; PdbSha256 = $entry.pdb.sha256
                ExtraFiles = @()
            }
        }
        'Debug' {
            $entry = Get-Phase3to5ProvenanceBuildEntry -Builds $Provenance.Builds -Configuration 'Debug'
            return [pscustomobject]@{
                Flavor = 'Debug'; Image = 'ctsTraffic.exe'; Verifier = $false; IsAsan = $false
                ExePath = $entry.exe.path; ExeSha256 = $entry.exe.sha256
                PdbPath = $entry.pdb.path; PdbSha256 = $entry.pdb.sha256
                ExtraFiles = @()
            }
        }
        'ReleaseVerifier' {
            $entry = Get-Phase3to5ProvenanceBuildEntry -Builds $Provenance.Builds -Configuration 'Release'
            return [pscustomobject]@{
                Flavor = 'ReleaseVerifier'; Image = 'ctstraffic_verifier.exe'; Verifier = $true; IsAsan = $false
                ExePath = $entry.exe.path; ExeSha256 = $entry.exe.sha256
                PdbPath = $entry.pdb.path; PdbSha256 = $entry.pdb.sha256
                ExtraFiles = @()
            }
        }
        'Asan' {
            if (-not $Provenance.Asan) { throw 'Asan provenance is not available because -IncludeAsan was not enabled' }
            return [pscustomobject]@{
                Flavor = 'Asan'; Image = 'ctsTraffic.exe'; Verifier = $false; IsAsan = $true
                ExePath = $Provenance.Asan.ExePath; ExeSha256 = $Provenance.Asan.ExeSha256
                PdbPath = $Provenance.Asan.PdbPath; PdbSha256 = $Provenance.Asan.PdbSha256
                ExtraFiles = @($Provenance.Asan.ExtraFiles)
            }
        }
        default { throw "Unsupported flavor: $Flavor" }
    }
}

function Test-TwoVmBuildProvenance {
    param([Parameter(Mandatory)] $Options)
    Set-StrictMode -Version Latest
    $requiredPaths = @('BuildManifest', 'LabDefinitionPath', 'LabHelpersRoot', 'EvidenceRoot', 'Debugger')
    foreach ($name in $requiredPaths) {
        $val = [string]$Options.$name
        if ([string]::IsNullOrWhiteSpace($val) -or $val -notmatch '^[A-Za-z]:\\' -or $val -match '["\x00-\x1f]') {
            throw "Absolute local path required for -$name"
        }
    }
    foreach ($hashName in 'ExpectedBuildManifestSha256', 'ExpectedLabDefinitionSha256',
        'ExpectedLocalConfigSha256', 'ExpectedDebuggerSha256', 'ExpectedCompatClientSha256') {
        $h = [string]$Options.$hashName
        if ($h -notmatch '^[a-fA-F0-9]{64}$') {
            throw "Valid 64-hex SHA-256 required for -$hashName"
        }
    }
    if ([guid]$Options.ServerVMId -eq [guid]::Empty -or [guid]$Options.ClientVMId -eq [guid]::Empty -or
        [guid]$Options.ServerVMId -eq [guid]$Options.ClientVMId) {
        throw 'Two distinct non-empty VM IDs (-ServerVMId and -ClientVMId) are required'
    }
    if (-not $Options.ExpectedVerifierFlags) {
        throw 'Explicit non-zero -ExpectedVerifierFlags is required for ReleaseVerifier validation'
    }
    if (($Options.AcceptExConnections * $Options.AcceptExIterations) -gt 4096) {
        throw "AcceptExConnections ($($Options.AcceptExConnections)) * AcceptExIterations ($($Options.AcceptExIterations)) exceeds 4096 single-IP limit"
    }

    $dbg = [string]$Options.Debugger
    $dbgRoot = [IO.Path]::GetPathRoot($dbg)
    if ($dbgRoot -notmatch '^[A-Za-z]:\\$' -or [string]::IsNullOrEmpty($dbg.Substring($dbgRoot.Length)) -or
        $dbg.EndsWith('\') -or [IO.Path]::GetFullPath($dbg) -ne $dbg -or
        $dbg.Substring($dbgRoot.Length) -match '[:;"~]|(?:[ .]\\|[ .]$)') {
        throw "Noncanonical or nonlocal path for -Debugger: $dbg"
    }
    $compatPath = Resolve-TwoVmCompatClientPath $Options.CompatClientPath
    foreach ($path in @($PSCommandPath, (Join-Path $PSScriptRoot 'ctsTraffic_DuplexVm.ps1'),
        (Join-Path $PSScriptRoot 'ctsTraffic_AcceptancePeer.ps1'), $Options.BuildManifest,
        $Options.LabDefinitionPath, $Options.EvidenceRoot, $compatPath)) {
        Assert-ProtectedPath $path
    }

    Assert-VmHash $compatPath $Options.ExpectedCompatClientSha256
    Assert-PeMachine $compatPath 0x8664

    Assert-VmHash $Options.LabDefinitionPath $Options.ExpectedLabDefinitionSha256
    $defRaw = Read-VmJson $Options.LabDefinitionPath
    $localConfigPath = Join-Path $defRaw.labRoot 'lab.local.json'
    Assert-ProtectedPath $localConfigPath
    Assert-VmHash $localConfigPath $Options.ExpectedLocalConfigSha256
    foreach ($helper in 'Lab.ps1', 'Credential.ps1', 'Transport.ps1') {
        Assert-ProtectedPath (Join-Path $Options.LabHelpersRoot "src\$helper")
    }
    . (Join-Path $Options.LabHelpersRoot 'src\Lab.ps1')
    $definition = Get-CtsLabDefinition -Path $Options.LabDefinitionPath -LocalPath $localConfigPath
    if ($definition.vm.count -ne 2 -or $definition.test.ctsTrafficPort -ne $script:TwoVmPort -or $definition.namePrefix -ne 'ctsRel') {
        throw 'Only the declared ctsRel two-guest TCP/UDP 4444 topology is supported'
    }

    $builds = Get-VmBuildInputs $Options
    foreach ($cfg in 'Release', 'Debug') {
        Assert-ProtectedPath $builds[$cfg].exe.path
        Assert-ProtectedPath $builds[$cfg].pdb.path
        Assert-PeMachine $builds[$cfg].exe.path 0x8664
    }

    $asanInfo = $null
    $asanTierStatus = 'NOT_RUN'
    $tierCoverage = 'PARTIAL'
    if ($Options.IncludeAsan) {
        if ([string]::IsNullOrWhiteSpace($Options.AsanExePath)) {
            throw '-AsanExePath is required when -IncludeAsan is specified'
        }
        if ($Options.ExpectedAsanExeSha256 -notmatch '^[a-fA-F0-9]{64}$' -or
            $Options.ExpectedAsanPdbSha256 -notmatch '^[a-fA-F0-9]{64}$') {
            throw '-ExpectedAsanExeSha256 and -ExpectedAsanPdbSha256 are required when -IncludeAsan is specified'
        }
        $asanExe = [IO.Path]::GetFullPath($Options.AsanExePath)
        $asanPdb = [IO.Path]::ChangeExtension($asanExe, '.pdb')
        Assert-ProtectedPath $asanExe
        Assert-ProtectedPath $asanPdb
        Assert-VmHash $asanExe $Options.ExpectedAsanExeSha256
        Assert-VmHash $asanPdb $Options.ExpectedAsanPdbSha256
        Assert-PeMachine $asanExe 0x8664
        $extraFiles = @()
        $asanDir = Split-Path -Parent $asanExe
        $asanDllCandidates = [Collections.Generic.List[IO.FileInfo]]::new()
        foreach ($pattern in @('clang_rt.asan*.dll', 'vcruntime140*.dll')) {
            foreach ($item in @(Get-ChildItem -LiteralPath $asanDir -Filter $pattern -File -ErrorAction SilentlyContinue)) {
                if ($null -ne $item) { $asanDllCandidates.Add($item) }
            }
        }
        $seenExtra = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($dll in @($asanDllCandidates | Sort-Object -Property Name)) {
            if (-not $seenExtra.Add($dll.FullName)) { continue }
            Assert-ProtectedPath $dll.FullName
            Assert-PeMachine $dll.FullName 0x8664
            $extraFiles += [pscustomobject]@{
                Path   = $dll.FullName
                Name   = $dll.Name
                Sha256 = (Get-FileHash -LiteralPath $dll.FullName -Algorithm SHA256).Hash
            }
        }
        $asanInfo = [pscustomobject]@{
            ExePath    = $asanExe
            ExeSha256  = $Options.ExpectedAsanExeSha256
            PdbPath    = $asanPdb
            PdbSha256  = $Options.ExpectedAsanPdbSha256
            ExtraFiles = $extraFiles
        }
        $asanTierStatus = 'PLANNED'
        $tierCoverage = 'COMPLETE'
    }

    return [pscustomobject]@{
        Builds          = [pscustomobject]@{
            Release = $builds['Release']
            Debug   = $builds['Debug']
        }
        CompatClient    = [pscustomobject]@{
            Path   = $compatPath
            Sha256 = $Options.ExpectedCompatClientSha256
        }
        Asan            = $asanInfo
        AsanTierStatus  = $asanTierStatus
        TierCoverage    = $tierCoverage
        Definition      = $definition
        LocalConfigPath = $localConfigPath
    }
}

# ============================================================================
# Phase 3-5 Deterministic Matrix & Schedule Builders (Pure, -List Safe)
# ============================================================================
function New-Phase5DeterministicSchedule {
    param(
        [Parameter(Mandatory)][string[]] $Tiers,
        [int] $Seed = 19643
    )
    Set-StrictMode -Version Latest
    $scenarios = @('T1', 'T2', 'T3', 'T4', 'T5', 'T6')
    $engines = @('template', 'legacy')
    $interruptFamilies = @('TimeLimit', 'CtrlBreak', 'PeerHardKill')
    $schedule = [Collections.Generic.List[object]]::new()
    $idx = 0
    foreach ($tier in $Tiers) {
        foreach ($scenario in $scenarios) {
            foreach ($engine in $engines) {
                $family = $interruptFamilies[$idx % $interruptFamilies.Count]
                $idx++
                $schedule.Add([pscustomobject]@{
                    Order           = $idx
                    Phase           = '5'
                    SubPhase        = '5-det'
                    Id              = "p5-det-$($tier.ToLowerInvariant())-$($scenario.ToLowerInvariant())-$engine"
                    Tier            = $tier
                    Scenario        = $scenario
                    Engine          = $engine
                    InterruptFamily = $family
                    Deterministic   = $true
                })
            }
        }
    }
    return @($schedule)
}

function New-Phase5ScenarioSpec {
    param(
        [Parameter(Mandatory)][string] $Scenario,
        [Parameter(Mandatory)][string] $Tier,
        [Parameter(Mandatory)][string] $Engine,
        [int] $Port = 4444,
        [Parameter(Mandatory)][System.Random] $Rng,
        [string] $ForcedInterruptMode = '',
        [bool] $ServerHasRss = $false,
        [string] $ServerAddress = '192.168.1.1',
        [string] $ClientAddress = '192.168.1.2'
    )
    Set-StrictMode -Version Latest
    $isHeavyTier = ($Tier -eq 'ReleaseVerifier' -or $Tier -eq 'Verifier' -or $Tier -eq 'Asan')
    $protocol = 'TCP'
    $ioFunction = 'iocp'
    $accFunction = 'AcceptEx'
    $connFunction = 'ConnectEx'
    $pattern = 'Duplex'
    $connections = 128
    $hasClient = $true
    $serverArgs = [Collections.Generic.List[string]]::new()
    $clientArgs = [Collections.Generic.List[string]]::new()

    if ($Scenario -eq 'T6') {
        $protocol = 'UDP'
        $ioFunction = 'MediaStream'
        $connFunction = ''
        $connections = if ($isHeavyTier) { $Rng.Next(16, 65) } else { $Rng.Next(32, 129) }
        $bps = @(524288, 1048576, 2097152)[$Rng.Next(0, 3)]
        $fps = @(30, 60)[$Rng.Next(0, 2)]

        foreach ($a in @(
            "-Listen:${ServerAddress}:${Port}",
            '-Protocol:udp',
            "-PatternEngine:$Engine",
            "-BitsPerSecond:$bps",
            "-FrameRate:$fps",
            '-BufferDepth:1',
            '-StreamLength:30',
            '-StatusUpdate:50'
        )) { $serverArgs.Add($a) }
        if ($ServerHasRss -and ($Rng.Next(0, 2) -eq 1)) {
            $serverArgs.Add('-EnableRecvSharding:on')
        }
        foreach ($a in @(
            "-Target:$ServerAddress",
            "-Bind:$ClientAddress",
            "-Port:$Port",
            '-Protocol:udp',
            "-PatternEngine:$Engine",
            "-Connections:$connections",
            '-Iterations:1',
            "-BitsPerSecond:$bps",
            "-FrameRate:$fps",
            '-BufferDepth:1',
            '-StreamLength:30',
            '-StatusUpdate:50'
        )) { $clientArgs.Add($a) }
    } else {
        $pattern = @('Duplex', 'Push', 'Pull')[$Rng.Next(0, 3)]
        $prePostRecvs = @(1, 2, 4)[$Rng.Next(0, 3)]
        $prePostSends = @(1, 2, 4)[$Rng.Next(0, 3)]
        $bufferSize = @(16384, 65536)[$Rng.Next(0, 2)]
        $transferBytes = @(268435456, 536870912, 1073741824)[$Rng.Next(0, 3)]
        $iterations = @(2, 4, 8)[$Rng.Next(0, 3)]
        $shutdownMode = @('graceful', 'rude', 'random')[$Rng.Next(0, 3)]

        switch ($Scenario) {
            'T1' {
                $ioFunction = 'iocp'; $accFunction = 'AcceptEx'; $connFunction = 'ConnectEx'
                $connections = if ($isHeavyTier) { $Rng.Next(64, 193) } else { $Rng.Next(128, 513) }
            }
            'T2' {
                $ioFunction = 'ReadWriteFile'
                $accFunction = @('AcceptEx', 'accept')[$Rng.Next(0, 2)]
                $connFunction = @('ConnectEx', 'connect')[$Rng.Next(0, 2)]
                $connections = if ($connFunction -eq 'connect') { $Rng.Next(1, 9) } elseif ($isHeavyTier) { $Rng.Next(32, 129) } else { $Rng.Next(64, 257) }
            }
            'T3' {
                $ioFunction = 'RioIocp'; $accFunction = 'AcceptEx'; $connFunction = 'ConnectEx'
                $bufferSize = 65536
                $connections = if ($isHeavyTier) { $Rng.Next(32, 129) } else { $Rng.Next(64, 257) }
            }
            'T4' {
                $accFunction = 'accept'; $connFunction = 'connect'
                $ioFunction = @('iocp', 'ReadWriteFile')[$Rng.Next(0, 2)]
                if ($Rng.Next(0, 2) -eq 0 -and -not $ForcedInterruptMode.StartsWith('PeerHardKill_Client')) {
                    $hasClient = $false; $connections = 0
                } else {
                    $hasClient = $true; $connections = $Rng.Next(1, 9)
                }
            }
            'T5' {
                $ioFunction = @('iocp', 'RioIocp', 'ReadWriteFile')[$Rng.Next(0, 3)]
                $accFunction = 'AcceptEx'; $connFunction = 'ConnectEx'
                if ($ioFunction -eq 'RioIocp') { $bufferSize = 65536 }
                $connections = if ($isHeavyTier) { $Rng.Next(32, 129) } else { $Rng.Next(64, 257) }
            }
        }

        $verifyMode = if ($Engine -eq 'legacy' -and $prePostRecvs -gt 1) { 'connection' } else { @('data', 'data', 'connection')[$Rng.Next(0, 3)] }
        $msgWaitAll = if ($ioFunction -eq 'ReadWriteFile') { 'off' } else { @('on', 'off')[$Rng.Next(0, 2)] }

        $commonTcp = [Collections.Generic.List[string]]::new()
        foreach ($a in @(
            "-Pattern:$pattern",
            "-PatternEngine:$Engine",
            "-IO:$ioFunction",
            "-MsgWaitAll:$msgWaitAll",
            "-Verify:$verifyMode",
            "-Buffer:$bufferSize",
            "-Transfer:$transferBytes",
            "-PrePostRecvs:$prePostRecvs",
            "-PrePostSends:$prePostSends",
            '-StatusUpdate:50'
        )) { $commonTcp.Add($a) }

        if ($Scenario -eq 'T5') {
            if ($Rng.Next(0, 2) -eq 0) {
                $rateLimit = @(65536, 131072, 262144, 524288)[$Rng.Next(0, 4)]
                $commonTcp.Add("-RateLimit:$rateLimit")
            } else {
                $burstCount = @(1, 2, 4)[$Rng.Next(0, 3)]
                $burstDelay = @(25, 50, 100, 250)[$Rng.Next(0, 4)]
                $commonTcp.Add("-BurstCount:$burstCount")
                $commonTcp.Add("-BurstDelay:$burstDelay")
            }
        }

        $serverArgs.Add("-Listen:${ServerAddress}:${Port}")
        $serverArgs.Add("-Acc:$accFunction")
        foreach ($a in $commonTcp) { $serverArgs.Add($a) }

        if ($hasClient) {
            $clientArgs.Add("-Target:$ServerAddress")
            $clientArgs.Add("-Bind:$ClientAddress")
            $clientArgs.Add("-Port:$Port")
            $clientArgs.Add("-Conn:$connFunction")
            $clientArgs.Add("-Connections:$connections")
            $clientArgs.Add("-Iterations:$iterations")
            $clientArgs.Add("-Shutdown:$shutdownMode")
            foreach ($a in $commonTcp) { $clientArgs.Add($a) }
        }
    }

    $interruptModes = if ($hasClient) {
        @('TimeLimit_Both', 'TimeLimit_Server', 'TimeLimit_Client',
          'CtrlBreak_Server', 'CtrlBreak_Client', 'CtrlBreak_Both',
          'PeerHardKill_Server', 'PeerHardKill_Client')
    } else {
        @('TimeLimit_Server', 'CtrlBreak_Server')
    }

    $interruptMode = if ($ForcedInterruptMode -and $ForcedInterruptMode -in $interruptModes) {
        $ForcedInterruptMode
    } elseif ($ForcedInterruptMode) {
        $matching = @($interruptModes | Where-Object { $_ -like "$ForcedInterruptMode*" })
        if ($matching.Count -gt 0) { $matching[$Rng.Next(0, $matching.Count)] } else { $interruptModes[$Rng.Next(0, $interruptModes.Count)] }
    } else {
        $interruptModes[$Rng.Next(0, $interruptModes.Count)]
    }

    $delayMs = if ($interruptMode -like 'PeerHardKill_*') { $Rng.Next(50, 1501) } else { $Rng.Next(50, 2501) }
    $secondaryJitterMs = $Rng.Next(100, 750)
    $survivorUseCtrlBreak = ($Rng.Next(0, 2) -eq 1)

    switch ($interruptMode) {
        'TimeLimit_Both' {
            $serverArgs.Add("-TimeLimit:$delayMs")
            $clientDelay = [Math]::Max(50, [Math]::Min(2500, $delayMs + $Rng.Next(-250, 251)))
            if ($hasClient) { $clientArgs.Add("-TimeLimit:$clientDelay") }
        }
        'TimeLimit_Server' {
            $serverArgs.Add("-TimeLimit:$delayMs")
            if ($hasClient) { $clientArgs.Add("-TimeLimit:$($delayMs + 1500)") }
        }
        'TimeLimit_Client' {
            if ($hasClient) { $clientArgs.Add("-TimeLimit:$delayMs") }
            $serverArgs.Add("-TimeLimit:$($delayMs + 1500)")
        }
        'PeerHardKill_Server' {
            if (-not $survivorUseCtrlBreak -and $hasClient) {
                $clientArgs.Add("-TimeLimit:$($delayMs + $secondaryJitterMs + 400)")
            }
        }
        'PeerHardKill_Client' {
            if (-not $survivorUseCtrlBreak) {
                $serverArgs.Add("-TimeLimit:$($delayMs + $secondaryJitterMs + 400)")
            }
        }
    }

    return [pscustomobject]@{
        Scenario             = $Scenario
        Tier                 = $Tier
        Protocol             = $protocol
        Port                 = $Port
        PatternEngine        = $Engine
        IoFunction           = $ioFunction
        ConnFunction         = $connFunction
        Connections          = $connections
        HasClient            = $hasClient
        ServerArgs           = $serverArgs.ToArray()
        ClientArgs           = $clientArgs.ToArray()
        InterruptMode        = $interruptMode
        InterruptDelayMs     = $delayMs
        SecondaryJitterMs    = $secondaryJitterMs
        SurvivorUseCtrlBreak = $survivorUseCtrlBreak
    }
}

function Get-Phase3to5Matrix {
    param(
        [ValidateSet('all', '3', '4', '5')]
        [string] $Phase = 'all',
        [int] $AcceptExConnections = 1024,
        [int] $AcceptExIterations = 4,
        [switch] $IncludeAsan,
        [int] $Phase5Seed = 19643,
        [double] $Phase5DurationMinutes = 30
    )
    Set-StrictMode -Version Latest
    $runP3 = ($Phase -eq 'all' -or $Phase -eq '3')
    $runP4 = ($Phase -eq 'all' -or $Phase -eq '4')
    $runP5 = ($Phase -eq 'all' -or $Phase -eq '5')

    $p3a = @(if ($runP3) {
        foreach ($pattern in 'Push', 'Pull', 'PushPull', 'Duplex') {
            foreach ($io in 'iocp', 'rioiocp', 'readwritefile') {
                [pscustomobject]@{
                    Phase = '3'; SubPhase = '3a'; Id = "p3a-compat-$($pattern.ToLowerInvariant())-$io"
                    ServerFlavor = 'Release'; ClientFlavor = 'Compat2040'
                    ServerEngine = 'template'; ClientEngine = 'legacy-2.0.4.0'
                    Pattern = $pattern; Io = $io; Connections = 8; Transfer = 1048576L
                    PrePostSends = 1; MsgWaitAll = $(if ($io -eq 'readwritefile') { 'off' } else { '' })
                    Verify = 'data'
                }
            }
        }
    })

    $p3b = @(if ($runP3) {
        foreach ($inline in 'on', 'off') {
            [pscustomobject]@{
                Phase = '3'; SubPhase = '3b'; Id = "p3b-isb-inline-$inline"
                ServerFlavor = 'Debug'; ClientFlavor = 'Debug'
                ServerEngine = 'template'; ClientEngine = 'template'
                Pattern = 'Push'; Io = 'iocp'; InlineCompletions = $inline
                PrePostSends = 0; Buffer = 65536; Transfer = 67108864L; Connections = 4
                ConsoleVerbosity = 6; ConnectionCsv = $true
            }
        }
    })

    $p3c = @(if ($runP3) {
        foreach ($flavor in 'Release', 'ReleaseVerifier') {
            foreach ($inline in 'on', 'off') {
                [pscustomobject]@{
                    Phase = '3'; SubPhase = '3c'; Id = "p3c-acceptex-$($flavor.ToLowerInvariant())-inline-$inline"
                    ServerFlavor = $flavor; ClientFlavor = $flavor
                    ServerEngine = 'template'; ClientEngine = 'template'
                    Pattern = 'Duplex'; Io = 'iocp'; Acc = 'AcceptEx'; InlineCompletions = $inline
                    Connections = $AcceptExConnections; Iterations = $AcceptExIterations
                    ExpectedTotalConnections = ([long]$AcceptExConnections * [long]$AcceptExIterations)
                    Transfer = 64L; Buffer = 64; Shutdown = 'rude'
                }
            }
        }
    })

    $p4a = @(if ($runP4) {
        foreach ($flavor in 'Release', 'Debug', 'ReleaseVerifier') {
            foreach ($engine in 'template', 'legacy') {
                [pscustomobject]@{
                    Phase = '4'; SubPhase = '4a'; Id = "p4a-udp-clean-$($flavor.ToLowerInvariant())-$engine"
                    ServerFlavor = $flavor; ClientFlavor = $flavor
                    ServerEngine = $engine; ClientEngine = $engine
                    Protocol = 'udp'; BitsPerSecond = 1048576L; FrameRate = 60; BufferDepth = 1
                    StreamLength = 15; Connections = 1; ExpectedFinalFrame = (60 * 15)
                }
            }
        }
    })

    $p4b = @(if ($runP4) {
        [pscustomobject]@{
            Phase = '4'; SubPhase = '4b'; Id = 'p4b-udp-startup-outage-fatalabort'
            ServerFlavor = 'Release'; ClientFlavor = 'Release'
            ServerEngine = 'template'; ClientEngine = 'template'
            Protocol = 'udp'; BitsPerSecond = 1048576L; FrameRate = 60; BufferDepth = 1
            StreamLength = 20; Connections = 2; ExpectedFinalFrame = (60 * 20)
            OutageMode = 'StartupPreLaunch'
        }
    })

    $p4c = @(if ($runP4) {
        foreach ($flavor in 'Release', 'ReleaseVerifier') {
            [pscustomobject]@{
                Phase = '4'; SubPhase = '4c'; Id = "p4c-udp-midstream-outage-$($flavor.ToLowerInvariant())"
                ServerFlavor = $flavor; ClientFlavor = $flavor
                ServerEngine = 'template'; ClientEngine = 'template'
                Protocol = 'udp'; BitsPerSecond = 1048576L; FrameRate = 60; BufferDepth = 1
                StreamLength = 25; Connections = 4; ExpectedFinalFrame = (60 * 25)
                OutageMode = 'MidStreamAfterFrames'; OutageMilliseconds = 2500
            }
        }
    })

    $p4d = @(if ($runP4) {
        [pscustomobject]@{
            Phase = '4'; SubPhase = '4d'; Id = 'p4d-recovery-tcp-duplex'
            ServerFlavor = 'Release'; ClientFlavor = 'Release'
            ServerEngine = 'template'; ClientEngine = 'template'
            Protocol = 'tcp'; Pattern = 'Duplex'; Io = 'iocp'
            Connections = 8; Transfer = 1048576L; Buffer = 65536; Verify = 'data'
        }
        [pscustomobject]@{
            Phase = '4'; SubPhase = '4d'; Id = 'p4d-recovery-udp-clean'
            ServerFlavor = 'Release'; ClientFlavor = 'Release'
            ServerEngine = 'template'; ClientEngine = 'template'
            Protocol = 'udp'; BitsPerSecond = 1048576L; FrameRate = 60; BufferDepth = 1
            StreamLength = 15; Connections = 1; ExpectedFinalFrame = (60 * 15)
        }
    })

    $activeP5Tiers = @('ReleaseVerifier', 'Debug', 'Release')
    if ($IncludeAsan) { $activeP5Tiers += 'Asan' }
    $p5Det = @(if ($runP5) { New-Phase5DeterministicSchedule -Tiers $activeP5Tiers -Seed $Phase5Seed })

    $p3Count = $p3a.Count + $p3b.Count + $p3c.Count
    $p4Count = $p4a.Count + $p4b.Count + $p4c.Count + $p4d.Count
    $p5DetCount = $p5Det.Count

    return [pscustomobject]@{
        SelectedPhase         = $Phase
        Phase3a               = @($p3a)
        Phase3b               = @($p3b)
        Phase3c               = @($p3c)
        Phase4a               = @($p4a)
        Phase4b               = @($p4b)
        Phase4c               = @($p4c)
        Phase4d               = @($p4d)
        Phase5Deterministic   = @($p5Det)
        ActivePhase5Tiers     = @($activeP5Tiers)
        AsanTierStatus        = $(if ($IncludeAsan) { 'PLANNED' } else { 'NOT_RUN' })
        TierCoverage          = $(if ($IncludeAsan) { 'COMPLETE' } else { 'PARTIAL' })
        Phase5Seed            = $Phase5Seed
        Phase5DurationMinutes = $Phase5DurationMinutes
        Counts                = [ordered]@{
            Phase3a               = $p3a.Count
            Phase3b               = $p3b.Count
            Phase3c               = $p3c.Count
            Phase3Total           = $p3Count
            Phase4a               = $p4a.Count
            Phase4b               = $p4b.Count
            Phase4c               = $p4c.Count
            Phase4d               = $p4d.Count
            Phase4Total           = $p4Count
            Phase5Deterministic   = $p5DetCount
            DeterministicTotal    = ($p3Count + $p4Count + $p5DetCount)
        }
    }
}

function Format-Phase3to5Plan {
    param([Parameter(Mandatory)] $Matrix)
    Set-StrictMode -Version Latest
    $lines = [Collections.Generic.List[string]]::new()
    $lines.Add("=== Two-VM Phase 3-5 Planned Matrix (Phase=$($Matrix.SelectedPhase)) ===")
    $lines.Add("Topology: Server=ctsRel-A ($($script:TwoVmServerIp):$($script:TwoVmPort)) | Client=ctsRel-B ($($script:TwoVmClientIp)) | PrivateSwitch=$($script:TwoVmPrivateSwitch)")
    $lines.Add("Phase 5 Active Tiers: $($Matrix.ActivePhase5Tiers -join ', ') | AsanTierStatus=$($Matrix.AsanTierStatus) | TierCoverage=$($Matrix.TierCoverage)")
    $lines.Add('')

    foreach ($c in $Matrix.Phase3a) {
        $lines.Add(("[3a] {0} | Server={1}({2}) -ListenCompat | Client=2.0.4.0 | Pattern={3} IO={4} Conns={5} Transfer={6} MsgWaitAll={7}" -f
            $c.Id, $c.ServerFlavor, $c.ServerEngine, $c.Pattern, $c.Io, $c.Connections, $c.Transfer, $(if ($c.MsgWaitAll) { $c.MsgWaitAll } else { 'default' })))
    }
    foreach ($c in $Matrix.Phase3b) {
        $lines.Add(("[3b] {0} | Flavor={1}({2}) | Pattern={3} PrePostSends={4} Buffer={5} Transfer={6} Conns={7} InlineCompletions={8} Verbosity={9}" -f
            $c.Id, $c.ServerFlavor, $c.ServerEngine, $c.Pattern, $c.PrePostSends, $c.Buffer, $c.Transfer, $c.Connections, $c.InlineCompletions, $c.ConsoleVerbosity))
    }
    foreach ($c in $Matrix.Phase3c) {
        $lines.Add(("[3c] {0} | Flavor={1}({2}) | Pattern={3} IO={4} Acc={5} Conns={6}x{7}={8} Transfer={9} Shutdown={10} InlineCompletions={11}" -f
            $c.Id, $c.ServerFlavor, $c.ServerEngine, $c.Pattern, $c.Io, $c.Acc, $c.Connections, $c.Iterations, $c.ExpectedTotalConnections, $c.Transfer, $c.Shutdown, $c.InlineCompletions))
    }
    foreach ($c in $Matrix.Phase4a) {
        $lines.Add(("[4a] {0} | Flavor={1}({2}) | UDP MediaStream BPS={3} FPS={4} Depth={5} Len={6}s Conns={7} JitterCsv+QPF" -f
            $c.Id, $c.ServerFlavor, $c.ServerEngine, $c.BitsPerSecond, $c.FrameRate, $c.BufferDepth, $c.StreamLength, $c.Connections))
    }
    foreach ($c in $Matrix.Phase4b) {
        $lines.Add(("[4b] {0} | Flavor={1}({2}) | UDP Startup Outage -> FATALABORT Len={3}s Conns={4} ExpectedFinalFrame={5}" -f
            $c.Id, $c.ClientFlavor, $c.ClientEngine, $c.StreamLength, $c.Connections, $c.ExpectedFinalFrame))
    }
    foreach ($c in $Matrix.Phase4c) {
        $lines.Add(("[4c] {0} | Flavor={1}({2}) | UDP Mid-Stream Outage ({3}ms after >0 frames) Len={4}s Conns={5}" -f
            $c.Id, $c.ClientFlavor, $c.ClientEngine, $c.OutageMilliseconds, $c.StreamLength, $c.Connections))
    }
    foreach ($c in $Matrix.Phase4d) {
        $lines.Add(("[4d] {0} | Flavor={1}({2}) | Post-Outage Recovery Protocol={3} Conns={4}" -f
            $c.Id, $c.ClientFlavor, $c.ClientEngine, $c.Protocol, $c.Connections))
    }
    foreach ($c in $Matrix.Phase5Deterministic) {
        $lines.Add(("[5-det] {0} | Tier={1} Scenario={2} Engine={3} InterruptFamily={4}" -f
            $c.Id, $c.Tier, $c.Scenario, $c.Engine, $c.InterruptFamily))
    }

    $lines.Add('')
    $lines.Add('Summary Counts:')
    $lines.Add(("  Phase 3: {0} total (3a={1}, 3b={2}, 3c={3})" -f $Matrix.Counts.Phase3Total, $Matrix.Counts.Phase3a, $Matrix.Counts.Phase3b, $Matrix.Counts.Phase3c))
    $lines.Add(("  Phase 4: {0} total (4a={1}, 4b={2}, 4c={3}, 4d={4})" -f $Matrix.Counts.Phase4Total, $Matrix.Counts.Phase4a, $Matrix.Counts.Phase4b, $Matrix.Counts.Phase4c, $Matrix.Counts.Phase4d))
    if ($Matrix.SelectedPhase -in 'all', '5') {
        $lines.Add(("  Phase 5: {0} deterministic minimum coverage cases across [{1}] + seeded random budget ({2} min, seed={3})" -f
            $Matrix.Counts.Phase5Deterministic, ($Matrix.ActivePhase5Tiers -join ', '), $Matrix.Phase5DurationMinutes, $Matrix.Phase5Seed))
    } else {
        $lines.Add("  Phase 5: 0 (not selected)")
    }
    $lines.Add(("  Total Deterministic Cases Planned: {0}" -f $Matrix.Counts.DeterministicTotal))
    return $lines.ToArray()
}

# ============================================================================
# WER LocalDumps Inspection & Dump Folder Monitoring (Plan Gate #7)
# ============================================================================
function Get-VmWerConfiguration {
    param([Parameter(Mandatory)] $Session)
    Set-StrictMode -Version Latest
    $report = Invoke-CtsGuestCommand -GuestSession $Session -Operation InspectWerLocalDumps `
        -ArgumentList @(${function:Assert-ProtectedPath}.ToString()) -ScriptBlock {
        param([string] $checkPath)
        $ErrorActionPreference = 'Stop'
        $assertPath = [scriptblock]::Create($checkPath)
        $baseKey = 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps'
        $images = @('svchost.exe', 'ctsTraffic.exe', 'ctstraffic_verifier.exe')
        $baseFolder = $null
        $baseDumpType = $null
        if (Test-Path -LiteralPath $baseKey) {
            $bp = Get-ItemProperty -LiteralPath $baseKey -ErrorAction SilentlyContinue
            if ($bp -and $bp.PSObject.Properties['DumpFolder']) { $baseFolder = [string]$bp.DumpFolder }
            if ($bp -and $bp.PSObject.Properties['DumpType']) { $baseDumpType = [int]$bp.DumpType }
        }
        $items = @()
        $issues = [System.Collections.Generic.List[string]]::new()
        $folders = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $protectedCache = @{}

        foreach ($img in $images) {
            $subKey = Join-Path $baseKey $img
            $keyExists = Test-Path -LiteralPath $subKey
            $rawFolder = $null
            $expandedFolder = $null
            $dumpType = $null
            $dumpCount = $null
            $accessible = $false
            $accessError = ''

            if ($keyExists) {
                $props = Get-ItemProperty -LiteralPath $subKey -ErrorAction Stop
                if ($props.PSObject.Properties['DumpFolder']) { $rawFolder = [string]$props.DumpFolder }
                if ($props.PSObject.Properties['DumpType']) { $dumpType = [int]$props.DumpType }
                if ($props.PSObject.Properties['DumpCount']) { $dumpCount = [int]$props.DumpCount }
            }

            if ([string]::IsNullOrWhiteSpace($rawFolder) -and -not [string]::IsNullOrWhiteSpace($baseFolder)) {
                $rawFolder = $baseFolder
            }
            if ($null -eq $dumpType -and $null -ne $baseDumpType) {
                $dumpType = $baseDumpType
            }

            if (-not $keyExists) {
                $issues.Add("Missing WER LocalDumps subkey for $img")
            }
            if ($dumpType -ne 2) {
                $issues.Add("WER LocalDumps DumpType for $img is '$dumpType' (expected 2)")
            }
            if ([string]::IsNullOrWhiteSpace($rawFolder)) {
                $issues.Add("Missing WER LocalDumps DumpFolder for $img")
            } else {
                $expandedFolder = [Environment]::ExpandEnvironmentVariables($rawFolder)
                try {
                    if (-not (Test-Path -LiteralPath $expandedFolder -PathType Container)) {
                        $accessError = "DumpFolder does not exist: $expandedFolder"
                        $issues.Add("WER DumpFolder for $img inaccessible: $accessError")
                    } else {
                        $null = @(Get-ChildItem -LiteralPath $expandedFolder -Filter '*.dmp' -File -ErrorAction Stop)
                        if (-not $protectedCache.ContainsKey($expandedFolder)) {
                            try {
                                & $assertPath $expandedFolder -SearchDirectory
                                $protectedCache[$expandedFolder] = ''
                            } catch {
                                $protectedCache[$expandedFolder] = $_.Exception.Message
                            }
                        }
                        if ($protectedCache[$expandedFolder]) {
                            $accessError = "DumpFolder not protected: $($protectedCache[$expandedFolder])"
                            $issues.Add("WER DumpFolder for $img untrusted: $accessError")
                        } else {
                            $accessible = $true
                            [void]$folders.Add($expandedFolder)
                        }
                    }
                } catch {
                    $accessError = $_.Exception.Message
                    $issues.Add("WER DumpFolder for $img inaccessible: $accessError")
                }
            }

            $items += [pscustomobject]@{
                Image          = $img
                KeyExists      = $keyExists
                DumpType       = $dumpType
                DumpCount      = $dumpCount
                RawFolder      = $rawFolder
                ExpandedFolder = $expandedFolder
                Accessible     = $accessible
                AccessError    = $accessError
            }
        }

        [pscustomobject]@{
            Compliant        = ($issues.Count -eq 0)
            Issues           = $issues.ToArray()
            MonitoredFolders = @($folders)
            Images           = $items
        }
    }
    return $report
}

function Get-VmWerDumpSnapshot {
    param(
        [Parameter(Mandatory)] $Session,
        [Parameter(Mandatory)][string[]] $Folders
    )
    Set-StrictMode -Version Latest
    $snapshot = Invoke-CtsGuestCommand -GuestSession $Session -Operation SnapshotWerDumps -ArgumentList @(,$Folders) -ScriptBlock {
        param([string[]] $folders)
        $ErrorActionPreference = 'Stop'
        $files = [System.Collections.Generic.List[object]]::new()
        foreach ($folder in $folders) {
            if ([string]::IsNullOrWhiteSpace($folder) -or -not (Test-Path -LiteralPath $folder -PathType Container)) {
                throw "WER DumpFolder missing or inaccessible: $folder"
            }
            foreach ($f in @(Get-ChildItem -LiteralPath $folder -Filter '*.dmp' -File -ErrorAction Stop)) {
                $hash = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256 -ErrorAction Stop).Hash
                $files.Add([pscustomobject]@{
                    Folder           = $folder
                    FullName         = $f.FullName
                    Name             = $f.Name
                    Length           = [long]$f.Length
                    LastWriteTimeUtc = $f.LastWriteTimeUtc.ToString('o')
                    SHA256           = $hash
                })
            }
        }
        return @($files)
    }
    return @($snapshot)
}

function Compare-VmWerDumpSnapshots {
    param(
        [AllowEmptyCollection()][object[]] $Before = @(),
        [AllowEmptyCollection()][object[]] $After = @()
    )
    Set-StrictMode -Version Latest
    $beforeMap = @{}
    foreach ($item in $Before) {
        if ($null -eq $item) { continue }
        $beforeMap[$item.FullName.ToLowerInvariant()] = $item
    }
    $newDumps = [Collections.Generic.List[object]]::new()
    $modifiedDumps = [Collections.Generic.List[object]]::new()
    $findings = [Collections.Generic.List[string]]::new()

    foreach ($item in $After) {
        if ($null -eq $item) { continue }
        $key = $item.FullName.ToLowerInvariant()
        if (-not $beforeMap.ContainsKey($key)) {
            $newDumps.Add($item)
            $findings.Add("New WER dump detected: $($item.FullName) ($($item.Length) bytes, SHA256=$($item.SHA256))")
        } else {
            $prev = $beforeMap[$key]
            if ([long]$item.Length -ne [long]$prev.Length -or
                [string]$item.LastWriteTimeUtc -ne [string]$prev.LastWriteTimeUtc -or
                [string]$item.SHA256 -ne [string]$prev.SHA256) {
                $modifiedDumps.Add($item)
                $findings.Add("Modified WER dump detected: $($item.FullName) (before=$($prev.Length)/$($prev.SHA256), after=$($item.Length)/$($item.SHA256))")
            }
        }
    }

    return [pscustomobject]@{
        Clean         = ($newDumps.Count -eq 0 -and $modifiedDumps.Count -eq 0)
        NewDumps      = $newDumps.ToArray()
        ModifiedDumps = $modifiedDumps.ToArray()
        Findings      = $findings.ToArray()
    }
}

function Copy-VmWerDeltaDumps {
    param(
        [Parameter(Mandatory)] $Session,
        [Parameter(Mandatory)][string] $VmName,
        [Parameter(Mandatory)][string] $PhaseTag,
        [Parameter(Mandatory)][string] $EvidenceRunRoot,
        [Parameter(Mandatory)] $Delta
    )
    Set-StrictMode -Version Latest
    $all = @($Delta.NewDumps) + @($Delta.ModifiedDumps)
    if ($all.Count -eq 0) { return @() }
    $destDir = Join-Path $EvidenceRunRoot ("wer-dumps\$VmName\$PhaseTag")
    if (-not (Test-Path -LiteralPath $destDir)) {
        [void][IO.Directory]::CreateDirectory($destDir)
    }
    $copied = [Collections.Generic.List[object]]::new()
    foreach ($dmp in $all) {
        $localName = Split-Path -Leaf $dmp.FullName
        $localPath = Join-Path $destDir $localName
        Copy-CtsFromGuest -GuestSession $Session -Path $dmp.FullName -Destination $destDir
        Assert-VmHash $localPath $dmp.SHA256
        $copied.Add([pscustomobject]@{
            RemotePath = $dmp.FullName
            LocalPath  = $localPath
            Length     = $dmp.Length
            SHA256     = $dmp.SHA256
        })
    }
    return $copied.ToArray()
}

# ============================================================================
# Private Test vNIC Isolation & Port Polling (Plan Gate #2 & #5)
# ============================================================================
function Resolve-TwoVmPrivateTestNic {
    param(
        [Parameter(Mandatory)][Alias('ClientVmId', 'ServerVmId')][guid] $VmId,
        [string] $ExpectedSwitchName = 'ctsRel-Private-AB'
    )
    Set-StrictMode -Version Latest
    $allNics = @(Get-VMNetworkAdapter -VM (Get-VM -Id $VmId -ErrorAction Stop) -ErrorAction Stop)
    $privateNics = @($allNics | Where-Object { $_.SwitchName -eq $ExpectedSwitchName })
    if ($privateNics.Count -ne 1) {
        throw "Expected exactly 1 VM adapter on switch '$ExpectedSwitchName' for VM '$VmId' (found $($privateNics.Count) out of $($allNics.Count))"
    }
    $nic = $privateNics[0]
    if ($nic.SwitchName -eq $script:TwoVmMgmtSwitch -or $nic.SwitchName -ne $ExpectedSwitchName) {
        throw "Refusing to operate on non-test switch '$($nic.SwitchName)'"
    }
    return $nic
}

function Set-TwoVmTestNicState {
    param(
        [Parameter(Mandatory)] $Nic,
        [Parameter(Mandatory)][Alias('ClientSession', 'ServerSession')] $GuestSession,
        [Parameter(Mandatory)][ValidateSet('Disconnected', 'Connected')][string] $TargetState,
        [string] $ExpectedIpAddress = '192.168.1.2'
    )
    Set-StrictMode -Version Latest
    if ($Nic -is [guid]) {
        $Nic = Resolve-TwoVmPrivateTestNic -VmId $Nic -ExpectedSwitchName $script:TwoVmPrivateSwitch
    }
    $nicSwitch = if ($Nic.PSObject.Properties['SwitchName']) { [string]$Nic.SwitchName } else { '' }
    if ($nicSwitch -eq $script:TwoVmMgmtSwitch -or (-not [string]::IsNullOrWhiteSpace($nicSwitch) -and $nicSwitch -ne $script:TwoVmPrivateSwitch)) {
        throw "Refusing vNIC mutation on non-private switch '$nicSwitch'"
    }
    $vmId = [guid]$Nic.VMId
    $nicId = [string]$Nic.Id
    $mac = ([string]$Nic.MacAddress).Replace(':', '').Replace('-', '').ToUpperInvariant()

    $liveMatches = @(Get-VMNetworkAdapter -VM (Get-VM -Id $vmId -ErrorAction Stop) -ErrorAction Stop | Where-Object { [string]$_.Id -eq $nicId })
    if ($liveMatches.Count -ne 1) {
        throw "Expected exactly 1 live VM adapter with Id '$nicId' on VM '$vmId' (found $($liveMatches.Count))"
    }
    $live = $liveMatches[0]
    $liveSwitch = if ($live.PSObject.Properties['SwitchName']) { [string]$live.SwitchName } else { '' }

    if ($TargetState -eq 'Disconnected') {
        if ($liveSwitch -eq $script:TwoVmMgmtSwitch -or $liveSwitch -ne $script:TwoVmPrivateSwitch) {
            throw "Refusing vNIC mutation on non-private switch '$liveSwitch'"
        }
        Disconnect-VMNetworkAdapter -VMNetworkAdapter $live -Confirm:$false -ErrorAction Stop
    } else {
        if ($liveSwitch -eq $script:TwoVmMgmtSwitch -or (-not [string]::IsNullOrWhiteSpace($liveSwitch) -and $liveSwitch -ne $script:TwoVmPrivateSwitch)) {
            throw "Refusing vNIC mutation on non-private switch '$liveSwitch'"
        }
        Connect-VMNetworkAdapter -VMNetworkAdapter $live -SwitchName $script:TwoVmPrivateSwitch -Confirm:$false -ErrorAction Stop
    }

    $sw = [Diagnostics.Stopwatch]::StartNew()
    $hostConfirmed = $false
    while ($sw.Elapsed.TotalSeconds -lt 15) {
        $current = @(Get-VMNetworkAdapter -VM (Get-VM -Id $vmId -ErrorAction Stop) -ErrorAction Stop | Where-Object { [string]$_.Id -eq $nicId })
        if ($current.Count -eq 1) {
            if ($TargetState -eq 'Disconnected' -and -not $current[0].Connected) {
                $hostConfirmed = $true; break
            }
            if ($TargetState -eq 'Connected' -and $current[0].Connected) {
                $hostConfirmed = $true; break
            }
        }
        Start-Sleep -Milliseconds 100
    }
    if (-not $hostConfirmed) {
        throw "Host vNIC transition to '$TargetState' was not confirmed within 15s"
    }

    $guestConfirmed = Invoke-CtsGuestCommand -GuestSession $GuestSession -Operation VerifyTestNicState `
        -ArgumentList @($mac, $TargetState, $ExpectedIpAddress) -ScriptBlock {
        param($mac, $targetState, $expectedIp)
        $ErrorActionPreference = 'Stop'
        $deadline = [Diagnostics.Stopwatch]::StartNew()
        while ($deadline.Elapsed.TotalSeconds -lt 15) {
            $adapters = @(Get-NetAdapter -ErrorAction Stop | Where-Object {
                ($_.MacAddress -replace '[-:]', '').ToUpperInvariant() -eq $mac
            })
            if ($adapters.Count -eq 1) {
                $ad = $adapters[0]
                if ($targetState -eq 'Disconnected' -and [string]$ad.Status -eq 'Disconnected') {
                    return [pscustomobject]@{ Status = [string]$ad.Status; AddressState = 'Disconnected' }
                }
                if ($targetState -eq 'Connected' -and [string]$ad.Status -eq 'Up') {
                    $ips = @(Get-NetIPAddress -InterfaceIndex $ad.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                        Where-Object { $_.IPAddress -eq $expectedIp })
                    if ($ips.Count -eq 1 -and [string]$ips[0].AddressState -eq 'Preferred') {
                        return [pscustomobject]@{ Status = [string]$ad.Status; AddressState = [string]$ips[0].AddressState }
                    }
                }
            }
            Start-Sleep -Milliseconds 150
        }
        throw "Guest vNIC state '$targetState' (IP=$expectedIp) not confirmed within 15s"
    }
    return [pscustomobject]@{
        TargetState    = $TargetState
        MacAddress     = $mac
        GuestStatus    = $guestConfirmed.Status
        AddressState   = $guestConfirmed.AddressState
        ObservedUtc    = [DateTime]::UtcNow.ToString('o')
    }
}

function Wait-VmPortFree {
    param(
        [Parameter(Mandatory)] $ServerSession,
        [string] $Address = '192.168.1.1',
        [int] $Port = 4444,
        [ValidateSet('TCP', 'UDP')]
        [string] $Protocol = 'TCP',
        [int] $TimeoutSeconds = 15
    )
    Set-StrictMode -Version Latest
    $res = Invoke-CtsGuestCommand -GuestSession $ServerSession -Operation WaitPortFree `
        -ArgumentList @($Address, $Port, $Protocol, $TimeoutSeconds) -ScriptBlock {
        param($address, $port, $protocol, $timeoutSec)
        $ErrorActionPreference = 'Stop'
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $ip = [Net.IPAddress]::Parse($address)
        while ($sw.Elapsed.TotalSeconds -lt $timeoutSec) {
            $busy = $false
            if ($protocol -eq 'TCP') {
                $listeners = @(Get-NetTCPConnection -LocalAddress $address -LocalPort $port -State Listen -ErrorAction SilentlyContinue)
                if ($listeners.Count -gt 0) { $busy = $true }
                else {
                    $tl = $null
                    try {
                        $tl = [Net.Sockets.TcpListener]::new($ip, $port)
                        $tl.ExclusiveAddressUse = $true
                        $tl.Start()
                    } catch {
                        $busy = $true
                    } finally {
                        if ($tl) { try { $tl.Stop() } catch {} }
                    }
                }
            } else {
                $eps = @(Get-NetUDPEndpoint -LocalAddress $address -LocalPort $port -ErrorAction SilentlyContinue)
                if ($eps.Count -gt 0) { $busy = $true }
                else {
                    $uc = $null
                    try {
                        $uc = [Net.Sockets.UdpClient]::new()
                        $uc.ExclusiveAddressUse = $true
                        $uc.Client.Bind([Net.IPEndPoint]::new($ip, $port))
                    } catch {
                        $busy = $true
                    } finally {
                        if ($uc) { try { $uc.Close(); $uc.Dispose() } catch {} }
                    }
                }
            }
            if (-not $busy) {
                return [pscustomobject]@{ Free = $true; ElapsedMs = [int]$sw.ElapsedMilliseconds }
            }
            Start-Sleep -Milliseconds 100
        }
        return [pscustomobject]@{ Free = $false; ElapsedMs = [int]$sw.ElapsedMilliseconds }
    }
    if (-not $res.Free) {
        throw "Server $Protocol port ${Address}:${Port} remained busy after ${TimeoutSeconds}s"
    }
    return $res
}

# ============================================================================
# Product-Level & Debugger Evaluators (Plan Gate #1, #4, #5)
# ============================================================================
function Remove-KnownTwoVmCdbEchoes {
    param(
        [AllowEmptyString()][string] $Text = '',
        [switch] $ChaosMode
    )
    Set-StrictMode -Version Latest
    if ([string]::IsNullOrEmpty($Text)) { return '' }

    if ($ChaosMode) {
        $tok = {
            param([string] $Literal)
            '(?:"' + [regex]::Escape($Literal) + '"|' + [regex]::Escape($Literal) + ')'
        }
        $chaosCmd = ".echo $($script:TwoVmChaosCrashStartMarker); .lastevent; .dump /ma crash.dmp; .echo $($script:TwoVmDumpEndMarker); .ecxr; ~*kp; q"
        $chaosOptPattern = '(?im)^([ \t]*(?:[0-9a-f]+:[0-9a-f]+>[ \t]*)?CommandLine:[^\r\n]*?)' +
            '[ \t]+' + (& $tok '-xi') + '[ \t]+' + (& $tok '0x40010008') +
            '(?:[ \t]+' + (& $tok '-xi') + '[ \t]+' + (& $tok '0x40010005') + ')?' +
            '[ \t]+' + (& $tok '-xd') + '[ \t]+' + (& $tok 'cc') +
            '[ \t]+' + (& $tok '-xd') + '[ \t]+' + (& $tok 'eh') +
            '[ \t]+' + (& $tok '-xd') + '[ \t]+' + (& $tok 'av') +
            '[ \t]+' + (& $tok '-xe') + '[ \t]+' + (& $tok 'bpe') +
            '[ \t]+' + (& $tok '-xe') + '[ \t]+' + (& $tok 'asrt') +
            '[ \t]+' + (& $tok '-xe') + '[ \t]+' + (& $tok 'sbo') +
            '[ \t]+' + (& $tok '-xe') + '[ \t]+' + (& $tok 'vs') +
            '[ \t]+' + (& $tok '-xe') + '[ \t]+' + (& $tok '0xc0000409') +
            '[ \t]+' + (& $tok '-xe') + '[ \t]+' + (& $tok '0xc0000374') +
            '[ \t]+' + (& $tok '-xe') + '[ \t]+' + (& $tok '0xc0000602') +
            '[ \t]+' + (& $tok '-c') + '[ \t]+' + (& $tok $chaosCmd) +
            '(?=[ \t]|\r?$)'
        $result = [regex]::Replace($Text, $chaosOptPattern, '$1')

        $hangCmdPattern = '(?im)^([ \t]*(?:[0-9a-f]+:[0-9a-f]+>[ \t]*)?CommandLine:[^\r\n]*?)' +
            '[ \t]+' + (& $tok '-c') + '[ \t]+' +
            '(?:"\.echo === CDB_HANG_DUMP_START ===; \.dump /ma (?:server|client)_hang\.dmp; \.echo === CDB_HANG_DUMP_END ===; ~\*kp; q"' +
            '|\.echo === CDB_HANG_DUMP_START ===; \.dump /ma (?:server|client)_hang\.dmp; \.echo === CDB_HANG_DUMP_END ===; ~\*kp; q)' +
            '(?=[ \t]|\r?$)'
        return [regex]::Replace($result, $hangCmdPattern, '$1')
    }

    $dumpCmd = ".echo $($script:TwoVmDumpStartMarker); .lastevent; .dump /ma crash.dmp; .echo $($script:TwoVmDumpEndMarker); k; q"
    $escapedDumpCmd = [regex]::Escape($dumpCmd)
    $sxdEvents = ('*', 'av', 'ch', 'sov', 'dm', 'dz', '0xc000008e', 'eh', 'gp', 'ii', 'iov', 'ip',
        'isc', 'lsq', 'sbo', 'wkd', 'aph', '3c', 'dbce', 'vcpp', 'clr', 'clrn' |
        ForEach-Object { [regex]::Escape($_) }) -join '|'
    $sxeEvents = ('bpe', 'asrt', 'sse', '0x4000001f', '0xc0000409', '0xc0000602' |
        ForEach-Object { [regex]::Escape($_) }) -join '|'
    $nonChaosEchoPattern = "(?im)^[ \t]*(?:[0-9a-f]+:[0-9a-f]+>[ \t]*)?(?:sxe -c `"\.lastevent; q`" epr|sxd -c2 `"$escapedDumpCmd`" (?:$sxdEvents)|sxe -c `"$escapedDumpCmd`" -c2 `"$escapedDumpCmd`" (?:$sxeEvents))[ \t]*(?:\r?\n|$)"
    return [regex]::Replace($Text, $nonChaosEchoPattern, '')
}

function Test-TwoVmDebuggerLog {
    param(
        [AllowEmptyString()][string] $StdoutText = '',
        [AllowEmptyString()][string] $StderrText = '',
        [uint32] $ExpectedPid = 0,
        [bool] $ExpectVerifier = $false,
        [string] $ExpectedPdbName = 'ctsTraffic.pdb',
        [bool] $ExpectPrivatePdb = $true,
        [long] $CdbExit = 0,
        [switch] $ChaosMode
    )
    Set-StrictMode -Version Latest
    $verifierLoaded = ($StdoutText -match '(?im)^\s*ModLoad:\s+[^\r\n]*[\\ ]verifier\.dll[ \t]*\r?$')
    $privatePdbLoaded = ($StdoutText -match 'private pdb symbols') -and
        ([string]::IsNullOrWhiteSpace($ExpectedPdbName) -or ($StdoutText -match [regex]::Escape($ExpectedPdbName)))
    $neverEchoedPattern = 'VERIFIER STOP|AddressSanitizer|\((?:!+[ \t]*)?second chance(?:[ \t]*!+)?\)|Assertion (?:failed|failure)|FAIL_FAST|DebugBreak|Unhandled exception|0xc0000005'

    if ($ChaosMode) {
        $chaosSanitizedStdout = Remove-KnownTwoVmCdbEchoes -Text $StdoutText -ChaosMode
        $crashDetected = ($StdoutText -match $neverEchoedPattern) -or
            ($StderrText -match $neverEchoedPattern) -or
            ($chaosSanitizedStdout -match "(?m)^[ \t]*(?:[0-9a-f]+:[0-9a-f]+>[ \t]*)?$([regex]::Escape($script:TwoVmChaosCrashStartMarker))[ \t]*\r?$") -or
            ($chaosSanitizedStdout -match "$neverEchoedPattern|0xc0000409|0xc0000374|0xc0000602")
        return [pscustomobject]@{
            Passed               = (-not $crashDetected -and ($verifierLoaded -or -not $ExpectVerifier))
            Reason               = $(if ($crashDetected) { 'Crash or verifier stop in CDB chaos log' } elseif ($ExpectVerifier -and -not $verifierLoaded) { 'verifier.dll load not confirmed' } else { '' })
            InitialCount         = 0
            ResumeCount          = 0
            ExitCount            = 0
            InitialPid           = $ExpectedPid
            ExitPid              = $ExpectedPid
            TargetExit           = $null
            VerifierLoaded       = $verifierLoaded
            PrivatePdbLoaded     = $privatePdbLoaded
            CrashDetected        = $crashDetected
            UnexpectedDiagnostic = $false
        }
    }

    $markers = [regex]::Matches($StdoutText, "(?m)^[ \t]*(?:[0-9a-f]+:[0-9a-f]+>[ \t]*)?$([regex]::Escape($script:TwoVmResumeMarker))[ \t]*\r?$")
    $initial = [regex]::Matches($StdoutText, '(?im)^[ \t]*\(([0-9a-f]+)\.[0-9a-f]+\): Break instruction exception - code (?:0x)?80000003 \(first chance\)[ \t]*\r?$')
    if ($markers.Count -ne 1 -or $initial.Count -eq 0 -or $initial[0].Index -ge $markers[0].Index) {
        return [pscustomobject]@{
            Passed = $false; Reason = 'Debugger: initial breakpoint and resume marker not confirmed'
            InitialCount = $initial.Count; ResumeCount = $markers.Count; ExitCount = 0
            InitialPid = [uint32]0; ExitPid = [uint32]0; TargetExit = $null
            VerifierLoaded = $verifierLoaded; PrivatePdbLoaded = $privatePdbLoaded
            CrashDetected = $false; UnexpectedDiagnostic = $true
        }
    }

    $initialPid = [Convert]::ToUInt32($initial[0].Groups[1].Value, 16)
    $rawWithoutInitial = $StdoutText.Remove($initial[0].Index, $initial[0].Length)
    $exemptedStdout = Remove-KnownTwoVmCdbEchoes -Text $rawWithoutInitial
    $debugCombined = "$exemptedStdout`n$StderrText"
    $rawCombined = "$rawWithoutInitial`n$StderrText"
    $crashDetected = $false
    if ($rawCombined -match $neverEchoedPattern -or
        $debugCombined -match "(?m)^[ \t]*(?:[0-9a-f]+:[0-9a-f]+>[ \t]*)?$([regex]::Escape($script:TwoVmDumpStartMarker))[ \t]*\r?$" -or
        $debugCombined -match 'VERIFIER STOP|Assertion (?:failed|failure)|code\s+(?:0x)?(?:80000003|4000001f|c0000409|c0000420|c0000602)\b|\(second chance\)|Break instruction exception|Breakpoint\s+\d+\s+hit') {
        $crashDetected = $true
    }
    $unexpectedDiag = ($debugCombined -match '(?m)^[ \t]*(?:Syntax error|Unknown (?:event|exception)|Invalid (?:event|exception)|Could not open .*debugger\.txt)\b')

    $exitEvents = [regex]::Matches($StdoutText, '(?im)^[ \t]*Last event:[ \t]*([0-9a-f]+)\.[0-9a-f]+:[ \t]*(?:Exit process|Process exited)\b[^\r\n]*?\bcode\s+(?:0x)?([0-9a-f]+)\b')
    $exitPid = if ($exitEvents.Count -eq 1) { [Convert]::ToUInt32($exitEvents[0].Groups[1].Value, 16) } else { [uint32]0 }
    $targetExit = if ($exitEvents.Count -eq 1) { [Convert]::ToUInt32($exitEvents[0].Groups[2].Value, 16) } else { $null }

    $reason = ''
    if ($crashDetected) {
        $reason = 'Debugger: unexpected break, assertion, verifier stop, or exception'
    } elseif ($unexpectedDiag) {
        $reason = 'Debugger: command file or event filter diagnostic error'
    } elseif ($exitEvents.Count -ne 1 -or $exitEvents[0].Index -le $markers[0].Index -or $exitPid -ne $initialPid) {
        $reason = 'Debugger: unconfirmed debuggee process-exit event'
    } elseif ($ExpectedPid -ne 0 -and $initialPid -ne $ExpectedPid) {
        $reason = "Debugger: initial PID $initialPid != expected PID $ExpectedPid"
    } elseif ($ExpectVerifier -and -not $verifierLoaded) {
        $reason = 'Verifier: verifier.dll ModLoad not confirmed for ReleaseVerifier'
    } elseif (-not $ExpectVerifier -and $verifierLoaded) {
        $reason = 'Verifier: unexpected verifier.dll loaded for non-verifier flavor'
    } elseif ($ExpectPrivatePdb -and -not $privatePdbLoaded) {
        $reason = "Symbols: matching private PDB ($ExpectedPdbName) load not confirmed"
    } elseif ($CdbExit -ne 0 -and $null -ne $targetExit -and $CdbExit -ne $targetExit) {
        $reason = "Debugger: CDB exit ($CdbExit) disagrees with debuggee exit ($targetExit)"
    }

    return [pscustomobject]@{
        Passed               = ([string]::IsNullOrEmpty($reason))
        Reason               = $reason
        InitialCount         = $initial.Count
        ResumeCount          = $markers.Count
        ExitCount            = $exitEvents.Count
        InitialPid           = $initialPid
        ExitPid              = $exitPid
        TargetExit           = $targetExit
        VerifierLoaded       = $verifierLoaded
        PrivatePdbLoaded     = $privatePdbLoaded
        CrashDetected        = $crashDetected
        UnexpectedDiagnostic = $unexpectedDiag
    }
}

function Get-TwoVmConnectionSummaryFromText {
    param(
        [AllowEmptyString()][string] $Text = '',
        [AllowEmptyString()][string] $SecondaryText = ''
    )
    Set-StrictMode -Version Latest
    $pattern = '(?m)^\s*SuccessfulConnections\s*\[(\d+)\]\s+NetworkErrors\s*\[(\d+)\]\s+ProtocolErrors\s*\[(\d+)\]\s*\r?$'
    $m1 = [regex]::Matches($Text, $pattern)
    if ($m1.Count -gt 1) { return $null }
    $m2 = [regex]::Matches($SecondaryText, $pattern)
    if ($m2.Count -gt 1) { return $null }
    if ($m1.Count -eq 0 -and $m2.Count -eq 0) { return $null }

    $s1 = if ($m1.Count -eq 1) {
        $net1 = [long]$m1[0].Groups[2].Value
        $prot1 = [long]$m1[0].Groups[3].Value
        [pscustomobject]@{
            SuccessfulConnections = [long]$m1[0].Groups[1].Value
            NetworkErrors         = $net1
            ProtocolErrors        = $prot1
            Failures              = ($net1 + $prot1)
        }
    } else { $null }

    $s2 = if ($m2.Count -eq 1) {
        $net2 = [long]$m2[0].Groups[2].Value
        $prot2 = [long]$m2[0].Groups[3].Value
        [pscustomobject]@{
            SuccessfulConnections = [long]$m2[0].Groups[1].Value
            NetworkErrors         = $net2
            ProtocolErrors        = $prot2
            Failures              = ($net2 + $prot2)
        }
    } else { $null }

    if ($s1 -and $s2) {
        if ($s1.SuccessfulConnections -ne $s2.SuccessfulConnections -or
            $s1.NetworkErrors -ne $s2.NetworkErrors -or
            $s1.ProtocolErrors -ne $s2.ProtocolErrors -or
            $s1.Failures -ne $s2.Failures) {
            return $null
        }
        return $s1
    }
    if ($s1) { return $s1 }
    return $s2
}

function Get-TwoVmUdpSummaryFromText {
    param([AllowEmptyString()][string] $Text = '')
    Set-StrictMode -Version Latest
    $bytesMatch = [regex]::Match($Text, '(?m)^\s*Total Bytes Recv\s*:\s*(\d+)\s*\r?$')
    $succMatch = [regex]::Match($Text, '(?m)^\s*Total Successful Frames\s*:\s*(\d+)\s*\(')
    $dropMatch = [regex]::Match($Text, '(?m)^\s*Total Dropped Frames\s*:\s*(\d+)\s*\(')
    $dupMatch = [regex]::Match($Text, '(?m)^\s*Total Duplicate Frames\s*:\s*(\d+)\s*\(')
    $errMatch = [regex]::Match($Text, '(?m)^\s*Total Error Frames\s*:\s*(\d+)\s*\(')
    if (-not $succMatch.Success -or -not $dropMatch.Success -or -not $errMatch.Success) { return $null }
    return [pscustomobject]@{
        TotalBytesRecv   = $(if ($bytesMatch.Success) { [long]$bytesMatch.Groups[1].Value } else { 0L })
        SuccessfulFrames = [long]$succMatch.Groups[1].Value
        DroppedFrames    = [long]$dropMatch.Groups[1].Value
        DuplicateFrames  = $(if ($dupMatch.Success) { [long]$dupMatch.Groups[1].Value } else { 0L })
        ErrorFrames      = [long]$errMatch.Groups[1].Value
    }
}

function Get-TwoVmExpectedDirectionalBytes {
    param(
        [Parameter(Mandatory)][string] $Pattern,
        [Parameter(Mandatory)][string] $Role,
        [Parameter(Mandatory)][long] $Transfer
    )
    Set-StrictMode -Version Latest
    if ($Pattern -eq 'Duplex') {
        $duplexTotal = if (($Transfer % 2) -ne 0) { $Transfer + 1 } else { $Transfer }
        $half = [long]($duplexTotal / 2)
        return [pscustomobject]@{ SendBytes = $half; RecvBytes = $half }
    } elseif ($Pattern -eq 'PushPull') {
        $pushSeg = [long]0x100000
        $pullSeg = [long]0x100000
        $cycle = $pushSeg + $pullSeg
        $fullCycles = [long][Math]::Floor($Transfer / $cycle)
        $rem = $Transfer % $cycle
        $clientSent = ($fullCycles * $pushSeg) + [long][Math]::Min($rem, $pushSeg)
        $expectedSent = if ($Role -eq 'client') { $clientSent } else { $Transfer - $clientSent }
        return [pscustomobject]@{ SendBytes = $expectedSent; RecvBytes = ($Transfer - $expectedSent) }
    } elseif ($Pattern -eq 'Push') {
        $s = if ($Role -eq 'client') { $Transfer } else { 0L }
        return [pscustomobject]@{ SendBytes = $s; RecvBytes = ($Transfer - $s) }
    } elseif ($Pattern -eq 'Pull') {
        $s = if ($Role -eq 'server') { $Transfer } else { 0L }
        return [pscustomobject]@{ SendBytes = $s; RecvBytes = ($Transfer - $s) }
    }
    throw "Unsupported TCP pattern: $Pattern"
}

function Test-Phase3aCompatResult {
    param(
        [Parameter(Mandatory)] $Case,
        [Parameter(Mandatory)] $ServerEvidence,
        [Parameter(Mandatory)] $ClientEvidence
    )
    Set-StrictMode -Version Latest
    foreach ($pair in @(@{ Role = 'server'; Ev = $ServerEvidence }, @{ Role = 'client'; Ev = $ClientEvidence })) {
        $role = $pair.Role
        $ev = $pair.Ev
        $dbg = $ev.Debugger
        if (-not $dbg.Passed) { return [pscustomobject]@{ Passed = $false; Reason = "$role $($dbg.Reason)" } }
        if ($dbg.TargetExit -ne 0) { return [pscustomobject]@{ Passed = $false; Reason = "$role exited with $($dbg.TargetExit) (expected 0)" } }
        if (-not [string]::IsNullOrWhiteSpace($ev.ErrorsText)) {
            return [pscustomobject]@{ Passed = $false; Reason = "$role error log is non-empty" }
        }
        $summary = Get-TwoVmConnectionSummaryFromText -Text $ev.ConnectionsText -SecondaryText $ev.StdoutText
        if (-not $summary -or $summary.SuccessfulConnections -ne $Case.Connections -or
            $summary.NetworkErrors -ne 0 -or $summary.ProtocolErrors -ne 0) {
            return [pscustomobject]@{ Passed = $false; Reason = "$role summary mismatch (expected $($Case.Connections) succeeded, 0 errors)" }
        }
        $exp = Get-TwoVmExpectedDirectionalBytes -Pattern $Case.Pattern -Role $role -Transfer $Case.Transfer
        $rows = [regex]::Matches($ev.ConnectionsText, '(?im)^\[\d+[.,]\d{3}\][ \t]+TCP connection (?:succeeded|failed)\b[^\r\n]*')
        if ($rows.Count -ne $Case.Connections) {
            return [pscustomobject]@{ Passed = $false; Reason = "$role expected $($Case.Connections) TCP connection records, got $($rows.Count)" }
        }
        foreach ($r in $rows) {
            if ($r.Value -notmatch '(?i)\bTCP connection succeeded : \[.+\] \[([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\]: SendBytes\[(\d+)\][ \t]+SendBps\[\d+\][ \t]+RecvBytes\[(\d+)\][ \t]+RecvBps\[\d+\][ \t]+Time\[\d+ ms\][ \t]*$') {
                return [pscustomobject]@{ Passed = $false; Reason = "$role failed or malformed TCP connection record" }
            }
            if ([long]$Matches[2] -ne $exp.SendBytes -or [long]$Matches[3] -ne $exp.RecvBytes) {
                return [pscustomobject]@{ Passed = $false; Reason = "$role payload byte mismatch: got Send=$($Matches[2]) Recv=$($Matches[3]), expected Send=$($exp.SendBytes) Recv=$($exp.RecvBytes)" }
            }
        }
    }
    return [pscustomobject]@{ Passed = $true; Reason = '' }
}

function Test-Phase3bIsbResult {
    param(
        [Parameter(Mandatory)] $Case,
        [Parameter(Mandatory)] $ServerEvidence,
        [Parameter(Mandatory)] $ClientEvidence
    )
    Set-StrictMode -Version Latest
    foreach ($pair in @(@{ Role = 'server'; Ev = $ServerEvidence }, @{ Role = 'client'; Ev = $ClientEvidence })) {
        $role = $pair.Role
        $ev = $pair.Ev
        if (-not $ev.Debugger.Passed) { return [pscustomobject]@{ Passed = $false; Reason = "$role $($ev.Debugger.Reason)" } }
        if ($ev.Debugger.TargetExit -ne 0) { return [pscustomobject]@{ Passed = $false; Reason = "$role exited with $($ev.Debugger.TargetExit) (expected 0)" } }
        if (-not [string]::IsNullOrWhiteSpace($ev.ErrorsText)) {
            return [pscustomobject]@{ Passed = $false; Reason = "$role error log is non-empty" }
        }
        $summary = Get-TwoVmConnectionSummaryFromText -Text $ev.StdoutText -SecondaryText $ev.ConnectionsText
        if (-not $summary -or $summary.SuccessfulConnections -ne $Case.Connections -or
            $summary.NetworkErrors -ne 0 -or $summary.ProtocolErrors -ne 0) {
            return [pscustomobject]@{ Passed = $false; Reason = "$role summary mismatch" }
        }
    }

    $combinedIsbLog = $ClientEvidence.StdoutText + "`n" + $ServerEvidence.StdoutText
    $isbMatches = [regex]::Matches($combinedIsbLog, 'ctsSocket::process_isb_notification\s*:\s*setting ISB to\s+(\d+)\s+bytes')
    $positiveIsb = @($isbMatches | ForEach-Object { [long]$_.Groups[1].Value } | Where-Object { $_ -gt 0 })
    if ($positiveIsb.Count -lt 1) {
        return [pscustomobject]@{ Passed = $false; Reason = 'Expected >= 1 positive ctsSocket::process_isb_notification trace line' }
    }
    $rearmProof = if ($positiveIsb.Count -ge 2) { 'MULTI_UPDATE_REARM' } else { 'STEADY_STATE_SINGLE' }

    $clientCsv = @($ClientEvidence.ConnectionCsvRows)
    $serverCsv = @($ServerEvidence.ConnectionCsvRows)
    if ($clientCsv.Count -ne $Case.Connections -or $serverCsv.Count -ne $Case.Connections) {
        return [pscustomobject]@{ Passed = $false; Reason = "ConnectionFilename CSV count mismatch (client=$($clientCsv.Count), server=$($serverCsv.Count), expected $($Case.Connections))" }
    }

    $clientIds = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($row in $clientCsv) {
        if ($row.Result -ne 'Succeeded' -or [long]$row.SendBytes -ne $Case.Transfer -or [long]$row.RecvBytes -ne 0) {
            return [pscustomobject]@{ Passed = $false; Reason = "Client CSV payload mismatch: Result=$($row.Result) Send=$($row.SendBytes) Recv=$($row.RecvBytes)" }
        }
        if (-not $clientIds.Add([string]$row.ConnectionId)) {
            return [pscustomobject]@{ Passed = $false; Reason = 'Duplicate ConnectionId in client CSV' }
        }
    }
    $serverIds = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($row in $serverCsv) {
        if ($row.Result -ne 'Succeeded' -or [long]$row.SendBytes -ne 0 -or [long]$row.RecvBytes -ne $Case.Transfer) {
            return [pscustomobject]@{ Passed = $false; Reason = "Server CSV payload mismatch: Result=$($row.Result) Send=$($row.SendBytes) Recv=$($row.RecvBytes)" }
        }
        if (-not $serverIds.Add([string]$row.ConnectionId) -or -not $clientIds.Contains([string]$row.ConnectionId)) {
            return [pscustomobject]@{ Passed = $false; Reason = 'Server CSV ConnectionId duplicate or unpaired with client CSV' }
        }
    }

    return [pscustomobject]@{
        Passed               = $true
        Reason               = ''
        IsbNotificationCount = $positiveIsb.Count
        MaxIsbBytes          = ($positiveIsb | Measure-Object -Maximum).Maximum
        IsbReArmProof        = $rearmProof
    }
}

function Test-Phase3cAcceptExResult {
    param(
        [Parameter(Mandatory)] $Case,
        [Parameter(Mandatory)] $ServerEvidence,
        [Parameter(Mandatory)] $ClientEvidence
    )
    Set-StrictMode -Version Latest
    foreach ($pair in @(@{ Role = 'server'; Ev = $ServerEvidence }, @{ Role = 'client'; Ev = $ClientEvidence })) {
        $role = $pair.Role
        $ev = $pair.Ev
        if (-not $ev.Debugger.Passed) { return [pscustomobject]@{ Passed = $false; Reason = "$role $($ev.Debugger.Reason)" } }
        if ($ev.Debugger.TargetExit -ne 0) { return [pscustomobject]@{ Passed = $false; Reason = "$role exited with $($ev.Debugger.TargetExit) (expected 0)" } }
        if (-not [string]::IsNullOrWhiteSpace($ev.ErrorsText)) {
            return [pscustomobject]@{ Passed = $false; Reason = "$role error log is non-empty" }
        }
        $summary = Get-TwoVmConnectionSummaryFromText -Text $ev.ConnectionsText -SecondaryText $ev.StdoutText
        if (-not $summary -or $summary.SuccessfulConnections -ne $Case.ExpectedTotalConnections -or
            $summary.NetworkErrors -ne 0 -or $summary.ProtocolErrors -ne 0) {
            $actualSucc = if ($null -eq $summary) { 'missing' } else { $summary.SuccessfulConnections }
            return [pscustomobject]@{
                Passed = $false
                Reason = "$role SuccessfulConnections ($actualSucc) != expected $($Case.ExpectedTotalConnections) or non-zero errors"
            }
        }
    }
    return [pscustomobject]@{ Passed = $true; Reason = '' }
}

function Test-Phase4aUdpCleanResult {
    param(
        [Parameter(Mandatory)] $Case,
        [Parameter(Mandatory)] $ServerEvidence,
        [Parameter(Mandatory)] $ClientEvidence,
        [Parameter(Mandatory)][long] $ServerMeasuredQpf,
        [Parameter(Mandatory)][long] $ClientMeasuredQpf
    )
    Set-StrictMode -Version Latest
    if ($ServerMeasuredQpf -le 0 -or $ClientMeasuredQpf -le 0) {
        return [pscustomobject]@{ Passed = $false; Reason = 'Measured guest QPF frequency must be positive' }
    }
    foreach ($pair in @(@{ Role = 'server'; Ev = $ServerEvidence }, @{ Role = 'client'; Ev = $ClientEvidence })) {
        $role = $pair.Role
        $ev = $pair.Ev
        if (-not $ev.Debugger.Passed) { return [pscustomobject]@{ Passed = $false; Reason = "$role $($ev.Debugger.Reason)" } }
        if ($ev.Debugger.TargetExit -ne 0) { return [pscustomobject]@{ Passed = $false; Reason = "$role exited with $($ev.Debugger.TargetExit) (expected 0)" } }
        if (-not [string]::IsNullOrWhiteSpace($ev.ErrorsText)) {
            return [pscustomobject]@{ Passed = $false; Reason = "$role error log is non-empty" }
        }
        $summary = Get-TwoVmConnectionSummaryFromText -Text $ev.ConnectionsText -SecondaryText $ev.StdoutText
        if (-not $summary -or $summary.SuccessfulConnections -ne $Case.Connections -or
            $summary.NetworkErrors -ne 0 -or $summary.ProtocolErrors -ne 0) {
            return [pscustomobject]@{ Passed = $false; Reason = "$role UDP connection summary mismatch" }
        }
    }

    $udp = Get-TwoVmUdpSummaryFromText $ClientEvidence.StdoutText
    if (-not $udp -or $udp.SuccessfulFrames -le 0 -or $udp.DroppedFrames -ne 0 -or $udp.ErrorFrames -ne 0) {
        return [pscustomobject]@{ Passed = $false; Reason = 'UDP client frame counters failed (expected >0 successful, 0 dropped, 0 error)' }
    }

    $jitterRows = @($ClientEvidence.JitterCsvRows)
    if ($jitterRows.Count -le 0) {
        return [pscustomobject]@{ Passed = $false; Reason = 'Client jitter CSV has zero data rows' }
    }
    # Legacy ctsTraffic reports SenderQpf in Q22 fixed-point (QPF * 65536).
    $expectedSenderQpf = if ($Case.PSObject.Properties['ServerEngine'] -and $Case.ServerEngine -eq 'legacy') {
        $ServerMeasuredQpf * 65536L
    } else {
        $ServerMeasuredQpf
    }
    $checkedQpfRows = 0
    foreach ($jr in $jitterRows) {
        $senderQpf = 0L; $receiverQpf = 0L; $relFlight = 0.0; $jitterVal = 0.0
        if (-not [long]::TryParse([string]$jr.SenderQpf, [ref]$senderQpf) -or
            -not [long]::TryParse([string]$jr.ReceiverQpf, [ref]$receiverQpf) -or
            -not [double]::TryParse([string]$jr.RelativeInFlightTimeMs, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$relFlight) -or
            -not [double]::TryParse([string]$jr.PrevToCurrentInFlightTimeJitter, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$jitterVal) -or
            [double]::IsNaN($relFlight) -or [double]::IsInfinity($relFlight) -or
            [double]::IsNaN($jitterVal) -or [double]::IsInfinity($jitterVal)) {
            return [pscustomobject]@{ Passed = $false; Reason = 'Non-numeric or non-finite value in jitter CSV' }
        }
        if ($senderQpf -gt 0) {
            $checkedQpfRows++
            if ($senderQpf -ne $expectedSenderQpf) {
                return [pscustomobject]@{ Passed = $false; Reason = "Jitter CSV SenderQpf ($senderQpf) != expected server QPF ($expectedSenderQpf)" }
            }
            if ($receiverQpf -ne $ClientMeasuredQpf) {
                return [pscustomobject]@{ Passed = $false; Reason = "Jitter CSV ReceiverQpf ($receiverQpf) != client measured QPF ($ClientMeasuredQpf)" }
            }
        }
    }
    if ($checkedQpfRows -le 0) {
        return [pscustomobject]@{ Passed = $false; Reason = 'Jitter CSV contained no rendered frame with positive SenderQpf' }
    }
    return [pscustomobject]@{
        Passed            = $true
        Reason            = ''
        JitterRowCount    = $jitterRows.Count
        ServerMeasuredQpf = $ServerMeasuredQpf
        ClientMeasuredQpf = $ClientMeasuredQpf
    }
}

function Test-Phase4bUdpStartupOutageResult {
    param(
        [Parameter(Mandatory)] $Case,
        [Parameter(Mandatory)] $ClientEvidence,
        [int] $ExpectedFinalFrame
    )
    Set-StrictMode -Version Latest
    if (-not $ClientEvidence.Debugger.Passed) {
        return [pscustomobject]@{ Passed = $false; Reason = "client $($ClientEvidence.Debugger.Reason)" }
    }
    if ($ClientEvidence.Debugger.TargetExit -ne $Case.Connections) {
        return [pscustomobject]@{ Passed = $false; Reason = "client TargetExit ($($ClientEvidence.Debugger.TargetExit)) != expected $($Case.Connections) FATALABORT protocol errors" }
    }
    $fatalPattern = 'ctsIOPatternMediaStreamClient - issuing a FATALABORT to close the connection - have received nothing from the server'
    if ($ClientEvidence.ErrorsText -notmatch [regex]::Escape($fatalPattern) -and
        $ClientEvidence.StderrText -notmatch [regex]::Escape($fatalPattern)) {
        return [pscustomobject]@{ Passed = $false; Reason = 'Missing FATALABORT log line on client startup outage' }
    }
    $udp = Get-TwoVmUdpSummaryFromText $ClientEvidence.StdoutText
    $expectedDropped = [long]$Case.Connections * [long]$ExpectedFinalFrame
    if (-not $udp -or $udp.SuccessfulFrames -ne 0 -or $udp.DroppedFrames -ne $expectedDropped) {
        $succFrames = if ($null -eq $udp) { 'missing' } else { $udp.SuccessfulFrames }
        $dropFrames = if ($null -eq $udp) { 'missing' } else { $udp.DroppedFrames }
        return [pscustomobject]@{
            Passed = $false
            Reason = "Expected 0 successful frames and DroppedFrames == $expectedDropped (Connections*FinalFrame), got Success=$succFrames Dropped=$dropFrames"
        }
    }
    $summary = Get-TwoVmConnectionSummaryFromText -Text $ClientEvidence.ConnectionsText -SecondaryText $ClientEvidence.StdoutText
    if (-not $summary -or $summary.SuccessfulConnections -ne 0 -or ($summary.NetworkErrors + $summary.ProtocolErrors) -ne $Case.Connections) {
        return [pscustomobject]@{ Passed = $false; Reason = 'Unexpected connection summary on 4b FATALABORT' }
    }
    return [pscustomobject]@{ Passed = $true; Reason = ''; DroppedFrames = $udp.DroppedFrames; ExpectedDroppedFrames = $expectedDropped }
}

function Test-Phase4cUdpMidStreamOutageResult {
    param(
        [Parameter(Mandatory)] $Case,
        [Parameter(Mandatory)] $ServerEvidence,
        [Parameter(Mandatory)] $ClientEvidence,
        [int] $MaxPossibleFrames
    )
    Set-StrictMode -Version Latest
    foreach ($pair in @(@{ Role = 'server'; Ev = $ServerEvidence }, @{ Role = 'client'; Ev = $ClientEvidence })) {
        $role = $pair.Role
        $ev = $pair.Ev
        if (-not $ev.Debugger.Passed) { return [pscustomobject]@{ Passed = $false; Reason = "$role $($ev.Debugger.Reason)" } }
        if ($ev.Debugger.TargetExit -ne 0) { return [pscustomobject]@{ Passed = $false; Reason = "$role exited with $($ev.Debugger.TargetExit) (expected 0)" } }
        if (-not [string]::IsNullOrWhiteSpace($ev.ErrorsText)) {
            return [pscustomobject]@{ Passed = $false; Reason = "$role error log is non-empty during mid-stream outage recovery" }
        }
    }
    $udp = Get-TwoVmUdpSummaryFromText $ClientEvidence.StdoutText
    $totalCap = [long]$Case.Connections * [long]$MaxPossibleFrames
    if (-not $udp -or $udp.SuccessfulFrames -le 0 -or $udp.DroppedFrames -le 0 -or
        $udp.DroppedFrames -ge $totalCap -or $udp.ErrorFrames -ne 0) {
        $succFrames = if ($null -eq $udp) { 'missing' } else { $udp.SuccessfulFrames }
        $dropFrames = if ($null -eq $udp) { 'missing' } else { $udp.DroppedFrames }
        $errFrames = if ($null -eq $udp) { 'missing' } else { $udp.ErrorFrames }
        return [pscustomobject]@{
            Passed = $false
            Reason = "Expected recovery with SuccessfulFrames > 0, 0 < DroppedFrames < $totalCap, ErrorFrames == 0 (got S=$succFrames D=$dropFrames E=$errFrames)"
        }
    }
    return [pscustomobject]@{
        Passed           = $true
        Reason           = ''
        SuccessfulFrames = $udp.SuccessfulFrames
        DroppedFrames    = $udp.DroppedFrames
    }
}

function Test-Phase4dRecoveryResult {
    param(
        [Parameter(Mandatory)] $Case,
        [Parameter(Mandatory)] $ServerEvidence,
        [Parameter(Mandatory)] $ClientEvidence,
        [long] $ServerMeasuredQpf = 0,
        [long] $ClientMeasuredQpf = 0
    )
    Set-StrictMode -Version Latest
    if ($Case.Protocol -eq 'tcp') {
        return Test-Phase3aCompatResult -Case $Case -ServerEvidence $ServerEvidence -ClientEvidence $ClientEvidence
    }
    return Test-Phase4aUdpCleanResult -Case $Case -ServerEvidence $ServerEvidence -ClientEvidence $ClientEvidence `
        -ServerMeasuredQpf $ServerMeasuredQpf -ClientMeasuredQpf $ClientMeasuredQpf
}

function Test-TwoVmChaosPeerOutcome {
    param(
        [Parameter(Mandatory)][string] $Role,
        [Parameter(Mandatory)][string] $IoFunction,
        [bool] $Verifier,
        [bool] $IntentionallyKilled,
        [bool] $CtrlBreakSent,
        [bool] $Hung,
        $TargetExitCode,
        [AllowEmptyString()][string] $CdbText = '',
        [AllowEmptyString()][string] $HangCdbText = '',
        [AllowEmptyString()][string] $StdoutText = '',
        [AllowEmptyString()][string] $StderrText = '',
        [bool] $HasCrashDump = $false,
        [bool] $HasHangDump = $false,
        [bool] $PidRecorded = $true,
        [int] $WatchdogGraceSeconds = 60
    )
    Set-StrictMode -Version Latest
    $sanitizedCdbText = Remove-KnownTwoVmCdbEchoes -Text $CdbText -ChaosMode
    $sanitizedHangCdbText = Remove-KnownTwoVmCdbEchoes -Text $HangCdbText -ChaosMode
    $combinedText = "$sanitizedCdbText`n$sanitizedHangCdbText`n$StdoutText`n$StderrText"
    $rawCombinedText = "$CdbText`n$HangCdbText`n$StdoutText`n$StderrText"
    $hasWs5Netname = ($StdoutText -match 'ERROR_NETNAME_DELETED|error\s*[\[\(]?64[\]\)]?') -or ($StderrText -match 'ERROR_NETNAME_DELETED')

    $crashKind = 'Crash'
    if ($rawCombinedText.IndexOf('VERIFIER STOP', [StringComparison]::OrdinalIgnoreCase) -ge 0) { $crashKind = 'VerifierStop' }
    elseif ($rawCombinedText.IndexOf('AddressSanitizer', [StringComparison]::OrdinalIgnoreCase) -ge 0) { $crashKind = 'AsanError' }

    foreach ($pat in $script:TwoVmChaosInvalidArgPatterns) {
        if ($StdoutText.IndexOf($pat, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or
            $StderrText.IndexOf($pat, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
            return [pscustomobject]@{
                Passed = $false; FailureKind = 'InvalidArgs'
                Reason = "$Role rejected command line arguments (matched '$pat')."
                HasDump = ($HasCrashDump -or $HasHangDump); HasWs5Netname = $hasWs5Netname
            }
        }
    }

    if ($HasCrashDump) {
        return [pscustomobject]@{
            Passed = $false; FailureKind = $crashKind
            Reason = "$Role triggered cdb crash dump."
            HasDump = $true; HasWs5Netname = $hasWs5Netname
        }
    }

    foreach ($sig in $script:TwoVmChaosCrashPatterns) {
        $matched = if ($sig -eq $script:TwoVmChaosCrashStartMarker) {
            $combinedText -match "(?m)^[ \t]*(?:[0-9a-f]+:[0-9a-f]+>[ \t]*)?$([regex]::Escape($sig))[ \t]*\r?$"
        }
        elseif ($sig -in @('0xc0000409', '0xc0000374', '0xc0000602')) {
            $combinedText.IndexOf($sig, [StringComparison]::OrdinalIgnoreCase) -ge 0
        }
        else {
            $rawCombinedText.IndexOf($sig, [StringComparison]::OrdinalIgnoreCase) -ge 0
        }
        if ($matched) {
            return [pscustomobject]@{
                Passed = $false; FailureKind = $crashKind
                Reason = "$Role log matched crash signature '$sig'."
                HasDump = ($HasCrashDump -or $HasHangDump); HasWs5Netname = $hasWs5Netname
            }
        }
    }

    if ($Verifier -and -not $IntentionallyKilled -and $CdbText -and
        $CdbText -notmatch '(?im)^\s*ModLoad:\s+[^\r\n]*[\\ ]verifier\.dll[ \t]*\r?$') {
        return [pscustomobject]@{
            Passed = $false; FailureKind = 'VerifierMissing'
            Reason = "$Role verifier.dll load not confirmed in CDB log."
            HasDump = ($HasCrashDump -or $HasHangDump); HasWs5Netname = $hasWs5Netname
        }
    }

    if ($Hung) {
        return [pscustomobject]@{
            Passed = $false; FailureKind = 'Hang'
            Reason = "$Role exceeded watchdog grace (${WatchdogGraceSeconds}s); hangDump=$HasHangDump."
            HasDump = $HasHangDump; HasWs5Netname = $hasWs5Netname
        }
    }

    if ($IntentionallyKilled) {
        return [pscustomobject]@{
            Passed = $true; FailureKind = ''; Reason = ''; HasDump = $false; HasWs5Netname = $hasWs5Netname
        }
    }

    if (-not $PidRecorded) {
        return [pscustomobject]@{
            Passed = $false; FailureKind = 'LaunchFailure'
            Reason = "$Role target PID was never recorded."
            HasDump = ($HasCrashDump -or $HasHangDump); HasWs5Netname = $hasWs5Netname
        }
    }

    if ($null -ne $TargetExitCode) {
        $uCode = [uint32]([int64]$TargetExitCode -band 0xFFFFFFFFL)
        if ($uCode -ge 0x80000000L) {
            if ($CtrlBreakSent -and $uCode -eq [uint32]0xC000013AL) {
                return [pscustomobject]@{
                    Passed = $true; FailureKind = ''; Reason = ''; HasDump = $false; HasWs5Netname = $hasWs5Netname
                }
            }
            return [pscustomobject]@{
                Passed = $false; FailureKind = 'Crash'
                Reason = ("{0} exited with fatal NTSTATUS 0x{1:X8}." -f $Role, $uCode)
                HasDump = ($HasCrashDump -or $HasHangDump); HasWs5Netname = $hasWs5Netname
            }
        }
        if ($uCode -eq 13 -and $StdoutText.IndexOf('Historic Connection Statistics', [StringComparison]::OrdinalIgnoreCase) -lt 0) {
            return [pscustomobject]@{
                Passed = $false; FailureKind = 'InvalidArgs'
                Reason = "$Role exited with ERROR_INVALID_DATA (13) without connection summary."
                HasDump = ($HasCrashDump -or $HasHangDump); HasWs5Netname = $hasWs5Netname
            }
        }
    }

    return [pscustomobject]@{
        Passed = $true; FailureKind = ''; Reason = ''; HasDump = $false; HasWs5Netname = $hasWs5Netname
    }
}

# ============================================================================
# Host Helper Compilation for Phase 5 (LaunchTarget.exe, SendCtrlBreak.exe)
# ============================================================================
function Initialize-TwoVmChaosHelperBinaries {
    param([Parameter(Mandatory)][string] $BinDir)
    Set-StrictMode -Version Latest
    $winDir = [Environment]::GetFolderPath('Windows')
    $cscPath = @(
        (Join-Path $winDir 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'),
        (Join-Path $winDir 'Microsoft.NET\Framework\v4.0.30319\csc.exe')
    ) | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
    if (-not $cscPath) {
        throw 'Could not locate inbox .NET Framework 4.x csc.exe required to compile Phase 5 helpers.'
    }
    if (-not (Test-Path -LiteralPath $BinDir)) {
        [void][IO.Directory]::CreateDirectory($BinDir)
    }

    $launchTargetSource = @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

public static class Program
{
    private const uint GENERIC_READ = 0x80000000;
    private const uint GENERIC_WRITE = 0x40000000;
    private const uint FILE_SHARE_READ = 0x00000001;
    private const uint FILE_SHARE_WRITE = 0x00000002;
    private const uint CREATE_ALWAYS = 2;
    private const uint OPEN_EXISTING = 3;
    private const uint FILE_ATTRIBUTE_NORMAL = 0x00000080;
    private const uint CREATE_NEW_CONSOLE = 0x00000010;
    private const uint CREATE_NEW_PROCESS_GROUP = 0x00000200;
    private const int STARTF_USESHOWWINDOW = 0x00000001;
    private const int STARTF_USESTDHANDLES = 0x00000100;
    private const short SW_HIDE = 0;
    private const uint INFINITE = 0xFFFFFFFF;
    private static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);

    [StructLayout(LayoutKind.Sequential)]
    private struct SECURITY_ATTRIBUTES
    {
        public int nLength; public IntPtr lpSecurityDescriptor;
        [MarshalAs(UnmanagedType.Bool)] public bool bInheritHandle;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFO
    {
        public int cb; public string lpReserved, lpDesktop, lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public IntPtr hProcess, hThread; public uint dwProcessId, dwThreadId;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateFileW(string lpFileName, uint dwDesiredAccess, uint dwShareMode,
        ref SECURITY_ATTRIBUTES lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcessW(string lpApplicationName, StringBuilder lpCommandLine,
        IntPtr lpProcessAttributes, IntPtr lpThreadAttributes, bool bInheritHandles, uint dwCreationFlags,
        IntPtr lpEnvironment, string lpCurrentDirectory, ref STARTUPINFO lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("kernel32.dll", SetLastError = true)] private static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool CloseHandle(IntPtr hObject);

    private static string QuoteArg(string arg)
    {
        if (string.IsNullOrEmpty(arg)) return "\"\"";
        bool needsQuotes = false;
        for (int i = 0; i < arg.Length; i++) { char c = arg[i]; if (c == ' ' || c == '\t' || c == '"') { needsQuotes = true; break; } }
        if (!needsQuotes) return arg;
        StringBuilder sb = new StringBuilder();
        sb.Append('"'); int bs = 0;
        for (int i = 0; i < arg.Length; i++)
        {
            char c = arg[i];
            if (c == '\\') { bs++; }
            else if (c == '"') { sb.Append('\\', bs * 2 + 1); sb.Append('"'); bs = 0; }
            else { if (bs > 0) { sb.Append('\\', bs); bs = 0; } sb.Append(c); }
        }
        if (bs > 0) sb.Append('\\', bs * 2);
        sb.Append('"');
        return sb.ToString();
    }

    public static int Main(string[] args)
    {
        if (args.Length < 5) return 2;
        string pidFile = args[0], exitCodeFile = args[1], stdoutLog = args[2], stderrLog = args[3], targetExe = args[4];
        SECURITY_ATTRIBUTES sa = new SECURITY_ATTRIBUTES { nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)), bInheritHandle = true };
        IntPtr hNull = CreateFileW("NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, ref sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, IntPtr.Zero);
        IntPtr hOut = CreateFileW(stdoutLog, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, ref sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, IntPtr.Zero);
        IntPtr hErr = CreateFileW(stderrLog, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, ref sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, IntPtr.Zero);
        if (hNull == INVALID_HANDLE_VALUE || hOut == INVALID_HANDLE_VALUE || hErr == INVALID_HANDLE_VALUE)
        {
            int err = Marshal.GetLastWin32Error();
            if (hNull != INVALID_HANDLE_VALUE) CloseHandle(hNull);
            if (hOut != INVALID_HANDLE_VALUE) CloseHandle(hOut);
            if (hErr != INVALID_HANDLE_VALUE) CloseHandle(hErr);
            return err != 0 ? err : 1;
        }
        StringBuilder cmdLine = new StringBuilder();
        cmdLine.Append(QuoteArg(targetExe));
        for (int i = 5; i < args.Length; i++) { cmdLine.Append(' '); cmdLine.Append(QuoteArg(args[i])); }
        STARTUPINFO si = new STARTUPINFO { cb = Marshal.SizeOf(typeof(STARTUPINFO)), dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW, wShowWindow = SW_HIDE, hStdInput = hNull, hStdOutput = hOut, hStdError = hErr };
        PROCESS_INFORMATION pi;
        bool created = CreateProcessW(targetExe, cmdLine, IntPtr.Zero, IntPtr.Zero, true, CREATE_NEW_CONSOLE | CREATE_NEW_PROCESS_GROUP, IntPtr.Zero, Environment.CurrentDirectory, ref si, out pi);
        CloseHandle(hNull); CloseHandle(hOut); CloseHandle(hErr);
        if (!created) { int err = Marshal.GetLastWin32Error(); return err != 0 ? err : 1; }
        try
        {
            File.WriteAllText(pidFile, pi.dwProcessId.ToString());
            WaitForSingleObject(pi.hProcess, INFINITE);
            uint exitCode = 0;
            GetExitCodeProcess(pi.hProcess, out exitCode);
            File.WriteAllText(exitCodeFile, exitCode.ToString());
            return unchecked((int)exitCode);
        }
        finally { CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
    }
}
'@

    $sendCtrlBreakSource = @'
using System;
using System.Runtime.InteropServices;

public static class Program
{
    private const uint CTRL_BREAK_EVENT = 1;
    private delegate bool ConsoleCtrlDelegate(uint ctrlType);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool FreeConsole();
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool AttachConsole(uint dwProcessId);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool SetConsoleCtrlHandler(ConsoleCtrlDelegate HandlerRoutine, bool Add);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GenerateConsoleCtrlEvent(uint dwCtrlEvent, uint dwProcessGroupId);
    private static readonly ConsoleCtrlDelegate s_ignoreHandler = delegate(uint ctrlType) { return true; };

    public static int Main(string[] args)
    {
        if (args.Length < 1) return 2;
        uint attachPid;
        if (!uint.TryParse(args[0], out attachPid) || attachPid == 0) return 2;
        uint groupId = attachPid;
        if (args.Length >= 2) { uint parsedGroup; if (!uint.TryParse(args[1], out parsedGroup)) return 2; groupId = parsedGroup; }
        FreeConsole();
        if (!AttachConsole(attachPid)) return Marshal.GetLastWin32Error();
        SetConsoleCtrlHandler(s_ignoreHandler, true);
        if (!GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, groupId))
        {
            int err = Marshal.GetLastWin32Error();
            if (groupId != 0 && GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, 0)) return 0;
            return err != 0 ? err : 1;
        }
        return 0;
    }
}
'@

    $artifacts = @{}
    foreach ($spec in @(
        @{ Name = 'LaunchTarget.exe'; Source = $launchTargetSource },
        @{ Name = 'SendCtrlBreak.exe'; Source = $sendCtrlBreakSource }
    )) {
        $exePath = Join-Path $BinDir $spec.Name
        $csPath = [IO.Path]::ChangeExtension($exePath, '.cs')
        [IO.File]::WriteAllText($csPath, $spec.Source, [Text.UTF8Encoding]::new($false))
        $out = & $cscPath /nologo /optimize+ /platform:anycpu /target:exe ("/out:$exePath") $csPath 2>&1
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $exePath -PathType Leaf)) {
            throw "Failed to compile $($spec.Name): $($out -join ' ')"
        }
        Remove-Item -LiteralPath $csPath -Force -ErrorAction SilentlyContinue
        $artifacts[$spec.Name] = [pscustomobject]@{
            Path   = $exePath
            Sha256 = (Get-FileHash -LiteralPath $exePath -Algorithm SHA256).Hash
        }
    }
    return [pscustomobject]$artifacts
}

# ============================================================================
# Preflight (Read-Only Host & Guest Validation)
# ============================================================================
function Invoke-Phase3to5Preflight {
    param([Parameter(Mandatory)] $Options)
    Set-StrictMode -Version Latest
    $provenance = Test-TwoVmBuildProvenance $Options
    Import-VmLabHelpers $Options
    $credential = $null
    $endpoints = @()
    $runId = 'preflight-' + [guid]::NewGuid().ToString('N')
    $result = [ordered]@{
        Mode           = 'Preflight'
        RunId          = $runId
        Phase          = $Options.Phase
        Result         = 'BLOCKED'
        AsanTierStatus = $provenance.AsanTierStatus
        TierCoverage   = $provenance.TierCoverage
        Hosts          = @()
        TestNic        = $null
        ServerTestNic  = $null
        ClientTestNic  = $null
        StopReason     = ''
        ExitCode       = 2
    }
    try {
        $credential = Get-CtsStoredCredential -Target $provenance.Definition.guest.credentialTarget
        $names = @("$($provenance.Definition.namePrefix)-A", "$($provenance.Definition.namePrefix)-B")
        $vmIds = @([string]([guid]$Options.ServerVMId).ToString('D'), [string]([guid]$Options.ClientVMId).ToString('D'))
        $hostDrives = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($Options.EvidenceRoot))
        if ($hostDrives.AvailableFreeSpace -lt $Options.MinFreeGiB * 1GB) {
            throw "Host disk reserve below $($Options.MinFreeGiB) GiB on $($hostDrives.Name)"
        }
        $serverTestNic = Resolve-TwoVmPrivateTestNic -VmId ([guid]$Options.ServerVMId) -ExpectedSwitchName $script:TwoVmPrivateSwitch
        $clientTestNic = Resolve-TwoVmPrivateTestNic -VmId ([guid]$Options.ClientVMId) -ExpectedSwitchName $script:TwoVmPrivateSwitch
        $result.ServerTestNic = [pscustomobject]@{
            Name       = $serverTestNic.Name
            SwitchName = $serverTestNic.SwitchName
            Connected  = [bool]$serverTestNic.Connected
            MacAddress = $serverTestNic.MacAddress
        }
        $result.ClientTestNic = [pscustomobject]@{
            Name       = $clientTestNic.Name
            SwitchName = $clientTestNic.SwitchName
            Connected  = [bool]$clientTestNic.Connected
            MacAddress = $clientTestNic.MacAddress
        }
        $result.TestNic = $result.ClientTestNic

        for ($i = 0; $i -lt 2; $i++) {
            $ep = @{ Name = $names[$i]; VmId = $vmIds[$i]; Session = $null; Boot = '' }
            $endpoints += $ep
            Assert-VmIdentity $ep
            $ep.Session = New-CtsGuestSession -VMName $ep.Name -Channel Direct -Credential $credential
            Assert-VmIdentity $ep

            $policy = Invoke-CtsGuestCommand -GuestSession $ep.Session -Operation WorkerPrerequisites `
                -ArgumentList @($provenance.Definition.guest.rootPath, $Options.Debugger, ${function:Assert-ProtectedPath}.ToString(), ${function:Assert-PeMachine}.ToString()) -ScriptBlock {
                param($root, $debugger, $checkPath, $checkPe)
                $ErrorActionPreference = 'Stop'
                $exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
                $effective = & $exe -NoProfile -NonInteractive -Command Get-ExecutionPolicy
                if ($LASTEXITCODE -ne 0 -or -not $effective) { throw 'Could not query worker execution policy' }
                $assertPath = [scriptblock]::Create($checkPath)
                $assertPe = [scriptblock]::Create($checkPe)
                & $assertPath (Join-Path $root 'runs') -SearchDirectory
                & $assertPath $debugger
                & $assertPe $debugger 0x8664
                $effective
            }
            if ($policy -in 'Restricted', 'AllSigned') {
                throw "$($ep.Name): execution policy '$policy' blocks unsigned guest scripts"
            }

            $laneProbe = [pscustomobject]@{
                RunId         = $runId
                Image         = 'ctsTraffic.exe'
                Verifier      = $false
                VerifierFlags = $Options.ExpectedVerifierFlags
                Address       = "192.168.1.$($i + 1)"
                Root          = $provenance.Definition.guest.rootPath
                Debugger      = $Options.Debugger
                DebuggerHash  = $Options.ExpectedDebuggerSha256
                MinFreeGiB    = $Options.MinFreeGiB
            }
            $obsRelease = Get-VmGuestObservation $ep.Session $laneProbe '' ''
            $laneVerifierProbe = [pscustomobject]@{
                RunId         = $runId
                Image         = 'ctstraffic_verifier.exe'
                Verifier      = $true
                VerifierFlags = $Options.ExpectedVerifierFlags
                Address       = "192.168.1.$($i + 1)"
                Root          = $provenance.Definition.guest.rootPath
                Debugger      = $Options.Debugger
                DebuggerHash  = $Options.ExpectedDebuggerSha256
                MinFreeGiB    = $Options.MinFreeGiB
            }
            $obsVerifier = Get-VmGuestObservation $ep.Session $laneVerifierProbe '' $obsRelease.Boot
            $wer = Get-VmWerConfiguration $ep.Session
            if (-not $wer.Compliant) {
                throw "$($ep.Name) WER LocalDumps check failed: $($wer.Issues -join '; ')"
            }
            $werSnap = @(Get-VmWerDumpSnapshot $ep.Session $wer.MonitoredFolders)
            $rssEnabled = Invoke-CtsGuestCommand -GuestSession $ep.Session -Operation QueryGuestRss -ScriptBlock {
                @(Get-NetAdapterRss -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq $true }).Count -gt 0
            }

            $result.Hosts += [pscustomobject]@{
                VM               = $ep.Name
                VmId             = $ep.VmId
                Boot             = $obsRelease.Boot
                Frequency        = $obsRelease.Frequency
                ClockOffsetMs    = $obsRelease.ReportedOffsetMilliseconds
                FreeBytes        = $obsRelease.FreeBytes
                VerifierFlags    = $obsVerifier.VerifierFlags
                ExecutionPolicy  = $policy
                RssEnabled       = [bool]$rssEnabled
                WerCompliant     = $wer.Compliant
                WerConfig        = $wer
                WerInitialDumps  = $werSnap.Count
            }
        }
        $result.Result = 'PASS'
        $result.ExitCode = 0
    } catch {
        $result.Result = 'BLOCKED'
        $result.StopReason = $_.Exception.Message
        $result.ExitCode = 2
    } finally {
        foreach ($ep in $endpoints) {
            if ($ep.Session) { Remove-PSSession -Session $ep.Session.Session -ErrorAction SilentlyContinue }
        }
        $credential = $null
    }
    return [pscustomobject]$result
}

# ============================================================================
# Guest Worker (Runs Inside CtsDuplex.OwnedJob via Win32_Process Create)
# ============================================================================
function Read-GuestSmallTextFile {
    param([Parameter(Mandatory)][string] $Path)
    Set-StrictMode -Version Latest
    $stream = $null
    $reader = $null
    try {
        $stream = [IO.File]::Open($Path, 'Open', 'Read', [IO.FileShare]'ReadWrite, Delete')
        $reader = [IO.StreamReader]::new($stream, [Text.Encoding]::UTF8, $true)
        $raw = $reader.ReadToEnd()
        if ([string]::IsNullOrWhiteSpace($raw)) { return '' }
        return $raw.Trim()
    } catch [IO.IOException] {
        return ''
    } catch [UnauthorizedAccessException] {
        return ''
    } finally {
        if ($reader) { $reader.Dispose() }
        elseif ($stream) { $stream.Dispose() }
    }
}

function Invoke-Phase3to5Guest {
    Set-StrictMode -Version Latest
    $operator = [Security.Principal.WindowsIdentity]::GetCurrent()
    try { $script:operatorSid = $operator.User.Value } finally { $operator.Dispose() }
    $lane = $request.Lane
    $directory = $request.Directory
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $job = $null
    $pinHandles = @()
    $reason = ''
    $cleanup = 'UNKNOWN'
    $dump = 'NOT_REQUIRED'
    $identity = $null
    $lastSequence = 0L
    $expired = 0
    $intentionallyKilled = $false
    $ctrlBreakSent = $false
    $hung = $false
    $forced = $false
    $crashDetected = $false
    $targetPidFromFile = 0
    $targetExitFromFile = $null
    $hangDumpPath = Join-Path $directory "$($request.Role)_hang.dmp"
    $hangCdbLog = Join-Path $directory "$($request.Role)_hang_cdb.log"
    $crashDumpPath = Join-Path $directory 'crash.dmp'

    $receipt = [ordered]@{
        RunId             = $request.RunId
        WorkerId          = $request.WorkerId
        Phase             = $request.Phase
        SubPhase          = $request.SubPhase
        CaseId            = $request.CaseId
        Flavor            = $request.Flavor
        Role              = $request.Role
        VmId              = $request.VmId
        Boot              = $request.Boot
        Operation         = $(if ($request.ChaosMode) { 'CdbChaosPeer' } else { 'CdbPeer' })
        State             = 'Failed'
        ProcessIdentity   = $null
        Ready             = $false
        Verifier          = $false
        ExitCode          = $null
        CdbExit           = $null
        Cleanup           = 'UNKNOWN'
        Dump              = 'NOT_REQUIRED'
        Crash             = $false
        Hung              = $false
        CtrlBreakSent     = $false
        IntentionallyKilled = $false
        ExpiredReason     = 0
        TimedOut          = $false
        Reason            = ''
        Artifacts         = @()
        EvidencePaths     = @()
    }
    $hasSavedAsanOptions = Test-Path -LiteralPath 'Env:ASAN_OPTIONS'
    $savedAsanOptions = $env:ASAN_OPTIONS

    try {
        $boot = (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime.ToUniversalTime().Ticks.ToString()
        $marker = Read-VmJson $request.Marker
        if ($boot -ne $request.Boot -or $marker.Boot -ne $boot -or $marker.RunId -ne $request.RunId) {
            throw 'Worker boot/run marker mismatch'
        }
        foreach ($pin in $request.Pins) {
            Assert-ProtectedPath $pin.Path
            Assert-VmHash $pin.Path $pin.Hash
            $pinHandles += [IO.File]::Open($pin.Path, 'Open', 'Read', 'Read')
        }
        Assert-ProtectedPath $lane.Debugger
        Assert-VmHash $lane.Debugger $lane.DebuggerHash
        $pinHandles += [IO.File]::Open($lane.Debugger, 'Open', 'Read', 'Read')
        Assert-PeMachine $lane.Debugger 0x8664
        Assert-PeMachine $lane.Exe 0x8664

        $debugger = $lane.Debugger
        $symbolDir = $lane.SymbolDir
        $prefix = Join-Path $directory $request.Role
        $stdoutPath = "$prefix-stdout.log"
        $stderrPath = "$prefix-stderr.log"
        $cdbLogPath = "$prefix-cdb.log"
        $pidFile = Join-Path $directory "$($request.Role)_target.pid"
        $exitFile = Join-Path $directory "$($request.Role)_exitcode.txt"

        if ([DateTime]::UtcNow -gt [DateTime]::Parse($request.LatestStartUtc).ToUniversalTime() -or
            [Diagnostics.Stopwatch]::GetTimestamp() -gt $request.LatestStartQpc) {
            throw 'Launch reservation expired; no CDB started'
        }
        $remainingHard = [int]($request.HardMs - $clock.ElapsedMilliseconds)
        if ($remainingHard -le 0) { throw 'No safe worker lifetime remains' }

        Initialize-DuplexJobApi
        if ($request.Flavor -eq 'Asan') {
            $env:ASAN_OPTIONS = 'abort_on_error=1:handle_segv=1:detect_leaks=0:symbolize=1'
        } else {
            Remove-Item -LiteralPath 'Env:ASAN_OPTIONS' -ErrorAction SilentlyContinue
        }
        $args = $null
        $interactive = $false
        if ($request.ChaosMode) {
            $cdbCmd = ".echo $($script:TwoVmChaosCrashStartMarker); .lastevent; .dump /ma crash.dmp; .echo $($script:TwoVmDumpEndMarker); .ecxr; ~*kp; q"
            $cdbArgs = [Collections.Generic.List[string]]::new()
            $cdbArgs.Add('-g'); $cdbArgs.Add('-G'); $cdbArgs.Add('-o')
            if (-not $lane.Verifier) { $cdbArgs.Add('-hd') }
            foreach ($flag in @(
                '-snul', '-sins', '-failinc', '-noshell', '-nosqm', '-netsyms:no',
                '-y', $symbolDir, '-logo', $cdbLogPath,
                '-xi', '0x40010008', '-xi', '0x40010005', '-xd', 'cc',
                '-xd', 'eh', '-xd', 'av',
                '-xe', 'bpe', '-xe', 'asrt', '-xe', 'sbo', '-xe', 'vs',
                '-xe', '0xc0000409', '-xe', '0xc0000374', '-xe', '0xc0000602',
                '-c', $cdbCmd,
                $request.LaunchTargetExe,
                $pidFile, $exitFile, $stdoutPath, $stderrPath, $lane.Exe
            )) { $cdbArgs.Add($flag) }
            foreach ($a in @($request.Arguments)) { $cdbArgs.Add($a) }
            $args = $cdbArgs.ToArray()
            $cdbOutPath = "$prefix-cdb-stdout.log"
            $cdbErrPath = "$prefix-cdb-stderr.log"
            $job = [CtsDuplex.OwnedJob]::new($debugger, (ConvertTo-VmArguments $args), $directory,
                $cdbOutPath, $cdbErrPath, $remainingHard, [int]$request.HeartbeatMs, $false)
        } else {
            $dumpCmd = ".echo $($script:TwoVmDumpStartMarker); .lastevent; .dump /ma crash.dmp; .echo $($script:TwoVmDumpEndMarker); k; q"
            $commands = [Collections.Generic.List[string]]::new()
            $commands.Add('sxe -c ".lastevent; q" epr')
            foreach ($ev in '*', 'av', 'ch', 'sov', 'dm', 'dz', '0xc000008e', 'eh', 'gp', 'ii', 'iov', 'ip',
                'isc', 'lsq', 'sbo', 'wkd', 'aph', '3c', 'dbce', 'vcpp', 'clr', 'clrn') {
                $commands.Add(('sxd -c2 "{0}" {1}' -f $dumpCmd, $ev))
            }
            foreach ($ev in 'bpe', 'asrt', 'sse', '0x4000001f', '0xc0000409', '0xc0000602') {
                $commands.Add(('sxe -c "{0}" -c2 "{0}" {1}' -f $dumpCmd, $ev))
            }
            $commands.Add('.symopt-0x40')
            if ($lane.Pdb) {
                $commands.Add('.reload /f ctsTraffic.exe')
                $commands.Add('lmv m ctsTraffic')
            }
            $commandPath = Join-Path $directory 'debugger.txt'
            Set-Content -Encoding Ascii -LiteralPath $commandPath -Value $commands.ToArray()
            $args = @('-snul', '-sins', '-failinc', '-noshell', '-nosqm', '-netsyms:no', '-o', '-y', $symbolDir, '-cf', $commandPath, $lane.Exe) + @($request.Arguments)
            $interactive = $true
            $job = [CtsDuplex.OwnedJob]::new($debugger, (ConvertTo-VmArguments $args), $directory,
                $stdoutPath, $stderrPath, $remainingHard, [int]$request.HeartbeatMs, $true)
        }

        Write-VmJson (Join-Path $directory 'launch.json') @{
            Request = $request.WorkerId; Arguments = $args; Boot = $boot; CdbPid = $job.Pid
        }
        $dump = 'COLLECTION_FAILED'
        $cdbProc = [Diagnostics.Process]::GetProcessById([int]$job.Pid)
        $null = $cdbProc.Handle
        if ($cdbProc.StartTime.ToUniversalTime() -ne $job.CreationUtc -or
            $cdbProc.MainModule.FileName -ne $debugger -or -not $job.Contains($cdbProc.Handle)) {
            throw 'CDB wrapper does not match the retained original process/job identity'
        }
        $receipt.CdbPid = $job.Pid
        $resumed = $false
        $verifierObserved = $false
        $pendingCtrlBreak = $false
        $ctrlBreakAttempts = 0
        $lastStatus = ''
        $stdoutCursor = 0L
        $stdoutTail = ''

        while ($true) {
            $heartbeat = Read-VmJson (Join-Path $directory 'heartbeat.json') -Poll
            if ($heartbeat) {
                if ($heartbeat.RunId -ne $request.RunId -or $heartbeat.WorkerId -ne $request.WorkerId) {
                    throw 'Heartbeat identity mismatch'
                }
                if ([long]$heartbeat.Sequence -gt $lastSequence) {
                    $lastSequence = [long]$heartbeat.Sequence
                    $job.RenewLease()
                    $action = if ($heartbeat.PSObject.Properties['Action']) { [string]$heartbeat.Action } else { '' }
                    if ($action -eq 'CtrlBreak' -and $request.ChaosMode -and -not $ctrlBreakSent) {
                        $pendingCtrlBreak = $true
                    } elseif ($action -eq 'HardKill') {
                        $pendingCtrlBreak = $false
                        $intentionallyKilled = $true
                        $forced = $true
                        $job.Stop()
                    } elseif ($heartbeat.Stop) {
                        $pendingCtrlBreak = $false
                        $receipt.TimedOut = [bool]$heartbeat.TimedOut
                        if ($heartbeat.PSObject.Properties['CaptureHangDump'] -and $heartbeat.CaptureHangDump -and $request.ChaosMode) {
                            $hung = $true
                            if (Test-Path -LiteralPath $pidFile -PathType Leaf) {
                                $rawPid = Read-GuestSmallTextFile $pidFile
                                $parsedPid = 0
                                if ([int]::TryParse($rawPid, [ref]$parsedPid) -and $parsedPid -gt 0) {
                                    $targetPidFromFile = $parsedPid
                                    $pvCmd = ".echo === CDB_HANG_DUMP_START ===; .dump /ma $($request.Role)_hang.dmp; .echo === CDB_HANG_DUMP_END ===; ~*kp; q"
                                    $pvArgs = @('-pv', '-p', $parsedPid.ToString(), '-snul', '-sins', '-noshell', '-nosqm', '-netsyms:no',
                                        '-y', $symbolDir, '-logo', $hangCdbLog, '-c', $pvCmd)
                                    $pvProc = Start-Process -FilePath $debugger -ArgumentList (ConvertTo-VmArguments $pvArgs) -WorkingDirectory $directory -NoNewWindow -PassThru
                                    if (-not $pvProc.WaitForExit(45000)) { try { $pvProc.Kill() } catch {} }
                                }
                            }
                        }
                        $reason = if ($receipt.TimedOut) { 'Host run deadline expired' } else { 'Host requested scoped stop' }
                        $forced = $true
                        $job.Stop()
                    }
                }
            }

            $empty = $job.Empty

            if ($request.ChaosMode) {
                if (-not $targetPidFromFile -and (Test-Path -LiteralPath $pidFile -PathType Leaf)) {
                    $rawPid = Read-GuestSmallTextFile $pidFile
                    $parsedPid = 0
                    if ([int]::TryParse($rawPid, [ref]$parsedPid) -and $parsedPid -gt 0) {
                        $targetPidFromFile = $parsedPid
                        $identity = [pscustomobject]@{ Pid = $parsedPid; ImagePath = $lane.Exe; ImageSha256 = $lane.ExeHash }
                    }
                }
                if ($pendingCtrlBreak -and -not $ctrlBreakSent -and -not $empty -and $targetPidFromFile -gt 0) {
                    $ctrlBreakAttempts++
                    $scb = Start-Process -FilePath $request.SendCtrlBreakExe -ArgumentList $targetPidFromFile.ToString() -NoNewWindow -PassThru -Wait
                    if ($scb.ExitCode -eq 0) {
                        $ctrlBreakSent = $true
                        $pendingCtrlBreak = $false
                    } elseif ($ctrlBreakAttempts -ge 5) {
                        $pendingCtrlBreak = $false
                    }
                }
                if (Test-Path -LiteralPath $crashDumpPath -PathType Leaf) { $crashDetected = $true }
                $resumed = $true
            } else {
                $completeText = ''
                if (Test-Path -LiteralPath $stdoutPath -PathType Leaf) {
                    $fs = $null
                    try {
                        $fs = [IO.File]::Open($stdoutPath, 'Open', 'Read', [IO.FileShare]'ReadWrite, Delete')
                        if ($fs.Length -gt $stdoutCursor) {
                            $fs.Position = $stdoutCursor
                            $sr = [IO.StreamReader]::new($fs, [Text.Encoding]::ASCII, $true)
                            $chunk = $sr.ReadToEnd()
                            $stdoutCursor = $fs.Position
                            $stdoutTail += $chunk
                        }
                    } catch [IO.IOException] {
                    } finally {
                        if ($fs) { $fs.Dispose() }
                    }
                }
                if ($stdoutTail.Length -gt 0) {
                    if ($empty) {
                        $completeText = $stdoutTail
                        $stdoutTail = ''
                    } else {
                        $lastNl = $stdoutTail.LastIndexOf([char]10)
                        if ($lastNl -ge 0) {
                            $completeText = $stdoutTail.Substring(0, $lastNl + 1)
                            $stdoutTail = $stdoutTail.Substring($lastNl + 1)
                        }
                    }
                }
                if ($completeText) {
                    if (-not $identity -and $completeText -match '(?im)^[ \t]*\(([0-9a-f]+)\.[0-9a-f]+\): Break instruction exception - code (?:0x)?80000003 \(first chance\)[ \t]*\r?$') {
                        $dpid = [Convert]::ToUInt32($Matches[1], 16)
                        $dp = [Diagnostics.Process]::GetProcessById([int]$dpid)
                        try {
                            $null = $dp.Handle
                            if (-not $job.Contains($dp.Handle)) { throw 'Reported debuggee is not in this worker job' }
                            $identity = [pscustomobject]@{
                                Pid = $dpid; CreationUtc = $dp.StartTime.ToUniversalTime().ToString('o')
                                ImagePath = $lane.Exe; ImageSha256 = $lane.ExeHash
                            }
                            if (-not $empty -and $interactive -and -not $resumed) {
                                $job.ResumeDebuggee()
                                $resumed = $true
                            }
                        } finally { $dp.Dispose() }
                    }
                    if ($completeText -match '(?im)^\s*ModLoad:\s+[^\r\n]*[\\ ]verifier\.dll[ \t]*\r?$') { $verifierObserved = $true }
                    if ($completeText -match "(?m)^[ \t]*(?:[0-9a-f]+:[0-9a-f]+>[ \t]*)?$([regex]::Escape($script:TwoVmDumpStartMarker))[ \t]*\r?$") { $crashDetected = $true }
                }
                if (Test-Path -LiteralPath $crashDumpPath -PathType Leaf) { $crashDetected = $true }
            }

            if ($empty) { break }

            $status = [ordered]@{
                RunId = $request.RunId; WorkerId = $request.WorkerId; State = 'Running'; ProcessIdentity = $identity
                Crash = $crashDetected; CdbPid = $job.Pid; Cleanup = 'UNKNOWN'; Reason = $reason; Ready = $resumed
                Verifier = $verifierObserved; VmId = $request.VmId; Boot = $request.Boot; Flavor = $request.Flavor
                Phase = $request.Phase; SubPhase = $request.SubPhase; CaseId = $request.CaseId
                Operation = $receipt.Operation; ExitCode = $null; EvidencePaths = @()
            }
            $statusKey = $status | ConvertTo-Json -Depth 6 -Compress
            if ($statusKey -cne $lastStatus) {
                Write-VmJson (Join-Path $directory 'running.json') $status
                $lastStatus = $statusKey
            }
            Start-Sleep -Milliseconds 100
        }

        $cleanup = 'CONFIRMED'
        $job.Complete()
        $expired = $job.ExpiredReason
        if ($expired) { $forced = $true; $reason = "Guest-local deadline/heartbeat expired ($expired)" }
        $receipt.CdbExit = [long]$job.ExitCode

        if ($request.ChaosMode) {
            if (Test-Path -LiteralPath $exitFile -PathType Leaf) {
                $rawExit = Read-GuestSmallTextFile $exitFile
                $parsedExit = [uint32]0
                if ([uint32]::TryParse($rawExit, [ref]$parsedExit)) { $targetExitFromFile = [int64]$parsedExit }
            }
            $receipt.ExitCode = $targetExitFromFile
            $hasCrash = (Test-Path -LiteralPath $crashDumpPath -PathType Leaf) -and ((Get-Item -LiteralPath $crashDumpPath).Length -gt 0)
            $hasHang = (Test-Path -LiteralPath $hangDumpPath -PathType Leaf) -and ((Get-Item -LiteralPath $hangDumpPath).Length -gt 0)
            $crashDetected = $crashDetected -or $hasCrash
            $dump = if ($hasCrash -or $hasHang) {
                $targetDump = if ($hasCrash) { $crashDumpPath } else { $hangDumpPath }
                if (Test-VmFullDump $targetDump) { 'COLLECTED' } else { 'COLLECTION_FAILED' }
            } else { 'NOT_REQUIRED' }
            $receipt.Ready = $true
            $receipt.Verifier = $verifierObserved
            $receipt.State = if ($forced -and -not $intentionallyKilled) { 'Failed' } else { 'Exited' }
        } else {
            $stdoutFull = if (Test-Path -LiteralPath $stdoutPath -PathType Leaf) { [IO.File]::ReadAllText($stdoutPath) } else { '' }
            $stderrFull = if (Test-Path -LiteralPath $stderrPath -PathType Leaf) { [IO.File]::ReadAllText($stderrPath) } else { '' }
            $dbgEval = Test-TwoVmDebuggerLog -StdoutText $stdoutFull -StderrText $stderrFull `
                -ExpectedPid $(if ($identity) { [uint32]$identity.Pid } else { [uint32]0 }) `
                -ExpectVerifier:([bool]$lane.Verifier) `
                -ExpectedPdbName $(if ($lane.Pdb) { Split-Path -Leaf $lane.Pdb } else { '' }) `
                -ExpectPrivatePdb:([bool]$lane.Pdb) -CdbExit $receipt.CdbExit
            $crashDetected = $crashDetected -or $dbgEval.CrashDetected -or (Test-Path -LiteralPath $crashDumpPath -PathType Leaf)
            $dump = if ($crashDetected) {
                if ((Test-Path -LiteralPath $crashDumpPath -PathType Leaf) -and (Test-VmFullDump $crashDumpPath)) { 'COLLECTED' } else { 'COLLECTION_FAILED' }
            } else { 'NOT_REQUIRED' }
            $receipt.Ready = $resumed
            $receipt.Verifier = $dbgEval.VerifierLoaded
            $receipt.ExitCode = $dbgEval.TargetExit
            if (-not $dbgEval.Passed -and -not $reason) { $reason = $dbgEval.Reason }
            if (-not $reason -and -not $forced) { $receipt.State = 'Exited' }
        }
    } catch {
        $reason = $_.Exception.Message
    } finally {
        if ($job) {
            try {
                if (-not $job.Empty) { $job.Stop() }
                $wait = [Diagnostics.Stopwatch]::StartNew()
                while (-not $job.Empty -and $wait.ElapsedMilliseconds -lt 5000) { Start-Sleep -Milliseconds 50 }
                if ($job.Empty) { $cleanup = 'CONFIRMED' }
                $expired = $job.ExpiredReason
            } catch { $cleanup = 'UNKNOWN' }
            $job.Dispose()
        } elseif ($reason -notmatch 'CleanupUnknown:') {
            $cleanup = 'CONFIRMED'
        }
        if ($hasSavedAsanOptions) {
            $env:ASAN_OPTIONS = $savedAsanOptions
        } else {
            Remove-Item -LiteralPath 'Env:ASAN_OPTIONS' -ErrorAction SilentlyContinue
        }
        foreach ($h in $pinHandles) { $h.Dispose() }
        $receipt.ProcessIdentity = $identity
        $receipt.Cleanup = $cleanup
        $receipt.Dump = $dump
        $receipt.Crash = $crashDetected
        $receipt.Hung = $hung
        $receipt.CtrlBreakSent = $ctrlBreakSent
        $receipt.IntentionallyKilled = $intentionallyKilled
        $receipt.ExpiredReason = $expired
        $receipt.Reason = $reason
        $receipt.Forced = $forced
        $receipt.Artifacts = @(Get-ChildItem -LiteralPath $directory -File |
            Where-Object { $_.Name -notin 'result.json', 'heartbeat.json' -and $_.Extension -ne '.pending' } |
            ForEach-Object { [pscustomobject]@{ Name = $_.Name; Bytes = $_.Length; SHA256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash } })
        $receipt.EvidencePaths = @($receipt.Artifacts | ForEach-Object { Join-Path $directory $_.Name })
        Write-VmJson (Join-Path $directory 'result.json') $receipt
    }
}

# ============================================================================
# Controller Execution Helpers (Runs Inside Host-Owned Controller Job)
# ============================================================================
function Update-Phase3to5ControllerHeartbeat {
    param([string] $PhaseLabel = '', [string] $SubPhaseLabel = '', [string] $CaseId = '', [int] $CompletedCount = 0)
    Set-StrictMode -Version Latest
    if (Test-Path -LiteralPath $request.BlockFile) { throw 'Supervisor inhibited launches' }
    if ([IO.DriveInfo]::new([IO.Path]::GetPathRoot($request.RunRoot)).AvailableFreeSpace -lt $request.Options.MinFreeGiB * 1GB) {
        throw 'Host evidence disk reserve insufficient'
    }
    $script:p35Seq++
    if ($PhaseLabel) { $script:p35Phase = $PhaseLabel }
    if ($SubPhaseLabel) { $script:p35SubPhase = $SubPhaseLabel }
    if ($CaseId) { $script:p35CaseId = $CaseId }
    if ($CompletedCount -gt 0) { $script:p35Completed = $CompletedCount }
    Write-VmJson (Join-Path $request.RunRoot 'controller-heartbeat.json') @{
        RunId          = $request.RunId
        Sequence       = $script:p35Seq
        Phase          = $script:p35Phase
        SubPhase       = $script:p35SubPhase
        CaseId         = $script:p35CaseId
        CompletedCases = $script:p35Completed
    }
}

function Start-Phase3to5GuestWorker {
    param(
        [Parameter(Mandatory)] $Endpoint,
        [Parameter(Mandatory)][string] $StageRoot,
        [Parameter(Mandatory)][string] $Flavor,
        [Parameter(Mandatory)][string] $Role,
        [Parameter(Mandatory)][string] $PhaseLabel,
        [Parameter(Mandatory)][string] $SubPhaseLabel,
        [Parameter(Mandatory)][string] $CaseId,
        [Parameter(Mandatory)][string[]] $Arguments,
        [Parameter(Mandatory)][int] $HardMs,
        [int] $HeartbeatMs = 60000,
        [switch] $ChaosMode,
        [switch] $IsCompatClient
    )
    Set-StrictMode -Version Latest
    Assert-VmIdentity $Endpoint
    $lane = $Endpoint.Stages[$Flavor]
    if (-not $lane) { throw "Missing staged flavor '$Flavor' on $($Endpoint.Name)" }

    $obs = Get-VmGuestObservation $Endpoint.Session $lane $Endpoint.StageMarkers[$Flavor] $Endpoint.Boot
    Update-Phase3to5ControllerHeartbeat

    $workerId = [guid]::NewGuid().ToString('N')
    $dir = Join-Path $StageRoot ("w-$SubPhaseLabel-$Role-$workerId")
    $spec = [ordered]@{
        RunId           = $request.RunId
        WorkerId        = $workerId
        Phase           = $PhaseLabel
        SubPhase        = $SubPhaseLabel
        CaseId          = $CaseId
        Flavor          = $Flavor
        Role            = $Role
        VmId            = $Endpoint.VmId
        Boot            = $Endpoint.Boot
        Marker          = $Endpoint.StageMarkers[$Flavor]
        Directory       = $dir
        Pins            = $Endpoint.StagePins[$Flavor]
        Lane            = $lane
        Arguments       = $Arguments
        HardMs          = $HardMs
        HeartbeatMs     = $HeartbeatMs
        ChaosMode       = $ChaosMode.IsPresent
        IsCompatClient  = $IsCompatClient.IsPresent
        LaunchTargetExe = $(if ($ChaosMode) { Join-Path $StageRoot 'LaunchTarget.exe' } else { '' })
        SendCtrlBreakExe = $(if ($ChaosMode) { Join-Path $StageRoot 'SendCtrlBreak.exe' } else { '' })
        LatestStartQpc  = [long]($obs.Qpc + 20L * $obs.Frequency)
        LatestStartUtc  = [DateTime]::UtcNow.AddSeconds(20).ToString('o')
    }
    $localSpecPath = Join-Path $request.RunRoot "$workerId-request.json"
    Write-VmJson $localSpecPath $spec
    $worker = @{
        Id             = $workerId
        Directory      = $dir
        LocalDirectory = Join-Path $request.RunRoot $workerId
        Endpoint       = $Endpoint
        Role           = $Role
        Flavor         = $Flavor
        Sequence       = 0L
        HeartbeatClock = [Diagnostics.Stopwatch]::new()
        RenewalMs      = [Math]::Max(5000, [int]($HeartbeatMs / 2))
        Collected      = $null
        Last           = [pscustomobject]@{ State = 'Starting'; Crash = $false; Cleanup = 'UNKNOWN'; Reason = ''; Ready = $false }
    }
    $script:activeWorkers.Add($worker)

    $null = Invoke-CtsGuestCommand -GuestSession $Endpoint.Session -Operation ReservePhase3to5Worker -ArgumentList @($dir) -ScriptBlock {
        param($dir)
        if (Test-Path -LiteralPath $dir) { throw 'Worker directory already exists' }
        $null = New-Item -ItemType Directory -Path $dir
    }
    Copy-CtsToGuest -GuestSession $Endpoint.Session -Path $localSpecPath -Destination $dir
    $remoteSpec = Join-Path $dir (Split-Path -Leaf $localSpecPath)
    $specHash = (Get-FileHash -LiteralPath $localSpecPath -Algorithm SHA256).Hash
    $guestScript = Join-Path $StageRoot 'ctsTraffic_TwoVmPhase3to5.ps1'

    $null = Invoke-CtsGuestCommand -GuestSession $Endpoint.Session -Operation LaunchPhase3to5Worker `
        -ArgumentList @($remoteSpec, $specHash, $guestScript) -ScriptBlock {
        param($specPath, $hash, $helper)
        $ErrorActionPreference = 'Stop'
        if ((Get-FileHash -LiteralPath $specPath -Algorithm SHA256).Hash -ne $hash) { throw 'Worker request pin mismatch' }
        $exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $cmdArgs = '-NoLogo -NoProfile -NonInteractive -File "{0}" -Internal Guest -RequestPath "{1}" -RequestSha256 {2}' -f $helper, $specPath, $hash
        $started = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = ('"{0}" {1}' -f $exe, $cmdArgs) }
        if ($started.ReturnValue -ne 0) { throw "Disconnected worker creation failed: $($started.ReturnValue)" }
        [pscustomobject]@{ SubmissionPid = $started.ProcessId }
    }
    Update-Phase3to5ControllerHeartbeat
    return $worker
}

function Send-Phase3to5WorkerHeartbeat {
    param(
        [Parameter(Mandatory)] $Worker,
        [switch] $Stop,
        [switch] $TimedOut,
        [switch] $CaptureHangDump,
        [string] $Action = ''
    )
    Set-StrictMode -Version Latest
    Update-Phase3to5ControllerHeartbeat
    $renew = $Stop.IsPresent -or (-not [string]::IsNullOrEmpty($Action)) -or
        (-not $Worker.HeartbeatClock.IsRunning) -or ($Worker.HeartbeatClock.ElapsedMilliseconds -ge $Worker.RenewalMs)
    if ($renew) { $Worker.Sequence++ }
    $packet = [pscustomobject]@{
        RunId           = $request.RunId
        WorkerId        = $Worker.Id
        Sequence        = $Worker.Sequence
        Stop            = $Stop.IsPresent
        TimedOut        = $TimedOut.IsPresent
        CaptureHangDump = $CaptureHangDump.IsPresent
        Action          = $Action
    }
    $status = Invoke-CtsGuestCommand -GuestSession $Worker.Endpoint.Session -Operation Phase3to5Heartbeat `
        -ArgumentList @($Worker.Directory, $packet, $renew) -ScriptBlock {
        param($directory, $packet, $renew)
        $ErrorActionPreference = 'Stop'
        $resultPath = Join-Path $directory 'result.json'
        if ($renew -and -not (Test-Path -LiteralPath $resultPath)) {
            $next = Join-Path $directory 'heartbeat.pending'
            [IO.File]::WriteAllText($next, ($packet | ConvertTo-Json -Compress))
            $path = Join-Path $directory 'heartbeat.json'
            if ([IO.File]::Exists($path)) { [IO.File]::Replace($next, $path, [NullString]::Value) } else { [IO.File]::Move($next, $path) }
        }
        $path = if (Test-Path -LiteralPath $resultPath) { $resultPath } else { Join-Path $directory 'running.json' }
        $stream = $null
        try { $stream = [IO.File]::Open($path, 'Open', 'Read', [IO.FileShare]'ReadWrite, Delete') }
        catch [IO.IOException] {
            if (($_.Exception.GetBaseException().HResult -band 0xffff) -notin 2, 32, 33) { throw }
        }
        if ($stream) {
            $reader = [IO.StreamReader]::new($stream, [Text.Encoding]::UTF8, $true)
            try { $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
        } else {
            [pscustomobject]@{ State = 'Starting'; WorkerId = $packet.WorkerId; RunId = $packet.RunId
                Crash = $false; Cleanup = 'UNKNOWN'; ProcessIdentity = $null; Reason = ''; Ready = $false }
        }
    }
    if ($status.RunId -ne $request.RunId -or $status.WorkerId -ne $Worker.Id) {
        throw 'Remote worker receipt identity mismatch'
    }
    if ($renew) { $Worker.HeartbeatClock.Restart() }
    $Worker.Last = $status
    return $status
}

function Wait-Phase3to5Listener {
    param(
        [Parameter(Mandatory)] $ServerWorker,
        [ValidateSet('TCP', 'UDP')][string] $Protocol = 'TCP',
        [int] $TimeoutSeconds = 30
    )
    Set-StrictMode -Version Latest
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt $TimeoutSeconds) {
        $s = Send-Phase3to5WorkerHeartbeat $ServerWorker
        if ($s.State -in 'Exited', 'Failed' -or $s.Crash -or $s.Reason) {
            throw "Server exited or failed before listener admission: $($s.Reason)"
        }
        if ($s.State -eq 'Running' -and $s.ProcessIdentity -and $s.Ready) {
            $bound = Invoke-CtsGuestCommand -GuestSession $ServerWorker.Endpoint.Session -Operation VerifyPhase3to5Listener `
                -ArgumentList @($s.ProcessIdentity, $script:TwoVmServerIp, $script:TwoVmPort, $Protocol) -ScriptBlock {
                param($identity, $address, $port, $protocol)
                $ErrorActionPreference = 'Stop'
                $p = [Diagnostics.Process]::GetProcessById([int]$identity.Pid)
                try {
                    $null = $p.Handle
                    if ($p.MainModule.FileName -ne $identity.ImagePath -or $p.HasExited) { return $false }
                    if ($protocol -eq 'TCP') {
                        $conns = @(Get-NetTCPConnection -LocalAddress $address -LocalPort $port -State Listen -ErrorAction SilentlyContinue)
                        return ($conns.Count -eq 1 -and $conns[0].OwningProcess -eq $p.Id)
                    } else {
                        $eps = @(Get-NetUDPEndpoint -LocalAddress $address -LocalPort $port -ErrorAction SilentlyContinue)
                        return ($eps.Count -ge 1 -and @($eps | Where-Object { $_.OwningProcess -eq $p.Id }).Count -ge 1)
                    }
                } finally { $p.Dispose() }
            }
            if ($bound) { return }
        }
        Start-Sleep -Milliseconds 100
    }
    throw "Server $Protocol listener on $($script:TwoVmServerIp):$($script:TwoVmPort) not confirmed within ${TimeoutSeconds}s"
}

function Stop-Phase3to5ActiveWorkers {
    param([switch] $TimedOut, [switch] $CaptureHangDump)
    Set-StrictMode -Version Latest
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $settled = $false
    do {
        $settled = $true
        foreach ($w in $script:activeWorkers) {
            if ($w.Last.State -in 'Exited', 'Failed') { continue }
            try {
                $dumping = $w.Last.Crash -and $clock.Elapsed.TotalSeconds -lt $script:TwoVmDefaultDumpGraceSec
                $null = Send-Phase3to5WorkerHeartbeat $w -Stop:(-not $dumping) -TimedOut:$TimedOut -CaptureHangDump:$CaptureHangDump
            } catch {
                $w.Last = [pscustomobject]@{ State = 'Unknown'; Cleanup = 'UNKNOWN'; Crash = $w.Last.Crash; Reason = 'Guest status unreachable' }
            }
            if ($w.Last.State -notin 'Exited', 'Failed') { $settled = $false }
        }
        if (-not $settled) { Start-Sleep -Milliseconds 150 }
    } while (-not $settled -and $clock.Elapsed.TotalSeconds -lt ($script:TwoVmDefaultDumpGraceSec + 25))
    return ($settled -and @($script:activeWorkers | Where-Object { $_.Last.Cleanup -ne 'CONFIRMED' }).Count -eq 0)
}

function Receive-Phase3to5WorkerEvidence {
    param(
        [Parameter(Mandatory)] $Worker,
        [switch] $ChaosMode,
        [switch] $IsCompatClient
    )
    Set-StrictMode -Version Latest
    if ($Worker.Last.State -notin 'Exited', 'Failed' -or $Worker.Last.Cleanup -ne 'CONFIRMED') {
        throw "Artifact collection blocked for $($Worker.Id): cleanup=$($Worker.Last.Cleanup)"
    }
    Update-Phase3to5ControllerHeartbeat
    Copy-CtsFromGuest -GuestSession $Worker.Endpoint.Session -Path (Join-Path $Worker.Directory '*') -Destination $Worker.LocalDirectory
    $localReceipt = Read-VmJson (Join-Path $Worker.LocalDirectory 'result.json')
    if ($localReceipt.RunId -ne $request.RunId -or $localReceipt.WorkerId -ne $Worker.Id -or
        $localReceipt.VmId -ne $Worker.Endpoint.VmId -or $localReceipt.Boot -ne $Worker.Endpoint.Boot -or
        $localReceipt.Cleanup -ne 'CONFIRMED') {
        throw "Collected worker receipt identity mismatch: $($Worker.Id)"
    }
    foreach ($f in $Worker.Last.Artifacts) {
        if ($f.Name -ne [IO.Path]::GetFileName($f.Name)) { throw "Non-leaf artifact name: $($f.Name)" }
        Assert-VmHash (Join-Path $Worker.LocalDirectory $f.Name) $f.SHA256
    }

    $prefix = Join-Path $Worker.LocalDirectory $Worker.Role
    $readSafe = { param($p) if (Test-Path -LiteralPath $p -PathType Leaf) { [IO.File]::ReadAllText($p) } else { '' } }
    $stdoutText = & $readSafe "$prefix-stdout.log"
    $stderrText = & $readSafe "$prefix-stderr.log"
    $cdbText = & $readSafe "$prefix-cdb.log"
    $hangCdbText = & $readSafe "${prefix}_hang_cdb.log"
    $errorsText = & $readSafe "$prefix-errors.log"
    $connectionsText = & $readSafe "$prefix-connections.log"
    $connCsvPath = "$prefix-connections.csv"
    $jitterCsvPath = "$prefix-jitter.csv"
    $connCsvRows = if (Test-Path -LiteralPath $connCsvPath -PathType Leaf) { @(Import-Csv -LiteralPath $connCsvPath) } else { @() }
    $jitterCsvRows = if (Test-Path -LiteralPath $jitterCsvPath -PathType Leaf) { @(Import-Csv -LiteralPath $jitterCsvPath) } else { @() }

    $lane = $Worker.Endpoint.Stages[$Worker.Flavor]
    $expectedPid = if ($localReceipt.ProcessIdentity) { [uint32]$localReceipt.ProcessIdentity.Pid } else { [uint32]0 }
    $pdbName = if (-not $IsCompatClient -and $lane.Pdb) { Split-Path -Leaf $lane.Pdb } else { '' }
    $dbgEval = if ($ChaosMode) {
        Test-TwoVmDebuggerLog -StdoutText $cdbText -StderrText $stderrText -ExpectedPid $expectedPid `
            -ExpectVerifier:([bool]$lane.Verifier) -ChaosMode
    } else {
        Test-TwoVmDebuggerLog -StdoutText $stdoutText -StderrText $stderrText -ExpectedPid $expectedPid `
            -ExpectVerifier:([bool]$lane.Verifier) -ExpectedPdbName $pdbName `
            -ExpectPrivatePdb:(-not $IsCompatClient) -CdbExit ([long]$localReceipt.CdbExit)
    }

    $Worker.Collected = [pscustomobject]@{
        Receipt           = $localReceipt
        Debugger          = $dbgEval
        StdoutText        = $stdoutText
        StderrText        = $stderrText
        CdbText           = $cdbText
        HangCdbText       = $hangCdbText
        ErrorsText        = $errorsText
        ConnectionsText   = $connectionsText
        ConnectionCsvRows = $connCsvRows
        JitterCsvRows     = $jitterCsvRows
        HasCrashDump      = (Test-Path -LiteralPath (Join-Path $Worker.LocalDirectory 'crash.dmp') -PathType Leaf)
        HasHangDump       = (Test-Path -LiteralPath (Join-Path $Worker.LocalDirectory "$($Worker.Role)_hang.dmp") -PathType Leaf)
        PidRecorded       = (Test-Path -LiteralPath (Join-Path $Worker.LocalDirectory "$($Worker.Role)_target.pid") -PathType Leaf)
    }
    return $Worker.Collected
}

function Invoke-Phase3to5StandardPair {
    param(
        [Parameter(Mandatory)] $ServerEndpoint,
        [Parameter(Mandatory)] $ClientEndpoint,
        [Parameter(Mandatory)][string] $ServerFlavor,
        [Parameter(Mandatory)][string] $ClientFlavor,
        [Parameter(Mandatory)][string] $PhaseLabel,
        [Parameter(Mandatory)][string] $SubPhaseLabel,
        [Parameter(Mandatory)][string] $CaseId,
        [Parameter(Mandatory)][string[]] $ServerArgs,
        [Parameter(Mandatory)][string[]] $ClientArgs,
        [ValidateSet('TCP', 'UDP')][string] $Protocol = 'TCP',
        [int] $TimeoutSeconds = 120,
        [switch] $IsCompatClient,
        [scriptblock] $WhileRunningHook
    )
    Set-StrictMode -Version Latest
    $script:activeWorkers = [Collections.Generic.List[hashtable]]::new()
    $null = Wait-VmPortFree -ServerSession $ServerEndpoint.Session -Address $script:TwoVmServerIp -Port $script:TwoVmPort -Protocol $Protocol -TimeoutSeconds 15
    $hardMs = ($TimeoutSeconds + $script:TwoVmDefaultDumpGraceSec + 30) * 1000
    $server = $null; $client = $null; $hookResult = $null
    try {
        $server = Start-Phase3to5GuestWorker -Endpoint $ServerEndpoint -StageRoot $ServerEndpoint.Stages[$ServerFlavor].Root `
            -Flavor $ServerFlavor -Role 'server' -PhaseLabel $PhaseLabel -SubPhaseLabel $SubPhaseLabel -CaseId $CaseId `
            -Arguments $ServerArgs -HardMs $hardMs
        Wait-Phase3to5Listener -ServerWorker $server -Protocol $Protocol -TimeoutSeconds $script:TwoVmDefaultStartupSec

        $client = Start-Phase3to5GuestWorker -Endpoint $ClientEndpoint -StageRoot $ClientEndpoint.Stages[$ClientFlavor].Root `
            -Flavor $ClientFlavor -Role 'client' -PhaseLabel $PhaseLabel -SubPhaseLabel $SubPhaseLabel -CaseId $CaseId `
            -Arguments $ClientArgs -HardMs $hardMs -IsCompatClient:$IsCompatClient

        if ($WhileRunningHook) {
            $hookResult = & $WhileRunningHook $server $client
        }

        $sw = [Diagnostics.Stopwatch]::StartNew()
        while ($sw.Elapsed.TotalSeconds -lt $TimeoutSeconds) {
            $sStat = Send-Phase3to5WorkerHeartbeat $server
            $cStat = Send-Phase3to5WorkerHeartbeat $client
            if ($sStat.State -in 'Exited', 'Failed' -and $cStat.State -in 'Exited', 'Failed') { break }
            if ($sStat.Crash -or $cStat.Crash) { break }
            Start-Sleep -Milliseconds 250
        }
        $timedOut = ($server.Last.State -notin 'Exited', 'Failed') -or ($client.Last.State -notin 'Exited', 'Failed')
        $clean = Stop-Phase3to5ActiveWorkers -TimedOut:$timedOut
        if (-not $clean) { throw "UNKNOWN: guest worker cleanup unconfirmed for $CaseId" }
    } finally {
        $null = Stop-Phase3to5ActiveWorkers
    }
    $srvEv = Receive-Phase3to5WorkerEvidence -Worker $server
    $cliEv = Receive-Phase3to5WorkerEvidence -Worker $client -IsCompatClient:$IsCompatClient
    return [pscustomobject]@{
        Server     = $srvEv
        Client     = $cliEv
        HookResult = $hookResult
    }
}

function Get-Phase3to5GuestIncidents {
    param($Credential)
    Set-StrictMode -Version Latest
    foreach ($endpoint in $script:endpoints) {
        if (-not $endpoint.Boot) { continue }
        $probe = $null
        try {
            Assert-VmIdentity $endpoint
            try { Assert-VmBoot $endpoint; continue } catch {}
            Update-Phase3to5ControllerHeartbeat
            # Read-only inspection of the pinned guest; never start, reset or restore it.
            $probe = New-PSSession -VMId ([guid]$endpoint.VmId) -Credential $Credential -ErrorAction Stop
            $report = Invoke-Command -Session $probe -ErrorAction Stop -ArgumentList $endpoint.AdmittedUtc -ScriptBlock {
                param($since)
                $boot = (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime.ToUniversalTime().Ticks.ToString()
                $events = @()
                $logError = $null
                try { $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 41, 1001
                    StartTime = ([DateTime]$since).ToLocalTime() } -ErrorAction Stop) }
                catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') { $logError = $_.Exception.Message } }
                $bugchecks = @(foreach ($event in $events) {
                    if (($event.Id -eq 1001 -and $event.ProviderName -eq 'Microsoft-Windows-WER-SystemErrorReporting') -or
                        ($event.Id -eq 41 -and $event.ProviderName -eq 'Microsoft-Windows-Kernel-Power' -and
                            $event.Properties.Count -gt 0 -and [long]$event.Properties[0].Value -ne 0)) {
                        [pscustomobject]@{ Id = $event.Id; Provider = $event.ProviderName; RecordId = $event.RecordId
                            TimeUtc = $event.TimeCreated.ToUniversalTime().ToString('o'); Xml = $event.ToXml() }
                    }
                })
                [pscustomobject]@{ Boot = $boot; Bugchecks = $bugchecks; EventLogError = $logError }
            }
            if ($report.Boot -ne $endpoint.Boot) {
                [pscustomobject]@{ VM = $endpoint.Name; VmId = $endpoint.VmId; OriginalBoot = $endpoint.Boot
                    ObservedBoot = $report.Boot; Bugchecks = @($report.Bugchecks); EventLogError = $report.EventLogError
                    Kind = $(if (@($report.Bugchecks).Count) { 'BUGCHECK' } else { 'REBOOT_UNCLASSIFIED' }) }
            }
        } catch {
            [pscustomobject]@{ VM = $endpoint.Name; VmId = $endpoint.VmId; OriginalBoot = $endpoint.Boot
                Kind = 'UNREACHABLE'; ProbeError = $_.Exception.Message }
        } finally {
            if ($probe) { Remove-PSSession -Session $probe -ErrorAction SilentlyContinue }
        }
    }
}

function Test-TwoVmPhaseWerAndBoot {
    param(
        [Parameter(Mandatory)] $Endpoints,
        [Parameter(Mandatory)] $Credential,
        [Parameter(Mandatory)][string] $PhaseTag,
        [Parameter(Mandatory)][string] $EvidenceRunRoot
    )
    Set-StrictMode -Version Latest
    foreach ($ep in $Endpoints) { Assert-VmBoot $ep }
    $incidents = @(Get-Phase3to5GuestIncidents $Credential)
    if ($incidents.Count -gt 0) {
        return [pscustomobject]@{ Clean = $false; Incidents = $incidents; WerFindings = @(); CopiedDumps = @() }
    }
    $findings = [Collections.Generic.List[string]]::new()
    $copied = [Collections.Generic.List[object]]::new()
    foreach ($ep in $Endpoints) {
        $after = @(Get-VmWerDumpSnapshot $ep.Session $ep.WerConfig.MonitoredFolders)
        $delta = Compare-VmWerDumpSnapshots -Before $ep.WerBaseline -After $after
        if (-not $delta.Clean) {
            foreach ($f in $delta.Findings) { $findings.Add("$($ep.Name): $f") }
            foreach ($c in (Copy-VmWerDeltaDumps -Session $ep.Session -VmName $ep.Name -PhaseTag $PhaseTag -EvidenceRunRoot $EvidenceRunRoot -Delta $delta)) {
                $copied.Add($c)
            }
            $ep.WerBaseline = $after
        }
    }
    return [pscustomobject]@{
        Clean       = ($findings.Count -eq 0)
        Incidents   = @()
        WerFindings = $findings.ToArray()
        CopiedDumps = $copied.ToArray()
    }
}

function Invoke-Phase3to5Controller {
    Set-StrictMode -Version Latest
    $script:p35Seq = 0
    $script:p35Phase = 'Admission'
    $script:p35SubPhase = '-'
    $script:p35CaseId = '-'
    $script:p35Completed = 0
    $script:activeWorkers = [Collections.Generic.List[hashtable]]::new()
    $script:endpoints = @()

    $result = [ordered]@{
        RunId          = $request.RunId
        Phase          = $request.Options.Phase
        Result         = 'BLOCKED'
        Cleanup        = 'CONFIRMED'
        Dump           = 'NOT_REQUIRED'
        AsanTierStatus = $request.Provenance.AsanTierStatus
        TierCoverage   = $request.Provenance.TierCoverage
        PhaseResults   = @()
        Phase5Summary  = $null
        WerDumpChecks  = @()
        GuestIncidents = @()
        StopReason     = ''
        ExitCode       = 2
    }

    $credential = $null
    $serverTestNic = $null
    $clientTestNic = $null
    $allResults = $null
    $werChecks = $null
    try {
        Update-Phase3to5ControllerHeartbeat
        Import-VmLabHelpers $request.Options
        $credential = Get-CtsStoredCredential -Target $request.Definition.guest.credentialTarget
        $matrix = Get-Phase3to5Matrix -Phase $request.Options.Phase `
            -AcceptExConnections $request.Options.AcceptExConnections `
            -AcceptExIterations $request.Options.AcceptExIterations `
            -IncludeAsan:([bool]$request.Options.IncludeAsan) `
            -Phase5Seed $request.Options.Phase5Seed `
            -Phase5DurationMinutes $request.Options.Phase5DurationMinutes

        $serverTestNic = Resolve-TwoVmPrivateTestNic -VmId ([guid]$request.Options.ServerVMId) -ExpectedSwitchName $script:TwoVmPrivateSwitch
        $clientTestNic = Resolve-TwoVmPrivateTestNic -VmId ([guid]$request.Options.ClientVMId) -ExpectedSwitchName $script:TwoVmPrivateSwitch
        $chaosHelpers = $null
        if ($request.Options.Phase -in 'all', '5') {
            $chaosHelpers = Initialize-TwoVmChaosHelperBinaries -BinDir (Join-Path $request.RunRoot 'bin')
        }

        $names = @("$($request.Definition.namePrefix)-A", "$($request.Definition.namePrefix)-B")
        $vmIds = @([string]([guid]$request.Options.ServerVMId).ToString('D'), [string]([guid]$request.Options.ClientVMId).ToString('D'))
        for ($i = 0; $i -lt 2; $i++) {
            $ep = @{
                Name = $names[$i]; VmId = $vmIds[$i]; Session = $null; Boot = ''; AdmittedUtc = ''
                Frequency = 0L; RssEnabled = $false; WerConfig = $null; WerBaseline = @()
                Stages = @{}; StageMarkers = @{}; StagePins = @{}
            }
            $script:endpoints += $ep
            Assert-VmIdentity $ep
            $ep.Session = New-CtsGuestSession -VMName $ep.Name -Channel Direct -Credential $credential
            Assert-VmIdentity $ep

            $policy = Invoke-CtsGuestCommand -GuestSession $ep.Session -Operation WorkerPrerequisites `
                -ArgumentList @($request.Definition.guest.rootPath, $request.Options.Debugger, ${function:Assert-ProtectedPath}.ToString(), ${function:Assert-PeMachine}.ToString()) -ScriptBlock {
                param($root, $debugger, $checkPath, $checkPe)
                $ErrorActionPreference = 'Stop'
                $exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
                $effective = & $exe -NoProfile -NonInteractive -Command Get-ExecutionPolicy
                if ($LASTEXITCODE -ne 0 -or -not $effective) { throw 'Could not query worker execution policy' }
                $assertPath = [scriptblock]::Create($checkPath)
                $assertPe = [scriptblock]::Create($checkPe)
                & $assertPath (Join-Path $root 'runs') -SearchDirectory
                & $assertPath $debugger
                & $assertPe $debugger 0x8664
                $effective
            }
            if ($policy -in 'Restricted', 'AllSigned') {
                throw "$($ep.Name): execution policy '$policy' blocks unsigned guest scripts"
            }

            $wer = Get-VmWerConfiguration $ep.Session
            if (-not $wer.Compliant) { throw "$($ep.Name) WER LocalDumps invalid: $($wer.Issues -join '; ')" }
            $ep.WerConfig = $wer
            $ep.WerBaseline = @(Get-VmWerDumpSnapshot $ep.Session $wer.MonitoredFolders)
            $ep.RssEnabled = [bool](Invoke-CtsGuestCommand -GuestSession $ep.Session -Operation QueryGuestRss -ScriptBlock {
                @(Get-NetAdapterRss -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq $true }).Count -gt 0
            })
        }

        $serverEp = $script:endpoints[0]
        $clientEp = $script:endpoints[1]

        # Stage required flavors on guests and verify SHA-256 on guest copies before any execution.
        $flavorsToStage = [Collections.Generic.List[string]]::new()
        foreach ($f in 'Release', 'Debug', 'ReleaseVerifier') { $flavorsToStage.Add($f) }
        if ($request.Options.IncludeAsan) { $flavorsToStage.Add('Asan') }
        if ($request.Options.Phase -in 'all', '3') { $flavorsToStage.Add('Compat2040') }

        foreach ($flavor in $flavorsToStage) {
            foreach ($ep in $script:endpoints) {
                if ($flavor -eq 'Compat2040' -and $ep.Name -ne $clientEp.Name) { continue }
                $isVerifier = ($flavor -eq 'ReleaseVerifier')
                $isCompat = ($flavor -eq 'Compat2040')
                $stageRoot = Join-Path $request.Definition.guest.rootPath "runs\$($request.RunId)\$flavor"
                $idx = [int]($ep.Name -eq $clientEp.Name)
                $addr = "192.168.1.$($idx + 1)"

                if ($isCompat) {
                    $exePath = $request.Provenance.CompatClient.Path
                    $exeHash = $request.Provenance.CompatClient.Sha256
                    $pdbPath = ''; $pdbHash = ''; $image = 'ctsTraffic.exe'; $extra = @()
                } else {
                    $fInfo = Get-Phase3to5FlavorExeInfo -Flavor $flavor -Provenance $request.Provenance
                    $exePath = $fInfo.ExePath; $exeHash = $fInfo.ExeSha256
                    $pdbPath = $fInfo.PdbPath; $pdbHash = $fInfo.PdbSha256
                    $image = $fInfo.Image; $extra = @($fInfo.ExtraFiles)
                }

                $laneObj = [pscustomobject]@{
                    RunId = $request.RunId; Image = $image; Verifier = $isVerifier
                    VerifierFlags = $request.Options.ExpectedVerifierFlags; Address = $addr
                    ServerAddress = $script:TwoVmServerIp; ClientAddress = $script:TwoVmClientIp
                    Root = $stageRoot; SymbolDir = $stageRoot
                    Exe = Join-Path $stageRoot $image; Pdb = $(if ($pdbPath) { Join-Path $stageRoot 'ctsTraffic.pdb' } else { '' })
                    ExeHash = $exeHash; PdbHash = $pdbHash
                    Debugger = $request.Options.Debugger; DebuggerHash = $request.Options.ExpectedDebuggerSha256
                    MinFreeGiB = $request.Options.MinFreeGiB
                }
                $obs = Get-VmGuestObservation $ep.Session $laneObj '' $ep.Boot
                if (-not $ep.Boot) { $ep.Boot = $obs.Boot; $ep.AdmittedUtc = $obs.GuestUtc; $ep.Frequency = [long]$obs.Frequency }

                $markerPath = Join-Path $stageRoot 'run-marker.json'
                $null = Invoke-CtsGuestCommand -GuestSession $ep.Session -Operation ReserveStageDir -ArgumentList @($stageRoot, $request.RunId, $ep.Boot) -ScriptBlock {
                    param($stage, $runId, $boot)
                    if (Test-Path -LiteralPath $stage) { throw 'Guest stage directory already exists' }
                    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
                    try { $sid = $id.User } finally { $id.Dispose() }
                    $acl = [Security.AccessControl.DirectorySecurity]::new()
                    $acl.SetOwner($sid); $acl.SetAccessRuleProtection($true, $false)
                    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
                    $aclExt = 'System.IO.FileSystemAclExtensions' -as [type]
                    if ($aclExt -and $aclExt.GetMethod('CreateDirectory', [type[]]@([Security.AccessControl.DirectorySecurity], [string]))) {
                        $null = $aclExt::CreateDirectory($acl, $stage)
                    } else {
                        $null = [IO.Directory]::CreateDirectory($stage, $acl)
                    }
                    [IO.File]::WriteAllText((Join-Path $stage 'run-marker.json'), (@{ RunId = $runId; Boot = $boot } | ConvertTo-Json))
                }

                $filesToCopy = [Collections.Generic.List[object]]::new()
                foreach ($sp in @($request.Helper, $request.DuplexVmHelper, $request.PeerHelper)) {
                    $filesToCopy.Add([pscustomobject]@{ LocalPath = $sp; Hash = (Get-FileHash -LiteralPath $sp -Algorithm SHA256).Hash })
                }
                $filesToCopy.Add([pscustomobject]@{ LocalPath = $exePath; Hash = $exeHash })
                if ($pdbPath) { $filesToCopy.Add([pscustomobject]@{ LocalPath = $pdbPath; Hash = $pdbHash }) }
                foreach ($ef in $extra) { $filesToCopy.Add([pscustomobject]@{ LocalPath = $ef.Path; Hash = $ef.Sha256 }) }
                if ($chaosHelpers) {
                    $filesToCopy.Add([pscustomobject]@{ LocalPath = $chaosHelpers.'LaunchTarget.exe'.Path; Hash = $chaosHelpers.'LaunchTarget.exe'.Sha256 })
                    $filesToCopy.Add([pscustomobject]@{ LocalPath = $chaosHelpers.'SendCtrlBreak.exe'.Path; Hash = $chaosHelpers.'SendCtrlBreak.exe'.Sha256 })
                }

                $pins = @()
                foreach ($item in $filesToCopy) {
                    Copy-CtsToGuest -GuestSession $ep.Session -Path $item.LocalPath -Destination $stageRoot
                    $pins += [pscustomobject]@{ Path = (Join-Path $stageRoot (Split-Path -Leaf $item.LocalPath)); Hash = $item.Hash }
                }
                $null = Invoke-CtsGuestCommand -GuestSession $ep.Session -Operation VerifyStagedPins -ArgumentList @($pins, $laneObj) -ScriptBlock {
                    param($pins, $lane)
                    foreach ($p in $pins) {
                        if ((Get-FileHash -LiteralPath $p.Path -Algorithm SHA256).Hash -ne $p.Hash) { throw "Staged artifact SHA-256 mismatch: $($p.Path)" }
                    }
                    if ($lane.Verifier) {
                        Copy-Item -LiteralPath (Join-Path $lane.Root 'ctsTraffic.exe') -Destination $lane.Exe -ErrorAction Stop
                        if ((Get-FileHash -LiteralPath $lane.Exe -Algorithm SHA256).Hash -ne $lane.ExeHash) { throw 'Verifier executable SHA-256 mismatch' }
                    }
                }
                if ($isVerifier) { $pins += [pscustomobject]@{ Path = $laneObj.Exe; Hash = $exeHash } }

                $ep.Stages[$flavor] = $laneObj
                $ep.StageMarkers[$flavor] = $markerPath
                $ep.StagePins[$flavor] = $pins
                Update-Phase3to5ControllerHeartbeat
            }
        }

        $allResults = [Collections.Generic.List[object]]::new()
        $werChecks = [Collections.Generic.List[object]]::new()

        # ---------------- PHASE 3 ----------------
        if ($request.Options.Phase -in 'all', '3') {
            foreach ($c in $matrix.Phase3a) {
                Update-Phase3to5ControllerHeartbeat -PhaseLabel '3' -SubPhaseLabel '3a' -CaseId $c.Id
                $srvArgs = @("-ListenCompat:$($script:TwoVmServerIp)", "-Port:$($script:TwoVmPort)", "-ServerExitLimit:$($c.Connections)",
                    '-PatternEngine:template', "-Pattern:$($c.Pattern)", "-IO:$($c.Io)", "-Transfer:$($c.Transfer)", "-PrePostSends:$($c.PrePostSends)",
                    '-Verify:data', '-ErrorFilename:server-errors.log', '-ConnectionFilename:server-connections.log', '-StatusFilename:server-status.csv', '-StatusUpdate:500')
                $cliArgs = @("-Target:$($script:TwoVmServerIp)", "-Bind:$($script:TwoVmClientIp)", "-Port:$($script:TwoVmPort)",
                    "-Connections:$($c.Connections)", '-Iterations:1', "-Pattern:$($c.Pattern)", "-IO:$($c.Io)", "-Transfer:$($c.Transfer)", "-PrePostSends:$($c.PrePostSends)",
                    '-Verify:data', '-ErrorFilename:client-errors.log', '-ConnectionFilename:client-connections.log', '-StatusFilename:client-status.csv', '-StatusUpdate:500')
                if ($c.MsgWaitAll) { $srvArgs += "-MsgWaitAll:$($c.MsgWaitAll)"; $cliArgs += "-MsgWaitAll:$($c.MsgWaitAll)" }
                $run = Invoke-Phase3to5StandardPair -ServerEndpoint $serverEp -ClientEndpoint $clientEp -ServerFlavor $c.ServerFlavor -ClientFlavor 'Compat2040' `
                    -PhaseLabel '3' -SubPhaseLabel '3a' -CaseId $c.Id -ServerArgs $srvArgs -ClientArgs $cliArgs -IsCompatClient
                $eval = Test-Phase3aCompatResult -Case $c -ServerEvidence $run.Server -ClientEvidence $run.Client
                $allResults.Add([pscustomobject]@{ Phase = '3'; SubPhase = '3a'; Id = $c.Id; Passed = $eval.Passed; Reason = $eval.Reason; Detail = $eval })
                $script:p35Completed++
            }
            foreach ($c in $matrix.Phase3b) {
                Update-Phase3to5ControllerHeartbeat -PhaseLabel '3' -SubPhaseLabel '3b' -CaseId $c.Id
                $common = @('-PatternEngine:template', '-Pattern:Push', '-IO:iocp', '-PrePostSends:0', '-Buffer:65536',
                    "-Transfer:$($c.Transfer)", "-InlineCompletions:$($c.InlineCompletions)", '-ConsoleVerbosity:6', '-StatusUpdate:1000')
                $srvArgs = @("-Listen:$($script:TwoVmServerIp)", "-Port:$($script:TwoVmPort)", "-ServerExitLimit:$($c.Connections)",
                    '-ErrorFilename:server-errors.log', '-ConnectionFilename:server-connections.csv', '-StatusFilename:server-status.csv') + $common
                $cliArgs = @("-Target:$($script:TwoVmServerIp)", "-Bind:$($script:TwoVmClientIp)", "-Port:$($script:TwoVmPort)",
                    "-Connections:$($c.Connections)", '-Iterations:1', '-Shutdown:graceful',
                    '-ErrorFilename:client-errors.log', '-ConnectionFilename:client-connections.csv', '-StatusFilename:client-status.csv') + $common
                $run = Invoke-Phase3to5StandardPair -ServerEndpoint $serverEp -ClientEndpoint $clientEp -ServerFlavor $c.ServerFlavor -ClientFlavor $c.ClientFlavor `
                    -PhaseLabel '3' -SubPhaseLabel '3b' -CaseId $c.Id -ServerArgs $srvArgs -ClientArgs $cliArgs
                $eval = Test-Phase3bIsbResult -Case $c -ServerEvidence $run.Server -ClientEvidence $run.Client
                $allResults.Add([pscustomobject]@{ Phase = '3'; SubPhase = '3b'; Id = $c.Id; Passed = $eval.Passed; Reason = $eval.Reason; Detail = $eval })
                $script:p35Completed++
            }
            foreach ($c in $matrix.Phase3c) {
                Update-Phase3to5ControllerHeartbeat -PhaseLabel '3' -SubPhaseLabel '3c' -CaseId $c.Id
                $common = @('-PatternEngine:template', '-Pattern:Duplex', '-IO:iocp', "-Transfer:$($c.Transfer)", "-Buffer:$($c.Buffer)",
                    "-InlineCompletions:$($c.InlineCompletions)", '-ConsoleVerbosity:1', '-StatusUpdate:2000')
                $srvArgs = @("-Listen:$($script:TwoVmServerIp)", "-Port:$($script:TwoVmPort)", '-Acc:AcceptEx', "-ServerExitLimit:$($c.ExpectedTotalConnections)",
                    '-ErrorFilename:server-errors.log', '-ConnectionFilename:server-connections.log', '-StatusFilename:server-status.csv') + $common
                $cliArgs = @("-Target:$($script:TwoVmServerIp)", "-Bind:$($script:TwoVmClientIp)", "-Port:$($script:TwoVmPort)",
                    "-Connections:$($c.Connections)", "-Iterations:$($c.Iterations)", '-ThrottleConnections:0', '-Shutdown:rude', '-PortScalability:on',
                    '-ErrorFilename:client-errors.log', '-ConnectionFilename:client-connections.log', '-StatusFilename:client-status.csv') + $common
                $run = Invoke-Phase3to5StandardPair -ServerEndpoint $serverEp -ClientEndpoint $clientEp -ServerFlavor $c.ServerFlavor -ClientFlavor $c.ClientFlavor `
                    -PhaseLabel '3' -SubPhaseLabel '3c' -CaseId $c.Id -ServerArgs $srvArgs -ClientArgs $cliArgs -TimeoutSeconds 240
                $eval = Test-Phase3cAcceptExResult -Case $c -ServerEvidence $run.Server -ClientEvidence $run.Client
                $allResults.Add([pscustomobject]@{ Phase = '3'; SubPhase = '3c'; Id = $c.Id; Passed = $eval.Passed; Reason = $eval.Reason; Detail = $eval })
                $script:p35Completed++
            }

            $werP3 = Test-TwoVmPhaseWerAndBoot -Endpoints $script:endpoints -Credential $credential -PhaseTag 'phase3' -EvidenceRunRoot $request.RunRoot
            $werChecks.Add([pscustomobject]@{ Tag = 'phase3'; Check = $werP3 })
            if (-not $werP3.Clean) { throw "Post-Phase 3 WER/Boot check failed: $($werP3.WerFindings -join '; ')" }
        }

        # ---------------- PHASE 4 ----------------
        if ($request.Options.Phase -in 'all', '4') {
            foreach ($c in $matrix.Phase4a) {
                Update-Phase3to5ControllerHeartbeat -PhaseLabel '4' -SubPhaseLabel '4a' -CaseId $c.Id
                $common = @('-Protocol:udp', "-PatternEngine:$($c.ServerEngine)", "-BitsPerSecond:$($c.BitsPerSecond)",
                    "-FrameRate:$($c.FrameRate)", "-BufferDepth:$($c.BufferDepth)", "-StreamLength:$($c.StreamLength)", '-StatusUpdate:500')
                $srvArgs = @("-Listen:$($script:TwoVmServerIp)", "-Port:$($script:TwoVmPort)", "-ServerExitLimit:$($c.Connections)",
                    '-ErrorFilename:server-errors.log', '-ConnectionFilename:server-connections.log', '-StatusFilename:server-status.csv') + $common
                $cliArgs = @("-Target:$($script:TwoVmServerIp)", "-Bind:$($script:TwoVmClientIp)", "-Port:$($script:TwoVmPort)",
                    "-Connections:$($c.Connections)", '-Iterations:1',
                    '-ErrorFilename:client-errors.log', '-ConnectionFilename:client-connections.log', '-StatusFilename:client-status.csv')
                if ($c.Connections -eq 1) { $cliArgs += '-JitterFilename:client-jitter.csv' }
                $cliArgs += $common
                $run = Invoke-Phase3to5StandardPair -ServerEndpoint $serverEp -ClientEndpoint $clientEp -ServerFlavor $c.ServerFlavor -ClientFlavor $c.ClientFlavor `
                    -PhaseLabel '4' -SubPhaseLabel '4a' -CaseId $c.Id -ServerArgs $srvArgs -ClientArgs $cliArgs -Protocol UDP -TimeoutSeconds 90
                $eval = Test-Phase4aUdpCleanResult -Case $c -ServerEvidence $run.Server -ClientEvidence $run.Client `
                    -ServerMeasuredQpf $serverEp.Frequency -ClientMeasuredQpf $clientEp.Frequency
                $allResults.Add([pscustomobject]@{ Phase = '4'; SubPhase = '4a'; Id = $c.Id; Passed = $eval.Passed; Reason = $eval.Reason; Detail = $eval })
                $script:p35Completed++
            }

            foreach ($c in $matrix.Phase4b) {
                Update-Phase3to5ControllerHeartbeat -PhaseLabel '4' -SubPhaseLabel '4b' -CaseId $c.Id
                # Disconnect ctsRel-A's private test vNIC (never ctsRel-Mgmt) and launch only the Phase 4b
                # client worker on ctsRel-B so 192.168.1.2 stays Connected/Preferred for Get-VmGuestObservation,
                # bind(), and WSASendTo while zero frames/ICMP reach ctsRel-B -> triggering true FATALABORT.
                $null = Set-TwoVmTestNicState -Nic $serverTestNic -GuestSession $serverEp.Session -TargetState Disconnected -ExpectedIpAddress $script:TwoVmServerIp
                try {
                    $common = @('-Protocol:udp', '-PatternEngine:template', "-BitsPerSecond:$($c.BitsPerSecond)",
                        "-FrameRate:$($c.FrameRate)", "-BufferDepth:$($c.BufferDepth)", "-StreamLength:$($c.StreamLength)", '-StatusUpdate:500')
                    $cliArgs = @("-Target:$($script:TwoVmServerIp)", "-Bind:$($script:TwoVmClientIp)", "-Port:$($script:TwoVmPort)",
                        "-Connections:$($c.Connections)", '-Iterations:1',
                        '-ErrorFilename:client-errors.log', '-ConnectionFilename:client-connections.log', '-StatusFilename:client-status.csv') + $common
                    $script:activeWorkers = [Collections.Generic.List[hashtable]]::new()
                    $hardMs = (60 + $script:TwoVmDefaultDumpGraceSec + 30) * 1000
                    $client4b = $null
                    try {
                        $client4b = Start-Phase3to5GuestWorker -Endpoint $clientEp -StageRoot $clientEp.Stages[$c.ClientFlavor].Root `
                            -Flavor $c.ClientFlavor -Role 'client' -PhaseLabel '4' -SubPhaseLabel '4b' -CaseId $c.Id `
                            -Arguments $cliArgs -HardMs $hardMs
                        $sw4b = [Diagnostics.Stopwatch]::StartNew()
                        while ($sw4b.Elapsed.TotalSeconds -lt 60) {
                            $cStat = Send-Phase3to5WorkerHeartbeat $client4b
                            if ($cStat.State -in 'Exited', 'Failed' -or $cStat.Crash) { break }
                            Start-Sleep -Milliseconds 250
                        }
                        $timedOut4b = ($client4b.Last.State -notin 'Exited', 'Failed')
                        $clean4b = Stop-Phase3to5ActiveWorkers -TimedOut:$timedOut4b
                        if (-not $clean4b) { throw "UNKNOWN: guest worker cleanup unconfirmed for $($c.Id)" }
                    } finally {
                        $null = Stop-Phase3to5ActiveWorkers
                    }
                    $cliEv4b = Receive-Phase3to5WorkerEvidence -Worker $client4b
                    $eval = Test-Phase4bUdpStartupOutageResult -Case $c -ClientEvidence $cliEv4b -ExpectedFinalFrame $c.ExpectedFinalFrame
                    $allResults.Add([pscustomobject]@{ Phase = '4'; SubPhase = '4b'; Id = $c.Id; Passed = $eval.Passed; Reason = $eval.Reason; Detail = $eval })
                    $script:p35Completed++
                } finally {
                    $null = Set-TwoVmTestNicState -Nic $serverTestNic -GuestSession $serverEp.Session -TargetState Connected -ExpectedIpAddress $script:TwoVmServerIp
                }
            }

            foreach ($c in $matrix.Phase4c) {
                Update-Phase3to5ControllerHeartbeat -PhaseLabel '4' -SubPhaseLabel '4c' -CaseId $c.Id
                $common = @('-Protocol:udp', '-PatternEngine:template', "-BitsPerSecond:$($c.BitsPerSecond)",
                    "-FrameRate:$($c.FrameRate)", "-BufferDepth:$($c.BufferDepth)", "-StreamLength:$($c.StreamLength)", '-StatusUpdate:250')
                $srvArgs = @("-Listen:$($script:TwoVmServerIp)", "-Port:$($script:TwoVmPort)", "-ServerExitLimit:$($c.Connections)",
                    '-ErrorFilename:server-errors.log', '-ConnectionFilename:server-connections.log', '-StatusFilename:server-status.csv') + $common
                $cliArgs = @("-Target:$($script:TwoVmServerIp)", "-Bind:$($script:TwoVmClientIp)", "-Port:$($script:TwoVmPort)",
                    "-Connections:$($c.Connections)", '-Iterations:1',
                    '-ErrorFilename:client-errors.log', '-ConnectionFilename:client-connections.log', '-StatusFilename:client-status.csv')
                if ($c.Connections -eq 1) { $cliArgs += '-JitterFilename:client-jitter.csv' }
                $cliArgs += $common

                $midStreamHook = {
                    param($srvW, $cliW)
                    $waitSw = [Diagnostics.Stopwatch]::StartNew()
                    $activeObserved = $false
                    while ($waitSw.Elapsed.TotalSeconds -lt 20) {
                        $cStat = Send-Phase3to5WorkerHeartbeat $cliW
                        if ($cStat.State -in 'Exited', 'Failed' -or $cStat.Crash) {
                            throw "4c client stopped prematurely before active frame receipt: $($cStat.Reason)"
                        }
                        $statusSample = Invoke-CtsGuestCommand -GuestSession $cliW.Endpoint.Session -Operation ReadClientUdpStatus `
                            -ArgumentList @((Join-Path $cliW.Directory 'client-status.csv')) -ScriptBlock {
                            param($csvPath)
                            if (-not (Test-Path -LiteralPath $csvPath -PathType Leaf)) { return $false }
                            $fs = [IO.File]::Open($csvPath, 'Open', 'Read', [IO.FileShare]'ReadWrite, Delete')
                            $sr = [IO.StreamReader]::new($fs)
                            try { $text = $sr.ReadToEnd() } finally { $sr.Dispose() }
                            foreach ($line in $text.Split("`n")) {
                                if ($line -match '^\s*\d+(?:\.\d+)?,\s*(\d+),\s*\d+,\s*(\d+),') {
                                    if ([long]$Matches[1] -gt 0 -or [long]$Matches[2] -gt 0) { return $true }
                                }
                            }
                            return $false
                        }
                        if ($statusSample) { $activeObserved = $true; break }
                        Start-Sleep -Milliseconds 150
                    }
                    if (-not $activeObserved) { throw '4c failed to confirm active UDP frame receipt before outage injection' }

                    $outageSw = [Diagnostics.Stopwatch]::StartNew()
                    $disc = Set-TwoVmTestNicState -Nic $clientTestNic -GuestSession $clientEp.Session -TargetState Disconnected -ExpectedIpAddress $script:TwoVmClientIp
                    try {
                        Start-Sleep -Milliseconds $c.OutageMilliseconds
                    } finally {
                        $conn = Set-TwoVmTestNicState -Nic $clientTestNic -GuestSession $clientEp.Session -TargetState Connected -ExpectedIpAddress $script:TwoVmClientIp
                        $outageSw.Stop()
                    }
                    [pscustomobject]@{
                        ActiveFrameReceiptObserved = $true
                        DisconnectState            = $disc
                        ReconnectState             = $conn
                        OutageElapsedMs            = [int]$outageSw.ElapsedMilliseconds
                    }
                }

                $run = Invoke-Phase3to5StandardPair -ServerEndpoint $serverEp -ClientEndpoint $clientEp -ServerFlavor $c.ServerFlavor -ClientFlavor $c.ClientFlavor `
                    -PhaseLabel '4' -SubPhaseLabel '4c' -CaseId $c.Id -ServerArgs $srvArgs -ClientArgs $cliArgs -Protocol UDP -TimeoutSeconds 90 `
                    -WhileRunningHook $midStreamHook
                $eval = Test-Phase4cUdpMidStreamOutageResult -Case $c -ServerEvidence $run.Server -ClientEvidence $run.Client -MaxPossibleFrames $c.ExpectedFinalFrame
                $allResults.Add([pscustomobject]@{ Phase = '4'; SubPhase = '4c'; Id = $c.Id; Passed = $eval.Passed; Reason = $eval.Reason; Detail = $eval; Outage = $run.HookResult })
                $script:p35Completed++
            }

            foreach ($c in $matrix.Phase4d) {
                Update-Phase3to5ControllerHeartbeat -PhaseLabel '4' -SubPhaseLabel '4d' -CaseId $c.Id
                if ($c.Protocol -eq 'tcp') {
                    $common = @('-PatternEngine:template', "-Pattern:$($c.Pattern)", "-IO:$($c.Io)", "-Transfer:$($c.Transfer)", "-Buffer:$($c.Buffer)", '-Verify:data', '-StatusUpdate:500')
                    $srvArgs = @("-Listen:$($script:TwoVmServerIp)", "-Port:$($script:TwoVmPort)", "-ServerExitLimit:$($c.Connections)",
                        '-ErrorFilename:server-errors.log', '-ConnectionFilename:server-connections.log', '-StatusFilename:server-status.csv') + $common
                    $cliArgs = @("-Target:$($script:TwoVmServerIp)", "-Bind:$($script:TwoVmClientIp)", "-Port:$($script:TwoVmPort)",
                        "-Connections:$($c.Connections)", '-Iterations:1',
                        '-ErrorFilename:client-errors.log', '-ConnectionFilename:client-connections.log', '-StatusFilename:client-status.csv') + $common
                    $run = Invoke-Phase3to5StandardPair -ServerEndpoint $serverEp -ClientEndpoint $clientEp -ServerFlavor $c.ServerFlavor -ClientFlavor $c.ClientFlavor `
                        -PhaseLabel '4' -SubPhaseLabel '4d' -CaseId $c.Id -ServerArgs $srvArgs -ClientArgs $cliArgs -Protocol TCP -TimeoutSeconds 90
                } else {
                    $common = @('-Protocol:udp', '-PatternEngine:template', "-BitsPerSecond:$($c.BitsPerSecond)",
                        "-FrameRate:$($c.FrameRate)", "-BufferDepth:$($c.BufferDepth)", "-StreamLength:$($c.StreamLength)", '-StatusUpdate:500')
                    $srvArgs = @("-Listen:$($script:TwoVmServerIp)", "-Port:$($script:TwoVmPort)", "-ServerExitLimit:$($c.Connections)",
                        '-ErrorFilename:server-errors.log', '-ConnectionFilename:server-connections.log', '-StatusFilename:server-status.csv') + $common
                    $cliArgs = @("-Target:$($script:TwoVmServerIp)", "-Bind:$($script:TwoVmClientIp)", "-Port:$($script:TwoVmPort)",
                        "-Connections:$($c.Connections)", '-Iterations:1',
                        '-ErrorFilename:client-errors.log', '-ConnectionFilename:client-connections.log', '-StatusFilename:client-status.csv')
                    if ($c.Connections -eq 1) { $cliArgs += '-JitterFilename:client-jitter.csv' }
                    $cliArgs += $common
                    $run = Invoke-Phase3to5StandardPair -ServerEndpoint $serverEp -ClientEndpoint $clientEp -ServerFlavor $c.ServerFlavor -ClientFlavor $c.ClientFlavor `
                        -PhaseLabel '4' -SubPhaseLabel '4d' -CaseId $c.Id -ServerArgs $srvArgs -ClientArgs $cliArgs -Protocol UDP -TimeoutSeconds 90
                }
                $eval = Test-Phase4dRecoveryResult -Case $c -ServerEvidence $run.Server -ClientEvidence $run.Client `
                    -ServerMeasuredQpf $serverEp.Frequency -ClientMeasuredQpf $clientEp.Frequency
                $allResults.Add([pscustomobject]@{ Phase = '4'; SubPhase = '4d'; Id = $c.Id; Passed = $eval.Passed; Reason = $eval.Reason; Detail = $eval })
                $script:p35Completed++
            }

            $werP4 = Test-TwoVmPhaseWerAndBoot -Endpoints $script:endpoints -Credential $credential -PhaseTag 'phase4' -EvidenceRunRoot $request.RunRoot
            $werChecks.Add([pscustomobject]@{ Tag = 'phase4'; Check = $werP4 })
            if (-not $werP4.Clean) { throw "Post-Phase 4 WER/Boot check failed: $($werP4.WerFindings -join '; ')" }
        }

        # ---------------- PHASE 5 ----------------
        if ($request.Options.Phase -in 'all', '5') {
            $rng = [System.Random]::new($request.Options.Phase5Seed)
            $p5BudgetSw = [Diagnostics.Stopwatch]::StartNew()
            $p5BudgetMs = [long]([Math]::Round($request.Options.Phase5DurationMinutes * 60000.0))
            $p5Failures = 0
            $p5KnownWs5 = 0
            $p5Rounds = 0
            $lastCheckedTier = ''

            $invokeOneChaosRound = {
                param($roundId, $tierName, $scenario, $engine, $forcedFamily, $isDeterministic)
                $script:activeWorkers = [Collections.Generic.List[hashtable]]::new()
                $spec = New-Phase5ScenarioSpec -Scenario $scenario -Tier $tierName -Engine $engine -Port $script:TwoVmPort `
                    -Rng $rng -ForcedInterruptMode $forcedFamily -ServerHasRss $serverEp.RssEnabled `
                    -ServerAddress $script:TwoVmServerIp -ClientAddress $script:TwoVmClientIp
                $caseId = "p5-r$($roundId.ToString('D4'))-$($tierName.ToLowerInvariant())-$($scenario.ToLowerInvariant())-$engine"
                Update-Phase3to5ControllerHeartbeat -PhaseLabel '5' -SubPhaseLabel $(if ($isDeterministic) { '5-det' } else { '5-rnd' }) -CaseId $caseId

                $null = Wait-VmPortFree -ServerSession $serverEp.Session -Address $script:TwoVmServerIp -Port $script:TwoVmPort -Protocol $spec.Protocol -TimeoutSeconds 15
                $effGrace = if ($spec.Protocol -eq 'TCP' -and $spec.HasClient -and $spec.ConnFunction -eq 'connect') { [Math]::Max($script:TwoVmDefaultGraceSec, 90) } else { $script:TwoVmDefaultGraceSec }
                $hardMs = ($spec.InterruptDelayMs + $effGrace * 1000 + $script:TwoVmDefaultDumpGraceSec * 1000 + 30000)
                $srv = $null; $cli = $null
                try {
                    $srv = Start-Phase3to5GuestWorker -Endpoint $serverEp -StageRoot $serverEp.Stages[$tierName].Root `
                        -Flavor $tierName -Role 'server' -PhaseLabel '5' -SubPhaseLabel $spec.Scenario -CaseId $caseId `
                        -Arguments $spec.ServerArgs -HardMs $hardMs -ChaosMode
                    Wait-Phase3to5Listener -ServerWorker $srv -Protocol $spec.Protocol -TimeoutSeconds $script:TwoVmDefaultStartupSec

                    if ($spec.HasClient) {
                        $cli = Start-Phase3to5GuestWorker -Endpoint $clientEp -StageRoot $clientEp.Stages[$tierName].Root `
                            -Flavor $tierName -Role 'client' -PhaseLabel '5' -SubPhaseLabel $spec.Scenario -CaseId $caseId `
                            -Arguments $spec.ClientArgs -HardMs $hardMs -ChaosMode
                    }

                    # Poll guest running.json until both peers record ProcessIdentity ($pidFile present) or exit/crash early.
                    $pidWaitSw = [Diagnostics.Stopwatch]::StartNew()
                    while ($pidWaitSw.Elapsed.TotalSeconds -lt $script:TwoVmDefaultStartupSec) {
                        $sPidStat = Send-Phase3to5WorkerHeartbeat $srv
                        $cPidStat = if ($cli) { Send-Phase3to5WorkerHeartbeat $cli } else { $null }
                        $srvReady = ($null -ne $sPidStat.ProcessIdentity) -or ($sPidStat.State -in 'Exited', 'Failed') -or $sPidStat.Crash
                        $cliReady = (-not $cli) -or ($null -ne $cPidStat.ProcessIdentity) -or ($cPidStat.State -in 'Exited', 'Failed') -or $cPidStat.Crash
                        if ($srvReady -and $cliReady) { break }
                        Start-Sleep -Milliseconds 100
                    }

                    $teardownStart = $null
                    $expectedDelayMs = 0
                    switch ($spec.InterruptMode) {
                        { $_ -in 'TimeLimit_Both', 'TimeLimit_Server', 'TimeLimit_Client' } {
                            $teardownStart = [Diagnostics.Stopwatch]::StartNew()
                            $expectedDelayMs = $spec.InterruptDelayMs + 3000
                        }
                        'CtrlBreak_Server' {
                            Start-Sleep -Milliseconds $spec.InterruptDelayMs
                            $teardownStart = [Diagnostics.Stopwatch]::StartNew()
                            $null = Send-Phase3to5WorkerHeartbeat $srv -Action 'CtrlBreak'
                            if ($cli) { Start-Sleep -Milliseconds $spec.SecondaryJitterMs; $null = Send-Phase3to5WorkerHeartbeat $cli -Action 'CtrlBreak' }
                        }
                        'CtrlBreak_Client' {
                            Start-Sleep -Milliseconds $spec.InterruptDelayMs
                            $teardownStart = [Diagnostics.Stopwatch]::StartNew()
                            if ($cli) { $null = Send-Phase3to5WorkerHeartbeat $cli -Action 'CtrlBreak' }
                            Start-Sleep -Milliseconds $spec.SecondaryJitterMs
                            $null = Send-Phase3to5WorkerHeartbeat $srv -Action 'CtrlBreak'
                        }
                        'CtrlBreak_Both' {
                            Start-Sleep -Milliseconds $spec.InterruptDelayMs
                            $teardownStart = [Diagnostics.Stopwatch]::StartNew()
                            $null = Send-Phase3to5WorkerHeartbeat $srv -Action 'CtrlBreak'
                            if ($cli) { Start-Sleep -Milliseconds $rng.Next(25, 150); $null = Send-Phase3to5WorkerHeartbeat $cli -Action 'CtrlBreak' }
                        }
                        'PeerHardKill_Server' {
                            Start-Sleep -Milliseconds $spec.InterruptDelayMs
                            $null = Send-Phase3to5WorkerHeartbeat $srv -Action 'HardKill'
                            $teardownStart = [Diagnostics.Stopwatch]::StartNew()
                            if ($cli -and $spec.SurvivorUseCtrlBreak) {
                                Start-Sleep -Milliseconds $spec.SecondaryJitterMs
                                $null = Send-Phase3to5WorkerHeartbeat $cli -Action 'CtrlBreak'
                            } else { $expectedDelayMs = $spec.SecondaryJitterMs + 1500 }
                        }
                        'PeerHardKill_Client' {
                            Start-Sleep -Milliseconds $spec.InterruptDelayMs
                            if ($cli) { $null = Send-Phase3to5WorkerHeartbeat $cli -Action 'HardKill' }
                            $teardownStart = [Diagnostics.Stopwatch]::StartNew()
                            if ($spec.SurvivorUseCtrlBreak) {
                                Start-Sleep -Milliseconds $spec.SecondaryJitterMs
                                $null = Send-Phase3to5WorkerHeartbeat $srv -Action 'CtrlBreak'
                            } else { $expectedDelayMs = $spec.SecondaryJitterMs + 1500 }
                        }
                    }

                    $deadlineMs = $expectedDelayMs + ($effGrace * 1000)
                    while ($teardownStart.ElapsedMilliseconds -lt $deadlineMs) {
                        $sStat = Send-Phase3to5WorkerHeartbeat $srv
                        $cStat = if ($cli) { Send-Phase3to5WorkerHeartbeat $cli } else { [pscustomobject]@{ State = 'Exited' } }
                        if ($sStat.State -in 'Exited', 'Failed' -and $cStat.State -in 'Exited', 'Failed') { break }
                        Start-Sleep -Milliseconds 150
                    }

                    $timedOutSrv = ($srv.Last.State -notin 'Exited', 'Failed')
                    $timedOutCli = ($null -ne $cli -and $cli.Last.State -notin 'Exited', 'Failed')
                    $clean = Stop-Phase3to5ActiveWorkers -TimedOut:($timedOutSrv -or $timedOutCli) -CaptureHangDump:($timedOutSrv -or $timedOutCli)
                    if (-not $clean) { throw "UNKNOWN: Phase 5 guest cleanup unconfirmed for $caseId" }
                } finally {
                    $null = Stop-Phase3to5ActiveWorkers
                }

                $srvEv = Receive-Phase3to5WorkerEvidence -Worker $srv -ChaosMode
                $cliEv = if ($cli) { Receive-Phase3to5WorkerEvidence -Worker $cli -ChaosMode } else { $null }

                $srvEval = Test-TwoVmChaosPeerOutcome -Role 'server' -IoFunction $spec.IoFunction -Verifier:($tierName -eq 'ReleaseVerifier') `
                    -IntentionallyKilled:$srvEv.Receipt.IntentionallyKilled -CtrlBreakSent:$srvEv.Receipt.CtrlBreakSent -Hung:$srvEv.Receipt.Hung `
                    -TargetExitCode $srvEv.Receipt.ExitCode -CdbText $srvEv.CdbText -HangCdbText $srvEv.HangCdbText `
                    -StdoutText $srvEv.StdoutText -StderrText $srvEv.StderrText -HasCrashDump:$srvEv.HasCrashDump `
                    -HasHangDump:$srvEv.HasHangDump -PidRecorded:$srvEv.PidRecorded -WatchdogGraceSeconds $effGrace
                $cliEval = if ($cliEv) {
                    Test-TwoVmChaosPeerOutcome -Role 'client' -IoFunction $spec.IoFunction -Verifier:($tierName -eq 'ReleaseVerifier') `
                        -IntentionallyKilled:$cliEv.Receipt.IntentionallyKilled -CtrlBreakSent:$cliEv.Receipt.CtrlBreakSent -Hung:$cliEv.Receipt.Hung `
                        -TargetExitCode $cliEv.Receipt.ExitCode -CdbText $cliEv.CdbText -HangCdbText $cliEv.HangCdbText `
                        -StdoutText $cliEv.StdoutText -StderrText $cliEv.StderrText -HasCrashDump:$cliEv.HasCrashDump `
                        -HasHangDump:$cliEv.HasHangDump -PidRecorded:$cliEv.PidRecorded -WatchdogGraceSeconds $effGrace
                } else { $null }

                $passed = $srvEval.Passed -and ($null -eq $cliEval -or $cliEval.Passed)
                $reason = (@($srvEval.Reason, $(if ($cliEval) { $cliEval.Reason } else { '' })) | Where-Object { $_ }) -join ' | '
                $knownWs5 = $passed -and ($spec.IoFunction -eq 'ReadWriteFile') -and $srvEval.HasWs5Netname
                $roundDumpStatus = 'NOT_REQUIRED'
                if ($srvEv.HasCrashDump -or $srvEv.HasHangDump -or ($cliEv -and ($cliEv.HasCrashDump -or $cliEv.HasHangDump))) {
                    $srvOk = (-not ($srvEv.HasCrashDump -or $srvEv.HasHangDump)) -or ($srvEv.Receipt.Dump -eq 'COLLECTED')
                    $cliOk = (-not $cliEv) -or (-not ($cliEv.HasCrashDump -or $cliEv.HasHangDump)) -or ($cliEv.Receipt.Dump -eq 'COLLECTED')
                    $roundDumpStatus = if ($srvOk -and $cliOk) { 'COLLECTED' } else { 'COLLECTION_FAILED' }
                } elseif ($srvEv.Receipt.Dump -eq 'COLLECTION_FAILED' -or ($cliEv -and $cliEv.Receipt.Dump -eq 'COLLECTION_FAILED')) {
                    $roundDumpStatus = 'COLLECTION_FAILED'
                }
                if ($knownWs5) { $script:p5KnownWs5++ }
                if (-not $passed) {
                    $script:p5Failures++
                    $failRoot = Join-Path $request.RunRoot ("phase5-failures\fail_{0:D3}_{1}_{2}" -f $script:p5Failures, $tierName, $spec.Scenario)
                    New-TwoVmPrivateDirectory -Path $failRoot
                    foreach ($evPair in @(@{ Role = 'server'; Ev = $srvEv }, @{ Role = 'client'; Ev = $cliEv })) {
                        if (-not $evPair.Ev) { continue }
                        $srcDir = Join-Path $request.RunRoot $evPair.Ev.Receipt.WorkerId
                        if (Test-Path -LiteralPath $srcDir -PathType Container) {
                            $roleFailDir = Join-Path $failRoot $evPair.Role
                            New-TwoVmPrivateDirectory -Path $roleFailDir
                            Get-ChildItem -LiteralPath $srcDir -Force | Copy-Item -Destination $roleFailDir -Force
                        }
                    }
                    Write-VmJson (Join-Path $failRoot 'failure.json') ([ordered]@{
                        FailureIndex  = $script:p5Failures
                        RoundId       = $roundId
                        CaseId        = $caseId
                        Tier          = $tierName
                        Scenario      = $spec.Scenario
                        Engine        = $engine
                        InterruptMode = $spec.InterruptMode
                        ServerArgs    = $spec.ServerArgs
                        ClientArgs    = $spec.ClientArgs
                        Reason        = $reason
                        Dump          = $roundDumpStatus
                    })
                }

                $allResults.Add([pscustomobject]@{
                    Phase = '5'; SubPhase = $(if ($isDeterministic) { '5-det' } else { '5-rnd' })
                    Id = $caseId; Tier = $tierName; Scenario = $spec.Scenario; Engine = $engine
                    InterruptMode = $spec.InterruptMode; Passed = $passed; KnownWs5 = $knownWs5; Dump = $roundDumpStatus; Reason = $reason
                })
                $script:p35Completed++
                return $passed
            }

            $script:p5Failures = 0
            $script:p5KnownWs5 = 0
            foreach ($item in $matrix.Phase5Deterministic) {
                if ($lastCheckedTier -and $lastCheckedTier -ne $item.Tier) {
                    $werTier = Test-TwoVmPhaseWerAndBoot -Endpoints $script:endpoints -Credential $credential -PhaseTag "phase5-$lastCheckedTier" -EvidenceRunRoot $request.RunRoot
                    $werChecks.Add([pscustomobject]@{ Tag = "phase5-$lastCheckedTier"; Check = $werTier })
                    if (-not $werTier.Clean) { throw "Post-tier $lastCheckedTier WER/Boot check failed: $($werTier.WerFindings -join '; ')" }
                }
                $lastCheckedTier = $item.Tier
                $p5Rounds++
                $null = & $invokeOneChaosRound $p5Rounds $item.Tier $item.Scenario $item.Engine $item.InterruptFamily $true
                if ($script:p5Failures -ge $request.Options.Phase5MaxFailures) { break }
            }
            if ($lastCheckedTier) {
                $werTier = Test-TwoVmPhaseWerAndBoot -Endpoints $script:endpoints -Credential $credential -PhaseTag "phase5-$lastCheckedTier" -EvidenceRunRoot $request.RunRoot
                $werChecks.Add([pscustomobject]@{ Tag = "phase5-$lastCheckedTier"; Check = $werTier })
                if (-not $werTier.Clean) { throw "Post-tier $lastCheckedTier WER/Boot check failed: $($werTier.WerFindings -join '; ')" }
            }

            $activeTiersArr = @($matrix.ActivePhase5Tiers)
            $scenarios = @('T1', 'T2', 'T3', 'T4', 'T5', 'T6')
            while ($script:p5Failures -lt $request.Options.Phase5MaxFailures -and $p5BudgetSw.ElapsedMilliseconds -lt $p5BudgetMs) {
                $p5Rounds++
                $t = $activeTiersArr[$rng.Next(0, $activeTiersArr.Count)]
                $sc = $scenarios[$rng.Next(0, $scenarios.Count)]
                $eng = if ($rng.Next(0, 100) -lt 80) { 'template' } else { 'legacy' }
                $null = & $invokeOneChaosRound $p5Rounds $t $sc $eng '' $false
            }
            $werP5 = Test-TwoVmPhaseWerAndBoot -Endpoints $script:endpoints -Credential $credential -PhaseTag 'phase5-final' -EvidenceRunRoot $request.RunRoot
            $werChecks.Add([pscustomobject]@{ Tag = 'phase5-final'; Check = $werP5 })
            if (-not $werP5.Clean) { throw "Post-Phase 5 WER/Boot check failed: $($werP5.WerFindings -join '; ')" }

            $result.Phase5Summary = [pscustomobject]@{
                TotalRounds        = $p5Rounds
                DeterministicCount = @($matrix.Phase5Deterministic).Count
                FailedRounds       = $script:p5Failures
                KnownWs5Count      = $script:p5KnownWs5
                ActiveTiers        = $activeTiersArr
                AsanTierStatus     = $matrix.AsanTierStatus
                TierCoverage       = $matrix.TierCoverage
            }
        }

        $result.PhaseResults = $allResults.ToArray()
        $result.WerDumpChecks = $werChecks.ToArray()
        $failedCount = @($allResults | Where-Object { -not $_.Passed }).Count
        $result.Result = if ($failedCount -gt 0) { 'FAIL' } else { 'PASS' }
        $hasDumpFailure = @($allResults | Where-Object { $_.PSObject.Properties['Dump'] -and $_.Dump -eq 'COLLECTION_FAILED' }).Count -gt 0
        $hasCollectedDump = @($allResults | Where-Object { $_.PSObject.Properties['Dump'] -and $_.Dump -eq 'COLLECTED' }).Count -gt 0 -or
            @($werChecks | Where-Object { @($_.Check.CopiedDumps).Count -gt 0 }).Count -gt 0
        $result.Dump = if ($hasDumpFailure) { 'COLLECTION_FAILED' } elseif ($hasCollectedDump) { 'COLLECTED' } else { 'NOT_REQUIRED' }
    } catch {
        $result.Result = if ($script:endpoints.Count -gt 0 -and $script:p35Completed -gt 0) { 'FAIL' } else { 'BLOCKED' }
        $result.StopReason = $_.Exception.Message
        if ($serverTestNic -and $script:endpoints.Count -ge 1 -and $script:endpoints[0].Session) {
            try { $null = Set-TwoVmTestNicState -Nic $serverTestNic -GuestSession $script:endpoints[0].Session -TargetState Connected -ExpectedIpAddress $script:TwoVmServerIp } catch {}
        }
        if ($clientTestNic -and $script:endpoints.Count -ge 2 -and $script:endpoints[1].Session) {
            try { $null = Set-TwoVmTestNicState -Nic $clientTestNic -GuestSession $script:endpoints[1].Session -TargetState Connected -ExpectedIpAddress $script:TwoVmClientIp } catch {}
        }
        $incidents = @(Get-Phase3to5GuestIncidents $credential)
        if ($incidents.Count -gt 0) {
            $result.GuestIncidents = $incidents
            $result.StopReason = "Guest incident hold. $($result.StopReason)"
        }
        if (-not (Stop-Phase3to5ActiveWorkers) -or $incidents.Count -gt 0) {
            $result.Cleanup = 'UNKNOWN'
            $result.Result = 'UNKNOWN'
        }
    } finally {
        if ($null -ne $allResults) { $result.PhaseResults = $allResults.ToArray() }
        if ($null -ne $werChecks) { $result.WerDumpChecks = $werChecks.ToArray() }
        foreach ($ep in $script:endpoints) {
            if ($ep.Session) { Remove-PSSession -Session $ep.Session.Session -ErrorAction SilentlyContinue }
        }
        $credential = $null
        $result.ExitCode = Get-VmExitCode ([pscustomobject]$result)
        Write-VmJson (Join-Path $request.RunRoot 'controller-result.json') $result
    }
    return [pscustomobject]$result
}

# ============================================================================
# Top-Level Supervisor Entry Point
# ============================================================================
function Invoke-TwoVmPhase3to5 {
    param([Parameter(Mandatory)] $Options)
    Set-StrictMode -Version Latest
    if ($Options.List -and $Options.Preflight) {
        throw 'Choose either -List or -Preflight, not both'
    }

    if ($Options.List) {
        $matrix = Get-Phase3to5Matrix -Phase $Options.Phase `
            -AcceptExConnections $Options.AcceptExConnections `
            -AcceptExIterations $Options.AcceptExIterations `
            -IncludeAsan:([bool]$Options.IncludeAsan) `
            -Phase5Seed $Options.Phase5Seed `
            -Phase5DurationMinutes $Options.Phase5DurationMinutes
        foreach ($line in (Format-Phase3to5Plan $matrix)) {
            [Console]::WriteLine($line)
        }
        return [pscustomobject]@{
            Result         = 'PASS'
            Cleanup        = 'CONFIRMED'
            Dump           = 'NOT_REQUIRED'
            ExitCode       = 0
            AsanTierStatus = $matrix.AsanTierStatus
            TierCoverage   = $matrix.TierCoverage
            Matrix         = $matrix
        }
    }

    if ($Options.Preflight) {
        return Invoke-Phase3to5Preflight $Options
    }

    $provenance = Test-TwoVmBuildProvenance $Options
    $runId = 'phase3to5-' + [guid]::NewGuid().ToString('N')
    $runRoot = Join-Path $Options.EvidenceRoot $runId
    Assert-ProtectedPath $provenance.Definition.labRoot -SearchDirectory
    $admissionPath = Join-Path $provenance.Definition.labRoot 'twovm-phase3to5-admission.json'
    $admission = [IO.File]::Open($admissionPath, 'OpenOrCreate', 'ReadWrite', 'None')
    $job = $null; $request = $null; $admitted = $false
    $savedTemp = $env:TEMP; $savedTmp = $env:TMP
    $result = [ordered]@{
        Result         = 'UNKNOWN'
        Cleanup        = 'UNKNOWN'
        Dump           = 'NOT_REQUIRED'
        ExitCode       = 3
        RunId          = $runId
        AsanTierStatus = $provenance.AsanTierStatus
        TierCoverage   = $provenance.TierCoverage
    }

    try {
        if ($admission.Length -gt 0) {
            $reader = [IO.StreamReader]::new($admission, [Text.Encoding]::UTF8, $true, 1024, $true)
            try { $old = $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
            if ($old.State -ne 'Completed' -or $old.Cleanup -ne 'CONFIRMED') {
                throw "Durable lab admission '$admissionPath' is blocked (State=$($old.State), Cleanup=$($old.Cleanup)); separate reconciliation required"
            }
        }
        New-TwoVmPrivateDirectory -Path $runRoot
        $env:TEMP = $runRoot; $env:TMP = $runRoot
        Initialize-DuplexJobApi

        $stateBytes = [Text.Encoding]::UTF8.GetBytes((@{ RunId = $runId; State = 'Admitted'; Cleanup = 'UNKNOWN' } | ConvertTo-Json))
        $admission.Position = 0; $admission.SetLength(0); $admission.Write($stateBytes, 0, $stateBytes.Length); $admission.Flush($true)
        $admitted = $true

        $request = [ordered]@{
            RunId          = $runId
            RunRoot        = $runRoot
            Options        = $Options
            Provenance     = $provenance
            Definition     = $provenance.Definition
            Helper         = Join-Path $PSScriptRoot 'ctsTraffic_TwoVmPhase3to5.ps1'
            DuplexVmHelper = Join-Path $PSScriptRoot 'ctsTraffic_DuplexVm.ps1'
            PeerHelper     = Join-Path $PSScriptRoot 'ctsTraffic_AcceptancePeer.ps1'
            BlockFile      = Join-Path $runRoot 'launch-block.json'
            Pins           = @()
        }
        foreach ($p in @($request.Helper, $request.DuplexVmHelper, $request.PeerHelper) +
            @('Lab.ps1', 'Credential.ps1', 'Transport.ps1' | ForEach-Object { Join-Path $Options.LabHelpersRoot "src\$_" })) {
            Assert-ProtectedPath $p
            $request.Pins += @{ Path = $p; Hash = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash }
        }
        $requestPath = Join-Path $runRoot 'controller-request.json'
        Write-VmJson $requestPath $request
        $requestHash = (Get-FileHash -LiteralPath $requestPath -Algorithm SHA256).Hash
        $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $args = ConvertTo-VmArguments @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $request.Helper,
            '-Internal', 'Controller', '-RequestPath', $requestPath, '-RequestSha256', $requestHash)
        $hardMs = [int][Math]::Min([int]::MaxValue, 1000L * (1800 + [long]([Math]::Ceiling($Options.Phase5DurationMinutes * 60.0)) + 1800))
        $job = [CtsDuplex.OwnedJob]::new($ps, $args, $runRoot,
            (Join-Path $runRoot 'controller-stdout.log'), (Join-Path $runRoot 'controller-stderr.log'), $hardMs, 60000)

        $lastSeq = 0L
        while (-not $job.Empty) {
            $b = Read-VmJson (Join-Path $runRoot 'controller-heartbeat.json') -Poll
            if ($b) {
                if ($b.RunId -ne $runId) { throw 'Controller heartbeat identity mismatch' }
                if ([long]$b.Sequence -gt $lastSeq) { $lastSeq = [long]$b.Sequence; $job.RenewLease() }
            }
            if ($job.ExpiredReason) { throw 'Controller monitoring/deadline lost; guest leases must self-stop' }
            Start-Sleep -Seconds 5
        }
        $job.Complete()
        if ($job.ExpiredReason) { throw 'Controller lifetime/heartbeat expired before completion' }
        $result = Read-VmJson (Join-Path $runRoot 'controller-result.json')
        if ($result.RunId -ne $runId -or $job.ExitCode -ne $result.ExitCode -or $result.ExitCode -ne (Get-VmExitCode $result)) {
            throw 'Controller result/exit contract mismatch'
        }
    } catch {
        $unknown = ($null -ne $job) -or (-not $admitted) -or ($_.Exception.Message -match 'CleanupUnknown:')
        $result = [ordered]@{
            Result         = $(if ($unknown) { 'UNKNOWN' } else { 'BLOCKED' })
            Cleanup        = $(if ($unknown) { 'UNKNOWN' } else { 'CONFIRMED' })
            Dump           = $(if ($job) { 'COLLECTION_FAILED' } else { 'NOT_REQUIRED' })
            ExitCode       = $(if ($unknown) { 3 } else { 2 })
            RunId          = $runId
            AsanTierStatus = $provenance.AsanTierStatus
            TierCoverage   = $provenance.TierCoverage
            StopReason     = $_.Exception.Message
        }
        if ($request) { Write-VmJson $request.BlockFile $result }
    } finally {
        if ($job) { $job.Dispose() }
        try {
            if ($admitted) {
                $stopReasonProp = ([pscustomobject]$result).PSObject.Properties['StopReason']
                $hasStopReason = $stopReasonProp -and -not [string]::IsNullOrEmpty([string]$stopReasonProp.Value)
                $completed = ($result.Cleanup -eq 'CONFIRMED') -and ($result.Result -in 'PASS', 'FAIL') -and (-not $hasStopReason)
                $stateBytes = [Text.Encoding]::UTF8.GetBytes((@{
                    RunId        = $runId
                    State        = $(if ($completed) { 'Completed' } else { 'Blocked' })
                    Cleanup      = $result.Cleanup
                    EvidenceRoot = $runRoot
                    Reason       = $(if ($hasStopReason) { [string]$stopReasonProp.Value } else { '' })
                } | ConvertTo-Json))
                $admission.Position = 0; $admission.SetLength(0); $admission.Write($stateBytes, 0, $stateBytes.Length); $admission.Flush($true)
            }
        } finally {
            $admission.Dispose()
            $env:TEMP = $savedTemp
            $env:TMP = $savedTmp
        }
        if (Test-Path -LiteralPath $runRoot) {
            Write-VmJson (Join-Path $runRoot 'supervisor-result.json') $result
        }
    }
    return [pscustomobject]$result
}

if (-not $script:TwoVmPhase3to5Invocation.Library) {
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'
    $inv = $script:TwoVmPhase3to5Invocation
    if (-not [string]::IsNullOrEmpty($inv.Internal)) {
        Assert-VmHash $inv.RequestPath $inv.RequestSha256
        $request = Read-VmJson $inv.RequestPath
        foreach ($pin in $request.Pins) { Assert-VmHash $pin.Path $pin.Hash }
        $env:TEMP = if ($inv.Internal -eq 'Guest') { $request.Directory } else { $request.RunRoot }
        $env:TMP = $env:TEMP
        if ($inv.Internal -eq 'Guest') {
            Invoke-Phase3to5Guest
            exit 0
        } elseif ($inv.Internal -eq 'Controller') {
            $ctrlResult = Invoke-Phase3to5Controller
            exit $ctrlResult.ExitCode
        } else {
            throw "Unsupported -Internal role: $($inv.Internal)"
        }
    } else {
        $finalResult = Invoke-TwoVmPhase3to5 $inv
        if (-not $inv.List) {
            $finalResult | ConvertTo-Json -Depth 10
        }
        exit $finalResult.ExitCode
    }
}
