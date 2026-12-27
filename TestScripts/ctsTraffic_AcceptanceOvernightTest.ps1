<#
.SYNOPSIS
    Offline regression tests for ctsTraffic_AcceptanceOvernight.ps1 matrix,
    harness wiring, WOW64 handling, and Test-Peer validation.

.DESCRIPTION
    Purpose:
      Standalone offline regression test runner that exercises
      TestScripts\ctsTraffic_AcceptanceOvernight.ps1 (via in-process -List
      dry-runs and PowerShell AST extraction of real New-Case, Invoke-Case,
      and Test-Peer definitions) and validates Start-Peer wiring in
      TestScripts\ctsTraffic_AcceptancePeer.ps1:
      - Matrix & CLI -List dry-run contracts (zero binaries started):
        full default 846-case template-only matrix (126 supplemental + 360 ack
        + 360 compat, 0 legacy), 7-case -Smoke on x64-release (3 supplemental
        + 2 ack + 2 compat), -Suite ack -Flavor x86-verifier (60 cases),
        -Suite compat -Flavor x86-verifier (60 cases), and
        -Suite supplemental -Flavor x64-debug (21 cases).
      - Harness & AST wiring contracts: suite-isolated per-case log directories
        and summary.csv Suite column, compat mode server -ListenCompat:127.0.0.1
        and x64 2.0.4.0 client without -PatternEngine / WOW64 / AppVerifier /
        debugger-x86.txt even on x86-verifier server flavors, Invoke-Case
        skipping server launch only on ClientOnly (never on mismatch cases),
        all 60 baseline cases (6 combos x 10 variants) without duplicate
        -Buffer: or -Transfer: arguments, randomized $wow64ResumeMarker,
        one-shot debugger-x86.txt wob re-arm, and Start-Peer -DebugCommandFile.
      - Test-Peer positive and discriminating negative cases:
        x64 and x86 WOW64 initial-break / resume-marker / exit-event checks,
        compat client (-IsCompatClient:$true vs $false) PatternEngine: checks,
        verification level (-Verify:connection vs -Verify:data), 64-bit 10 GB
        Push/Pull/Duplex, odd Duplex (9999 -> 5000/5000), and PushPull
        (1000000 and 10000000000) byte math, and Exact / AtLeastOne mismatch
        expected-failure checks (empty errors.log, exit-to-summary consistency,
        non-zero payload progress on failed rows, IPv4-mapped IPv6 ConnectByName
        failed rows, rejection of zero exit on AtLeastOne and
        SuccessfulConnections > 0 on full-failure Exact, and continued rejection
        of unexpected CDB breaks or missing verifier.dll).

    Preconditions:
      - Windows PowerShell 5.1 or PowerShell 7+; completely offline (no CDB,
        MSBuild, built ctsTraffic.exe binaries, AppVerifier, elevation, or
        network access required).
      - Target script at -OvernightScriptPath (default: sibling
        TestScripts\ctsTraffic_AcceptanceOvernight.ps1) and sibling
        TestScripts\ctsTraffic_AcceptancePeer.ps1 must exist and parse cleanly.
      - Caller must have write permission to create and remove an ephemeral
        fixture directory under -FixtureRoot (default: the system temporary
        directory).

    Post-conditions:
      - Prints per-case PASS/FAIL lines and a summary line, exiting 0 when every
        case passes or 1 on any failure (or throws on invalid script paths).
      - Removes only the ephemeral fixture directory created under -FixtureRoot
        in a finally block (never removing -FixtureRoot itself); runs -List
        dry-runs in-process, starts zero ctsTraffic.exe or CDB processes, and
        leaves no persistent state on disk.
#>
[CmdletBinding()]
param(
    [string] $OvernightScriptPath = '',
    [string] $PeerScriptPath = '',
    [string] $FixtureRoot = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $OvernightScriptPath) {
    $OvernightScriptPath = Join-Path $PSScriptRoot 'ctsTraffic_AcceptanceOvernight.ps1'
}
if (-not $PeerScriptPath) {
    $PeerScriptPath = Join-Path $PSScriptRoot 'ctsTraffic_AcceptancePeer.ps1'
}
$fixtureParent = if (-not [string]::IsNullOrWhiteSpace($FixtureRoot)) { $FixtureRoot } else { [System.IO.Path]::GetTempPath() }

function Parse-PowerShellFile {
    param([Parameter(Mandatory)][string] $Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Required script not found: $Path"
    }
    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors)
    if ($errors -and $errors.Count -gt 0) {
        $msg = ($errors | ForEach-Object { "$($_.Extent.StartLineNumber): $($_.Message)" }) -join '; '
        throw "Parse errors in ${Path}: $msg"
    }
    return $ast
}

$overnightAst = Parse-PowerShellFile $OvernightScriptPath
$peerAst = Parse-PowerShellFile $PeerScriptPath
$overnightText = Get-Content -Raw -LiteralPath $OvernightScriptPath

# Extract the real Test-Peer function directly from ctsTraffic_AcceptanceOvernight.ps1.
$testPeerAst = $overnightAst.Find(
    { param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Test-Peer' },
    $false
)
if ($null -eq $testPeerAst) {
    throw "Test-Peer function definition not found in $OvernightScriptPath"
}

$resumeMarker = 'CTS_ACCEPTANCE_INITIAL_BREAK_RESUME'
$wow64ResumeMarker = 'CTSTRAFFIC_WOW64_RESUME_0123456789abcdef0123456789abcdef'
. ([scriptblock]::Create($testPeerAst.Extent.Text))

function New-ValidCase {
    param(
        [string] $Id = 'normal-readwritefile-duplex',
        [string] $Io = 'readwritefile',
        [string] $Pattern = 'Duplex',
        [int] $Connections = 1,
        [int64] $Transfer = 1048576,
        [string] $Buffer = '4096',
        [string] $Verify = 'data',
        [int] $ExpectedExit = 0,
        [object] $ServerExpectedExit = $null,
        [object] $ClientExpectedExit = $null,
        [string] $ServerExitMode = 'Exact',
        [string] $ClientExitMode = 'Exact'
    )
    @{
        Id                 = $Id
        Io                 = $Io
        Pattern            = $Pattern
        Connections        = $Connections
        Transfer           = $Transfer
        Buffer             = $Buffer
        Verify             = $Verify
        Pacing             = $false
        Policy             = $null
        ExpectedExit       = $ExpectedExit
        ServerExpectedExit = $ServerExpectedExit
        ClientExpectedExit = $ClientExpectedExit
        ServerExitMode     = $ServerExitMode
        ClientExitMode     = $ClientExitMode
    }
}

function New-ValidConnectionsLog {
    param(
        [string] $Engine = 'template',
        [bool] $IncludeEngine = $true,
        [string] $Io = 'readwritefile',
        [string] $Pattern = 'Duplex',
        [string] $VerifyLevel = 'Connections & Data',
        [int64] $SendBytes = 524288,
        [int64] $RecvBytes = 524288,
        [int64] $TotalSent = -1,
        [int64] $TotalRecv = -1,
        [string[]] $Rows = $null,
        [string] $Summary = ''
    )
    if ($TotalSent -lt 0) { $TotalSent = $SendBytes }
    if ($TotalRecv -lt 0) { $TotalRecv = $RecvBytes }
    $ioDesc = switch ($Io) {
        'iocp'          { 'iocp (I/O Completion Ports)' }
        'rioiocp'       { 'rioiocp (Registered I/O Completion Ports)' }
        default         { 'readwritefile (ReadFile/WriteFile using IOCP)' }
    }
    $patternDesc = switch ($Pattern) {
        'Push'     { 'Push <TCP client sending, server receiving>' }
        'Pull'     { 'Pull <TCP server sending, client receiving>' }
        'PushPull' { 'PushPull <TCP client/server alternating send and recv>' }
        default    { 'Duplex <TCP client/server both sending and receiving>' }
    }
    $lines = [System.Collections.Generic.List[string]]::new()
    if ($IncludeEngine) {
        $lines.Add("    PatternEngine: $Engine")
    }
    $lines.Add("    IO function: $ioDesc")
    $lines.Add("    IoPattern: $patternDesc")
    $lines.Add("    Level of verification: $VerifyLevel")
    if ($null -ne $Rows) {
        foreach ($r in $Rows) { $lines.Add($r) }
    } else {
        $lines.Add("[0.100] TCP connection succeeded : [127.0.0.1:12345 -> 127.0.0.1:54321] [11111111-2222-3333-4444-555555555555]: SendBytes[$SendBytes]  SendBps[1000000]  RecvBytes[$RecvBytes]  RecvBps[1000000]  Time[50 ms]")
    }
    if ($Summary) {
        $lines.Add($Summary)
    } else {
        $lines.Add('    SuccessfulConnections [1] NetworkErrors [0] ProtocolErrors [0]')
    }
    $lines.Add("    Total Bytes Sent : $TotalSent")
    $lines.Add("    Total Bytes Recv : $TotalRecv")
    return ($lines -join "`r`n") + "`r`n"
}

function New-ValidX64Stdout {
    param(
        [uint32] $ExitCode = 0,
        [bool] $VerifierModLoad = $false,
        [string] $ExtraAfterResume = ''
    )
    $hexExit = '{0:x}' -f $ExitCode
    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add('(1a2c.104): Break instruction exception - code 80000003 (first chance)')
    $lines.Add($resumeMarker)
    if ($VerifierModLoad) {
        $lines.Add('ModLoad: 00007ffb12340000 00007ffb123b0000   C:\WINDOWS\System32\verifier.dll')
    }
    if ($ExtraAfterResume) {
        $lines.Add($ExtraAfterResume)
    }
    $lines.Add("Last event: 1a2c.104: Exit process 0:1a2c, code $hexExit")
    return ($lines -join "`r`n") + "`r`n"
}

function New-ConnectionGuid {
    param([int] $Index)
    return ('11111111-2222-3333-4444-{0:x12}' -f $Index)
}

function New-FailedConnectionRow {
    param(
        [int] $Index,
        [int64] $SendBytes,
        [int64] $RecvBytes,
        [bool] $ProtocolError = $true,
        [string] $Endpoints = '[127.0.0.1:12345 - 127.0.0.1:54321]'
    )
    $guid = New-ConnectionGuid $Index
    $errPhrase = if ($ProtocolError) { 'the protocol error 0x0' } else { 'the error 10054' }
    return ("[0.{0:D3}] TCP connection failed with {1} : {2} [{3}] : SendBytes[{4}]  SendBps[100000]  RecvBytes[{5}]  RecvBps[100000]  Time[10 ms]" -f ($Index % 1000), $errPhrase, $Endpoints, $guid, $SendBytes, $RecvBytes)
}

function New-SucceededConnectionRow {
    param(
        [int] $Index,
        [int64] $SendBytes,
        [int64] $RecvBytes,
        [string] $Endpoints = '[127.0.0.1:12345 - 127.0.0.1:54321]'
    )
    $guid = New-ConnectionGuid $Index
    return ("[0.{0:D3}] TCP connection succeeded : {1} [{2}]: SendBytes[{3}]  SendBps[100000]  RecvBytes[{4}]  RecvBps[100000]  Time[10 ms]" -f ($Index % 1000), $Endpoints, $guid, $SendBytes, $RecvBytes)
}

function Invoke-ListDryRun {
    param([Parameter(Mandatory)][hashtable] $Parameters)
    $raw = (& $OvernightScriptPath @Parameters *>&1 | Out-String -Width 4096)
    $exitCode = $LASTEXITCODE
    $rows = [System.Collections.Generic.List[object]]::new()
    $inTable = $false
    foreach ($line in ($raw -split '\r?\n')) {
        $trimmed = $line.Trim()
        if (-not $inTable) {
            if ($trimmed -match '^-{3,}\s+-{3,}\s+-{3,}\s+-{2,}$') {
                $inTable = $true
            }
            continue
        }
        if ([string]::IsNullOrWhiteSpace($trimmed)) {
            $inTable = $false
            continue
        }
        $parts = $trimmed -split '\s+'
        if ($parts.Count -ne 4) {
            throw "Unexpected -List table row format: '$trimmed'"
        }
        $rows.Add([pscustomobject]@{
            Suite  = $parts[0]
            Flavor = $parts[1]
            Engine = $parts[2]
            Id     = $parts[3]
        })
    }
    $summaryMatch = [regex]::Match($raw, '(?m)^(\d+) planned cases \(no binaries started\)\r?$')
    return [pscustomobject]@{
        ExitCode     = $exitCode
        Raw          = $raw
        Rows         = @($rows)
        PlannedCount = if ($summaryMatch.Success) { [int]$summaryMatch.Groups[1].Value } else { -1 }
    }
}

function Find-AssignmentText {
    param(
        [Parameter(Mandatory)] $Ast,
        [Parameter(Mandatory)][string] $VariableName
    )
    $node = $Ast.Find(
        {
            param($n)
            $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and
            $n.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and
            $n.Left.VariablePath.UserPath -eq $VariableName
        },
        $false
    )
    if ($null -eq $node) {
        throw "Assignment for `$$VariableName not found in $OvernightScriptPath"
    }
    return $node.Extent.Text
}

function Invoke-MockedCase {
    param(
        [Parameter(Mandatory)] $Entry,
        [Parameter(Mandatory)][string] $Directory
    )
    $invokeCaseAst = $overnightAst.Find(
        { param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Invoke-Case' },
        $false
    )
    if ($null -eq $invokeCaseAst) {
        throw "Invoke-Case function definition not found in $OvernightScriptPath"
    }
    $flavorsText = Find-AssignmentText -Ast $overnightAst -VariableName 'flavors'
    $invokeText = $invokeCaseAst.Extent.Text

    return (& {
        param($entryArg, $dirArg, $flavorsCode, $invokeCode)
        $TimeoutSeconds = 120
        $LargeTimeoutSeconds = 1800
        $debugCommands = 'C:\fake-run\debugger.txt'
        $debugCommandsX86 = 'C:\fake-run\debugger-x86.txt'
        $compatExe = 'C:\fake-repo\Releases\2.0.4.0\x64\ctsTraffic.exe'
        . ([scriptblock]::Create($flavorsCode))
        $artifacts = @{
            'x64-release'  = 'C:\fake-repo\x64\Release\ctsTraffic.exe'
            'x64-debug'    = 'C:\fake-repo\x64\Debug\ctsTraffic.exe'
            'x86-release'  = 'C:\fake-repo\Release\ctsTraffic.exe'
            'x86-debug'    = 'C:\fake-repo\Debug\ctsTraffic.exe'
            'x64-verifier' = 'C:\fake-run\x64-verifier\ctstraffic_verifier.exe'
            'x86-verifier' = 'C:\fake-run\x86-verifier\ctstraffic_verifier.exe'
        }
        $launchedPeers = [System.Collections.Generic.List[object]]::new()
        $testedPeers = [System.Collections.Generic.List[object]]::new()
        $closedRoles = [System.Collections.Generic.List[string]]::new()

        function Get-FreePort { return 45678 }
        function Start-Peer {
            param(
                [string] $Role,
                [string] $Directory,
                [string] $Exe,
                [string[]] $Arguments,
                [string] $DebugCommandFile = $debugCommands
            )
            $launchedPeers.Add([pscustomobject]@{
                Role             = $Role
                Directory        = $Directory
                Exe              = $Exe
                Arguments        = @($Arguments)
                DebugCommandFile = $DebugCommandFile
            })
            $proc = [pscustomobject]@{ HasExited = $false; ExitCode = 0 }
            $proc | Add-Member -MemberType ScriptMethod -Name WaitForExit -Value { param($ms) return $true }
            return [pscustomobject]@{
                Role       = $Role
                Directory  = $Directory
                Process    = $proc
                DebuggeeId = 0
            }
        }
        function Get-ServerListenerOwner {
            param($Process, [int] $Port, [string] $Exe)
            return [uint32]0x1a2c
        }
        function Close-Peer {
            param($Peer)
            $closedRoles.Add($Peer.Role)
        }
        function Test-Peer {
            param(
                $Peer,
                $Case,
                [string] $Engine,
                [bool] $Verifier,
                [int] $DebuggerExit,
                [bool] $IsWow64 = $false,
                [bool] $IsCompatClient = $false
            )
            $testedPeers.Add([pscustomobject]@{
                Role           = $Peer.Role
                Engine         = $Engine
                Verifier       = $Verifier
                DebuggerExit   = $DebuggerExit
                IsWow64        = $IsWow64
                IsCompatClient = $IsCompatClient
            })
            return $null
        }

        . ([scriptblock]::Create($invokeCode))
        $reason = Invoke-Case $entryArg $dirArg
        return [pscustomobject]@{
            Reason   = $reason
            Launched = @($launchedPeers)
            Tested   = @($testedPeers)
            Closed   = @($closedRoles)
        }
    } $Entry $Directory $flavorsText $invokeText)
}

function Write-PeerFixture {
    param(
        [Parameter(Mandatory)][string] $Dir,
        [string] $Role = 'client',
        [Parameter(Mandatory)][string] $Stdout,
        [string] $Stderr = '',
        [string] $ErrorsLog = '',
        [string] $ConnectionsLog = (New-ValidConnectionsLog),
        [bool] $WriteConnectionsAndStatus = $true,
        [uint32] $DebuggeeId = 0x1a2c
    )
    New-Item -ItemType Directory -Path $Dir -Force | Out-Null
    $prefix = Join-Path $Dir $Role
    Set-Content -NoNewline -Encoding Ascii -LiteralPath "$prefix-stdout.log" -Value $Stdout
    Set-Content -NoNewline -Encoding Ascii -LiteralPath "$prefix-stderr.log" -Value $Stderr
    Set-Content -NoNewline -Encoding Ascii -LiteralPath "$prefix-errors.log" -Value $ErrorsLog
    if ($WriteConnectionsAndStatus) {
        Set-Content -NoNewline -Encoding Ascii -LiteralPath "$prefix-connections.log" -Value $ConnectionsLog
        Set-Content -NoNewline -Encoding Ascii -LiteralPath "$prefix-status.csv" -Value "TimeSlice,SendBps,RecvBps`r`n"
    }
    return [pscustomobject]@{
        Role       = $Role
        Directory  = $Dir
        DebuggeeId = $DebuggeeId
    }
}

$expectedBreakDiag = 'Diagnostics: unexpected break, assertion, verifier stop or exception'
$expectedWow64Diag = 'Debugger: WOW64 initial breakpoint and resume marker not confirmed'
$expectedExitDiag  = 'Debugger: unconfirmed debuggee process-exit event'

$passed = 0
$failed = 0
$results = [System.Collections.Generic.List[object]]::new()

function Invoke-TestCase {
    param(
        [Parameter(Mandatory)][string] $Name,
        [Parameter(Mandatory)][scriptblock] $Body
    )
    try {
        & $Body
        $script:passed++
        $results.Add([pscustomobject]@{ Name = $Name; Status = 'PASS'; Detail = '' })
        Write-Host "PASS $Name"
    }
    catch {
        $script:failed++
        $detail = $_.Exception.Message
        $results.Add([pscustomobject]@{ Name = $Name; Status = 'FAIL'; Detail = $detail })
        Write-Host "FAIL $Name :: $detail"
    }
}

function Assert-Equal {
    param($Expected, $Actual, [string] $Message)
    if ($Expected -ne $Actual) {
        throw "$Message (expected: '$Expected', actual: '$Actual')"
    }
}

function Assert-True {
    param([bool] $Condition, [string] $Message)
    if (-not $Condition) {
        throw $Message
    }
}

$runFixtureDir = $null
$createdRunFixtureDir = $false
try {
    if (Test-Path -LiteralPath $fixtureParent -PathType Leaf) {
        throw "FixtureRoot exists as a file, not a directory: $fixtureParent"
    }
    if (-not (Test-Path -LiteralPath $fixtureParent -PathType Container)) {
        New-Item -ItemType Directory -Path $fixtureParent | Out-Null
    }
    $runFixtureDir = Join-Path $fixtureParent (".test-peer-fixtures-$([guid]::NewGuid().ToString('N'))")
    $runFixtureDir = (New-Item -ItemType Directory -Path $runFixtureDir).FullName
    $createdRunFixtureDir = $true

    $caseIndex = 0
    $nextDir = {
        $script:caseIndex++
        Join-Path $runFixtureDir ("case-{0:D2}" -f $script:caseIndex)
    }

    # --- TS-1: Valid scenarios ---

    Invoke-TestCase 'TS1_X64ValidPasses' {
        $stdout = @"
(1a2c.104): Break instruction exception - code 80000003 (first chance)
$resumeMarker
Last event: 1a2c.104: Exit process 0:1a2c, code 0
"@
        $peer = Write-PeerFixture -Dir (& $nextDir) -Stdout $stdout
        $actual = Test-Peer $peer (New-ValidCase) 'template' $false 0 $false
        Assert-Equal $null $actual 'Valid x64 peer log must pass'
    }

    Invoke-TestCase 'TS1_Wow64ValidSingleInitialBreakPasses' {
        $stdout = @"
(1a2c.104): Break instruction exception - code 80000003 (first chance)
$resumeMarker
(1a2c.104): WOW64 breakpoint - code 4000001f (first chance)
$wow64ResumeMarker
Last event: 1a2c.104: Exit process 0:1a2c, code 0
"@
        $peer = Write-PeerFixture -Dir (& $nextDir) -Stdout $stdout
        $actual = Test-Peer $peer (New-ValidCase) 'template' $false 0 $true
        Assert-Equal $null $actual 'Valid x86 WOW64 peer log with single initial 4000001f must pass'
    }

    Invoke-TestCase 'TS1_Wow64ValidHexPrefix0x4000001fPasses' {
        $stdout = @"
  (1a2c.104): Break instruction exception - code 0x80000003 (first chance)
  $resumeMarker
  (1a2c.208): WOW64 breakpoint - code 0x4000001f (first chance)
  $wow64ResumeMarker
Last event: 1a2c.208: Process exited, code 0x0
"@
        $peer = Write-PeerFixture -Dir (& $nextDir) -Stdout $stdout
        $actual = Test-Peer $peer (New-ValidCase) 'template' $false 0 $true
        Assert-Equal $null $actual 'Valid x86 WOW64 peer log with 0x-prefixed hex codes must pass'
    }

    Invoke-TestCase 'TS1_Wow64VerifierValidPasses' {
        $stdout = @"
(1a2c.104): Break instruction exception - code 80000003 (first chance)
$resumeMarker
ModLoad: 00007ffb12340000 00007ffb123b0000   C:\WINDOWS\SysWOW64\verifier.dll
(1a2c.104): WOW64 breakpoint - code 4000001f (first chance)
$wow64ResumeMarker
Last event: 1a2c.104: Exit process 0:1a2c, code 0
"@
        $peer = Write-PeerFixture -Dir (& $nextDir) -Stdout $stdout
        $actual = Test-Peer $peer (New-ValidCase) 'template' $true 0 $true
        Assert-Equal $null $actual 'Valid x86 WOW64 verifier peer log must pass'
    }

    Invoke-TestCase 'TS1_Wow64ExpectedExit13RejectionPasses' {
        $stdout = @"
(1a2c.104): Break instruction exception - code 80000003 (first chance)
$resumeMarker
(1a2c.104): WOW64 breakpoint - code 4000001f (first chance)
$wow64ResumeMarker
Last event: 1a2c.104: Exit process 0:1a2c, code d
"@
        $rejectMsg = 'Invalid argument specified: -MsgWaitAll:on cannot be used with -io:ReadWriteFile and -PatternEngine:template: ReadFile cannot pass MSG_WAITALL; use -io:iocp or -io:rioiocp, remove -MsgWaitAll, or use -PatternEngine:legacy'
        $peer = Write-PeerFixture -Dir (& $nextDir) -Stdout $stdout -Stderr $rejectMsg -ErrorsLog "[0.012] $rejectMsg" -WriteConnectionsAndStatus:$false
        $actual = Test-Peer $peer (New-ValidCase -ExpectedExit 13) 'template' $false 0 $true
        Assert-Equal $null $actual 'Valid x86 WOW64 exit-13 rejection peer log must pass'
    }

    # --- TS-2: Discriminating failure scenarios ---

    Invoke-TestCase 'TS2_Wow64RejectsSecond4000001fAfterResumeMarker' {
        $stdout = @"
(1a2c.104): Break instruction exception - code 80000003 (first chance)
$resumeMarker
(1a2c.104): WOW64 breakpoint - code 4000001f (first chance)
$wow64ResumeMarker
(1a2c.104): WOW64 breakpoint - code 4000001f (first chance)
Last event: 1a2c.104: Exit process 0:1a2c, code 0
"@
        $peer = Write-PeerFixture -Dir (& $nextDir) -Stdout $stdout
        $actual = Test-Peer $peer (New-ValidCase) 'template' $false 0 $true
        Assert-Equal $expectedBreakDiag $actual 'Second 4000001f break after wow64 resume marker must be rejected'
    }

    Invoke-TestCase 'TS2_Wow64RejectsDuplicate4000001fBetweenMarkers' {
        $stdout = @"
(1a2c.104): Break instruction exception - code 80000003 (first chance)
$resumeMarker
(1a2c.104): WOW64 breakpoint - code 4000001f (first chance)
(1a2c.104): WOW64 breakpoint - code 4000001f (first chance)
$wow64ResumeMarker
Last event: 1a2c.104: Exit process 0:1a2c, code 0
"@
        $peer = Write-PeerFixture -Dir (& $nextDir) -Stdout $stdout
        $actual = Test-Peer $peer (New-ValidCase) 'template' $false 0 $true
        Assert-Equal $expectedBreakDiag $actual 'Duplicate 4000001f break between markers must be rejected'
    }

    Invoke-TestCase 'TS2_X64RejectsAny4000001fBreak' {
        $stdout = @"
(1a2c.104): Break instruction exception - code 80000003 (first chance)
$resumeMarker
(1a2c.104): WOW64 breakpoint - code 4000001f (first chance)
Last event: 1a2c.104: Exit process 0:1a2c, code 0
"@
        $peer = Write-PeerFixture -Dir (& $nextDir) -Stdout $stdout
        $actual = Test-Peer $peer (New-ValidCase) 'template' $false 0 $false
        Assert-Equal $expectedBreakDiag $actual 'x64 (-IsWow64:$false) must reject any 4000001f break'
    }

    Invoke-TestCase 'TS2_Wow64RejectsMissingWow64ResumeMarker' {
        $stdout = @"
(1a2c.104): Break instruction exception - code 80000003 (first chance)
$resumeMarker
(1a2c.104): WOW64 breakpoint - code 4000001f (first chance)
Last event: 1a2c.104: Exit process 0:1a2c, code 0
"@
        $peer = Write-PeerFixture -Dir (& $nextDir) -Stdout $stdout
        $actual = Test-Peer $peer (New-ValidCase) 'template' $false 0 $true
        Assert-Equal $expectedWow64Diag $actual 'Missing $wow64ResumeMarker must be rejected when -IsWow64:$true'
    }

    Invoke-TestCase 'TS2_Wow64RejectsDuplicateWow64ResumeMarker' {
        $stdout = @"
(1a2c.104): Break instruction exception - code 80000003 (first chance)
$resumeMarker
(1a2c.104): WOW64 breakpoint - code 4000001f (first chance)
$wow64ResumeMarker
$wow64ResumeMarker
Last event: 1a2c.104: Exit process 0:1a2c, code 0
"@
        $peer = Write-PeerFixture -Dir (& $nextDir) -Stdout $stdout
        $actual = Test-Peer $peer (New-ValidCase) 'template' $false 0 $true
        Assert-Equal $expectedWow64Diag $actual 'Duplicate $wow64ResumeMarker must be rejected'
    }

    Invoke-TestCase 'TS2_Wow64RejectsMissingInitial4000001f' {
        $stdout = @"
(1a2c.104): Break instruction exception - code 80000003 (first chance)
$resumeMarker
$wow64ResumeMarker
Last event: 1a2c.104: Exit process 0:1a2c, code 0
"@
        $peer = Write-PeerFixture -Dir (& $nextDir) -Stdout $stdout
        $actual = Test-Peer $peer (New-ValidCase) 'template' $false 0 $true
        Assert-Equal $expectedWow64Diag $actual 'Missing initial 4000001f must be rejected when -IsWow64:$true'
    }

    Invoke-TestCase 'TS2_Wow64RejectsWrongPidOn4000001f' {
        $stdout = @"
(1a2c.104): Break instruction exception - code 80000003 (first chance)
$resumeMarker
(beef.104): WOW64 breakpoint - code 4000001f (first chance)
$wow64ResumeMarker
Last event: 1a2c.104: Exit process 0:1a2c, code 0
"@
        $peer = Write-PeerFixture -Dir (& $nextDir) -Stdout $stdout
        $actual = Test-Peer $peer (New-ValidCase) 'template' $false 0 $true
        Assert-Equal $expectedWow64Diag $actual '4000001f from a different PID must be rejected'
    }

    Invoke-TestCase 'TS2_Wow64Rejects4000001fBeforeResumeMarker' {
        $stdout = @"
(1a2c.104): Break instruction exception - code 80000003 (first chance)
(1a2c.104): WOW64 breakpoint - code 4000001f (first chance)
$resumeMarker
$wow64ResumeMarker
Last event: 1a2c.104: Exit process 0:1a2c, code 0
"@
        $peer = Write-PeerFixture -Dir (& $nextDir) -Stdout $stdout
        $actual = Test-Peer $peer (New-ValidCase) 'template' $false 0 $true
        Assert-Equal $expectedWow64Diag $actual 'Out-of-order 4000001f before $resumeMarker must be rejected'
    }

    Invoke-TestCase 'TS2_Wow64Rejects4000001fAfterWow64ResumeMarker' {
        $stdout = @"
(1a2c.104): Break instruction exception - code 80000003 (first chance)
$resumeMarker
$wow64ResumeMarker
(1a2c.104): WOW64 breakpoint - code 4000001f (first chance)
Last event: 1a2c.104: Exit process 0:1a2c, code 0
"@
        $peer = Write-PeerFixture -Dir (& $nextDir) -Stdout $stdout
        $actual = Test-Peer $peer (New-ValidCase) 'template' $false 0 $true
        Assert-Equal $expectedWow64Diag $actual 'Out-of-order 4000001f after $wow64ResumeMarker must be rejected'
    }

    Invoke-TestCase 'TS2_Wow64RejectsExitEventBeforeWow64ResumeMarker' {
        $stdout = @"
(1a2c.104): Break instruction exception - code 80000003 (first chance)
$resumeMarker
(1a2c.104): WOW64 breakpoint - code 4000001f (first chance)
Last event: 1a2c.104: Exit process 0:1a2c, code 0
$wow64ResumeMarker
"@
        $peer = Write-PeerFixture -Dir (& $nextDir) -Stdout $stdout
        $actual = Test-Peer $peer (New-ValidCase) 'template' $false 0 $true
        Assert-Equal $expectedExitDiag $actual 'Process-exit event before $wow64ResumeMarker must be rejected'
    }

    # --- Harness wiring & debugger-x86.txt contract checks ---

    Invoke-TestCase 'TS1_HarnessWiringAndOneShotWobRearmContract' {
        Assert-True ($overnightText -match '\$wow64ResumeMarker\s*=\s*"CTSTRAFFIC_WOW64_RESUME_\$\(\[guid\]::NewGuid\(\)\.ToString\(''N''\)\)"') `
            'Expected per-run randomized $wow64ResumeMarker definition'
        Assert-True ($overnightText -match 'sxe -c "sxe -c \\"\.lastevent; k; q\\" wob; \.echo \{0\}; g" wob; \.echo \{1\}; g') `
            'Expected debugger-x86.txt to re-arm wob as fatal before resuming the initial WOW64 break'
        Assert-True ($overnightText -match 'Start-Peer\s+\$role\s+\$Directory\s+\$exe\s+\$arguments\s+-DebugCommandFile\s+\$peerDebugCommands') `
            'Expected Invoke-Case to pass -DebugCommandFile $peerDebugCommands to Start-Peer'

        $startPeerAst = $peerAst.Find(
            { param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Start-Peer' },
            $false
        )
        Assert-True ($null -ne $startPeerAst) 'Start-Peer function definition not found in ctsTraffic_AcceptancePeer.ps1'
        Assert-True ($startPeerAst.Extent.Text -match '\[string\]\s*\$DebugCommandFile\s*=\s*\$debugCommands') `
            'Start-Peer must expose -DebugCommandFile defaulting to $debugCommands'
    }

    # --- TS-3: Matrix & CLI -List dry-run contracts (zero binaries started) ---

    Invoke-TestCase 'TS3_ListDefaultFullMatrix846TemplateOnly' {
        $res = Invoke-ListDryRun @{ List = $true }
        Assert-Equal 0 $res.ExitCode '-List must exit 0'
        Assert-Equal 846 $res.PlannedCount 'Full default -List must report 846 planned cases'
        Assert-Equal 846 $res.Rows.Count 'Full default -List table must contain 846 rows'
        Assert-Equal 126 (@($res.Rows | Where-Object { $_.Suite -eq 'supplemental' }).Count) 'Expected 126 supplemental cases'
        Assert-Equal 360 (@($res.Rows | Where-Object { $_.Suite -eq 'ack' }).Count) 'Expected 360 ack cases'
        Assert-Equal 360 (@($res.Rows | Where-Object { $_.Suite -eq 'compat' }).Count) 'Expected 360 compat cases'
        Assert-Equal 0 (@($res.Rows | Where-Object { $_.Engine -eq 'legacy' }).Count) 'Expected 0 legacy cases'
        Assert-Equal 846 (@($res.Rows | Where-Object { $_.Engine -eq 'template' }).Count) 'All planned cases must use template engine'
    }

    Invoke-TestCase 'TS3_ListSmokeMatrix7OnX64Release' {
        $res = Invoke-ListDryRun @{ List = $true; Smoke = $true }
        Assert-Equal 0 $res.ExitCode '-List -Smoke must exit 0'
        Assert-Equal 7 $res.PlannedCount '-List -Smoke must report 7 planned cases'
        Assert-Equal 7 $res.Rows.Count '-List -Smoke table must contain 7 rows'
        Assert-Equal 7 (@($res.Rows | Where-Object { $_.Flavor -eq 'x64-release' }).Count) 'All -Smoke cases must target x64-release'
        Assert-Equal 7 (@($res.Rows | Where-Object { $_.Engine -eq 'template' }).Count) 'All -Smoke cases must use template engine'
        Assert-Equal 3 (@($res.Rows | Where-Object { $_.Suite -eq 'supplemental' }).Count) 'Expected 3 supplemental smoke cases'
        Assert-Equal 2 (@($res.Rows | Where-Object { $_.Suite -eq 'ack' }).Count) 'Expected 2 ack smoke cases'
        Assert-Equal 2 (@($res.Rows | Where-Object { $_.Suite -eq 'compat' }).Count) 'Expected 2 compat smoke cases'
    }

    Invoke-TestCase 'TS3_ListSuiteAckFlavorX86Verifier' {
        $res = Invoke-ListDryRun @{ List = $true; Suite = 'ack'; Flavor = 'x86-verifier' }
        Assert-Equal 0 $res.ExitCode '-List -Suite ack -Flavor x86-verifier must exit 0'
        Assert-Equal 60 $res.PlannedCount 'Expected 60 planned ack cases for x86-verifier'
        Assert-Equal 60 $res.Rows.Count 'Expected 60 table rows'
        Assert-Equal 60 (@($res.Rows | Where-Object { $_.Suite -eq 'ack' -and $_.Flavor -eq 'x86-verifier' -and $_.Engine -eq 'template' }).Count) `
            'All 60 rows must be ack / x86-verifier / template'
        Assert-Equal 0 (@($res.Rows | Where-Object { $_.Suite -eq 'supplemental' }).Count) 'Expected 0 supplemental cases'
        Assert-Equal 0 (@($res.Rows | Where-Object { $_.Suite -eq 'compat' }).Count) 'Expected 0 compat cases'
    }

    Invoke-TestCase 'TS3_ListSuiteCompatFlavorX86Verifier' {
        $res = Invoke-ListDryRun @{ List = $true; Suite = 'compat'; Flavor = 'x86-verifier' }
        Assert-Equal 0 $res.ExitCode '-List -Suite compat -Flavor x86-verifier must exit 0'
        Assert-Equal 60 $res.PlannedCount 'Expected 60 planned compat cases for x86-verifier'
        Assert-Equal 60 $res.Rows.Count 'Expected 60 table rows'
        Assert-Equal 60 (@($res.Rows | Where-Object { $_.Suite -eq 'compat' -and $_.Flavor -eq 'x86-verifier' -and $_.Engine -eq 'template' }).Count) `
            'All 60 rows must be compat / x86-verifier / template'
        Assert-Equal 0 (@($res.Rows | Where-Object { $_.Suite -eq 'supplemental' }).Count) 'Expected 0 supplemental cases'
        Assert-Equal 0 (@($res.Rows | Where-Object { $_.Suite -eq 'ack' }).Count) 'Expected 0 ack cases'
    }

    Invoke-TestCase 'TS3_ListSuiteSupplementalFlavorX64Debug' {
        $res = Invoke-ListDryRun @{ List = $true; Suite = 'supplemental'; Flavor = 'x64-debug' }
        Assert-Equal 0 $res.ExitCode '-List -Suite supplemental -Flavor x64-debug must exit 0'
        Assert-Equal 21 $res.PlannedCount 'Expected 21 planned supplemental cases for x64-debug'
        Assert-Equal 21 $res.Rows.Count 'Expected 21 table rows'
        Assert-Equal 21 (@($res.Rows | Where-Object { $_.Suite -eq 'supplemental' -and $_.Flavor -eq 'x64-debug' -and $_.Engine -eq 'template' }).Count) `
            'All 21 rows must be supplemental / x64-debug / template'
        Assert-Equal 0 (@($res.Rows | Where-Object { $_.Suite -eq 'ack' -or $_.Suite -eq 'compat' }).Count) 'Expected 0 ack/compat cases'
    }

    # --- TS-4: Harness & AST wiring contracts ---

    Invoke-TestCase 'TS4_SuiteIsolatedLogPathAndSummaryCsvContract' {
        Assert-True ($overnightText -match '\$directory\s*=\s*Join-Path\s+\$run\s+"?\$\(\$entry\.Suite\)\\\$\(\$entry\.Flavor\)\\\$\(\$entry\.Id\)"?') `
            'Per-case log directory must isolate by $entry.Suite\$entry.Flavor\$entry.Id'
        Assert-True ($overnightText -match 'Suite\s*=\s*\$entry\.Suite;\s*Flavor\s*=\s*\$entry\.Flavor;\s*Engine\s*=\s*\$entry\.Engine') `
            'summary.csv export must include Suite = $entry.Suite'
        Assert-True ($overnightText -match "Flavor\s*=\s*'compat-client-2\.0\.4\.0'") `
            'artifacts.csv manifest must record compat-client-2.0.4.0 when compat suite is planned'
    }

    Invoke-TestCase 'TS4_InvokeCaseCompatModeX86VerifierIsolation' {
        $entry = [pscustomobject]@{
            Suite  = 'compat'
            Flavor = 'x86-verifier'
            Engine = 'template'
            Id     = 'push-iocp-connectex-presends1'
            Case   = @{
                Id                = 'push-iocp-connectex-presends1'
                Io                = 'iocp'
                Pattern           = 'Push'
                Connections       = 100
                Transfer          = 1000000
                Buffer            = ''
                Verify            = 'data'
                Connect           = 'ConnectEx'
                ClientOnly        = $false
                MinTimeoutSeconds = 0
                UseLargeTimeout   = $false
                Args              = @('-IO:iocp', '-Pattern:Push', '-Transfer:1000000', '-Verify:data', '-PrePostSends:1')
                ServerArgs        = @('-Buffer:101')
                ClientArgs        = @('-Buffer:100')
            }
        }
        $mock = Invoke-MockedCase -Entry $entry -Directory 'C:\fake-run\compat\x86-verifier\push-iocp-connectex-presends1'
        Assert-Equal '' $mock.Reason 'Mocked compat Invoke-Case must succeed cleanly'
        Assert-Equal 2 $mock.Launched.Count 'Compat case must launch both server and client'

        $srvLaunch = $mock.Launched | Where-Object { $_.Role -eq 'server' }
        $cliLaunch = $mock.Launched | Where-Object { $_.Role -eq 'client' }
        Assert-Equal 'C:\fake-run\x86-verifier\ctstraffic_verifier.exe' $srvLaunch.Exe 'Compat server must use current flavor verifier binary'
        Assert-Equal 'C:\fake-run\debugger-x86.txt' $srvLaunch.DebugCommandFile 'Compat x86 server must use debugger-x86.txt'
        Assert-True ($srvLaunch.Arguments -contains '-ListenCompat:127.0.0.1') 'Compat server must receive -ListenCompat:127.0.0.1'
        Assert-True (-not ($srvLaunch.Arguments -contains '-Listen:127.0.0.1')) 'Compat server must not receive -Listen:127.0.0.1'
        Assert-True ($srvLaunch.Arguments -contains '-PatternEngine:template') 'Compat server must receive -PatternEngine:template'

        Assert-Equal 'C:\fake-repo\Releases\2.0.4.0\x64\ctsTraffic.exe' $cliLaunch.Exe 'Compat client must use $compatExe'
        Assert-Equal 'C:\fake-run\debugger.txt' $cliLaunch.DebugCommandFile 'Compat x64 client must use x64 $debugCommands even on x86-verifier flavor'
        Assert-Equal 0 (@($cliLaunch.Arguments | Where-Object { $_ -like '-PatternEngine*' }).Count) 'Compat client must NOT receive -PatternEngine'

        $srvTest = $mock.Tested | Where-Object { $_.Role -eq 'server' }
        $cliTest = $mock.Tested | Where-Object { $_.Role -eq 'client' }
        Assert-Equal $true $srvTest.IsWow64 'Compat x86 server must keep IsWow64=$true'
        Assert-Equal $true $srvTest.Verifier 'Compat x86-verifier server must keep Verifier=$true'
        Assert-Equal $false $srvTest.IsCompatClient 'Compat server must have IsCompatClient=$false'
        Assert-Equal $false $cliTest.IsWow64 'Compat x64 client must force IsWow64=$false on x86 flavor'
        Assert-Equal $false $cliTest.Verifier 'Compat x64 client must force Verifier=$false on verifier flavor'
        Assert-Equal $true $cliTest.IsCompatClient 'Compat client must pass IsCompatClient=$true to Test-Peer'
    }

    Invoke-TestCase 'TS4_InvokeCaseSkipsServerOnlyOnClientOnlyNeverMismatch' {
        $invokeCaseAst = $overnightAst.Find(
            { param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Invoke-Case' },
            $false
        )
        Assert-True ($null -ne $invokeCaseAst) 'Invoke-Case function must exist'
        Assert-True ($invokeCaseAst.Extent.Text -match 'if\s*\(\s*\$role\s*-eq\s*''server''\s*-and\s*\$case\.ClientOnly\s*\)\s*\{\s*continue\s*\}') `
            'Invoke-Case must skip server launch only when $case.ClientOnly is true'

        $mismatchCase = @{
            Id                 = 'duplex-iocp-connectbyname-mismatch'
            Io                 = 'iocp'
            Pattern            = 'Duplex'
            Connections        = 100
            Transfer           = 1048576
            Buffer             = ''
            Verify             = 'data'
            Connect            = 'ConnectByName'
            ClientOnly         = $false
            MinTimeoutSeconds  = 0
            UseLargeTimeout    = $false
            Args               = @('-IO:iocp', '-Pattern:Duplex', '-Verify:data')
            ServerArgs         = @('-Buffer:101', '-Transfer:9999')
            ClientArgs         = @('-Buffer:100', '-Transfer:1000000')
            ServerExpectedExit = 1
            ServerExitMode     = 'AtLeastOne'
            ClientExpectedExit = 100
            ClientExitMode     = 'Exact'
        }
        foreach ($suiteName in 'ack', 'compat') {
            $entry = [pscustomobject]@{
                Suite  = $suiteName
                Flavor = 'x64-release'
                Engine = 'template'
                Id     = $mismatchCase.Id
                Case   = $mismatchCase
            }
            $mock = Invoke-MockedCase -Entry $entry -Directory "C:\fake-run\$suiteName\x64-release\$($mismatchCase.Id)"
            Assert-Equal '' $mock.Reason "Mocked $suiteName mismatch Invoke-Case must succeed"
            Assert-Equal 2 $mock.Launched.Count "Mismatch case in $suiteName must launch BOTH server and client"
            Assert-Equal 'server,client' (($mock.Launched | ForEach-Object { $_.Role }) -join ',') "Mismatch case in $suiteName must launch server then client"
        }

        $clientOnlyEntry = [pscustomobject]@{
            Suite  = 'supplemental'
            Flavor = 'x64-release'
            Engine = 'template'
            Id     = 'reject-readwritefile-waitall'
            Case   = @{
                Id                = 'reject-readwritefile-waitall'
                Io                = 'readwritefile'
                Pattern           = 'Duplex'
                Connections       = 1
                Transfer          = 1048578
                Buffer            = '4096'
                Verify            = 'data'
                Connect           = 'ConnectEx'
                ClientOnly        = $true
                MinTimeoutSeconds = 0
                UseLargeTimeout   = $false
                Args              = @('-IO:readwritefile', '-Pattern:Duplex', '-Buffer:4096', '-Transfer:1048578', '-Verify:data', '-PrePostRecvs:4', '-PrePostSends:2', '-MsgWaitAll:on')
                ServerArgs        = @()
                ClientArgs        = @()
                ExpectedExit      = 13
            }
        }
        $mockClientOnly = Invoke-MockedCase -Entry $clientOnlyEntry -Directory 'C:\fake-run\supplemental\x64-release\reject-readwritefile-waitall'
        Assert-Equal '' $mockClientOnly.Reason 'Mocked ClientOnly Invoke-Case must succeed'
        Assert-Equal 1 $mockClientOnly.Launched.Count 'ClientOnly case must skip server and launch only client'
        Assert-Equal 'client' $mockClientOnly.Launched[0].Role 'ClientOnly case must launch client role only'
    }

    Invoke-TestCase 'TS4_BaselineCasesCoverageAndNoDuplicateBufferOrTransfer' {
        $newCaseAst = $overnightAst.Find(
            { param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'New-Case' },
            $false
        )
        Assert-True ($null -ne $newCaseAst) 'New-Case function definition must exist'
        $combosText = Find-AssignmentText -Ast $overnightAst -VariableName 'baselineCombos'
        $casesText = Find-AssignmentText -Ast $overnightAst -VariableName 'baselineCases'

        $eval = & ([scriptblock]::Create(@"
$($newCaseAst.Extent.Text)
$combosText
$casesText
[pscustomobject]@{ Combos = `$baselineCombos; Cases = `$baselineCases }
"@))
        Assert-Equal 6 $eval.Combos.Count 'Expected 6 baseline combos'
        Assert-Equal 60 $eval.Cases.Count 'Expected 60 baseline cases (6 combos x 10 variants)'

        $expectedCombos = @(
            'push-iocp-connectex',
            'pull-iocp-connectex',
            'pushpull-iocp-connectex',
            'duplex-iocp-connectex',
            'duplex-iocp-connect',
            'duplex-iocp-connectbyname'
        )
        $expectedVariants = @(
            'presends1',
            'isb',
            'verifyconn-prerecvs3',
            'randbuf',
            'ratelimit-v6',
            'rude',
            'burst',
            '10gb-waitall-on',
            '10gb-verifyconn-waitall-off',
            'mismatch'
        )
        $byId = @{}
        foreach ($c in $eval.Cases) {
            Assert-True (-not $byId.ContainsKey($c.Id)) "Duplicate baseline case Id: $($c.Id)"
            $byId[$c.Id] = $c
            Assert-Equal $false $c.ClientOnly "Baseline case $($c.Id) must never be ClientOnly"

            foreach ($roleArgs in @(, $c.ServerArgs), @(, $c.ClientArgs)) {
                $effective = @($c.Args) + @($roleArgs)
                $bufArgs = @($effective | Where-Object { $_ -like '-Buffer:*' })
                $xferArgs = @($effective | Where-Object { $_ -like '-Transfer:*' })
                Assert-True ($bufArgs.Count -le 1) "Duplicate -Buffer: flag in $($c.Id): $($bufArgs -join ', ')"
                Assert-Equal 1 $xferArgs.Count "Expected exactly one -Transfer: flag in $($c.Id), got: $($xferArgs -join ', ')"
            }
        }
        foreach ($prefix in $expectedCombos) {
            foreach ($variant in $expectedVariants) {
                $id = "$prefix-$variant"
                Assert-True ($byId.ContainsKey($id)) "Missing expected baseline case: $id"
            }
        }

        Assert-Equal 'Connect' $byId['duplex-iocp-connect-presends1'].Connect 'Connect combo must set Connect=Connect'
        Assert-Equal 'ConnectByName' $byId['duplex-iocp-connectbyname-presends1'].Connect 'ConnectByName combo must set Connect=ConnectByName'
        Assert-True ($byId['push-iocp-connectex-randbuf'].Args -contains '-Buffer:[32768,98304]') 'randbuf must set random buffer range'
        Assert-True ($byId['push-iocp-connectex-ratelimit-v6'].MinTimeoutSeconds -ge 600) 'ratelimit-v6 must enforce >=600s timeout'
        Assert-True ($byId['push-iocp-connectex-rude'].ClientArgs -contains '-Shutdown:rude') 'rude must pass -Shutdown:rude to client'
        Assert-Equal 9999 $byId['duplex-iocp-connectex-burst'].Transfer 'burst must use 9999-byte transfer'
        Assert-True ($byId['push-iocp-connectex-10gb-waitall-on'].UseLargeTimeout) '10gb-waitall-on must enable UseLargeTimeout'
        Assert-Equal 'connection' $byId['push-iocp-connectex-10gb-verifyconn-waitall-off'].Verify '10gb-verifyconn-waitall-off must use Verify=connection'
        Assert-Equal 'Exact' $byId['push-iocp-connectex-mismatch'].ServerExitMode 'Push mismatch server must use Exact exit mode'
        Assert-Equal 100 $byId['push-iocp-connectex-mismatch'].ServerExpectedExit 'Push mismatch server must expect 100'
        Assert-Equal 'AtLeastOne' $byId['duplex-iocp-connectbyname-mismatch'].ServerExitMode 'Duplex mismatch server must use AtLeastOne exit mode'
        Assert-Equal 'Exact' $byId['duplex-iocp-connectbyname-mismatch'].ClientExitMode 'Mismatch client must use Exact exit mode'
        Assert-Equal 100 $byId['duplex-iocp-connectbyname-mismatch'].ClientExpectedExit 'Mismatch client must expect 100'
        Assert-True ($byId['pull-iocp-connectex-mismatch'].ServerArgs -contains '-Transfer:1000000') 'Pull mismatch server must use Transfer:1000000'
        Assert-True ($byId['pull-iocp-connectex-mismatch'].ClientArgs -contains '-Transfer:9999') 'Pull mismatch client must use Transfer:9999'
    }

    # --- TS-5: Test-Peer compat client & verification level contracts ---

    $expectedSettingsDiag = 'Product: wrong engine, IO executor, pattern or verification level in settings'
    $expectedByteCountDiag = 'Product: duplicate connection record or incorrect per-connection byte counts'
    $expectedVerifierDiag = 'Setup: verifier.dll module load not confirmed'

    Invoke-TestCase 'TS5_CompatClientPassesWithoutPatternEngineLine' {
        $connLog = New-ValidConnectionsLog -IncludeEngine:$false -Io 'iocp' -Pattern 'Push' -SendBytes 1000000 -RecvBytes 0
        $case = New-ValidCase -Id 'push-iocp-connectex-presends1' -Io 'iocp' -Pattern 'Push' -Transfer 1000000 -Verify 'data'
        $peer = Write-PeerFixture -Dir (& $nextDir) -Role 'client' -Stdout (New-ValidX64Stdout) -ConnectionsLog $connLog
        $actual = Test-Peer $peer $case 'template' $false 0 $false $true
        Assert-Equal $null $actual 'Compat client (-IsCompatClient:$true) must pass without PatternEngine: line'
    }

    Invoke-TestCase 'TS5_RegularPeerRejectsMissingPatternEngineLine' {
        $connLog = New-ValidConnectionsLog -IncludeEngine:$false -Io 'iocp' -Pattern 'Push' -SendBytes 1000000 -RecvBytes 0
        $case = New-ValidCase -Id 'push-iocp-connectex-presends1' -Io 'iocp' -Pattern 'Push' -Transfer 1000000 -Verify 'data'
        $peer = Write-PeerFixture -Dir (& $nextDir) -Role 'client' -Stdout (New-ValidX64Stdout) -ConnectionsLog $connLog
        $actual = Test-Peer $peer $case 'template' $false 0 $false $false
        Assert-Equal $expectedSettingsDiag $actual 'Regular peer (-IsCompatClient:$false) must reject missing PatternEngine: line'
    }

    Invoke-TestCase 'TS5_VerifyConnectionPassesWithConnectionsLevel' {
        $connLog = New-ValidConnectionsLog -Io 'iocp' -Pattern 'Duplex' -VerifyLevel 'Connections' -SendBytes 500000 -RecvBytes 500000
        $case = New-ValidCase -Id 'duplex-iocp-connectex-verifyconn-prerecvs3' -Io 'iocp' -Pattern 'Duplex' -Transfer 1000000 -Verify 'connection'
        $peer = Write-PeerFixture -Dir (& $nextDir) -Role 'client' -Stdout (New-ValidX64Stdout) -ConnectionsLog $connLog
        $actual = Test-Peer $peer $case 'template' $false 0 $false $false
        Assert-Equal $null $actual 'Verify=connection must pass with Level of verification: Connections'
    }

    Invoke-TestCase 'TS5_VerifyConnectionRejectsConnectionsAndDataLevel' {
        $connLog = New-ValidConnectionsLog -Io 'iocp' -Pattern 'Duplex' -VerifyLevel 'Connections & Data' -SendBytes 500000 -RecvBytes 500000
        $case = New-ValidCase -Id 'duplex-iocp-connectex-verifyconn-prerecvs3' -Io 'iocp' -Pattern 'Duplex' -Transfer 1000000 -Verify 'connection'
        $peer = Write-PeerFixture -Dir (& $nextDir) -Role 'client' -Stdout (New-ValidX64Stdout) -ConnectionsLog $connLog
        $actual = Test-Peer $peer $case 'template' $false 0 $false $false
        Assert-Equal $expectedSettingsDiag $actual 'Verify=connection must reject Level of verification: Connections & Data'
    }

    Invoke-TestCase 'TS5_VerifyDataRejectsConnectionsLevel' {
        $connLog = New-ValidConnectionsLog -Io 'iocp' -Pattern 'Duplex' -VerifyLevel 'Connections' -SendBytes 500000 -RecvBytes 500000
        $case = New-ValidCase -Id 'duplex-iocp-connectex-presends1' -Io 'iocp' -Pattern 'Duplex' -Transfer 1000000 -Verify 'data'
        $peer = Write-PeerFixture -Dir (& $nextDir) -Role 'client' -Stdout (New-ValidX64Stdout) -ConnectionsLog $connLog
        $actual = Test-Peer $peer $case 'template' $false 0 $false $false
        Assert-Equal $expectedSettingsDiag $actual 'Verify=data must reject Level of verification: Connections'
    }

    # --- TS-6: Test-Peer 64-bit & pattern byte math contracts ---

    Invoke-TestCase 'TS6_10GBPushClientAndServerPassAndReject32BitOverflow' {
        $transfer10g = [int64]10000000000
        $case = New-ValidCase -Id 'push-iocp-connectex-10gb-waitall-on' -Io 'iocp' -Pattern 'Push' -Transfer $transfer10g

        $clientLog = New-ValidConnectionsLog -Io 'iocp' -Pattern 'Push' -SendBytes $transfer10g -RecvBytes 0
        $clientPeer = Write-PeerFixture -Dir (& $nextDir) -Role 'client' -Stdout (New-ValidX64Stdout) -ConnectionsLog $clientLog
        Assert-Equal $null (Test-Peer $clientPeer $case 'template' $false 0 $false $false) '10 GB Push client must pass'

        $serverLog = New-ValidConnectionsLog -Io 'iocp' -Pattern 'Push' -SendBytes 0 -RecvBytes $transfer10g
        $serverPeer = Write-PeerFixture -Dir (& $nextDir) -Role 'server' -Stdout (New-ValidX64Stdout) -ConnectionsLog $serverLog
        Assert-Equal $null (Test-Peer $serverPeer $case 'template' $false 0 $false $false) '10 GB Push server must pass'

        # 10000000000 mod 2^32 = 1410065408 (32-bit overflow truncation must fail)
        $overflowLog = New-ValidConnectionsLog -Io 'iocp' -Pattern 'Push' -SendBytes 1410065408 -RecvBytes 0
        $overflowPeer = Write-PeerFixture -Dir (& $nextDir) -Role 'client' -Stdout (New-ValidX64Stdout) -ConnectionsLog $overflowLog
        Assert-Equal $expectedByteCountDiag (Test-Peer $overflowPeer $case 'template' $false 0 $false $false) '10 GB Push must reject 32-bit truncated byte count'
    }

    Invoke-TestCase 'TS6_10GBPullClientAndServerPass' {
        $transfer10g = [int64]10000000000
        $case = New-ValidCase -Id 'pull-iocp-connectex-10gb-waitall-on' -Io 'iocp' -Pattern 'Pull' -Transfer $transfer10g

        $clientLog = New-ValidConnectionsLog -Io 'iocp' -Pattern 'Pull' -SendBytes 0 -RecvBytes $transfer10g
        $clientPeer = Write-PeerFixture -Dir (& $nextDir) -Role 'client' -Stdout (New-ValidX64Stdout) -ConnectionsLog $clientLog
        Assert-Equal $null (Test-Peer $clientPeer $case 'template' $false 0 $false $false) '10 GB Pull client must pass'

        $serverLog = New-ValidConnectionsLog -Io 'iocp' -Pattern 'Pull' -SendBytes $transfer10g -RecvBytes 0
        $serverPeer = Write-PeerFixture -Dir (& $nextDir) -Role 'server' -Stdout (New-ValidX64Stdout) -ConnectionsLog $serverLog
        Assert-Equal $null (Test-Peer $serverPeer $case 'template' $false 0 $false $false) '10 GB Pull server must pass'
    }

    Invoke-TestCase 'TS6_10GBDuplexPassesAndRejects32BitOverflow' {
        $transfer10g = [int64]10000000000
        $half10g = [int64]5000000000
        $case = New-ValidCase -Id 'duplex-iocp-connectex-10gb-waitall-on' -Io 'iocp' -Pattern 'Duplex' -Transfer $transfer10g

        $validLog = New-ValidConnectionsLog -Io 'iocp' -Pattern 'Duplex' -SendBytes $half10g -RecvBytes $half10g
        $validPeer = Write-PeerFixture -Dir (& $nextDir) -Role 'client' -Stdout (New-ValidX64Stdout) -ConnectionsLog $validLog
        Assert-Equal $null (Test-Peer $validPeer $case 'template' $false 0 $false $false) '10 GB Duplex (5 GB / 5 GB) must pass'

        # 5000000000 mod 2^32 = 705032704
        $overflowLog = New-ValidConnectionsLog -Io 'iocp' -Pattern 'Duplex' -SendBytes 705032704 -RecvBytes 705032704
        $overflowPeer = Write-PeerFixture -Dir (& $nextDir) -Role 'client' -Stdout (New-ValidX64Stdout) -ConnectionsLog $overflowLog
        Assert-Equal $expectedByteCountDiag (Test-Peer $overflowPeer $case 'template' $false 0 $false $false) '10 GB Duplex must reject 32-bit truncated byte counts'
    }

    Invoke-TestCase 'TS6_OddDuplex9999PassesWith5000Each' {
        $case = New-ValidCase -Id 'duplex-iocp-connectex-burst' -Io 'iocp' -Pattern 'Duplex' -Transfer 9999
        $connLog = New-ValidConnectionsLog -Io 'iocp' -Pattern 'Duplex' -SendBytes 5000 -RecvBytes 5000
        $peer = Write-PeerFixture -Dir (& $nextDir) -Role 'client' -Stdout (New-ValidX64Stdout) -ConnectionsLog $connLog
        Assert-Equal $null (Test-Peer $peer $case 'template' $false 0 $false $false) 'Odd Duplex 9999 must round up to 5000 sent / 5000 recv'
    }

    Invoke-TestCase 'TS6_OddDuplex9999Rejects4999' {
        $case = New-ValidCase -Id 'duplex-iocp-connectex-burst' -Io 'iocp' -Pattern 'Duplex' -Transfer 9999
        $connLog = New-ValidConnectionsLog -Io 'iocp' -Pattern 'Duplex' -SendBytes 4999 -RecvBytes 4999
        $peer = Write-PeerFixture -Dir (& $nextDir) -Role 'client' -Stdout (New-ValidX64Stdout) -ConnectionsLog $connLog
        Assert-Equal $expectedByteCountDiag (Test-Peer $peer $case 'template' $false 0 $false $false) 'Odd Duplex 9999 must reject 4999 sent / 4999 recv'
    }

    Invoke-TestCase 'TS6_PushPull1000000ClientAndServerPass' {
        $case = New-ValidCase -Id 'pushpull-iocp-connectex-presends1' -Io 'iocp' -Pattern 'PushPull' -Transfer 1000000

        $clientLog = New-ValidConnectionsLog -Io 'iocp' -Pattern 'PushPull' -SendBytes 1000000 -RecvBytes 0
        $clientPeer = Write-PeerFixture -Dir (& $nextDir) -Role 'client' -Stdout (New-ValidX64Stdout) -ConnectionsLog $clientLog
        Assert-Equal $null (Test-Peer $clientPeer $case 'template' $false 0 $false $false) 'PushPull 1000000 client (1000000/0) must pass'

        $serverLog = New-ValidConnectionsLog -Io 'iocp' -Pattern 'PushPull' -SendBytes 0 -RecvBytes 1000000
        $serverPeer = Write-PeerFixture -Dir (& $nextDir) -Role 'server' -Stdout (New-ValidX64Stdout) -ConnectionsLog $serverLog
        Assert-Equal $null (Test-Peer $serverPeer $case 'template' $false 0 $false $false) 'PushPull 1000000 server (0/1000000) must pass'
    }

    Invoke-TestCase 'TS6_PushPull1000000RejectsWrongSplit' {
        $case = New-ValidCase -Id 'pushpull-iocp-connectex-presends1' -Io 'iocp' -Pattern 'PushPull' -Transfer 1000000

        $badClientLog = New-ValidConnectionsLog -Io 'iocp' -Pattern 'PushPull' -SendBytes 500000 -RecvBytes 500000
        $badClientPeer = Write-PeerFixture -Dir (& $nextDir) -Role 'client' -Stdout (New-ValidX64Stdout) -ConnectionsLog $badClientLog
        Assert-Equal $expectedByteCountDiag (Test-Peer $badClientPeer $case 'template' $false 0 $false $false) 'PushPull 1000000 client must reject 500000/500000 split'

        $badServerLog = New-ValidConnectionsLog -Io 'iocp' -Pattern 'PushPull' -SendBytes 1000000 -RecvBytes 0
        $badServerPeer = Write-PeerFixture -Dir (& $nextDir) -Role 'server' -Stdout (New-ValidX64Stdout) -ConnectionsLog $badServerLog
        Assert-Equal $expectedByteCountDiag (Test-Peer $badServerPeer $case 'template' $false 0 $false $false) 'PushPull 1000000 server must reject reversed 1000000/0 split'
    }

    Invoke-TestCase 'TS6_PushPull10GBClientAndServerPass' {
        # Default PushBytes=0x100000 (1048576), PullBytes=0x100000 (1048576), cycle=2097152:
        # 10000000000 = 4768 * 2097152 + 779264 -> client sends 4768*1048576 + 779264 = 5000389632, server sends 4999610368.
        $transfer10g = [int64]10000000000
        $clientSent = [int64]5000389632
        $serverSent = [int64]4999610368
        $case = New-ValidCase -Id 'pushpull-iocp-connectex-10gb-waitall-on' -Io 'iocp' -Pattern 'PushPull' -Transfer $transfer10g

        $clientLog = New-ValidConnectionsLog -Io 'iocp' -Pattern 'PushPull' -SendBytes $clientSent -RecvBytes $serverSent
        $clientPeer = Write-PeerFixture -Dir (& $nextDir) -Role 'client' -Stdout (New-ValidX64Stdout) -ConnectionsLog $clientLog
        Assert-Equal $null (Test-Peer $clientPeer $case 'template' $false 0 $false $false) 'PushPull 10 GB client (5000389632/4999610368) must pass'

        $serverLog = New-ValidConnectionsLog -Io 'iocp' -Pattern 'PushPull' -SendBytes $serverSent -RecvBytes $clientSent
        $serverPeer = Write-PeerFixture -Dir (& $nextDir) -Role 'server' -Stdout (New-ValidX64Stdout) -ConnectionsLog $serverLog
        Assert-Equal $null (Test-Peer $serverPeer $case 'template' $false 0 $false $false) 'PushPull 10 GB server (4999610368/5000389632) must pass'
    }

    Invoke-TestCase 'TS6_PushPull10GBRejectsWrongSplit' {
        $transfer10g = [int64]10000000000
        $case = New-ValidCase -Id 'pushpull-iocp-connectex-10gb-waitall-on' -Io 'iocp' -Pattern 'PushPull' -Transfer $transfer10g

        $evenLog = New-ValidConnectionsLog -Io 'iocp' -Pattern 'PushPull' -SendBytes 5000000000 -RecvBytes 5000000000
        $evenPeer = Write-PeerFixture -Dir (& $nextDir) -Role 'client' -Stdout (New-ValidX64Stdout) -ConnectionsLog $evenLog
        Assert-Equal $expectedByteCountDiag (Test-Peer $evenPeer $case 'template' $false 0 $false $false) 'PushPull 10 GB must reject even 5000000000/5000000000 split'

        $offLog = New-ValidConnectionsLog -Io 'iocp' -Pattern 'PushPull' -SendBytes 5000396800 -RecvBytes 4999603200
        $offPeer = Write-PeerFixture -Dir (& $nextDir) -Role 'client' -Stdout (New-ValidX64Stdout) -ConnectionsLog $offLog
        Assert-Equal $expectedByteCountDiag (Test-Peer $offPeer $case 'template' $false 0 $false $false) 'PushPull 10 GB must reject off-by-7168 split'
    }

    # --- TS-7: Test-Peer mismatch expected-failure contracts ---

    Invoke-TestCase 'TS7_MismatchExact100Of100WithEmptyErrorsLogPasses' {
        $case = New-ValidCase -Id 'push-iocp-connectex-mismatch' -Io 'iocp' -Pattern 'Push' -Connections 100 -Transfer 1000000 `
            -ClientExpectedExit 100 -ClientExitMode 'Exact'
        $rows = @(for ($i = 1; $i -le 100; $i++) { New-FailedConnectionRow -Index $i -SendBytes 9999 -RecvBytes 0 -ProtocolError:$true })
        $connLog = New-ValidConnectionsLog -Io 'iocp' -Pattern 'Push' -Rows $rows `
            -Summary '    SuccessfulConnections [0] NetworkErrors [0] ProtocolErrors [100]' -TotalSent 999900 -TotalRecv 0
        $peer = Write-PeerFixture -Dir (& $nextDir) -Role 'client' -Stdout (New-ValidX64Stdout -ExitCode 100) -ErrorsLog '' -ConnectionsLog $connLog
        $actual = Test-Peer $peer $case 'template' $false 0 $false $false
        Assert-Equal $null $actual 'Exact 100/100 mismatch with empty errors.log and payload progress must pass'
    }

    Invoke-TestCase 'TS7_MismatchAtLeastOnePartialFailurePasses' {
        $case = New-ValidCase -Id 'duplex-iocp-connectbyname-mismatch' -Io 'iocp' -Pattern 'Duplex' -Connections 4 -Transfer 9999 `
            -ServerExpectedExit 1 -ServerExitMode 'AtLeastOne'
        $rows = @(
            (New-FailedConnectionRow -Index 1 -SendBytes 5000 -RecvBytes 2000 -ProtocolError:$true),
            (New-FailedConnectionRow -Index 2 -SendBytes 5000 -RecvBytes 1000 -ProtocolError:$true),
            (New-FailedConnectionRow -Index 3 -SendBytes 4000 -RecvBytes 0 -ProtocolError:$false),
            (New-SucceededConnectionRow -Index 4 -SendBytes 5000 -RecvBytes 5000)
        )
        $connLog = New-ValidConnectionsLog -Io 'iocp' -Pattern 'Duplex' -Rows $rows `
            -Summary '    SuccessfulConnections [1] NetworkErrors [1] ProtocolErrors [2]' -TotalSent 19000 -TotalRecv 8000
        $peer = Write-PeerFixture -Dir (& $nextDir) -Role 'server' -Stdout (New-ValidX64Stdout -ExitCode 3) -ErrorsLog '' -ConnectionsLog $connLog
        $actual = Test-Peer $peer $case 'template' $false 0 $false $false
        Assert-Equal $null $actual 'AtLeastOne mismatch (3 failed + 1 succeeded, exit=3) must pass'
    }

    Invoke-TestCase 'TS7_MismatchRejectsExitNotMatchingErrorSum' {
        $case = New-ValidCase -Id 'duplex-iocp-connectbyname-mismatch' -Io 'iocp' -Pattern 'Duplex' -Connections 4 -Transfer 9999 `
            -ServerExpectedExit 1 -ServerExitMode 'AtLeastOne'
        $rows = @(
            (New-FailedConnectionRow -Index 1 -SendBytes 5000 -RecvBytes 2000 -ProtocolError:$true),
            (New-FailedConnectionRow -Index 2 -SendBytes 4000 -RecvBytes 0 -ProtocolError:$false),
            (New-SucceededConnectionRow -Index 3 -SendBytes 5000 -RecvBytes 5000),
            (New-SucceededConnectionRow -Index 4 -SendBytes 5000 -RecvBytes 5000)
        )
        # Summary has 1+1=2 errors, but targetExit is 3.
        $connLog = New-ValidConnectionsLog -Io 'iocp' -Pattern 'Duplex' -Rows $rows `
            -Summary '    SuccessfulConnections [2] NetworkErrors [1] ProtocolErrors [1]' -TotalSent 19000 -TotalRecv 12000
        $peer = Write-PeerFixture -Dir (& $nextDir) -Role 'server' -Stdout (New-ValidX64Stdout -ExitCode 3) -ErrorsLog '' -ConnectionsLog $connLog
        $actual = Test-Peer $peer $case 'template' $false 0 $false $false
        Assert-True ($actual -like 'Product: mismatch summary counts*inconsistent with exit 3*') `
            "Expected mismatch summary inconsistency diagnostic, got: '$actual'"
    }

    Invoke-TestCase 'TS7_MismatchRejectsZeroPayloadProgressOnAllFailedRows' {
        $case = New-ValidCase -Id 'push-iocp-connectex-mismatch' -Io 'iocp' -Pattern 'Push' -Connections 4 -Transfer 1000000 `
            -ClientExpectedExit 4 -ClientExitMode 'Exact'
        $rows = @(for ($i = 1; $i -le 4; $i++) { New-FailedConnectionRow -Index $i -SendBytes 0 -RecvBytes 0 -ProtocolError:$false })
        $connLog = New-ValidConnectionsLog -Io 'iocp' -Pattern 'Push' -Rows $rows `
            -Summary '    SuccessfulConnections [0] NetworkErrors [4] ProtocolErrors [0]' -TotalSent 0 -TotalRecv 0
        $peer = Write-PeerFixture -Dir (& $nextDir) -Role 'client' -Stdout (New-ValidX64Stdout -ExitCode 4) -ErrorsLog '' -ConnectionsLog $connLog
        $actual = Test-Peer $peer $case 'template' $false 0 $false $false
        Assert-Equal 'Product: no failed connection transferred payload bytes before failing' $actual `
            'All-zero SendBytes/RecvBytes on failed rows must be rejected'
    }

    Invoke-TestCase 'TS7_MismatchAtLeastOneRejectsZeroExit' {
        $case = New-ValidCase -Id 'duplex-iocp-connectbyname-mismatch' -Io 'iocp' -Pattern 'Duplex' -Connections 4 -Transfer 9999 `
            -ServerExpectedExit 1 -ServerExitMode 'AtLeastOne'
        $rows = @(for ($i = 1; $i -le 4; $i++) { New-SucceededConnectionRow -Index $i -SendBytes 5000 -RecvBytes 5000 })
        $connLog = New-ValidConnectionsLog -Io 'iocp' -Pattern 'Duplex' -Rows $rows `
            -Summary '    SuccessfulConnections [4] NetworkErrors [0] ProtocolErrors [0]' -TotalSent 20000 -TotalRecv 20000
        $peer = Write-PeerFixture -Dir (& $nextDir) -Role 'server' -Stdout (New-ValidX64Stdout -ExitCode 0) -ErrorsLog '' -ConnectionsLog $connLog
        $actual = Test-Peer $peer $case 'template' $false 0 $false $false
        Assert-Equal 'Product: exit 0 (expected 1..4)' $actual 'AtLeastOne must reject targetExit = 0'
    }

    Invoke-TestCase 'TS7_MismatchExactFullFailureRejectsNonZeroSuccessfulConnections' {
        $case = New-ValidCase -Id 'push-iocp-connectex-mismatch' -Io 'iocp' -Pattern 'Push' -Connections 4 -Transfer 1000000 `
            -ClientExpectedExit 4 -ClientExitMode 'Exact'

        # Case A: 1 succeeded + 3 failed = 4 connections, exit = 4 -> rejected
        $rowsA = @(
            (New-SucceededConnectionRow -Index 1 -SendBytes 1000000 -RecvBytes 0),
            (New-FailedConnectionRow -Index 2 -SendBytes 9999 -RecvBytes 0 -ProtocolError:$true),
            (New-FailedConnectionRow -Index 3 -SendBytes 9999 -RecvBytes 0 -ProtocolError:$true),
            (New-FailedConnectionRow -Index 4 -SendBytes 9999 -RecvBytes 0 -ProtocolError:$true)
        )
        $connLogA = New-ValidConnectionsLog -Io 'iocp' -Pattern 'Push' -Rows $rowsA `
            -Summary '    SuccessfulConnections [1] NetworkErrors [0] ProtocolErrors [3]' -TotalSent 1029997 -TotalRecv 0
        $peerA = Write-PeerFixture -Dir (& $nextDir) -Role 'client' -Stdout (New-ValidX64Stdout -ExitCode 4) -ErrorsLog '' -ConnectionsLog $connLogA
        $actualA = Test-Peer $peerA $case 'template' $false 0 $false $false
        Assert-True ($null -ne $actualA -and $actualA -like 'Product:*') `
            "Exact ExpectedExit=Connections with SuccessfulConnections=1 (3 errors) must be rejected, got: '$actualA'"

        # Case B: 1 succeeded + 4 failed (total 5 != 4 connections), exit = 4 -> rejected
        $connLogB = New-ValidConnectionsLog -Io 'iocp' -Pattern 'Push' -Rows $rowsA `
            -Summary '    SuccessfulConnections [1] NetworkErrors [0] ProtocolErrors [4]' -TotalSent 1029997 -TotalRecv 0
        $peerB = Write-PeerFixture -Dir (& $nextDir) -Role 'client' -Stdout (New-ValidX64Stdout -ExitCode 4) -ErrorsLog '' -ConnectionsLog $connLogB
        $actualB = Test-Peer $peerB $case 'template' $false 0 $false $false
        Assert-True ($null -ne $actualB -and $actualB -like 'Product:*') `
            "Exact ExpectedExit=Connections with SuccessfulConnections=1 (4 errors) must be rejected, got: '$actualB'"
    }

    Invoke-TestCase 'TS7_MismatchStillRejectsUnexpectedCdbBreak' {
        $case = New-ValidCase -Id 'push-iocp-connectex-mismatch' -Io 'iocp' -Pattern 'Push' -Connections 4 -Transfer 1000000 `
            -ClientExpectedExit 4 -ClientExitMode 'Exact'
        $rows = @(for ($i = 1; $i -le 4; $i++) { New-FailedConnectionRow -Index $i -SendBytes 9999 -RecvBytes 0 -ProtocolError:$true })
        $connLog = New-ValidConnectionsLog -Io 'iocp' -Pattern 'Push' -Rows $rows `
            -Summary '    SuccessfulConnections [0] NetworkErrors [0] ProtocolErrors [4]' -TotalSent 39996 -TotalRecv 0
        $stdout = New-ValidX64Stdout -ExitCode 4 -ExtraAfterResume '(1a2c.104): Break instruction exception - code 80000003 (first chance)'
        $peer = Write-PeerFixture -Dir (& $nextDir) -Role 'client' -Stdout $stdout -ErrorsLog '' -ConnectionsLog $connLog
        $actual = Test-Peer $peer $case 'template' $false 0 $false $false
        Assert-Equal $expectedBreakDiag $actual 'Mismatch case must still reject unexpected CDB breaks'
    }

    Invoke-TestCase 'TS7_MismatchConnectByNameIpv4MappedIpv6FailedRowsPass' {
        $v4MappedEndpoints = '[[::ffff:127.0.0.1]:54321 - [::ffff:127.0.0.1]:45678]'
        $case = New-ValidCase -Id 'duplex-iocp-connectbyname-mismatch' -Io 'iocp' -Pattern 'Duplex' -Connections 4 -Transfer 9999 `
            -ClientExpectedExit 4 -ClientExitMode 'Exact' -ServerExpectedExit 1 -ServerExitMode 'AtLeastOne'

        # Client (Exact): protocol-error and network-error failed rows using dual-mode AF_INET6 WSAConnectByNameW endpoints
        $clientRows = @(
            (New-FailedConnectionRow -Index 1 -SendBytes 5000 -RecvBytes 2000 -ProtocolError:$true -Endpoints $v4MappedEndpoints),
            (New-FailedConnectionRow -Index 2 -SendBytes 5000 -RecvBytes 1000 -ProtocolError:$true -Endpoints $v4MappedEndpoints),
            (New-FailedConnectionRow -Index 3 -SendBytes 4000 -RecvBytes 0 -ProtocolError:$false -Endpoints $v4MappedEndpoints),
            (New-FailedConnectionRow -Index 4 -SendBytes 3000 -RecvBytes 0 -ProtocolError:$false -Endpoints $v4MappedEndpoints)
        )
        $clientConnLog = New-ValidConnectionsLog -Io 'iocp' -Pattern 'Duplex' -Rows $clientRows `
            -Summary '    SuccessfulConnections [0] NetworkErrors [2] ProtocolErrors [2]' -TotalSent 17000 -TotalRecv 3000
        $clientPeer = Write-PeerFixture -Dir (& $nextDir) -Role 'client' -Stdout (New-ValidX64Stdout -ExitCode 4) -ErrorsLog '' -ConnectionsLog $clientConnLog
        $clientActual = Test-Peer $clientPeer $case 'template' $false 0 $false $false
        Assert-Equal $null $clientActual 'ConnectByName client mismatch with IPv4-mapped IPv6 protocol-error and network-error failed rows must pass'

        # Server (AtLeastOne): mixed IPv4-mapped IPv6 protocol-error, network-error, and succeeded rows
        $serverRows = @(
            (New-FailedConnectionRow -Index 1 -SendBytes 5000 -RecvBytes 2000 -ProtocolError:$true -Endpoints $v4MappedEndpoints),
            (New-FailedConnectionRow -Index 2 -SendBytes 4000 -RecvBytes 0 -ProtocolError:$false -Endpoints $v4MappedEndpoints),
            (New-SucceededConnectionRow -Index 3 -SendBytes 5000 -RecvBytes 5000 -Endpoints $v4MappedEndpoints),
            (New-SucceededConnectionRow -Index 4 -SendBytes 5000 -RecvBytes 5000 -Endpoints $v4MappedEndpoints)
        )
        $serverConnLog = New-ValidConnectionsLog -Io 'iocp' -Pattern 'Duplex' -Rows $serverRows `
            -Summary '    SuccessfulConnections [2] NetworkErrors [1] ProtocolErrors [1]' -TotalSent 19000 -TotalRecv 12000
        $serverPeer = Write-PeerFixture -Dir (& $nextDir) -Role 'server' -Stdout (New-ValidX64Stdout -ExitCode 2) -ErrorsLog '' -ConnectionsLog $serverConnLog
        $serverActual = Test-Peer $serverPeer $case 'template' $false 0 $false $false
        Assert-Equal $null $serverActual 'ConnectByName server mismatch with IPv4-mapped IPv6 failed and succeeded rows must pass'
    }

    Invoke-TestCase 'TS7_MismatchStillRejectsMissingVerifierDll' {
        $case = New-ValidCase -Id 'push-iocp-connectex-mismatch' -Io 'iocp' -Pattern 'Push' -Connections 4 -Transfer 1000000 `
            -ClientExpectedExit 4 -ClientExitMode 'Exact'
        $rows = @(for ($i = 1; $i -le 4; $i++) { New-FailedConnectionRow -Index $i -SendBytes 9999 -RecvBytes 0 -ProtocolError:$true })
        $connLog = New-ValidConnectionsLog -Io 'iocp' -Pattern 'Push' -Rows $rows `
            -Summary '    SuccessfulConnections [0] NetworkErrors [0] ProtocolErrors [4]' -TotalSent 39996 -TotalRecv 0
        $peer = Write-PeerFixture -Dir (& $nextDir) -Role 'client' -Stdout (New-ValidX64Stdout -ExitCode 4 -VerifierModLoad:$false) -ErrorsLog '' -ConnectionsLog $connLog
        $actual = Test-Peer $peer $case 'template' $true 0 $false $false
        Assert-Equal $expectedVerifierDiag $actual 'Mismatch case with $Verifier=$true must still reject missing verifier.dll ModLoad'
    }
}
finally {
    if ($createdRunFixtureDir -and $runFixtureDir -and (Test-Path -LiteralPath $runFixtureDir)) {
        Remove-Item -LiteralPath $runFixtureDir -Recurse -Force
    }
}

Write-Host "Summary: $passed passed, $failed failed ($($passed + $failed) total)"
if ($failed -gt 0) { exit 1 }
exit 0
