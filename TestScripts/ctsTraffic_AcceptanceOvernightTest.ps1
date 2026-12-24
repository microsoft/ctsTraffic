<#
.SYNOPSIS
    Offline regression tests for Test-Peer and WOW64 x86 loader-break handling in
    ctsTraffic_AcceptanceOvernight.ps1.

.DESCRIPTION
    Purpose:
      Standalone offline regression test runner that parses
      TestScripts\ctsTraffic_AcceptanceOvernight.ps1 and
      TestScripts\ctsTraffic_AcceptancePeer.ps1 using the PowerShell AST parser,
      loads the real Test-Peer function definition directly from
      ctsTraffic_AcceptanceOvernight.ps1, and verifies valid and discriminating
      failure cases for x64 (-IsWow64:$false) and x86 WOW64 (-IsWow64:$true)
      CDB log validation:
      - Valid x64 log (-IsWow64:$false) passes.
      - Valid x86 WOW64 log (-IsWow64:$true) with a single initial 4000001f break
        from the matching PID strictly between $resumeMarker and $wow64ResumeMarker
        passes (standard, 0x-prefixed hex code, verifier.dll ModLoad, and exit-13
        configuration rejection).
      - Discriminating failures (single-condition mutations from valid fixtures):
        second 4000001f after $wow64ResumeMarker when -IsWow64:$true, duplicate
        4000001f between markers when -IsWow64:$true, any 4000001f when
        -IsWow64:$false, missing $wow64ResumeMarker, duplicate $wow64ResumeMarker,
        missing initial 4000001f, wrong PID on 4000001f, 4000001f before
        $resumeMarker, 4000001f after $wow64ResumeMarker, and process exit event
        occurring before $wow64ResumeMarker.
      - Static AST/contract checks confirming randomized $wow64ResumeMarker,
        one-shot debugger-x86.txt wob re-arm command string, and -DebugCommandFile
        plumbing into Start-Peer.

    Preconditions:
      - Windows PowerShell 5.1 or PowerShell 7+; completely offline (no CDB,
        built ctsTraffic.exe binaries, AppVerifier, elevation, or network access
        required).
      - Target script at -OvernightScriptPath (default: sibling
        TestScripts\ctsTraffic_AcceptanceOvernight.ps1) and sibling
        TestScripts\ctsTraffic_AcceptancePeer.ps1 must exist and parse cleanly.
      - Caller must have write permission to create and remove an ephemeral
        fixture directory under -FixtureRoot (default: a unique folder in the
        current working directory).

    Post-conditions:
      - Prints per-case PASS/FAIL lines and a summary line, exiting 0 when every
        case passes or 1 on any failure (or throws on invalid script paths).
      - Removes the ephemeral fixture directory under -FixtureRoot in a finally
        block; spawns no child processes and leaves no persistent state on disk.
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
if (-not $FixtureRoot) {
    $FixtureRoot = Join-Path (Get-Location).Path (".test-peer-fixtures-$([guid]::NewGuid().ToString('N'))")
}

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
    param([int] $ExpectedExit = 0)
    @{
        Id           = 'normal-readwritefile-duplex'
        Io           = 'readwritefile'
        Pattern      = 'Duplex'
        Connections  = 1
        Transfer     = 1048576
        Buffer       = 4096
        Pacing       = $false
        Policy       = $null
        ExpectedExit = $ExpectedExit
    }
}

function New-ValidConnectionsLog {
    param([string] $Engine = 'template')
    @"
    PatternEngine: $Engine
    IO function: readwritefile (ReadFile/WriteFile using IOCP)
    IoPattern: Duplex (Send and Recv)
    Level of verification: Connections & Data
[0.100] TCP connection succeeded : [127.0.0.1:12345 -> 127.0.0.1:54321] [11111111-2222-3333-4444-555555555555]: SendBytes[524288] SendBps[1000000] RecvBytes[524288] RecvBps[1000000] Time[50 ms]
    SuccessfulConnections [1] NetworkErrors [0] ProtocolErrors [0]
    Total Bytes Sent : 524288
    Total Bytes Recv : 524288
"@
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

$createdFixtureRoot = $false
try {
    New-Item -ItemType Directory -Path $FixtureRoot -Force | Out-Null
    $createdFixtureRoot = $true

    $caseIndex = 0
    $nextDir = {
        $script:caseIndex++
        Join-Path $FixtureRoot ("case-{0:D2}" -f $script:caseIndex)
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
}
finally {
    if ($createdFixtureRoot -and (Test-Path -LiteralPath $FixtureRoot)) {
        Remove-Item -LiteralPath $FixtureRoot -Recurse -Force
    }
}

Write-Host "Summary: $passed passed, $failed failed ($($passed + $failed) total)"
if ($failed -gt 0) { exit 1 }
exit 0
