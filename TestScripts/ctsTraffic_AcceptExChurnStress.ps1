<#
.SYNOPSIS
    Local loopback AcceptEx high-concurrency short-lived connection churn stress test
    under both -InlineCompletions:on and -InlineCompletions:off.

.DESCRIPTION
    Purpose:
        Stresses ctsAcceptEx by slamming a local loopback listener with >= 1,000
        concurrent, very short-lived TCP connections across multiple iterations using
        16 distinct loopback bind IPs (127.0.0.2..127.0.0.17) and rude (RST) shutdowns
        to avoid TIME_WAIT ephemeral port exhaustion without touching HKLM settings.
        Exercises AcceptEx refill, backpressure pausing/resumption, inline completion
        capping, and async Closing under both -InlineCompletions:on and
        -InlineCompletions:off.

    Preconditions:
        - Windows PowerShell 5.1 or PowerShell 7+ on Windows with IPv4 loopback subnet 127.0.0.0/8 enabled.
        - A built ctsTraffic.exe binary at -BinaryPath (Release or Debug x64).
        - TCP ports -Port and -Port + 1 available on 127.0.0.1.
        - If -RunUnderCdb is specified, cdb.exe must exist at -CdbPath.
        - -BinaryPath, -LogDir, and -CdbPath (when -RunUnderCdb is set) must not contain CDB/shell
          metacharacters or ASCII control characters (< 0x20).

    Post-conditions:
        - All spawned ctsTraffic.exe and cdb.exe processes are terminated in finally blocks.
        - Per-mode logs (and any crash/AppVerifier minidumps under -RunUnderCdb) are
          saved under -LogDir; no temporary files are left in the repository tree.
        - Exits 0 on PASS, non-zero on FAIL.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$BinaryPath = (Join-Path (Split-Path -Parent $PSScriptRoot) 'x64\Release\ctsTraffic.exe'),

    [Parameter(Mandatory = $false)]
    [ValidateRange(1024, 65500)]
    [int]$Port = 4444,

    [Parameter(Mandatory = $false)]
    [string]$LogDir = (Join-Path $env:TEMP ("ctsTraffic_AcceptExChurn_{0}" -f (Get-Date -Format 'yyyyMMdd_HHmmss'))),

    [Parameter(Mandatory = $false)]
    [ValidateSet('RELEASE', 'DEBUG', 'RELEASE+AppVerifier')]
    [string]$Flavor = 'RELEASE',

    [Parameter(Mandatory = $false)]
    [switch]$RunUnderCdb,

    [Parameter(Mandatory = $false)]
    [string]$CdbPath = 'c:\debuggers\cdb.exe',

    [Parameter(Mandatory = $false)]
    [ValidateRange(1000, 65536)]
    [int]$ConcurrentConnections = 1024,

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 500)]
    [int]$Iterations = 10,

    [Parameter(Mandatory = $false)]
    [ValidateRange(16, 65536)]
    [int]$TransferBytes = 64,

    [Parameter(Mandatory = $false)]
    [int]$TimeoutSeconds = 180
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-SafeToolPath {
    param(
        [AllowEmptyString()]
        [string]$PathValue,
        [string]$ParameterName
    )
    if ([string]::IsNullOrWhiteSpace($PathValue)) {
        throw "$ParameterName must not be empty or whitespace."
    }
    if ($PathValue -match '[\x00-\x1F;"''`$|&<>]') {
        throw "$ParameterName contains disallowed CDB/shell metacharacters or control characters: $PathValue"
    }
}

function Format-WindowsArg {
    param(
        [AllowEmptyString()]
        [string]$Arg
    )
    if ($Arg.Length -eq 0) {
        return '""'
    }
    if ($Arg -notmatch '[\s"]') {
        return $Arg
    }
    # Standard CommandLineToArgvW / MSVC CRT quoting:
    # double backslashes preceding a quote, escape the quote, and double trailing backslashes.
    $escaped = [regex]::Replace($Arg, '(\\*)"', '$1$1\"')
    $escaped = [regex]::Replace($escaped, '(\\+)$', '$1$1')
    return '"' + $escaped + '"'
}

Assert-SafeToolPath -PathValue $BinaryPath -ParameterName '-BinaryPath'
Assert-SafeToolPath -PathValue $LogDir -ParameterName '-LogDir'
if ($RunUnderCdb) {
    Assert-SafeToolPath -PathValue $CdbPath -ParameterName '-CdbPath'
}

if (-not (Test-Path -LiteralPath $BinaryPath)) {
    throw "ctsTraffic binary not found: $BinaryPath"
}
if ($RunUnderCdb -and -not (Test-Path -LiteralPath $CdbPath)) {
    throw "cdb.exe not found at -CdbPath: $CdbPath"
}

New-Item -ItemType Directory -Force -Path $LogDir | Out-Null

# 16 distinct local loopback IPs multiply ephemeral 4-tuples by 16x with zero HKLM edits.
# ctsTraffic expects repeated -Bind:<ip> arguments (one per address).
$bindArgs = @(2..17 | ForEach-Object { "-Bind:127.0.0.$_" })

function Stop-ProcessTreeSafe {
    param([System.Diagnostics.Process]$Proc)
    if ($null -eq $Proc) { return }
    try {
        if (-not $Proc.HasExited) {
            Stop-Process -Id $Proc.Id -Force -ErrorAction SilentlyContinue
            $null = $Proc.WaitForExit(5000)
        }
    } catch {
        # Best-effort cleanup in finally block.
    }
}

function Start-TrackedProcess {
    param(
        [string]$ExePath,
        [string[]]$ArgList,
        [string]$StdOutPath,
        [string]$StdErrPath,
        [switch]$UnderCdb,
        [string]$DumpPath
    )

    $launchExe = $ExePath
    $launchArgs = $ArgList

    if ($UnderCdb) {
        Assert-SafeToolPath -PathValue $DumpPath -ParameterName 'DumpPath'
        $cdbScript = "$DumpPath.cdb"
        $escapedDump = $DumpPath.Replace('\', '\\')
        @(
            "sxe -c `".dump /ma \`"$escapedDump\`"; ~*kn; q`" av"
            "sxe -c `".dump /ma \`"$escapedDump\`"; ~*kn; q`" vs"
            "sxe -c `".dump /ma \`"$escapedDump\`"; ~*kn; q`" sbo"
            "g"
        ) | Set-Content -LiteralPath $cdbScript -Encoding ASCII
        $launchExe = $CdbPath
        $launchArgs = @('-G', '-cf', $cdbScript, $ExePath) + $ArgList
    }

    $quotedArgs = ($launchArgs | ForEach-Object { Format-WindowsArg -Arg $_ }) -join ' '

    # Direct OS file redirection avoids PowerShell Register-ObjectEvent pipe backpressure
    # while WaitForExit blocks the main runspace.
    $proc = Start-Process -FilePath $launchExe `
        -ArgumentList $quotedArgs `
        -PassThru `
        -NoNewWindow `
        -RedirectStandardOutput $StdOutPath `
        -RedirectStandardError $StdErrPath
    # Cache the native process handle immediately so ExitCode is populated reliably
    # in Windows PowerShell 5.1 as well as PowerShell 7+.
    $null = $proc.Handle

    return [pscustomobject]@{
        Process  = $proc
        StdOut   = $StdOutPath
        StdErr   = $StdErrPath
        DumpPath = $DumpPath
    }
}

function Close-TrackedProcess {
    param([pscustomobject]$Tracked)
    if ($null -eq $Tracked) { return }
    Stop-ProcessTreeSafe -Proc $Tracked.Process
    try { $Tracked.Process.Dispose() } catch {}
}

function Wait-TcpPortListening {
    param([int]$ListenPort, [int]$WaitMs = 15000)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $WaitMs) {
        $listeners = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners()
        if ($listeners | Where-Object { $_.Port -eq $ListenPort }) {
            return $true
        }
        Start-Sleep -Milliseconds 100
    }
    return $false
}

function Parse-ConnectionStats {
    param([string]$LogText)
    # ctsTraffic prints:
    #   SuccessfulConnections [10240]   NetworkErrors [0]   ProtocolErrors [0]
    $m = [regex]::Match($LogText, 'SuccessfulConnections\s*\[(\d+)\]\s+NetworkErrors\s*\[(\d+)\]\s+ProtocolErrors\s*\[(\d+)\]')
    if ($m.Success) {
        return [pscustomobject]@{
            Completed      = [long]$m.Groups[1].Value
            NetworkErrors  = [long]$m.Groups[2].Value
            ProtocolErrors = [long]$m.Groups[3].Value
        }
    }
    # Fallback: parse last status table line: TimeSlice SendBps RecvBps In-Flight Completed NetError DataError
    $rows = [regex]::Matches($LogText, '(?m)^\s*\d+\.\d+\s+\d+\s+\d+\s+\d+\s+(\d+)\s+(\d+)\s+(\d+)\s*$')
    if ($rows.Count -gt 0) {
        $last = $rows[$rows.Count - 1]
        return [pscustomobject]@{
            Completed      = [long]$last.Groups[1].Value
            NetworkErrors  = [long]$last.Groups[2].Value
            ProtocolErrors = [long]$last.Groups[3].Value
        }
    }
    return [pscustomobject]@{
        Completed      = -1L
        NetworkErrors  = -1L
        ProtocolErrors = -1L
    }
}

function Invoke-ChurnModeTest {
    param(
        [string]$InlineMode,
        [int]$ModePort
    )

    $expectedConnections = [long]$ConcurrentConnections * $Iterations
    $tag = "inline-$InlineMode"
    $srvOut = Join-Path $LogDir "churn-$tag-server-stdout.log"
    $srvErr = Join-Path $LogDir "churn-$tag-server-stderr.log"
    $cliOut = Join-Path $LogDir "churn-$tag-client-stdout.log"
    $cliErr = Join-Path $LogDir "churn-$tag-client-stderr.log"
    $srvDump = Join-Path $LogDir "churn-$tag-server.dmp"
    $cliDump = Join-Path $LogDir "churn-$tag-client.dmp"

    $serverArgs = @(
        "-Listen:127.0.0.1",
        "-Port:$ModePort",
        "-Pattern:duplex",
        "-Transfer:$TransferBytes",
        "-Buffer:$TransferBytes",
        "-InlineCompletions:$InlineMode",
        "-ServerExitLimit:$expectedConnections",
        "-StatusUpdate:2000",
        "-ConsoleVerbosity:1"
    )

    $clientArgs = @(
        "-Target:127.0.0.1",
        "-Port:$ModePort"
    ) + $bindArgs + @(
        "-PortScalability:on",
        "-Pattern:duplex",
        "-Transfer:$TransferBytes",
        "-Buffer:$TransferBytes",
        "-Connections:$ConcurrentConnections",
        "-Iterations:$Iterations",
        "-ThrottleConnections:0",
        "-Shutdown:rude",
        "-InlineCompletions:$InlineMode",
        "-StatusUpdate:2000",
        "-ConsoleVerbosity:1"
    )

    $server = $null
    $client = $null
    $sw = [System.Diagnostics.Stopwatch]::StartNew()

    try {
        Write-Host "[$Flavor] Starting AcceptEx churn stress (-InlineCompletions:$InlineMode, $ConcurrentConnections concurrent x $Iterations iters = $expectedConnections conns) on 127.0.0.1:$ModePort..."
        $server = Start-TrackedProcess -ExePath $BinaryPath -ArgList $serverArgs -StdOutPath $srvOut -StdErrPath $srvErr -UnderCdb:$RunUnderCdb -DumpPath $srvDump

        if (-not (Wait-TcpPortListening -ListenPort $ModePort -WaitMs 15000)) {
            throw "Server failed to bind/listen on 127.0.0.1:$ModePort within 15s (mode=$InlineMode)."
        }

        $client = Start-TrackedProcess -ExePath $BinaryPath -ArgList $clientArgs -StdOutPath $cliOut -StdErrPath $cliErr -UnderCdb:$RunUnderCdb -DumpPath $cliDump

        $clientExited = $client.Process.WaitForExit($TimeoutSeconds * 1000)
        if (-not $clientExited) {
            throw "Client timed out after ${TimeoutSeconds}s (mode=$InlineMode). Possible AcceptEx refill/closing hang!"
        }
        $clientExitCode = $client.Process.ExitCode
        if ($clientExitCode -ne 0) {
            throw "Client exited early with non-zero code $clientExitCode (mode=$InlineMode). See $cliOut / $cliErr"
        }

        $serverExited = $server.Process.WaitForExit(30000)
        if (-not $serverExited) {
            throw "Server hung and did not exit within 30s after client finished (expected $expectedConnections connections, mode=$InlineMode)."
        }
        $serverExitCode = $server.Process.ExitCode
        $sw.Stop()

        Start-Sleep -Milliseconds 250
    } finally {
        Close-TrackedProcess -Tracked $client
        Close-TrackedProcess -Tracked $server
    }

    if ($RunUnderCdb) {
        if (Test-Path -LiteralPath $srvDump) {
            throw "Server crash/AppVerifier minidump generated: $srvDump (mode=$InlineMode)"
        }
        if (Test-Path -LiteralPath $cliDump) {
            throw "Client crash/AppVerifier minidump generated: $cliDump (mode=$InlineMode)"
        }
    }

    $cliContent = (Get-Content -LiteralPath $cliOut -Raw -ErrorAction SilentlyContinue) + "`n" + (Get-Content -LiteralPath $cliErr -Raw -ErrorAction SilentlyContinue)
    $srvContent = (Get-Content -LiteralPath $srvOut -Raw -ErrorAction SilentlyContinue) + "`n" + (Get-Content -LiteralPath $srvErr -Raw -ErrorAction SilentlyContinue)

    if ($clientExitCode -ne 0) {
        throw "Client exited with non-zero code $clientExitCode (mode=$InlineMode). See $cliOut / $cliErr"
    }
    if ($serverExitCode -ne 0) {
        throw "Server exited with non-zero code $serverExitCode (mode=$InlineMode). See $srvOut / $srvErr"
    }

    $cliStats = Parse-ConnectionStats -LogText $cliContent
    $srvStats = Parse-ConnectionStats -LogText $srvContent
    $cliCompleted = $cliStats.Completed
    $srvCompleted = $srvStats.Completed

    if ($cliCompleted -lt $expectedConnections) {
        throw "Client completed connections ($cliCompleted) < expected ($expectedConnections) in mode=$InlineMode. See $cliOut"
    }
    if ($srvCompleted -lt $expectedConnections) {
        throw "Server completed connections ($srvCompleted) < expected ($expectedConnections) in mode=$InlineMode. See $srvOut"
    }
    if ($cliStats.NetworkErrors -ne 0 -or $cliStats.ProtocolErrors -ne 0) {
        throw "Client reported errors (Net=$($cliStats.NetworkErrors), Proto=$($cliStats.ProtocolErrors)) in mode=$InlineMode. See $cliOut / $cliErr"
    }
    if ($srvStats.NetworkErrors -ne 0 -or $srvStats.ProtocolErrors -ne 0) {
        throw "Server reported errors (Net=$($srvStats.NetworkErrors), Proto=$($srvStats.ProtocolErrors)) in mode=$InlineMode. See $srvOut / $srvErr"
    }

    $cps = if ($sw.Elapsed.TotalSeconds -gt 0) { [math]::Round($expectedConnections / $sw.Elapsed.TotalSeconds, 1) } else { 0 }
    Write-Host ("  PASS [-InlineCompletions:{0}] completed(S/C)={1}/{2} (expected={3}), elapsed={4:F2}s, throughput={5} conn/s" -f `
        $InlineMode, $srvCompleted, $cliCompleted, $expectedConnections, $sw.Elapsed.TotalSeconds, $cps)

    return [pscustomobject]@{
        InlineMode          = $InlineMode
        ServerExitCode      = $serverExitCode
        ClientExitCode      = $clientExitCode
        ServerCompleted     = $srvCompleted
        ClientCompleted     = $cliCompleted
        ExpectedConnections = $expectedConnections
        ElapsedSeconds      = [math]::Round($sw.Elapsed.TotalSeconds, 2)
        ConnectionsPerSec   = $cps
        ClientLog           = $cliOut
        ServerLog           = $srvOut
    }
}

$results = @()
$failed = $false
try {
    $results += Invoke-ChurnModeTest -InlineMode 'on'  -ModePort $Port
    $results += Invoke-ChurnModeTest -InlineMode 'off' -ModePort ($Port + 1)
} catch {
    $failed = $true
    Write-Error $_
}

Write-Host ""
Write-Host "=== AcceptEx Churn Stress Summary ($Flavor) ==="
Write-Host "Binary : $BinaryPath"
Write-Host "LogDir : $LogDir"
foreach ($r in $results) {
    Write-Host ("  InlineCompletions={0,-3} | Exit(S/C)={1}/{2} | Completed(S/C)={3}/{4} | Elapsed={5}s | CPS={6}" -f `
        $r.InlineMode, $r.ServerExitCode, $r.ClientExitCode, $r.ServerCompleted, $r.ClientCompleted, $r.ElapsedSeconds, $r.ConnectionsPerSec)
}

if ($failed -or $results.Count -ne 2) {
    Write-Host "RESULT: FAIL"
    exit 1
}

Write-Host "RESULT: PASS"
exit 0
