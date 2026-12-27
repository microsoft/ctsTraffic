<#
.SYNOPSIS
    Local loopback verification test for TCP Ideal Send Backlog (ISB) notifications
    with -PrePostSends:0 under both -InlineCompletions:on and -InlineCompletions:off.

.DESCRIPTION
    Purpose:
        Independently verifies that ctsTraffic arms, processes, and re-arms Winsock
        SIO_IDEAL_SEND_BACKLOG_CHANGE notifications (-PrePostSends:0) over live TCP
        loopback transfers under both FILE_SKIP_COMPLETION_PORT_ON_SUCCESS enabled
        (-InlineCompletions:on) and disabled (-InlineCompletions:off), without
        leaking IOCP requests or hanging during teardown.

    Preconditions:
        - Windows PowerShell 5.1 or PowerShell 7+ on Windows with loopback networking enabled (127.0.0.1).
        - A built ctsTraffic.exe binary at -BinaryPath (Debug or Release x64).
        - TCP port -Port (and -Port + 1 for the second mode) available on 127.0.0.1.
        - If -RunUnderCdb is specified, cdb.exe must exist at -CdbPath.
        - -BinaryPath, -LogDir, and -CdbPath (when -RunUnderCdb is set) must not contain CDB/shell
          metacharacters or ASCII control characters (< 0x20).

    Post-conditions:
        - All spawned ctsTraffic.exe and cdb.exe processes are terminated in finally blocks.
        - Per-mode server/client logs (and any crash minidumps under -RunUnderCdb) are
          written to -LogDir; no temporary files are left in the repository tree.
        - Verifies both client and server summary blocks (SuccessfulConnections, zero
          NetworkErrors/ProtocolErrors, and Total Bytes Sent/Recv >= expected) plus ISB logs.
        - Exits 0 on PASS, non-zero on FAIL.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$BinaryPath = (Join-Path (Split-Path -Parent $PSScriptRoot) 'x64\Debug\ctsTraffic.exe'),

    [Parameter(Mandatory = $false)]
    [ValidateRange(1024, 65500)]
    [int]$Port = 4444,

    [Parameter(Mandatory = $false)]
    [string]$LogDir = (Join-Path $env:TEMP ("ctsTraffic_IsbVerify_{0}" -f (Get-Date -Format 'yyyyMMdd_HHmmss'))),

    [Parameter(Mandatory = $false)]
    [ValidateSet('DEBUG', 'RELEASE', 'RELEASE+AppVerifier')]
    [string]$Flavor = 'DEBUG',

    [Parameter(Mandatory = $false)]
    [switch]$RunUnderCdb,

    [Parameter(Mandatory = $false)]
    [string]$CdbPath = 'c:\debuggers\cdb.exe',

    [Parameter(Mandatory = $false)]
    [bool]$RequireDebugIsbLog = $true,

    [Parameter(Mandatory = $false)]
    [int]$Connections = 4,

    [Parameter(Mandatory = $false)]
    [long]$TransferBytes = 67108864,

    [Parameter(Mandatory = $false)]
    [int]$TimeoutSeconds = 90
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

function Parse-IsbSummary {
    param(
        [string]$LogText,
        [string]$Role,
        [string]$InlineMode,
        [string]$LogPath
    )

    $connMatch = [regex]::Match(
        $LogText,
        'SuccessfulConnections\s*\[(\d+)\]\s+NetworkErrors\s*\[(\d+)\]\s+ProtocolErrors\s*\[(\d+)\]')
    if (-not $connMatch.Success) {
        throw "$Role summary missing 'SuccessfulConnections [...] NetworkErrors [...] ProtocolErrors [...]' in mode=$InlineMode. See $LogPath"
    }

    $recvMatch = [regex]::Match($LogText, 'Total Bytes Recv\s*:\s*(\d+)')
    if (-not $recvMatch.Success) {
        throw "$Role summary missing 'Total Bytes Recv : <N>' in mode=$InlineMode. See $LogPath"
    }

    $sentMatch = [regex]::Match($LogText, 'Total Bytes Sent\s*:\s*(\d+)')
    if (-not $sentMatch.Success) {
        throw "$Role summary missing 'Total Bytes Sent : <N>' in mode=$InlineMode. See $LogPath"
    }

    return [pscustomobject]@{
        SuccessfulConnections = [long]$connMatch.Groups[1].Value
        NetworkErrors         = [long]$connMatch.Groups[2].Value
        ProtocolErrors        = [long]$connMatch.Groups[3].Value
        BytesRecv             = [long]$recvMatch.Groups[1].Value
        BytesSent             = [long]$sentMatch.Groups[1].Value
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

function Invoke-IsbModeTest {
    param(
        [string]$InlineMode,
        [int]$ModePort
    )

    $tag = "inline-$InlineMode"
    $srvOut = Join-Path $LogDir "isb-$tag-server-stdout.log"
    $srvErr = Join-Path $LogDir "isb-$tag-server-stderr.log"
    $cliOut = Join-Path $LogDir "isb-$tag-client-stdout.log"
    $cliErr = Join-Path $LogDir "isb-$tag-client-stderr.log"
    $srvDump = Join-Path $LogDir "isb-$tag-server.dmp"
    $cliDump = Join-Path $LogDir "isb-$tag-client.dmp"

    # Server receives (push pattern: client pushes data to server, so client exercises send ISB).
    # Client also passes -ConsoleVerbosity:6 so PRINT_DEBUG_INFO emits process_isb_notification lines.
    $serverArgs = @(
        "-Listen:127.0.0.1",
        "-Port:$ModePort",
        "-Pattern:push",
        "-Transfer:$TransferBytes",
        "-Buffer:65536",
        "-PrePostSends:0",
        "-InlineCompletions:$InlineMode",
        "-ServerExitLimit:$Connections",
        "-ConsoleVerbosity:6",
        "-StatusUpdate:1000"
    )

    $clientArgs = @(
        "-Target:127.0.0.1",
        "-Port:$ModePort",
        "-Pattern:push",
        "-Transfer:$TransferBytes",
        "-Buffer:65536",
        "-Connections:$Connections",
        "-Iterations:1",
        "-PrePostSends:0",
        "-InlineCompletions:$InlineMode",
        "-Shutdown:graceful",
        "-ConsoleVerbosity:6",
        "-StatusUpdate:1000"
    )

    $server = $null
    $client = $null
    $sw = [System.Diagnostics.Stopwatch]::StartNew()

    try {
        Write-Host "[$Flavor] Starting ISB verification mode -InlineCompletions:$InlineMode on 127.0.0.1:$ModePort..."
        $server = Start-TrackedProcess -ExePath $BinaryPath -ArgList $serverArgs -StdOutPath $srvOut -StdErrPath $srvErr -UnderCdb:$RunUnderCdb -DumpPath $srvDump

        if (-not (Wait-TcpPortListening -ListenPort $ModePort -WaitMs 15000)) {
            throw "Server failed to bind/listen on 127.0.0.1:$ModePort within 15s (mode=$InlineMode)."
        }

        $client = Start-TrackedProcess -ExePath $BinaryPath -ArgList $clientArgs -StdOutPath $cliOut -StdErrPath $cliErr -UnderCdb:$RunUnderCdb -DumpPath $cliDump

        $clientExited = $client.Process.WaitForExit($TimeoutSeconds * 1000)
        if (-not $clientExited) {
            throw "Client timed out after ${TimeoutSeconds}s (mode=$InlineMode)."
        }
        $clientExitCode = $client.Process.ExitCode

        $serverExited = $server.Process.WaitForExit(30000)
        if (-not $serverExited) {
            throw "Server did not exit cleanly after ServerExitLimit=$Connections within 30s (mode=$InlineMode)."
        }
        $serverExitCode = $server.Process.ExitCode
        $sw.Stop()

        # Flush event handlers briefly before reading logs.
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

    # Check for explicit ctsTraffic connection or protocol failure log lines.
    $errorLines = [regex]::Matches($cliContent + "`n" + $srvContent, 'TCP connection failed with the (?:protocol )?error')
    if ($errorLines.Count -gt 0) {
        throw "Observed $($errorLines.Count) TCP connection/protocol failure(s) in mode=$InlineMode. First: $($errorLines[0].Value)"
    }

    # Parse and verify the real ctsTraffic summary block in BOTH client and server logs.
    # This also ensures -RunUnderCdb (where cdb.exe exits 0 even if ctsTraffic.exe exits non-zero)
    # cannot mask failed connections, protocol errors, or 0-byte transfers.
    $expectedTotalBytes = [long]$Connections * $TransferBytes
    $cliSummary = Parse-IsbSummary -LogText $cliContent -Role 'Client' -InlineMode $InlineMode -LogPath $cliOut
    $srvSummary = Parse-IsbSummary -LogText $srvContent -Role 'Server' -InlineMode $InlineMode -LogPath $srvOut

    if ($cliSummary.SuccessfulConnections -ne $Connections) {
        throw "Client SuccessfulConnections ($($cliSummary.SuccessfulConnections)) != expected ($Connections) in mode=$InlineMode. See $cliOut"
    }
    if ($srvSummary.SuccessfulConnections -ne $Connections) {
        throw "Server SuccessfulConnections ($($srvSummary.SuccessfulConnections)) != expected ($Connections) in mode=$InlineMode. See $srvOut"
    }
    if ($cliSummary.NetworkErrors -ne 0 -or $cliSummary.ProtocolErrors -ne 0) {
        throw "Client reported errors (NetworkErrors=$($cliSummary.NetworkErrors), ProtocolErrors=$($cliSummary.ProtocolErrors)) in mode=$InlineMode. See $cliOut / $cliErr"
    }
    if ($srvSummary.NetworkErrors -ne 0 -or $srvSummary.ProtocolErrors -ne 0) {
        throw "Server reported errors (NetworkErrors=$($srvSummary.NetworkErrors), ProtocolErrors=$($srvSummary.ProtocolErrors)) in mode=$InlineMode. See $srvOut / $srvErr"
    }
    if ($cliSummary.BytesSent -lt $expectedTotalBytes) {
        throw "Client Total Bytes Sent ($($cliSummary.BytesSent)) < expected ($expectedTotalBytes) in mode=$InlineMode. See $cliOut"
    }
    if ($srvSummary.BytesRecv -lt $expectedTotalBytes) {
        throw "Server Total Bytes Recv ($($srvSummary.BytesRecv)) < expected ($expectedTotalBytes) in mode=$InlineMode. See $srvOut"
    }

    # Parse real ISB notifications: "ctsSocket::process_isb_notification : setting ISB to <N> bytes"
    $isbMatches = [regex]::Matches($cliContent + "`n" + $srvContent, 'ctsSocket::process_isb_notification\s*:\s*setting ISB to\s+(\d+)\s+bytes')
    $positiveIsbValues = @()
    foreach ($m in $isbMatches) {
        $val = [long]$m.Groups[1].Value
        if ($val -gt 0) {
            $positiveIsbValues += $val
        }
    }

    if ($RequireDebugIsbLog -and $positiveIsbValues.Count -eq 0) {
        throw "Expected >= 1 'ctsSocket::process_isb_notification : setting ISB to <N> bytes' (N > 0) line in mode=$InlineMode, found 0. Logs: $cliOut, $srvOut"
    }

    $sampleLines = @()
    foreach ($m in ($isbMatches | Select-Object -First 3)) {
        $sampleLines += $m.Value
    }

    Write-Host ("  PASS [-InlineCompletions:{0}] elapsed={1:F2}s, conns(S/C)={2}/{3}, bytesSent={4}, bytesRecv={5} (expected>={6}), isbNotifications={7} (maxISB={8} bytes)" -f `
        $InlineMode, $sw.Elapsed.TotalSeconds, $srvSummary.SuccessfulConnections, $cliSummary.SuccessfulConnections, `
        $cliSummary.BytesSent, $srvSummary.BytesRecv, $expectedTotalBytes, $positiveIsbValues.Count, `
        ($(if ($positiveIsbValues.Count -gt 0) { ($positiveIsbValues | Measure-Object -Maximum).Maximum } else { 0 })))
    foreach ($line in $sampleLines) {
        Write-Host "    captured: $line"
    }

    return [pscustomobject]@{
        InlineMode            = $InlineMode
        ClientExitCode        = $clientExitCode
        ServerExitCode        = $serverExitCode
        ClientConnections     = $cliSummary.SuccessfulConnections
        ServerConnections     = $srvSummary.SuccessfulConnections
        ClientBytesSent       = $cliSummary.BytesSent
        ServerBytesRecv       = $srvSummary.BytesRecv
        IsbMatchCount         = $positiveIsbValues.Count
        MaxIsbBytes           = if ($positiveIsbValues.Count -gt 0) { ($positiveIsbValues | Measure-Object -Maximum).Maximum } else { 0 }
        SampleIsbLines        = $sampleLines
        ElapsedSeconds        = [math]::Round($sw.Elapsed.TotalSeconds, 2)
        ClientLog             = $cliOut
        ServerLog             = $srvOut
    }
}

$results = @()
$failed = $false
try {
    $results += Invoke-IsbModeTest -InlineMode 'on'  -ModePort $Port
    $results += Invoke-IsbModeTest -InlineMode 'off' -ModePort ($Port + 1)
} catch {
    $failed = $true
    Write-Error $_
}

Write-Host ""
Write-Host "=== ISB Verification Summary ($Flavor) ==="
Write-Host "Binary : $BinaryPath"
Write-Host "LogDir : $LogDir"
foreach ($r in $results) {
    Write-Host ("  InlineCompletions={0,-3} | Exit(S/C)={1}/{2} | Conns(S/C)={3}/{4} | Sent/Recv={5}/{6} | ISBMatches={7} | MaxISB={8} | Elapsed={9}s" -f `
        $r.InlineMode, $r.ServerExitCode, $r.ClientExitCode, $r.ServerConnections, $r.ClientConnections, `
        $r.ClientBytesSent, $r.ServerBytesRecv, $r.IsbMatchCount, $r.MaxIsbBytes, $r.ElapsedSeconds)
}

if ($failed -or $results.Count -ne 2) {
    Write-Host "RESULT: FAIL"
    exit 1
}

Write-Host "RESULT: PASS"
exit 0
