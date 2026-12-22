<#
.SYNOPSIS
    Executable-level runtime tests for paced (delayed) sends: -RateLimit and -BurstCount/-BurstDelay.

.DESCRIPTION
    Purpose:
      Standalone loopback runtime test runner executing 12 server/client cases across
      all three IO models (iocp, readwritefile, rioiocp) on 127.0.0.1 (-ServerExitLimit:1,
      -Connections:1 -Iterations:1) to verify pacing timing and data integrity outside a
      debugger:
      - R1-<io> (-RateLimit:100000 -RateLimitPeriod:100, -Buffer:10000, -Transfer:400000):
        budget per quantum is 10000 bytes (40 sends -> 3900 ms nominal; lower bound
        3800 ms allowing one quantum for initial alignment).
      - R2-<io> (-BurstCount:2 -BurstDelay:500, -Buffer:1000, -Transfer:10000):
        10 sends = 5 bursts; asserts client elapsed time >= 2000 ms.
      - R3-prepostsends & R3-duplex (iocp): verifies completion within timeout for
        -PrePostSends:2 with a rate and bidirectional Duplex rate limiting.
      - R4-<io> & R4-rioiocp-defaultposts: Duplex with rate limit on both peers,
        -Verify:data, -Buffer:4096 (non-multiple of 10000 B quantum), and -PrePostSends:2
        (or default ISB/pre-posts for R4-rioiocp-defaultposts) so receive completions
        interleave with delayed sends and any reordering fails data verification.

    Preconditions:
      - Windows PowerShell 5.1 or PowerShell 7+ (uses Process.Kill($true) on PS 7+ and
        taskkill.exe /F /T fallback on PS 5.1); no elevation required.
      - Built x64 ctsTraffic.exe at <repoRoot>\x64\<Configuration>\ctsTraffic.exe
        (-Configuration is Release by default, or Debug; throws if missing).
      - Ephemeral 127.0.0.1 TCP ports available and IPGlobalProperties.GetActiveTcpListeners()
        accessible for non-intrusive server-readiness polling.
      - Must be run without CDB attached so wall-clock elapsed measurements reflect
        uninstrumented pacing.

    Post-conditions:
      - Prints per-case progress lines, a formatted summary table (Case, Result, ElapsedMs,
        MinMs, Name, Detail), and pass count to stdout.
      - Creates -LogDirectory (default <repoRoot>\x64\PacingRuntimeTest\<Configuration>)
        and persistently writes <CaseId>.server.{stdout,stderr}.txt and (when launched)
        <CaseId>.client.{stdout,stderr}.txt.
      - Waits up to -TimeoutSeconds (default 60) for client and 10 s after client exit
        for server, killing timed-out process trees and disposing all Process objects in
        finally.
      - Exit code 0 if all selected cases pass (both peers exit 0, empty stderr, and
        elapsed >= MinMs), or 1 if any case fails.

.PARAMETER Configuration
    Build configuration of the x64 ctsTraffic.exe to run: Debug or Release.

.PARAMETER TimeoutSeconds
    External timeout per process; the process tree is killed if it is exceeded.

.PARAMETER LogDirectory
    Folder for per-case stdout/stderr captures. Also used as the child's working directory.

.PARAMETER CaseId
    Optional case IDs (for example R1-iocp, R3-duplex) to run instead of every case.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File TestScripts\ctsTraffic_PacingRuntimeTest.ps1 -Configuration Release
#>
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string] $Configuration = 'Release',
    [int] $TimeoutSeconds = 60,
    [string] $LogDirectory,
    [string[]] $CaseId
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $repoRoot "x64\$Configuration\ctsTraffic.exe"
if (-not (Test-Path -LiteralPath $exe)) {
    throw "ctsTraffic.exe not found: $exe"
}
if (-not $LogDirectory) {
    $LogDirectory = Join-Path $repoRoot "x64\PacingRuntimeTest\$Configuration"
}
New-Item -ItemType Directory -Force -Path $LogDirectory | Out-Null

$rate = @('-RateLimit:100000', '-RateLimitPeriod:100')

$cases = [System.Collections.Generic.List[hashtable]]::new()
foreach ($io in 'iocp', 'readwritefile', 'rioiocp') {
    $cases.Add(@{ Id = "R1-$io"; Name = "$io RateLimit 100000 B/s, 40 sends of one quantum each"
        Both = @("-IO:$io", '-Buffer:10000', '-Transfer:400000'); Client = $rate; Server = @()
        MinMs = 3800 })
    $cases.Add(@{ Id = "R2-$io"; Name = "$io BurstCount 2 BurstDelay 500, 10 sends"
        Both = @("-IO:$io", '-Buffer:1000', '-Transfer:10000'); Client = @('-BurstCount:2', '-BurstDelay:500'); Server = @()
        MinMs = 2000 })
    $cases.Add(@{ Id = "R4-$io"; Name = "$io Duplex RateLimit on both sides with -Verify:data -Buffer:4096 -PrePostSends:2"
        Both = @("-IO:$io", '-Pattern:Duplex', '-Buffer:4096', '-Transfer:204800', '-Verify:data', '-PrePostSends:2') + $rate; Client = @(); Server = @()
        MinMs = 0 })
}
$cases.Add(@{ Id = 'R4-rioiocp-defaultposts'; Name = 'rioiocp Duplex RateLimit on both sides with -Verify:data -Buffer:4096, default ISB/pre-posts'
    Both = @('-IO:rioiocp', '-Pattern:Duplex', '-Buffer:4096', '-Transfer:204800', '-Verify:data') + $rate; Client = @(); Server = @()
    MinMs = 0 })
$cases.Add(@{ Id = 'R3-prepostsends'; Name = 'iocp RateLimit with -PrePostSends:2 completes'
    Both = @('-IO:iocp', '-Buffer:10000', '-Transfer:200000'); Client = $rate + @('-PrePostSends:2'); Server = @()
    MinMs = 0 })
$cases.Add(@{ Id = 'R3-duplex'; Name = 'iocp -Pattern:Duplex with RateLimit on both sides completes'
    Both = @('-IO:iocp', '-Pattern:Duplex', '-Buffer:10000', '-Transfer:200000'); Client = $rate; Server = $rate
    MinMs = 0 })

if ($CaseId) {
    $cases = @($cases | Where-Object { $CaseId -contains $_.Id })
}

function Get-FreeLoopbackPort {
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    try {
        $listener.Start()
        return ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
    }
    finally {
        $listener.Stop()
    }
}

function Stop-ProcessTree {
    param([System.Diagnostics.Process] $Process)
    try {
        # Process.Kill(bool) exists only on .NET Core 3.0+ (PowerShell 7); fall back to taskkill /T.
        if ($Process.GetType().GetMethod('Kill', [type[]]@([bool]))) { $Process.Kill($true) }
        else { & taskkill.exe /F /T /PID $Process.Id 2>&1 | Out-Null }
    }
    catch { }
}

function Start-CtsTraffic {
    param([string[]] $Arguments)

    $psi = [System.Diagnostics.ProcessStartInfo]::new($exe)
    $psi.Arguments = $Arguments -join ' '
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.WorkingDirectory = $LogDirectory

    $process = [System.Diagnostics.Process]::new()
    $process.StartInfo = $psi
    [void]$process.Start()
    return [pscustomobject]@{
        Process    = $process
        StdoutTask = $process.StandardOutput.ReadToEndAsync()
        StderrTask = $process.StandardError.ReadToEndAsync()
    }
}

function Wait-CtsTraffic {
    param($Run, [int] $TimeoutMs)

    $process = $Run.Process
    $timedOut = $false
    try {
        if (-not $process.WaitForExit([Math]::Max($TimeoutMs, 0))) {
            $timedOut = $true
            Stop-ProcessTree $process
            [void]$process.WaitForExit(5000)
        }
        else {
            # flush the async readers
            $process.WaitForExit()
        }
        return [pscustomobject]@{
            ExitCode = if ($timedOut) { $null } else { $process.ExitCode }
            TimedOut = $timedOut
            Stdout   = $Run.StdoutTask.GetAwaiter().GetResult()
            Stderr   = $Run.StderrTask.GetAwaiter().GetResult()
        }
    }
    finally {
        if (-not $process.HasExited) {
            Stop-ProcessTree $process
        }
        $process.Dispose()
    }
}

# waits until the server is listening without connecting to it (a probe connection would count toward -ServerExitLimit)
function Wait-Listening {
    param([int] $Port, [System.Diagnostics.Process] $Process)
    $deadline = [DateTime]::UtcNow.AddSeconds(10)
    while ([DateTime]::UtcNow -lt $deadline -and -not $Process.HasExited) {
        $listeners = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners()
        if ($listeners | Where-Object { $_.Port -eq $Port }) { return $true }
        Start-Sleep -Milliseconds 50
    }
    return $false
}

function Test-Output {
    param([string] $Role, $Result, [System.Collections.Generic.List[string]] $Failures)
    if ($Result.TimedOut) {
        $Failures.Add("$Role timed out")
        return
    }
    if ($Result.ExitCode -ne 0) { $Failures.Add("$Role exit code $($Result.ExitCode), expected 0") }
    if ($Result.Stderr.Trim()) { $Failures.Add("$Role stderr: '$(($Result.Stderr.Trim() -split "`r?`n")[0])'") }
}

$results = foreach ($case in $cases) {
    $port = Get-FreeLoopbackPort
    $serverArgs = @('-Listen:127.0.0.1', "-Port:$port", '-ServerExitLimit:1') + $case.Both + $case.Server
    $clientArgs = @('-Target:127.0.0.1', "-Port:$port", '-Connections:1', '-Iterations:1') + $case.Both + $case.Client
    $failures = [System.Collections.Generic.List[string]]::new()

    $server = Start-CtsTraffic -Arguments $serverArgs
    $elapsedMs = $null
    $client = $null
    if (Wait-Listening -Port $port -Process $server.Process) {
        $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
        $clientRun = Start-CtsTraffic -Arguments $clientArgs
        $client = Wait-CtsTraffic -Run $clientRun -TimeoutMs ($TimeoutSeconds * 1000)
        $elapsedMs = $stopwatch.ElapsedMilliseconds
    }
    else {
        $failures.Add('server never started listening')
    }
    # the server gets 10 s after the client exits to finish its one connection
    $serverResult = Wait-CtsTraffic -Run $server -TimeoutMs ($(if ($client) { 10000 } else { 0 }))

    if ($client) {
        Test-Output -Role 'client' -Result $client -Failures $failures
        if (-not $client.TimedOut -and $elapsedMs -lt $case.MinMs) {
            $failures.Add("elapsed $elapsedMs ms < lower bound $($case.MinMs) ms")
        }
        Test-Output -Role 'server' -Result $serverResult -Failures $failures
    }

    $logBase = Join-Path $LogDirectory $case.Id
    Set-Content -LiteralPath "$logBase.server.stdout.txt" -Value $serverResult.Stdout
    Set-Content -LiteralPath "$logBase.server.stderr.txt" -Value $serverResult.Stderr
    if ($client) {
        Set-Content -LiteralPath "$logBase.client.stdout.txt" -Value $client.Stdout
        Set-Content -LiteralPath "$logBase.client.stderr.txt" -Value $client.Stderr
    }

    $row = [pscustomobject]@{
        Case      = $case.Id
        Result    = if ($failures.Count -eq 0) { 'PASS' } else { 'FAIL' }
        ElapsedMs = $elapsedMs
        MinMs     = $case.MinMs
        Name      = $case.Name
        Detail    = $failures -join '; '
    }
    Write-Host ("{0} {1} ({2} ms) {3}" -f $row.Result, $row.Case, $row.ElapsedMs, $row.Detail)
    $row
}

$results | Format-Table Case, Result, ElapsedMs, MinMs, Name, Detail -AutoSize -Wrap | Out-String -Width 400 | Write-Host
$failed = @($results | Where-Object Result -ne 'PASS').Count
Write-Host ("{0}: {1} of {2} cases passed; logs in {3}" -f $Configuration, ($results.Count - $failed), $results.Count, $LogDirectory)
exit [int]($failed -ne 0)
