<#
.SYNOPSIS
    Executable-level runtime tests for paced (delayed) sends: -RateLimit and -BurstCount/-BurstDelay.

.DESCRIPTION
    For each IO model (iocp, readwritefile, rioiocp) runs a built ctsTraffic.exe as a loopback
    server (127.0.0.1, -ServerExitLimit:1) and a client (-Connections:1 -Iterations:1), one
    server/client pair per case, and checks exit codes, error output and elapsed time.

    R1  -RateLimit: elapsed >= the lower bound derived from the rate-limit policy.
        Budget per quantum = rate x RateLimitPeriod / 1000 = 100000 x 100 / 1000 = 10000 bytes.
        With -Buffer equal to the budget, the first send goes at once and every later send is
        delayed to the start of the next quantum (ctsIOPatternRateLimitPolicy.hpp, the
        "have sent at least a full quantum" branch), so send k is issued no earlier than
        (k - 1) x 100 ms after the first quantum starts. 40 sends -> 3900 ms; the bound
        allows one quantum (100 ms) for the first quantum starting before the first send.
    R2  -BurstCount:2 -BurstDelay:500: 10 sends; legacy burst semantics delay the 2nd, 4th, ... sends,
        so there are 5 bursts and elapsed >= (5 - 1) x 500 ms = 2000 ms.
    Elapsed is measured around the client process; an unpaced run on loopback takes ~0.8 s, so
    both bounds are well above it.
    R3  iocp only: -PrePostSends:2 with a rate, and -Pattern:Duplex with a rate (both sides paced),
        complete before the timeout.
    R4  each IO model: Duplex with the rate on both sides, -Verify:data, -Buffer:4096 and
        -PrePostSends:2. The budget (10000) is not a multiple of the buffer, so after a delayed send
        the carried-over bytes are under the budget and the next send is undelayed; receive
        completions keep the executor asking for IO while the delayed send waits, so a reordered
        send would fail data verification on the peer. (Push alone does not exercise this on
        loopback: sends complete inline and the executor stops its loop after scheduling a timer.)
        R4-rioiocp-defaultposts repeats the rioiocp case without -PrePostSends (default ISB-driven
        sends and pre-posted receives).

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
