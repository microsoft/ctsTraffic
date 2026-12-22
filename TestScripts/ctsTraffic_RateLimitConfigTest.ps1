<#
.SYNOPSIS
    Executable-level config tests for -RateLimit range parsing.

.DESCRIPTION
    Purpose:
      Standalone executable-level configuration test runner executing 24 cases (T1-T16,
      including subcases) against one or more built ctsTraffic.exe binaries as short-lived
      TCP servers bound to 127.0.0.1 (-TimeLimit:<TimeLimitMs>, no client connects) to
      validate -RateLimit and -RateLimitPeriod parsing, range checks, and 64-bit overflow
      guards.
      - Valid cases (single positive rates, positive ranges, int64 boundary maxima for
        period 100 and 1000, and non-positive/zero rates) must exit 0, emit no
        "Invalid argument specified" stderr, print "Configured Settings", and print the
        exact "Sending throughput rate limited down to ..." stdout line (or omit it for
        non-positive rates).
      - Rejected cases (inverted ranges, zero low [0,10], minimum-budget failures in both
        argument orders, mixed-sign [-5,1000] rejected before BurstDelay exclusion,
        BurstDelay conflict control, and signed int64 multiplication overflows including
        INT64_MIN * -1 and 2 * INT64_MIN) must exit 13 (ERROR_INVALID_DATA), print no
        "Configured Settings" block, and emit the exact expected stderr line.

    Preconditions:
      - Windows PowerShell 5.1 or PowerShell 7+ (uses Process.Kill($true) on PS 7+ and
        taskkill.exe /F /T fallback on PS 5.1); no elevation required.
      - Built ctsTraffic.exe binaries at -ExePath (defaults to both x64\Release\ctsTraffic.exe
        and x64\Debug\ctsTraffic.exe under the repository root; throws if any is missing).
      - Free ephemeral TCP loopback ports on 127.0.0.1.

    Post-conditions:
      - Prints a formatted table of case results and pass/total summary to stdout.
      - Creates -LogDirectory (default <repoRoot>\x64\RateLimitConfigTest) and persistently
        writes <BuildLabel>-<CaseId>.stdout.txt and <BuildLabel>-<CaseId>.stderr.txt for
        every executed case.
      - Terminates timed-out process trees and disposes all child Process objects in
        finally.
      - Exit code 0 if all selected cases pass, 1 if any case fails; throws if a requested
        ctsTraffic.exe path does not exist.

.PARAMETER ExePath
    One or more ctsTraffic.exe paths to test. Defaults to x64\Release and
    x64\Debug under the repository root.

.PARAMETER TimeLimitMs
    -TimeLimit passed to each server run.

.PARAMETER TimeoutSeconds
    External timeout per process; the process tree is killed if it is exceeded.

.PARAMETER LogDirectory
    Folder for per-case stdout/stderr captures. Also used as the child's working directory.

.PARAMETER CaseId
    Optional case IDs (for example T7, T13b) to run instead of every case.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File TestScripts\ctsTraffic_RateLimitConfigTest.ps1
#>
[CmdletBinding()]
param(
    [string[]] $ExePath,
    [int] $TimeLimitMs = 500,
    [int] $TimeoutSeconds = 30,
    [string] $LogDirectory,
    [string[]] $CaseId
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
if (-not $ExePath) {
    $ExePath = @(
        (Join-Path $repoRoot 'x64\Release\ctsTraffic.exe'),
        (Join-Path $repoRoot 'x64\Debug\ctsTraffic.exe'))
}
if (-not $LogDirectory) {
    $LogDirectory = Join-Path $repoRoot 'x64\RateLimitConfigTest'
}
New-Item -ItemType Directory -Force -Path $LogDirectory | Out-Null

$ErrorInvalidData = 13
$MinBudgetText = 'Invalid argument specified: RateLimit * RateLimitPeriod / 1000 must be greater than zero - meaning every period should send at least 1 byte'
$OverflowText = 'Invalid argument specified: RateLimit * RateLimitPeriod overflows a 64-bit integer'
$BurstDelayText = 'Invalid argument specified: -RateLimit and -BurstDelay cannot be used concurrently'
$SettingsPrefix = 'Sending throughput rate limited down to'

$cases = @(
    @{ Id = 'T1'; Name = 'range [1000,2000] prints the range'
       Args = @('-RateLimit:[1000,2000]')
       Accept = $true; Expect = "$SettingsPrefix a range of [1000, 2000] bytes/second" }
    @{ Id = 'T2'; Name = 'inverted range [2000,1000] is rejected'
       Args = @('-RateLimit:[2000,1000]')
       Accept = $false; Expect = 'Invalid argument specified: range value [###,###]' }
    @{ Id = 'T3'; Name = 'single value 1000 prints a single rate'
       Args = @('-RateLimit:1000')
       Accept = $true; Expect = "$SettingsPrefix 1000 bytes/second" }
    @{ Id = 'T4'; Name = 'range [0,10] is rejected (zero low)'
       Args = @('-RateLimit:[0,10]')
       Accept = $false; Expect = 'Invalid argument specified: -RateLimit' }
    @{ Id = 'T5a'; Name = 'range [1,10] with -RateLimitPeriod:100 fails the minimum budget'
       Args = @('-RateLimit:[1,10]', '-RateLimitPeriod:100')
       Accept = $false; Expect = $MinBudgetText }
    @{ Id = 'T5b'; Name = 'same as T5a with -RateLimitPeriod first'
       Args = @('-RateLimitPeriod:100', '-RateLimit:[1,10]')
       Accept = $false; Expect = $MinBudgetText }
    # Intentional acceptance change: low <= 0 skips the "> 0" gates, so no settings line is printed.
    @{ Id = 'T6'; Name = 'range [-5,0] is accepted without a rate settings line'
       Args = @('-RateLimit:[-5,0]')
       Accept = $true; Expect = $null }

    # A range with low < 0 < high would pace only some connections while skipping every "low > 0" check.
    @{ Id = 'T7'; Name = 'mixed-sign range [-5,1000] is rejected'
       Args = @('-RateLimit:[-5,1000]')
       Accept = $false; Expect = 'Invalid argument specified: -RateLimit' }
    @{ Id = 'T8'; Name = 'mixed-sign range is rejected before the BurstDelay exclusion'
       Args = @('-RateLimit:[-5,1000]', '-BurstCount:2', '-BurstDelay:100')
       Accept = $false; Expect = 'Invalid argument specified: -RateLimit' }
    @{ Id = 'T8c'; Name = 'positive range with BurstDelay hits the BurstDelay exclusion (control)'
       Args = @('-RateLimit:[1,1000]', '-BurstCount:2', '-BurstDelay:100')
       Accept = $false; Expect = $BurstDelayText }

    # rate * TcpBytesPerSecondPeriod (default 100) must fit in an int64.
    @{ Id = 'T9'; Name = 'single rate overflowing with the default period is rejected'
       Args = @('-RateLimit:92233720368547759')
       Accept = $false; Expect = $OverflowText }
    @{ Id = 'T9b'; Name = 'largest single rate that fits with the default period is accepted'
       Args = @('-RateLimit:92233720368547758')
       Accept = $true; Expect = "$SettingsPrefix 92233720368547758 bytes/second" }
    @{ Id = 'T10'; Name = 'range whose high value overflows is rejected'
       Args = @('-RateLimit:[1000,92233720368547759]')
       Accept = $false; Expect = $OverflowText }
    @{ Id = 'T10b'; Name = 'range whose high value is the largest that fits is accepted'
       Args = @('-RateLimit:[1000,92233720368547758]')
       Accept = $true; Expect = "$SettingsPrefix a range of [1000, 92233720368547758] bytes/second" }
    @{ Id = 'T11'; Name = 'rate overflowing with -RateLimitPeriod:1000 is rejected'
       Args = @('-RateLimit:10000000000000000', '-RateLimitPeriod:1000')
       Accept = $false; Expect = $OverflowText }
    @{ Id = 'T11b'; Name = 'largest rate that fits with -RateLimitPeriod:1000 is accepted'
       Args = @('-RateLimit:9223372036854775', '-RateLimitPeriod:1000')
       Accept = $true; Expect = "$SettingsPrefix 9223372036854775 bytes/second" }
    @{ Id = 'T12'; Name = 'negative rate overflowing with the default period is rejected'
       Args = @('-RateLimit:-92233720368547759')
       Accept = $false; Expect = $OverflowText }
    @{ Id = 'T13'; Name = 'INT64_MIN rate with period -1 is rejected'
       Args = @('-RateLimit:-9223372036854775808', '-RateLimitPeriod:-1')
       Accept = $false; Expect = $OverflowText }
    @{ Id = 'T13b'; Name = 'rate 2 with period INT64_MIN is rejected as overflow'
       Args = @('-RateLimit:2', '-RateLimitPeriod:-9223372036854775808')
       Accept = $false; Expect = $OverflowText }
    @{ Id = 'T13c'; Name = 'rate 1 with period INT64_MIN fits and fails the minimum budget'
       Args = @('-RateLimit:1', '-RateLimitPeriod:-9223372036854775808')
       Accept = $false; Expect = $MinBudgetText }
    @{ Id = 'T13d'; Name = 'INT64_MIN rate with period 1 fits and is accepted without a rate line'
       Args = @('-RateLimit:-9223372036854775808', '-RateLimitPeriod:1')
       Accept = $true; Expect = $null }

    # Kept quirks: rates entirely at or below zero never pace and print no rate line.
    @{ Id = 'T14'; Name = 'range [-5,-1] is accepted without a rate line'
       Args = @('-RateLimit:[-5,-1]')
       Accept = $true; Expect = $null }
    @{ Id = 'T15'; Name = 'single rate -5 is accepted without a rate line'
       Args = @('-RateLimit:-5')
       Accept = $true; Expect = $null }
    @{ Id = 'T16'; Name = 'single rate -5 with period 0 is accepted without a rate line'
       Args = @('-RateLimit:-5', '-RateLimitPeriod:0')
       Accept = $true; Expect = $null }
)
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

function Invoke-CtsTraffic {
    param([string] $Exe, [string[]] $Arguments)

    $psi = [System.Diagnostics.ProcessStartInfo]::new($Exe)
    $psi.Arguments = $Arguments -join ' '
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.WorkingDirectory = $LogDirectory

    $process = [System.Diagnostics.Process]::new()
    $process.StartInfo = $psi
    $timedOut = $false
    try {
        [void]$process.Start()
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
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
            Stdout   = $stdoutTask.GetAwaiter().GetResult()
            Stderr   = $stderrTask.GetAwaiter().GetResult()
        }
    }
    finally {
        if (-not $process.HasExited) {
            Stop-ProcessTree $process
        }
        $process.Dispose()
    }
}

function Test-Case {
    param($Case, $Result)

    $failures = [System.Collections.Generic.List[string]]::new()
    if ($Result.TimedOut) {
        $failures.Add("timed out after $TimeoutSeconds s")
        return $failures
    }
    $stdoutLines = @($Result.Stdout -split "`r?`n" | ForEach-Object { $_.Trim() })
    $stderrLines = @($Result.Stderr -split "`r?`n" | ForEach-Object { $_.Trim() })

    if ($Case.Accept) {
        if ($Result.ExitCode -ne 0) { $failures.Add("exit code $($Result.ExitCode), expected 0") }
        if ($Result.Stderr -match 'Invalid argument specified') { $failures.Add('unexpected invalid-argument error on stderr') }
        if ($stdoutLines -notcontains 'Configured Settings') { $failures.Add('settings block not printed') }
        $rateLines = @($stdoutLines | Where-Object { $_.StartsWith($SettingsPrefix) })
        if ($null -eq $Case.Expect) {
            if ($rateLines.Count -ne 0) { $failures.Add("unexpected rate line: '$($rateLines -join ' | ')'") }
        }
        elseif ($rateLines.Count -ne 1 -or $rateLines[0] -cne $Case.Expect) {
            $failures.Add("rate line '$($rateLines -join ' | ')', expected '$($Case.Expect)'")
        }
    }
    else {
        if ($Result.ExitCode -ne $ErrorInvalidData) { $failures.Add("exit code $($Result.ExitCode), expected $ErrorInvalidData") }
        if ($stderrLines -cnotcontains $Case.Expect) {
            $failures.Add("stderr lacks exact line '$($Case.Expect)'; stderr was '$(($Result.Stderr).Trim())'")
        }
        if ($stdoutLines -contains 'Configured Settings') { $failures.Add('settings block printed for a rejected configuration') }
    }
    return $failures
}

$results = foreach ($exe in $ExePath) {
    if (-not (Test-Path -LiteralPath $exe)) {
        throw "ctsTraffic.exe not found: $exe"
    }
    $label = Split-Path -Leaf (Split-Path -Parent $exe)
    foreach ($case in $cases) {
        $port = Get-FreeLoopbackPort
        $arguments = @('-listen:127.0.0.1', "-port:$port", "-TimeLimit:$TimeLimitMs") + $case.Args
        $run = Invoke-CtsTraffic -Exe $exe -Arguments $arguments
        $logBase = Join-Path $LogDirectory "$label-$($case.Id)"
        Set-Content -LiteralPath "$logBase.stdout.txt" -Value $run.Stdout
        Set-Content -LiteralPath "$logBase.stderr.txt" -Value $run.Stderr
        $failures = @(Test-Case -Case $case -Result $run)
        [pscustomobject]@{
            Build    = $label
            Case     = $case.Id
            Name     = $case.Name
            Args     = $arguments -join ' '
            ExitCode = $run.ExitCode
            Result   = if ($failures.Count -eq 0) { 'PASS' } else { 'FAIL' }
            Detail   = $failures -join '; '
        }
    }
}

$results | Format-Table Build, Case, Result, ExitCode, Name, Detail -AutoSize -Wrap | Out-String -Width 400 | Write-Host
$failed = @($results | Where-Object Result -ne 'PASS').Count
Write-Host ("{0} of {1} cases passed; logs in {2}" -f ($results.Count - $failed), $results.Count, $LogDirectory)
exit [int]($failed -ne 0)
