<#
.SYNOPSIS
    Executable-level config tests for TCP keep-alive parsing and the settings printout.

.DESCRIPTION
    Purpose:
      Standalone executable-level configuration test runner executing 22 cases (K1-K11,
      including subcases) against one or more built ctsTraffic.exe binaries using short
      -TimeLimit runs on 127.0.0.1 to verify CLI parsing and settings output.
      Servers listen on 127.0.0.1; clients target a closed 127.0.0.1 port (only the
      settings printout and rejection status are checked).
      - Accepted cases must print the "Configured Settings" block and a single "Options:"
        line whose keep-alive token matches the case:
          Value N : " KeepAlive (N)" (e.g., default 60000 or explicit 30000)
          Bare    : " KeepAlive" with no "(" value (system default timers)
          None    : no "KeepAlive" token (off/OFF/Off/0 or UDP default)
        Servers must also exit 0; clients targeting a closed port must not exit 13.
      - Rejected cases (conflicts between -Options:keepalive and -KeepAliveValue:off|0,
        invalid values abc/on/-1/4294967296, and UDP with -KeepAliveValue:off) must exit
        13 (ERROR_INVALID_DATA), print no settings block, and emit the expected stderr line.

    Preconditions:
      - Windows PowerShell 5.1 or PowerShell 7+ (uses Process.Kill($true) on PS 7+ and
        taskkill.exe /F /T fallback on PS 5.1); no elevation required.
      - Built ctsTraffic.exe binaries at -ExePath (defaults to both x64\Release\ctsTraffic.exe
        and x64\Debug\ctsTraffic.exe under the repository root; throws if any is missing).
      - Free ephemeral TCP and UDP loopback ports on 127.0.0.1.

    Post-conditions:
      - Prints a formatted table of case results and pass/total summary to stdout.
      - Creates -LogDirectory (default <repoRoot>\x64\KeepAliveConfigTest) and persistently
        writes <BuildLabel>-<CaseId>.stdout.txt and <BuildLabel>-<CaseId>.stderr.txt for
        every executed case.
      - Terminates any timed-out ctsTraffic.exe process tree and disposes all child Process
        objects in finally.
      - Exit code 0 if all selected cases pass, 1 if any case fails; throws if a requested
        ctsTraffic.exe path does not exist.

.PARAMETER ExePath
    One or more ctsTraffic.exe paths to test. Defaults to x64\Release and
    x64\Debug under the repository root.

.PARAMETER TimeLimitMs
    -TimeLimit passed to each run.

.PARAMETER TimeoutSeconds
    External timeout per process; the process tree is killed if it is exceeded.

.PARAMETER LogDirectory
    Folder for per-case stdout/stderr captures. Also used as the child's working directory.

.PARAMETER CaseId
    Optional case IDs (for example K1, K8c) to run instead of every case.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File TestScripts\ctsTraffic_KeepAliveConfigTest.ps1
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
    $LogDirectory = Join-Path $repoRoot 'x64\KeepAliveConfigTest'
}
New-Item -ItemType Directory -Force -Path $LogDirectory | Out-Null

$ErrorInvalidData = 13
$InvalidPrefix = 'Invalid argument specified: '
$ConflictText = 'conflicts with -Options:keepalive'
$UdpOnlyText = 'Invalid argument specified: -KeepAliveValue is only allowed with TCP sockets'
$UdpArgs = @('-Protocol:UDP', '-BitsPerSecond:1000000', '-FrameRate:100', '-StreamLength:5')

# Role: Server (listen on 127.0.0.1) or Client (connect to a closed 127.0.0.1 port).
# KeepAlive: expected token for accepted cases ('None', 'Bare', or a number).
# Reject: for rejected cases, @{ Exact = '<line>' } or @{ Contains = '<substring>' } (with the invalid prefix).
$cases = @(
    @{ Id = 'K1'; Name = 'TCP server default enables keep-alive with 60000 ms'
       Role = 'Server'; Args = @(); KeepAlive = 60000 }
    @{ Id = 'K2'; Name = 'TCP client default enables keep-alive with 60000 ms'
       Role = 'Client'; Args = @(); KeepAlive = 60000 }
    @{ Id = 'K3'; Name = 'server -KeepAliveValue:0 disables keep-alive'
       Role = 'Server'; Args = @('-KeepAliveValue:0'); KeepAlive = 'None' }
    @{ Id = 'K4a'; Name = 'server -KeepAliveValue:off disables keep-alive'
       Role = 'Server'; Args = @('-KeepAliveValue:off'); KeepAlive = 'None' }
    @{ Id = 'K4b'; Name = 'server -KeepAliveValue:OFF disables keep-alive'
       Role = 'Server'; Args = @('-KeepAliveValue:OFF'); KeepAlive = 'None' }
    @{ Id = 'K4c'; Name = 'server -KeepAliveValue:Off disables keep-alive'
       Role = 'Server'; Args = @('-KeepAliveValue:Off'); KeepAlive = 'None' }
    @{ Id = 'K4d'; Name = 'client -KeepAliveValue:off disables keep-alive'
       Role = 'Client'; Args = @('-KeepAliveValue:off'); KeepAlive = 'None' }
    @{ Id = 'K5a'; Name = 'server -KeepAliveValue:30000 prints the value'
       Role = 'Server'; Args = @('-KeepAliveValue:30000'); KeepAlive = 30000 }
    @{ Id = 'K5b'; Name = 'client -KeepAliveValue:30000 prints the value'
       Role = 'Client'; Args = @('-KeepAliveValue:30000'); KeepAlive = 30000 }
    @{ Id = 'K6a'; Name = 'server -Options:keepalive uses system defaults (no value)'
       Role = 'Server'; Args = @('-Options:keepalive'); KeepAlive = 'Bare' }
    @{ Id = 'K6b'; Name = 'client -Options:keepalive uses system defaults (no value)'
       Role = 'Client'; Args = @('-Options:keepalive'); KeepAlive = 'Bare' }
    @{ Id = 'K7'; Name = '-Options:keepalive with -KeepAliveValue:30000 prints the value'
       Role = 'Server'; Args = @('-Options:keepalive', '-KeepAliveValue:30000'); KeepAlive = 30000 }
    @{ Id = 'K8a'; Name = '-Options:keepalive then -KeepAliveValue:off is rejected as a conflict'
       Role = 'Server'; Args = @('-Options:keepalive', '-KeepAliveValue:off'); Reject = @{ Contains = $ConflictText } }
    @{ Id = 'K8b'; Name = '-KeepAliveValue:off then -Options:keepalive is rejected as a conflict'
       Role = 'Server'; Args = @('-KeepAliveValue:off', '-Options:keepalive'); Reject = @{ Contains = $ConflictText } }
    @{ Id = 'K8c'; Name = '-Options:keepalive then -KeepAliveValue:0 is rejected as a conflict'
       Role = 'Server'; Args = @('-Options:keepalive', '-KeepAliveValue:0'); Reject = @{ Contains = $ConflictText } }
    @{ Id = 'K8d'; Name = '-KeepAliveValue:0 then -Options:keepalive is rejected as a conflict'
       Role = 'Server'; Args = @('-KeepAliveValue:0', '-Options:keepalive'); Reject = @{ Contains = $ConflictText } }
    @{ Id = 'K9a'; Name = '-KeepAliveValue:abc is rejected'
       Role = 'Server'; Args = @('-KeepAliveValue:abc'); Reject = @{ Contains = '' } }
    @{ Id = 'K9b'; Name = '-KeepAliveValue:on is rejected'
       Role = 'Server'; Args = @('-KeepAliveValue:on'); Reject = @{ Contains = '' } }
    @{ Id = 'K9c'; Name = '-KeepAliveValue:4294967296 (UINT32_MAX + 1) is rejected'
       Role = 'Server'; Args = @('-KeepAliveValue:4294967296'); Reject = @{ Contains = '' } }
    @{ Id = 'K9d'; Name = '-KeepAliveValue:-1 is rejected'
       Role = 'Server'; Args = @('-KeepAliveValue:-1'); Reject = @{ Contains = '' } }
    @{ Id = 'K10'; Name = 'UDP server default has no keep-alive'
       Role = 'Server'; Args = $UdpArgs; KeepAlive = 'None' }
    @{ Id = 'K11'; Name = 'UDP with -KeepAliveValue:off is rejected as TCP-only'
       Role = 'Server'; Args = $UdpArgs + @('-KeepAliveValue:off'); Reject = @{ Exact = $UdpOnlyText } }
)
if ($CaseId) {
    # powershell.exe -File passes "K1,K2" as one string
    $CaseId = @($CaseId | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $cases = @($cases | Where-Object { $CaseId -contains $_.Id })
}

function Get-FreeLoopbackPort {
    param([switch] $Udp)
    # a free TCP port can sit inside a UDP excluded port range (bind fails with WSAEACCES)
    if ($Udp) {
        $client = [System.Net.Sockets.UdpClient]::new([System.Net.IPEndPoint]::new([System.Net.IPAddress]::Loopback, 0))
        try {
            return ([System.Net.IPEndPoint]$client.Client.LocalEndPoint).Port
        }
        finally {
            $client.Dispose()
        }
    }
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

    if (-not $Case.ContainsKey('Reject')) {
        if ($Case.Role -eq 'Server' -and $Result.ExitCode -ne 0) { $failures.Add("exit code $($Result.ExitCode), expected 0") }
        if ($Case.Role -eq 'Client' -and $Result.ExitCode -eq $ErrorInvalidData) { $failures.Add("exit code $ErrorInvalidData (invalid configuration)") }
        if ($Result.Stderr -match 'Invalid argument specified') { $failures.Add("unexpected invalid-argument error: '$(($Result.Stderr).Trim())'") }
        if ($stdoutLines -notcontains 'Configured Settings') {
            $failures.Add('settings block not printed')
            return $failures
        }
        $optionLines = @($stdoutLines | Where-Object { $_.StartsWith('Options:') })
        if ($optionLines.Count -ne 1) {
            $failures.Add("expected one Options: line, found $($optionLines.Count)")
            return $failures
        }
        $options = $optionLines[0]
        switch ($Case.KeepAlive) {
            'None' {
                if ($options -match 'KeepAlive') { $failures.Add("Options line '$options' has KeepAlive, expected none") }
            }
            'Bare' {
                if ($options -notmatch '(^|\s)KeepAlive(\s|$)' -or $options -match 'KeepAlive \(') {
                    $failures.Add("Options line '$options', expected bare 'KeepAlive' without a value")
                }
            }
            default {
                $token = "KeepAlive ($($Case.KeepAlive))"
                if ($options -notmatch ('(^|\s)' + [regex]::Escape($token) + '(\s|$)')) {
                    $failures.Add("Options line '$options', expected '$token'")
                }
            }
        }
    }
    else {
        if ($Result.ExitCode -ne $ErrorInvalidData) { $failures.Add("exit code $($Result.ExitCode), expected $ErrorInvalidData") }
        if ($stdoutLines -contains 'Configured Settings') { $failures.Add('settings block printed for a rejected configuration') }
        if ($Case.Reject.ContainsKey('Exact')) {
            if ($stderrLines -cnotcontains $Case.Reject.Exact) {
                $failures.Add("stderr lacks exact line '$($Case.Reject.Exact)'; stderr was '$(($Result.Stderr).Trim())'")
            }
        }
        else {
            $match = @($stderrLines | Where-Object { $_.StartsWith($InvalidPrefix) -and $_.Contains($Case.Reject.Contains) })
            if ($match.Count -eq 0) {
                $failures.Add("stderr lacks '$InvalidPrefix...$($Case.Reject.Contains)'; stderr was '$(($Result.Stderr).Trim())'")
            }
        }
    }
    return $failures
}

$results = foreach ($exe in $ExePath) {
    if (-not (Test-Path -LiteralPath $exe)) {
        throw "ctsTraffic.exe not found: $exe"
    }
    $label = Split-Path -Leaf (Split-Path -Parent $exe)
    foreach ($case in $cases) {
        $port = Get-FreeLoopbackPort -Udp:($case.Args -contains '-Protocol:UDP')
        if ($case.Role -eq 'Server') {
            $arguments = @('-listen:127.0.0.1', "-port:$port", "-TimeLimit:$TimeLimitMs") + $case.Args
        }
        else {
            # nothing listens on $port: the client prints its settings, then its connect fails
            $arguments = @('-target:127.0.0.1', "-port:$port", '-Connections:1', '-Iterations:1', "-TimeLimit:$TimeLimitMs") + $case.Args
        }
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
