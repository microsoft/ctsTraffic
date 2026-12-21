#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

BeforeDiscovery {
    . (Join-Path $PSScriptRoot 'PilotHarnessFixture.ps1')
    $script:PilotHarnessScratchOptIn = Test-PilotHarnessScratchOptIn
}

BeforeAll {
    . (Join-Path $PSScriptRoot 'PilotHarnessFixture.ps1')
    Initialize-PilotHarnessProcessInterop
    $script:GuardianPath = (Resolve-Path (Join-Path $PSScriptRoot '..\support\PilotGuardian.ps1')).Path
    $script:SelfJobPath = Join-Path (Split-Path -Parent $script:GuardianPath) 'PilotSelfJob.cs'
    $script:WindowsPowerShellPath = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $script:PowerShellPath = Join-Path $PSHOME $(if ($PSVersionTable.PSEdition -eq 'Desktop') { 'powershell.exe' } else { 'pwsh.exe' })

    function Get-GuardianPostStartSource {
        $tokens = $errors = $null
        $ast = [Management.Automation.Language.Parser]::ParseFile($script:GuardianPath, [ref]$tokens, [ref]$errors)
        if ($errors.Count -ne 0) { throw "Cannot parse guardian source: $errors" }
        $top = $ast.EndBlock.Statements
        $init = @($top | Where-Object { $_ -is [Management.Automation.Language.AssignmentStatementAst] -and $_.Left.Extent.Text -eq '$stopPath' })
        $event = @($top | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -eq 'Write-GuardianEvent' })
        $sample = @($top | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -eq 'Read-GuardianSample' })
        $tryBlock = @($top | Where-Object { $_ -is [Management.Automation.Language.TryStatementAst] })
        if ($init.Count -ne 1 -or $event.Count -ne 1 -or $sample.Count -ne 1 -or $tryBlock.Count -ne 1 -or
            $tryBlock[0].CatchClauses.Count -ne 1 -or $null -eq $tryBlock[0].Finally) {
            throw 'Guardian fixture source boundaries changed.'
        }
        $body = $tryBlock[0].Body.Statements
        $launch = @($body | Where-Object { $_.Extent.Text -eq '$process = Start-GuardianReservedChild' })
        $lastOpen = @($body | Where-Object { $_.Extent.Text.StartsWith('$stderr = [IO.File]::Open(') })
        if ($launch.Count -ne 1 -or $lastOpen.Count -ne 1) { throw 'Guardian fixture body boundaries changed.' }

        # Select the actual post-start policy and closeout, never the entry, self-job enrollment or launch guard.
        [pscustomobject]@{
            Setup = ($top[($top.IndexOf($init[0]))..($top.IndexOf($event[0]) - 1)].Extent.Text -join "`n")
            Functions = $event[0].Extent.Text + "`n" + $sample[0].Extent.Text
            OpenOutputs = ($body[0..($body.IndexOf($lastOpen[0]))].Extent.Text -join "`n")
            PostStart = ($body[($body.IndexOf($launch[0]) + 1)..($body.Count - 1)].Extent.Text -join "`n")
            Closeout = $tryBlock[0].CatchClauses[0].Extent.Text + "`nfinally " + $tryBlock[0].Finally.Extent.Text
        }
    }

    function New-GuardianProcessInfo {
        param([string]$Arguments, [string]$FilePath = $script:PowerShellPath)
        $info = [Diagnostics.ProcessStartInfo]::new()
        $info.FileName = $FilePath
        $info.Arguments = "-NoProfile -NonInteractive $Arguments"
        $info.UseShellExecute = $false
        $info.CreateNoWindow = $true
        $info.RedirectStandardError = $true
        $info
    }

    function New-GuardianPostStartInfo {
        param([string]$SpecPath, [string]$Mode, [int]$InitialHeartbeatAge)
        $source = Get-GuardianPostStartSource
        $preamble = @'
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
. $env:CTS_GUARDIAN_TEST_HELPER
Initialize-PilotHarnessProcessInterop
$directory = Split-Path -Parent $env:CTS_GUARDIAN_TEST_SPEC
$spec = Get-Content -LiteralPath $env:CTS_GUARDIAN_TEST_SPEC -Raw | ConvertFrom-Json
Add-Type -Path $env:CTS_GUARDIAN_TEST_SELF_JOB_SOURCE
function Start-InertTestProcess([string]$Command) {
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = Join-Path $PSHOME $(if ($PSVersionTable.PSEdition -eq 'Desktop') { 'powershell.exe' } else { 'pwsh.exe' })
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes(
        ('$ProgressPreference = ''SilentlyContinue''; ' + $Command)))
    $info.Arguments = "-NoProfile -NonInteractive -EncodedCommand $encoded"
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    [Diagnostics.Process]::Start($info)
}
function Remove-InertTestProcess($Process) {
    if ($null -eq $Process) { return }
    $held = $null
    try { $held = $Process.SafeHandle }
    finally { Complete-PilotHarnessProcess $Process $held $directory }
}
'@
        $fixture = @'
$command = switch ($env:CTS_GUARDIAN_TEST_MODE) {
    'Exit7' { '[Console]::Out.Write("connection failed"); Start-Sleep -Seconds 1; [Console]::Error.Write("err"); exit 7' }
    'Exit0' { 'Start-Sleep -Seconds 1; exit 0' }
    default { 'Start-Sleep -Seconds 30; exit 99' }
}
$control = $child = $witness = $null
try {
    if ($env:CTS_GUARDIAN_TEST_MODE -eq 'Stop') {
        $control = Start-InertTestProcess 'Start-Sleep -Seconds 30'
    }
    $child = Start-InertTestProcess $command
    # Keep a separate handle to the exact fixture child across the guardian's disposal of its Process object.
    $witness = [CtsPilotHarnessProcess]::Retain($child.SafeHandle)
    if ([CtsPilotHarnessProcess]::Wait($witness, 0)) { throw 'Inert test child is not live.' }
    $fixtureIdentity = [ordered]@{
        processId = $child.Id
        childStartFileTime = '0x{0:x16}' -f [CtsPilotHarnessProcess]::Created($witness)
    }
    $initialHeartbeat = [DateTime]::UtcNow.AddSeconds(-[int]$env:CTS_GUARDIAN_TEST_HEARTBEAT_AGE)
    [IO.File]::SetLastWriteTimeUtc($heartbeatPath, $initialHeartbeat)
    try {
'@
        $inject = @'
        Read-GuardianSample
        $process = $child
'@
        $finish = @'
    $fixtureIdentity.childExitedAtCloseout = [CtsPilotHarnessProcess]::Wait($witness, 0)
    $fixtureIdentity.controlAliveAtCloseout = $null -ne $control -and -not $control.WaitForExit(0)
    $fixtureIdentity.initialHeartbeatUtc = $initialHeartbeat.ToString('o')
    [IO.File]::WriteAllText((Join-Path $directory 'fixture-observations.json'), ($fixtureIdentity | ConvertTo-Json -Compress))
}
finally {
    try {
        if ($null -ne $witness) {
            try {
                if (-not [CtsPilotHarnessProcess]::Wait($witness, 0)) { [CtsPilotHarnessProcess]::Terminate($witness) }
                if (-not [CtsPilotHarnessProcess]::Wait($witness, 10000)) { throw 'Original inert child did not exit.' }
            }
            finally { $witness.Dispose() }
            $child.Dispose()
        } else { Remove-InertTestProcess $child }
    }
    finally { Remove-InertTestProcess $control }
}
[IO.File]::WriteAllText((Join-Path $directory 'fixture-settled.txt'), 'settled')
if ($reason -ne 'Exited') { exit 1 }
'@
        # This is a separate test host. The fixture creates its own process and supplies only its object to the extracted code.
        $program = @($preamble, $source.Setup, $source.Functions, $fixture, $source.OpenOutputs, $inject,
            $source.PostStart, '}', $source.Closeout, $finish) -join "`n"
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($program))
        $info = New-GuardianProcessInfo "-EncodedCommand $encoded"
        $info.EnvironmentVariables['CTS_GUARDIAN_TEST_SPEC'] = $SpecPath
        $info.EnvironmentVariables['CTS_GUARDIAN_TEST_HELPER'] = Join-Path $PSScriptRoot 'PilotHarnessFixture.ps1'
        $info.EnvironmentVariables['CTS_GUARDIAN_TEST_SELF_JOB_SOURCE'] = $script:SelfJobPath
        $info.EnvironmentVariables['CTS_GUARDIAN_TEST_MODE'] = $Mode
        $info.EnvironmentVariables['CTS_GUARDIAN_TEST_HEARTBEAT_AGE'] = [string]$InitialHeartbeatAge
        $info
    }

    function Invoke-GuardianCase {
        param(
            [ValidateSet('Entry', 'Exit7', 'Exit0', 'MissingHeartbeat', 'AgedHeartbeat', 'Stop')]
            [string]$Mode = 'Entry',
            [ValidateSet('None', 'Matching', 'OtherToken', 'NotEnabled')][string]$StopSignal = 'None',
            [switch]$ResourceBreach,
            [switch]$ExistingStdout
        )
        if ($env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK) { throw 'Earlier integrated actor custody is unconfirmed; no further fixture started.' }
        $directory = New-PilotHarnessCaseDirectory
        $minimum = if ($ResourceBreach) { [long]::MaxValue } else { 1 }
        $spec = [ordered]@{
            role = 'client'; executable = (Join-Path $directory 'not-a-launch-provider.exe'); arguments = @()
            minimumFreeMemoryBytes = $minimum; minimumFreeDiskBytes = $minimum
            heartbeatTimeoutSeconds = if ($Mode -eq 'AgedHeartbeat') { 8 } else { 60 }
            pollMilliseconds = 150
        }
        $stopPath = Join-Path $directory ('stop-' + ('a' * 32) + '.request')
        if ($Mode -eq 'Stop' -or $StopSignal -in 'Matching', 'OtherToken') { $spec['stopToken'] = 'a' * 32 }
        switch ($StopSignal) {
            'Matching' { [IO.File]::WriteAllText($stopPath, '') }
            'OtherToken' { [IO.File]::WriteAllText((Join-Path $directory ('stop-' + ('b' * 32) + '.request')), '') }
            'NotEnabled' { [IO.File]::WriteAllText($stopPath, '') }
        }
        $specPath = Join-Path $directory 'spec.json'
        [IO.File]::WriteAllText($specPath, ($spec | ConvertTo-Json -Compress))
        $heartbeat = Join-Path $directory 'heartbeat.txt'
        [IO.File]::WriteAllText($heartbeat, 'alive')
        $stdout = Join-Path $directory 'g1b-pilot-client-stdout.txt'
        $stderr = Join-Path $directory 'g1b-pilot-client-stderr.txt'
        $eventsPath = Join-Path $directory 'g1b-pilot-client-guardian.jsonl'
        $resultPath = Join-Path $directory 'g1b-pilot-client-guardian-result.json'
        if ($ExistingStdout) { [IO.File]::WriteAllText($stdout, 'preserve') }

        $info = if ($Mode -eq 'Entry') {
            # The maintained launcher requires Windows PowerShell, even when Pester runs under pwsh.
            $deniedSpecPath = if ($directory -match '^[Cc]:\\') { Join-Path (Join-Path $directory '.') 'spec.json' } else { $specPath }
            $original = New-GuardianProcessInfo ('-File "{0}" -SpecPath "{1}"' -f $script:GuardianPath, $deniedSpecPath) $script:WindowsPowerShellPath
            $denied = [Diagnostics.Process]::Start($original)
            $deniedHandle = $null
            try {
                $deniedHandle = $denied.SafeHandle
                $deniedError = $denied.StandardError.ReadToEndAsync()
                if (-not [CtsPilotHarnessProcess]::Wait($deniedHandle, 10000) -or -not $deniedError.Wait(1000) -or
                    $denied.ExitCode -ne 1 -or $deniedError.Result -notlike '*Guardian requires a non-root C:*' -or
                    [IO.File]::Exists($eventsPath) -or [IO.File]::Exists($resultPath)) {
                    throw 'Unmodified guardian did not refuse the non-canonical or non-C: guest path before creating evidence.'
                }
            }
            finally { Complete-PilotHarnessProcess $denied $deniedHandle $directory }
            $entry = Join-Path $directory 'PilotGuardian.ps1'
            Copy-PilotHarnessWritableFile $script:SelfJobPath (Join-Path $directory 'PilotSelfJob.cs') $directory
            $body = Convert-PilotHarnessGuestDrive ([IO.File]::ReadAllText($script:GuardianPath)) 'directory' $directory
            [IO.File]::WriteAllText($entry, $body, [Text.UTF8Encoding]::new($true))
            New-GuardianProcessInfo ('-File "{0}" -SpecPath "{1}"' -f $entry, $specPath) $script:WindowsPowerShellPath
        } else {
            New-GuardianPostStartInfo $specPath $Mode $(if ($Mode -eq 'AgedHeartbeat') { 5 } else { 0 })
        }
        $runner = [Diagnostics.Process]::Start($info)
        $runnerHandle = $null
        try {
            $runnerHandle = $runner.SafeHandle
            $runnerErrors = $runner.StandardError.ReadToEndAsync()
            if ($Mode -in 'MissingHeartbeat', 'Stop') {
                $deadline = [Diagnostics.Stopwatch]::StartNew()
                while (-not $runner.HasExited -and $deadline.Elapsed.TotalSeconds -lt 20) {
                    if ([IO.File]::Exists($eventsPath)) {
                        $reader = [IO.StreamReader]::new([IO.File]::Open($eventsPath, 'Open', 'Read', 'ReadWrite'))
                        try { $started = $reader.ReadToEnd() -match '"type":"started"' }
                        finally { $reader.Dispose() }
                        if ($started) {
                            if ($Mode -eq 'MissingHeartbeat') { [IO.File]::Delete($heartbeat) }
                            else { [IO.File]::Open($stopPath, 'CreateNew', 'Write', 'Read').Dispose() }
                            break
                        }
                    }
                    Start-Sleep -Milliseconds 50
                }
            }
            if (-not $runner.WaitForExit(45000)) { throw 'Guardian test host did not exit.' }
            $diagnostics = $runnerErrors.GetAwaiter().GetResult()
            if ($diagnostics -or -not [IO.File]::Exists($resultPath)) {
                throw "Guardian test host failed (exit $($runner.ExitCode)): $diagnostics"
            }
            $fixturePath = Join-Path $directory 'fixture-observations.json'
            [pscustomobject]@{
                RunnerExitCode = $runner.ExitCode
                Result = [IO.File]::ReadAllText($resultPath) | ConvertFrom-Json
                Events = @([IO.File]::ReadAllLines($eventsPath) | ForEach-Object { $_ | ConvertFrom-Json })
                StdoutPath = $stdout; StderrPath = $stderr
                Fixture = if ($Mode -ne 'Entry') { [IO.File]::ReadAllText($fixturePath) | ConvertFrom-Json }
            }
        }
        finally {
            Complete-PilotHarnessProcess $runner $runnerHandle $directory
            if ($Mode -ne 'Entry' -and -not [IO.File]::Exists((Join-Path $directory 'fixture-settled.txt'))) {
                Set-PilotHarnessCustodyBlock $directory
            }
        }
    }

    function Assert-GuardianCloseout($Run, [string]$Reason, $ExitCode) {
        $Run.RunnerExitCode | Should -Be $(if ($Reason -eq 'Exited') { 0 } else { 1 })
        $Run.Result.reason | Should -Be $Reason -Because $Run.Result.detail
        $Run.Result.exitCode | Should -Be $ExitCode
        @($Run.Events | Where-Object type -eq 'finished').Count | Should -Be 1
        $Run.Events[-1].type | Should -Be 'finished'
        $Run.Events[-1].reason | Should -Be $Reason
        $Run.Events[-1].detail | Should -Be $Run.Result.detail
        $Run.Events[-1].exitCode | Should -Be $ExitCode
    }

    function Assert-GuardianNoChild($Run) {
        @($Run.Events | Where-Object type -eq 'started').Count | Should -Be 0
        ($null -eq $Run.Result.processId) | Should -BeTrue
        ($null -eq $Run.Result.childStartFileTime) | Should -BeTrue
    }

    function Assert-GuardianFixtureExit($Run) {
        $Run.Fixture.childExitedAtCloseout | Should -BeTrue
        $started = @($Run.Events | Where-Object type -eq 'started')
        $started.Count | Should -Be 1
        $started[0].processId | Should -Be $Run.Fixture.processId
        $Run.Result.processId | Should -Be $Run.Fixture.processId
        $started[0].childStartFileTime | Should -Be $Run.Fixture.childStartFileTime
        $Run.Result.childStartFileTime | Should -Be $Run.Fixture.childStartFileTime
        $Run.Result.childStartTimeError | Should -BeNullOrEmpty
    }
}

Describe 'maintained guardian entry (no reservation provider)' -Skip:(-not $script:PilotHarnessScratchOptIn) {
    It 'refuses a valid launch request and closes out without starting a child' {
        $r = Invoke-GuardianCase
        Assert-GuardianCloseout $r 'GuardianError' $null
        Assert-GuardianNoChild $r
        $r.Result.detail | Should -BeLike 'PilotGuestReservationUnavailable:*'
        @($r.Events | Where-Object type -eq 'sample').Count | Should -Be 1
        [IO.File]::ReadAllText($r.StdoutPath) | Should -Be ''
        [IO.File]::ReadAllText($r.StderrPath) | Should -Be ''
    }

    It 'honors an opted-in stop before a launch can be attempted' {
        $r = Invoke-GuardianCase -StopSignal Matching
        Assert-GuardianCloseout $r 'StopRequested' $null
        Assert-GuardianNoChild $r
        $r.Result.detail | Should -Be 'StopRequested: stop signal observed before child launch.'
    }

    It 'preserves existing output and closes out without starting a child' {
        $r = Invoke-GuardianCase -ExistingStdout
        Assert-GuardianCloseout $r 'GuardianError' $null
        Assert-GuardianNoChild $r
        $r.Result.detail | Should -BeLike '*g1b-pilot-client-stdout.txt*'
        @($r.Events | Where-Object type -eq 'sample').Count | Should -Be 0
        [IO.File]::ReadAllText($r.StdoutPath) | Should -Be 'preserve'
        [IO.File]::Exists($r.StderrPath) | Should -BeFalse
    }
}

# PilotJob.Tests.ps1 covers abrupt test-host death; the maintained entry cannot create a child for that case.
Describe 'extracted guardian post-start policy (inert fixture child, no live launch)' -Skip:(-not $script:PilotHarnessScratchOptIn) {
    It 'retains the original nonzero child exit and drains both output streams' {
        $r = Invoke-GuardianCase -Mode Exit7
        Assert-GuardianCloseout $r 'Exited' 7
        Assert-GuardianFixtureExit $r
        [IO.File]::ReadAllText($r.StdoutPath) | Should -Be 'connection failed'
        [IO.File]::ReadAllText($r.StderrPath) | Should -Be 'err'
    }

    It 'records a resource breach without stopping the child' {
        $r = Invoke-GuardianCase -Mode Exit7 -ResourceBreach
        Assert-GuardianCloseout $r 'Exited' 7
        Assert-GuardianFixtureExit $r
        @($r.Events | Where-Object type -eq 'warning').detail | Should -Contain 'Resource threshold breached.'
    }

    It 'stops the running child after loss of the heartbeat file' {
        $r = Invoke-GuardianCase -Mode MissingHeartbeat
        Assert-GuardianCloseout $r 'MonitorLost' 1
        Assert-GuardianFixtureExit $r
        $r.Result.detail | Should -Be 'MonitorLost: heartbeat is missing.'
    }

    It 'counts the initial heartbeat age towards the timeout' {
        $r = Invoke-GuardianCase -Mode AgedHeartbeat
        Assert-GuardianCloseout $r 'MonitorLost' 1
        Assert-GuardianFixtureExit $r
        $r.Result.detail | Should -Be 'MonitorLost: heartbeat timed out.'
        $started = $r.Events | Where-Object type -eq 'started'
        $finished = [DateTimeOffset]$r.Events[-1].utc
        ($finished - [DateTimeOffset]$r.Fixture.initialHeartbeatUtc).TotalSeconds | Should -BeGreaterThan 7.5
        ($finished - [DateTimeOffset]$started.utc).TotalSeconds | Should -BeLessThan 6
    }

    It 'stops the opted-in original child and leaves the control process running' {
        $r = Invoke-GuardianCase -Mode Stop
        Assert-GuardianCloseout $r 'StopRequested' 1
        Assert-GuardianFixtureExit $r
        $r.Result.detail | Should -Be 'StopRequested: stop signal observed.'
        $r.Fixture.controlAliveAtCloseout | Should -BeTrue
    }

    It 'ignores a stop signal with a different token' {
        $r = Invoke-GuardianCase -Mode Exit0 -StopSignal OtherToken
        Assert-GuardianCloseout $r 'Exited' 0
        Assert-GuardianFixtureExit $r
    }

    It 'ignores stop signals when not explicitly enabled' {
        $r = Invoke-GuardianCase -Mode Exit0 -StopSignal NotEnabled
        Assert-GuardianCloseout $r 'Exited' 0
        Assert-GuardianFixtureExit $r
    }
}
