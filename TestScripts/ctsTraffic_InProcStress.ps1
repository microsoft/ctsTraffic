#Requires -Version 5.1

<#
.SYNOPSIS
    Runs the in-process MSTest concurrency / shutdown stress suite, optionally scaled and repeated
    for long-haul lab runs, with hang detection and testhost dump capture.

.DESCRIPTION
    Purpose:
        Runs every test declared with CTS_STRESS_TEST_METHOD (MSTest\ctsStressSupport.h). These
        deterministic in-process tests force specific shutdown, rundown, and threadpool-saturation
        races (bounded single-thread pools, concurrent Shutdown/ShutdownAsync, close_async, pending
        counter storms). They complement the out-of-process ctsTraffic_ShutdownChaosStress.ps1.

        The native vstest adapter ignores TestCategory in /TestCaseFilter, so the suite is listed
        here by name; keep $StressSuite in sync with CTS_STRESS_TEST_METHOD usages (the script
        fails if a listed test is not found, and warns about tagged tests missing from the list).

        -Multiplier sets CTS_STRESS_ITERATIONS (1..1000) to scale the loop-based tests' round
        counts. -Repeat / -DurationMinutes rerun the suite in fresh test hosts. Every test DLL run
        uses /InIsolation and a per-run watchdog: on timeout the harness writes full-memory dumps
        of the test host process tree (cdb.exe -pv when available) and stops only that tree.

    Preconditions:
        - Test DLLs built for -Configuration/-Platform under <RepoRoot>\<Platform>\<Configuration>.
        - vstest.console.exe discoverable via vswhere.exe.

    Post-conditions:
        - Writes <OutputRoot>\runs.csv, per-run vstest logs, and dumps for hung runs.
        - Exits 0 when every run passes; 1 on any failure or hang; 2 on harness/precondition error.

.EXAMPLE
    .\TestScripts\ctsTraffic_InProcStress.ps1

.EXAMPLE
    .\TestScripts\ctsTraffic_InProcStress.ps1 -Multiplier 20 -DurationMinutes 480 -Configuration Release
#>

[CmdletBinding()]
param(
    [string]$RepoRoot = (Split-Path -Parent $PSScriptRoot),
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Debug',
    [ValidateSet('x64', 'Win32')][string]$Platform = 'x64',
    [ValidateRange(1, 1000)][int]$Multiplier = 1,
    [ValidateRange(1, 1000000)][int]$Repeat = 1,
    [ValidateRange(0, 100000)][int]$DurationMinutes = 0,
    [ValidateRange(1, 1440)][int]$RunTimeoutMinutes = 30,
    [string]$OutputRoot = (Join-Path $env:TEMP ("ctsTraffic_InProcStress_{0}" -f (Get-Date -Format 'yyyyMMdd_HHmmss'))),
    [string]$CdbPath = 'c:\debuggers\cdb.exe'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Test DLL -> stress tests (names of CTS_STRESS_TEST_METHOD declarations).
$StressSuite = [ordered]@{
    'ctsSocketUnitTest.dll' = @(
        'ConcurrentSetSocketAndShutdownAlwaysLeavesSocketClosed',
        'SetTimer_ConcurrentSchedulersOneWinsEachRound',
        'SetTimer_ConcurrentScheduleRacingShutdown_AcceptedTasksRunOnceRejectedNeverRun',
        'UdpClientRealTimers_ShutdownAndDestructionDuringActiveFiring_NoDeadlockNoCallbackAfterShutdown',
        'ShutdownAsync_FromSaturatedBoundedPoolDrainsTimersWithoutDeadlock')
    'ctsSocketStateUnitTest.dll' = @(
        'SynchronousCompleteStateIsSingleFlightAndDestroysWithoutDeadlock',
        'SingleThreadPool_ConcurrentClosingWithInFlightIocpCompletesWithoutDeadlock',
        'EarlyClosedPublicationVsBrokerRefreshDestruction_NoUafOrDeadlock')
    'ctsConfigPatternEngineUnitTest.dll' = @(
        'SimpleAccept_ConcurrentEntrantsRacingShutdownCompleteCleanly',
        'SocketState_ConcurrentClosingDoesNotDeadlockSingleThreadBoundedPool',
        'AcceptEx_PartialStartRollbackOnSingleThreadPoolDoesNotDeadlock',
        'Config_ConcurrentMultiThreadRngSamplingProducesInRangeValuesWithoutRace')
    'ctsSocketBrokerUnitTest.dll' = @(
        'ConcurrentShutdownBlocksUntilFirstDrainCompletes')
    'ctsIoExecutorUnitTest.dll' = @(
        'RioShutdown_ConcurrentEntrantsRacingShutdownCompleteCleanly')
    'ctsThreadIocpBaseUnitTest.dll' = @(
        'ThreadIocp_StateOwnedCallbackListSupportsConcurrentAndNestedCallbacksAndCloseAsync',
        'Shard_ExplicitShutdownRejectsNewRequestsDrainsInFlightAndIsSafeConcurrently',
        'ThreadpoolQueue_CancelRacesSubmitWithResultsAndPostCancelReturnsAborted',
        'DestroyImmediatelyAfterWaitUntilZeroStress',
        'ConcurrentAndRepeatedShutdownAndWaitAreIdempotent',
        'MultiThreadedAdmissionStormRacingShutdownAndReset',
        'DestroyImmediatelyAfterShutdownAndWaitStress')
    'ctsIOPatternBufferPolicyUnitTest.dll' = @(
        'B23_PoolBookkeepingUnderChurn')
    'ctsIOPatternUdpUnitTest.dll' = @(
        'StopClosesTheTeardownRace')
}

function Get-ProcessTree {
    param([int]$RootId)
    $all = @(Get-CimInstance Win32_Process -Property ProcessId, ParentProcessId, Name)
    $result = [System.Collections.Generic.List[object]]::new()
    $queue = [System.Collections.Generic.Queue[int]]::new()
    $queue.Enqueue($RootId)
    while ($queue.Count -gt 0) {
        $id = $queue.Dequeue()
        foreach ($child in $all | Where-Object { $_.ParentProcessId -eq $id }) {
            $result.Add($child)
            $queue.Enqueue([int]$child.ProcessId)
        }
    }
    return $result
}

function Save-HangDumps {
    param([int]$RootId, [string]$Folder)
    foreach ($proc in Get-ProcessTree -RootId $RootId) {
        if ($proc.Name -notlike 'testhost*' -and $proc.Name -notlike 'vstest.executionengine*') { continue }
        $dump = Join-Path $Folder ("{0}_{1}_hang.dmp" -f $proc.Name, $proc.ProcessId)
        if (Test-Path $CdbPath) {
            & $CdbPath -pv -p $proc.ProcessId -c ".dump /ma `"$dump`"; ~*kn; qd" *> (Join-Path $Folder ("cdb_{0}.log" -f $proc.ProcessId))
        }
        else {
            Write-Warning "cdb.exe not found at $CdbPath; no dump for $($proc.Name) ($($proc.ProcessId))"
        }
    }
}

try {
    $binDir = Join-Path $RepoRoot (Join-Path $Platform $Configuration)
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    $vstest = & $vswhere -latest -prerelease -find '**\vstest.console.exe' | Select-Object -First 1
    if (-not $vstest) { throw 'vstest.console.exe not found' }

    foreach ($dll in $StressSuite.Keys) {
        if (-not (Test-Path (Join-Path $binDir $dll))) { throw "Missing test binary: $(Join-Path $binDir $dll)" }
    }

    # Warn about tagged tests missing from $StressSuite so the list stays in sync.
    $listed = @($StressSuite.Values | ForEach-Object { $_ })
    $tagged = @(Get-ChildItem (Join-Path $RepoRoot 'MSTest') -Filter *.cpp -Recurse |
        Select-String -Pattern 'CTS_STRESS_TEST_METHOD\((\w+)\)' |
        ForEach-Object { $_.Matches[0].Groups[1].Value })
    foreach ($name in $tagged | Where-Object { $_ -notin $listed }) {
        Write-Warning "CTS_STRESS_TEST_METHOD($name) is not listed in `$StressSuite"
    }
    foreach ($name in $listed | Where-Object { $_ -notin $tagged }) {
        throw "`$StressSuite lists $name, which is not declared with CTS_STRESS_TEST_METHOD"
    }

    New-Item -ItemType Directory -Force -Path $OutputRoot | Out-Null
    $csv = Join-Path $OutputRoot 'runs.csv'
    'Pass,Dll,Result,Seconds,Log' | Set-Content -Path $csv -Encoding ascii
    Write-Host "In-process stress: $Configuration|$Platform multiplier=$Multiplier repeat=$Repeat duration=${DurationMinutes}m output=$OutputRoot"

    $env:CTS_STRESS_ITERATIONS = [string]$Multiplier
    $deadline = if ($DurationMinutes -gt 0) { (Get-Date).AddMinutes($DurationMinutes) } else { $null }
    $failures = 0
    $pass = 0
    while ($true) {
        $pass++
        if ($deadline) { if ((Get-Date) -ge $deadline) { break } }
        elseif ($pass -gt $Repeat) { break }

        foreach ($dll in $StressSuite.Keys) {
            $runDir = Join-Path $OutputRoot ("pass{0:D4}_{1}" -f $pass, [IO.Path]::GetFileNameWithoutExtension($dll))
            New-Item -ItemType Directory -Force -Path $runDir | Out-Null
            $log = Join-Path $runDir 'vstest.log'
            $vstestArgs = @(
                "`"$(Join-Path $binDir $dll)`"",
                "/Tests:$($StressSuite[$dll] -join ',')",
                '/InIsolation',
                "/ResultsDirectory:`"$runDir`"")
            $start = Get-Date
            $proc = Start-Process -FilePath $vstest -ArgumentList $vstestArgs -NoNewWindow -PassThru `
                -RedirectStandardOutput $log -RedirectStandardError (Join-Path $runDir 'vstest.err.log')
            $null = $proc.Handle
            $result = 'Passed'
            if (-not $proc.WaitForExit($RunTimeoutMinutes * 60 * 1000)) {
                $result = 'Hang'
                Save-HangDumps -RootId $proc.Id -Folder $runDir
                foreach ($child in Get-ProcessTree -RootId $proc.Id) {
                    Stop-Process -Id $child.ProcessId -Force -ErrorAction SilentlyContinue
                }
                Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
            }
            elseif ($proc.ExitCode -ne 0) {
                $result = 'Failed'
            }
            else {
                # vstest exits 0 when /Tests matches nothing; require every listed test to have run
                # (/Tests is a substring match, so more may run).
                $text = Get-Content $log -Raw
                $expected = $StressSuite[$dll].Count
                $passedMatch = [regex]::Match($text, 'Passed:\s+(\d+)')
                if (-not $passedMatch.Success -or [int]$passedMatch.Groups[1].Value -lt $expected -or $text -match 'Failed:\s+[1-9]') {
                    $result = 'Failed'
                }
            }
            $seconds = [int]((Get-Date) - $start).TotalSeconds
            "$pass,$dll,$result,$seconds,$log" | Add-Content -Path $csv -Encoding ascii
            Write-Host ("[pass {0}] {1,-40} {2} ({3}s)" -f $pass, $dll, $result, $seconds)
            if ($result -eq 'Passed') {
                Remove-Item -Recurse -Force $runDir -ErrorAction SilentlyContinue
            }
            else {
                $failures++
            }
        }
    }

    Write-Host "In-process stress complete: $($pass - 1) pass(es), $failures failure(s). Results: $csv"
    exit ([int]($failures -gt 0))
}
catch {
    Write-Error $_
    exit 2
}
