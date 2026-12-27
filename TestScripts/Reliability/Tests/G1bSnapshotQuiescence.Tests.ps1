#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

<#
.SYNOPSIS
    Offline Pester unit and contract tests for G1bSnapshotQuiescence.ps1.

.DESCRIPTION
    Purpose:
        Verifies New-CtsG1bSnapshotBundle, Invoke-CtsG1bIdleNoiseSchedule,
        Test-CtsG1bQuiescence, and Get-CtsG1bLeakSeriesAnalysis (including
        pool-tag dictionary indexing, delta/perGiB/noiseSpread math,
        firstSeenCapturePoint tracking, -TreatAbsentTagInCompleteSnapshotAsZero
        zero-fill and fail-closed guards, and threshold classification).

    Preconditions:
        - Windows PowerShell 5.1 or PowerShell 7+ on Windows with Pester >= 5.0.
        - Sibling module ..\CtsReliability.psm1 present.

    Post-conditions:
        - Pure in-memory test execution; writes no persistent files, registry
          keys, or background processes.
#>

BeforeAll {
    Set-StrictMode -Version Latest
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force

    function New-TestPoolTagRow {
        param(
            [string]$Tag = 'TcpE',
            [long]$PagedAllocs = 100,
            [long]$PagedFrees = 90,
            [long]$PagedDiff = 10,
            [long]$PagedUsed = 4096,
            [long]$NonPagedAllocs = 200,
            [long]$NonPagedFrees = 180,
            [long]$NonPagedDiff = 20,
            [long]$NonPagedUsed = 8192
        )
        [ordered]@{
            Tag            = $Tag
            PagedAllocs    = $PagedAllocs
            PagedFrees     = $PagedFrees
            PagedDiff      = $PagedDiff
            PagedUsed      = $PagedUsed
            NonPagedAllocs = $NonPagedAllocs
            NonPagedFrees  = $NonPagedFrees
            NonPagedDiff   = $NonPagedDiff
            NonPagedUsed   = $NonPagedUsed
        }
    }

    function New-CompleteTestBundleParams {
        param(
            [string]$CapturePoint = 'S0',
            [string]$DeviceId = 'srv-01',
            [string]$Role = 'server',
            [long]$ElapsedMs = 100000,
            [string]$BootId = 'boot-srv-1',
            $Quiescence = $null,
            [object[]]$PoolTags = $null,
            [long]$PagedBytes = 104857600,
            [long]$NonPagedBytes = 52428800,
            [long]$CommittedBytes = 536870912,
            [long]$AvailableBytes = 2147483648,
            [long]$SystemHandles = 25000,
            [long]$ServerPid = 4242,
            [long]$ServerPrivateBytes = 10485760,
            [long]$ServerWorkingSetBytes = 16777216,
            [long]$ServerHandles = 120,
            [long]$ServerThreads = 12,
            [long]$CompletedConnections = 1000,
            [long]$BytesSent = 536870912,
            [long]$BytesRecv = 536870912,
            [switch]$OmitQuiescence
        )
        if ($null -eq $PoolTags) {
            $PoolTags = @(
                (New-TestPoolTagRow -Tag 'TcpE' -PagedUsed 4096 -NonPagedUsed 8192 -PagedDiff 10 -NonPagedDiff 20)
                (New-TestPoolTagRow -Tag 'AfdC' -PagedUsed 2048 -NonPagedUsed 4096 -PagedDiff 5 -NonPagedDiff 8)
            )
        }
        $p = @{
            CapturePoint  = $CapturePoint
            DeviceId      = $DeviceId
            Role          = $Role
            ElapsedMs     = $ElapsedMs
            BootId        = $BootId
            PoolTags      = $PoolTags
            PoolTotals    = @{ pagedBytes = $PagedBytes; nonPagedBytes = $NonPagedBytes }
            SystemMemory  = @{ committedBytes = $CommittedBytes; availableBytes = $AvailableBytes }
            SystemObjects = @{ handleCount = $SystemHandles; processCount = 80; threadCount = 900 }
            NetworkState  = @{ tcpStates = @{ Listen = 1; Established = 0; TimeWait = 0 }; residualNonListenerTestPortCount = 0 }
        }
        if ($Role -ceq 'server') {
            $p['ServerProcess'] = @{
                pid             = $ServerPid
                privateBytes    = $ServerPrivateBytes
                workingSetBytes = $ServerWorkingSetBytes
                handleCount     = $ServerHandles
                threadCount     = $ServerThreads
            }
        }
        if ($CapturePoint -cmatch '\AS[0-5]\z') {
            if (-not $OmitQuiescence) {
                $p['Quiescence'] = if ($null -ne $Quiescence) { $Quiescence } else {
                    @{ quiescent = $true; status = 'Quiescent'; elapsedMs = 60000; reason = $null }
                }
            }
            $p['CumulativeWork'] = @{
                completedConnections = $CompletedConnections
                bytesSent            = $BytesSent
                bytesRecv            = $BytesRecv
            }
        }
        return $p
    }

    function New-ApprovedThresholds {
        param(
            [double]$NoiseMultiple = 3.0,
            [double]$BytesAbs = 1048576.0,
            [double]$BytesRel = 0.05,
            [double]$CountsAbs = 50.0,
            [double]$CountsRel = 0.05
        )
        return @{
            approved = $true
            classes  = @{
                'G1B-05.poolTotals'   = @{ noiseMultiple = $NoiseMultiple; absoluteFloor = $BytesAbs; relativeFloor = $BytesRel }
                'G1B-05.systemMemory' = @{ noiseMultiple = $NoiseMultiple; absoluteFloor = $BytesAbs; relativeFloor = $BytesRel }
                'G1B-05.handles'      = @{ noiseMultiple = $NoiseMultiple; absoluteFloor = $CountsAbs; relativeFloor = $CountsRel }
                'G1B-04.bytes'        = @{ noiseMultiple = $NoiseMultiple; absoluteFloor = $BytesAbs; relativeFloor = $BytesRel }
                'G1B-04.counts'       = @{ noiseMultiple = $NoiseMultiple; absoluteFloor = $CountsAbs; relativeFloor = $CountsRel }
                'G1B-04.clientBytes'  = @{ noiseMultiple = $NoiseMultiple; absoluteFloor = $BytesAbs; relativeFloor = $BytesRel }
                'G1B-04.clientCounts' = @{ noiseMultiple = $NoiseMultiple; absoluteFloor = $CountsAbs; relativeFloor = $CountsRel }
                'G1B-06.bytes'        = @{ noiseMultiple = $NoiseMultiple; absoluteFloor = $BytesAbs; relativeFloor = $BytesRel }
                'G1B-06.counts'       = @{ noiseMultiple = $NoiseMultiple; absoluteFloor = $CountsAbs; relativeFloor = $CountsRel }
            }
        }
    }

    function New-CleanServerSeries {
        param(
            [string]$BootId = 'boot-srv-1',
            [long]$ServerPid = 4242,
            [long]$ConnStep = 1000,
            [long]$BytesStep = 536870912
        )
        $noise = @(for ($i = 0; $i -lt 3; $i++) {
            $jitter = ($i % 2) * 4096L
            $p = New-CompleteTestBundleParams -CapturePoint "Noise$i" -DeviceId 'srv-01' -Role 'server' `
                -ElapsedMs ($i * 60000L) -BootId $BootId -ServerPid $ServerPid `
                -PagedBytes (104857600L + $jitter) -NonPagedBytes (52428800L + $jitter) `
                -CommittedBytes (536870912L + $jitter) -AvailableBytes (2147483648L - $jitter) `
                -SystemHandles (25000L + ($i % 2)) -ServerPrivateBytes (10485760L + $jitter) `
                -ServerWorkingSetBytes (16777216L + $jitter) -ServerHandles (120L + ($i % 2)) `
                -ServerThreads 12 `
                -PoolTags @(
                    (New-TestPoolTagRow -Tag 'TcpE' -PagedUsed (4096L + ($i % 2) * 64L) -NonPagedUsed (8192L + ($i % 2) * 64L) -PagedDiff (10L + ($i % 2)) -NonPagedDiff (20L + ($i % 2)))
                )
            New-CtsG1bSnapshotBundle @p
        })
        $series = @(for ($i = 0; $i -lt 6; $i++) {
            $jitter = ($i % 2) * 1024L
            $p = New-CompleteTestBundleParams -CapturePoint "S$i" -DeviceId 'srv-01' -Role 'server' `
                -ElapsedMs (200000L + $i * 400000L) -BootId $BootId -ServerPid $ServerPid `
                -PagedBytes (104857600L + $jitter) -NonPagedBytes (52428800L + $jitter) `
                -CommittedBytes (536870912L + $jitter) -AvailableBytes (2147483648L - $jitter) `
                -SystemHandles 25000 -ServerPrivateBytes (10485760L + $jitter) `
                -ServerWorkingSetBytes (16777216L + $jitter) -ServerHandles 120 -ServerThreads 12 `
                -CompletedConnections (1000L + $i * $ConnStep) `
                -BytesSent (536870912L + $i * $BytesStep) `
                -BytesRecv (536870912L + $i * $BytesStep) `
                -PoolTags @(
                    (New-TestPoolTagRow -Tag 'TcpE' -PagedUsed 4096 -NonPagedUsed 8192 -PagedDiff 10 -NonPagedDiff 20)
                )
            New-CtsG1bSnapshotBundle @p
        })
        return @{ noise = $noise; series = $series }
    }
}

Describe 'New-CtsG1bSnapshotBundle' {
    It 'builds complete server and client S0 bundles with leakAnalysisEligible = true' {
        $srvParams = New-CompleteTestBundleParams -CapturePoint 'S0' -DeviceId 'srv-01' -Role 'server'
        $srv = New-CtsG1bSnapshotBundle @srvParams
        $srv.status | Should -BeExactly 'Complete'
        $srv.leakAnalysisEligible | Should -BeTrue
        $srv.bootIdStatus | Should -BeExactly 'Present'
        $srv.quiescenceStatus | Should -BeExactly 'Quiescent'
        $srv.quiescent | Should -BeTrue
        $srv.categoryStatus.serverProcess | Should -BeExactly 'Complete'
        $srv.categoryStatus.poolTags | Should -BeExactly 'Complete'
        $srv.categoryStatus.cumulativeWork | Should -BeExactly 'Complete'
        $srv.poolTags.Count | Should -Be 2
        $srv.poolTags[0].Tag | Should -BeExactly 'AfdC'
        $srv.poolTags[1].Tag | Should -BeExactly 'TcpE'
        $srv.errors.Count | Should -Be 0

        $cliParams = New-CompleteTestBundleParams -CapturePoint 'S0' -DeviceId 'cli-01' -Role 'client' -BootId 'boot-cli-1'
        $cli = New-CtsG1bSnapshotBundle @cliParams
        $cli.status | Should -BeExactly 'Complete'
        $cli.leakAnalysisEligible | Should -BeTrue
        $cli.categoryStatus.serverProcess | Should -BeExactly 'NotApplicable'
        ($null -eq $cli.serverProcess) | Should -BeTrue
        $cli.errors.Count | Should -Be 0
    }

    It 'keeps omitted and null metrics as null without coercing to 0' {
        $partial = New-CtsG1bSnapshotBundle -CapturePoint 'S0' -DeviceId 'srv-01' -Role 'server' -ElapsedMs 1000 `
            -BootId 'boot-1' -Quiescence @{ quiescent = $true } `
            -PoolTotals @{ pagedBytes = 1024; nonPagedBytes = $null } `
            -SystemMemory @{ committedBytes = $null; availableBytes = 4096 }
        $partial.status | Should -BeExactly 'Partial'
        $partial.leakAnalysisEligible | Should -BeFalse
        $partial.poolTotals.pagedBytes | Should -Be 1024
        ($null -eq $partial.poolTotals.nonPagedBytes) | Should -BeTrue
        ($null -eq $partial.systemMemory.committedBytes) | Should -BeTrue
        $partial.systemMemory.availableBytes | Should -Be 4096
        ($null -eq $partial.systemObjects) | Should -BeTrue
        $partial.categoryStatus.poolTotals | Should -BeExactly 'Partial'
        $partial.categoryStatus.systemObjects | Should -BeExactly 'Missing'

        $missing = New-CtsG1bSnapshotBundle -CapturePoint 'Noise0' -DeviceId 'cli-01' -Role 'client' -ElapsedMs 0
        $missing.status | Should -BeExactly 'Missing'
        $missing.leakAnalysisEligible | Should -BeFalse
        $missing.bootIdStatus | Should -BeExactly 'Missing'
        $missing.categoryStatus.poolTags | Should -BeExactly 'Missing'
        ($null -eq $missing.poolTotals) | Should -BeTrue
        ($null -eq $missing.poolTags) | Should -BeTrue
    }

    It 'rejects non-integer, boolean, negative, NaN, and Infinity values into errors and null' {
        $p = New-CompleteTestBundleParams -CapturePoint 'S1' -DeviceId 'srv-01' -Role 'server'
        $p.PoolTotals = @{ pagedBytes = '0'; nonPagedBytes = $true }
        $p.SystemMemory = @{ committedBytes = -1; availableBytes = [double]::NaN }
        $p.SystemObjects = @{ handleCount = [double]::PositiveInfinity; processCount = 50; threadCount = 400 }
        $p.ServerProcess = @{ pid = 0; privateBytes = -10; workingSetBytes = '1024'; handleCount = 10; threadCount = 5 }

        $bundle = New-CtsG1bSnapshotBundle @p
        $bundle.status | Should -BeExactly 'Partial'
        $bundle.leakAnalysisEligible | Should -BeFalse
        ($null -eq $bundle.poolTotals.pagedBytes) | Should -BeTrue
        ($null -eq $bundle.poolTotals.nonPagedBytes) | Should -BeTrue
        ($null -eq $bundle.systemMemory.committedBytes) | Should -BeTrue
        ($null -eq $bundle.systemMemory.availableBytes) | Should -BeTrue
        ($null -eq $bundle.systemObjects.handleCount) | Should -BeTrue
        $bundle.systemObjects.processCount | Should -Be 50
        ($null -eq $bundle.serverProcess.pid) | Should -BeTrue
        ($null -eq $bundle.serverProcess.privateBytes) | Should -BeTrue
        ($null -eq $bundle.serverProcess.workingSetBytes) | Should -BeTrue
        $bundle.errors.Count | Should -BeGreaterOrEqual 8
    }

    It 'accepts signed negative PagedDiff and NonPagedDiff cleanly for 32-bit wrap' {
        $p = New-CompleteTestBundleParams -CapturePoint 'S1' -DeviceId 'srv-01' -Role 'server' `
            -PoolTags @(
                (New-TestPoolTagRow -Tag 'TcpE' -PagedDiff -42 -NonPagedDiff -1048576)
            )
        $bundle = New-CtsG1bSnapshotBundle @p
        $bundle.status | Should -BeExactly 'Complete'
        $bundle.leakAnalysisEligible | Should -BeTrue
        $bundle.categoryStatus.poolTags | Should -BeExactly 'Complete'
        $bundle.poolTags[0].PagedDiff | Should -Be -42
        $bundle.poolTags[0].NonPagedDiff | Should -Be -1048576
        $bundle.errors.Count | Should -Be 0
    }

    It 'degrades only poolTags to Partial on malformed row or duplicate Tag while preserving valid categories' {
        $p = New-CompleteTestBundleParams -CapturePoint 'S2' -DeviceId 'srv-01' -Role 'server' `
            -PoolTags @(
                (New-TestPoolTagRow -Tag 'TcpE')
                (New-TestPoolTagRow -Tag 'TcpE')
                @{ Tag = 'BadT'; PagedAllocs = '10'; PagedFrees = 0; PagedDiff = 0; PagedUsed = 0; NonPagedAllocs = 0; NonPagedFrees = 0; NonPagedDiff = 0; NonPagedUsed = 0 }
                (New-TestPoolTagRow -Tag 'AfdC')
            )
        $bundle = New-CtsG1bSnapshotBundle @p
        $bundle.categoryStatus.poolTags | Should -BeExactly 'Partial'
        $bundle.categoryStatus.poolTotals | Should -BeExactly 'Complete'
        $bundle.categoryStatus.systemMemory | Should -BeExactly 'Complete'
        $bundle.categoryStatus.systemObjects | Should -BeExactly 'Complete'
        $bundle.categoryStatus.serverProcess | Should -BeExactly 'Complete'
        $bundle.categoryStatus.networkState | Should -BeExactly 'Complete'
        $bundle.categoryStatus.cumulativeWork | Should -BeExactly 'Complete'
        $bundle.status | Should -BeExactly 'Partial'
        $bundle.leakAnalysisEligible | Should -BeFalse
        @($bundle.poolTags | ForEach-Object Tag) | Should -Be @('AfdC', 'TcpE')
        ($bundle.errors -join ' ') | Should -Match 'Duplicate pool tag'
        ($bundle.errors -join ' ') | Should -Match 'Malformed pool tag metrics'
    }

    It 'marks leakAnalysisEligible = false on S0..S5 when quiescence is missing or false' -ForEach @(
        @{ cp = 'S0'; omit = $true; q = $null; expectedQStatus = 'Missing' }
        @{ cp = 'S3'; omit = $false; q = @{ quiescent = $false; status = 'NotQuiescent'; elapsedMs = 300000; reason = 'CpuAboveThreshold' }; expectedQStatus = 'NotQuiescent' }
        @{ cp = 'S5'; omit = $true; q = $null; expectedQStatus = 'Missing' }
    ) {
        $p = New-CompleteTestBundleParams -CapturePoint $cp -DeviceId 'srv-01' -Role 'server' `
            -Quiescence $q -OmitQuiescence:$omit
        $bundle = New-CtsG1bSnapshotBundle @p
        $bundle.status | Should -BeExactly 'Complete'
        $bundle.quiescenceStatus | Should -BeExactly $expectedQStatus
        $bundle.leakAnalysisEligible | Should -BeFalse
    }

    It 'rejects invalid CapturePoint, DeviceId, Role, ElapsedMs, and BootId' {
        { New-CtsG1bSnapshotBundle -CapturePoint 'S6' -DeviceId 'srv-01' -Role 'server' -ElapsedMs 0 } | Should -Throw '*capture point*'
        { New-CtsG1bSnapshotBundle -CapturePoint 'S0' -DeviceId '../bad' -Role 'server' -ElapsedMs 0 } | Should -Throw '*device identifier*'
        { New-CtsG1bSnapshotBundle -CapturePoint 'S0' -DeviceId 'srv-01' -Role 'gateway' -ElapsedMs 0 } | Should -Throw '*role*'
        { New-CtsG1bSnapshotBundle -CapturePoint 'S0' -DeviceId 'srv-01' -Role 'server' -ElapsedMs -1 } | Should -Throw '*elapsedMs*'
        { New-CtsG1bSnapshotBundle -CapturePoint 'S0' -DeviceId 'srv-01' -Role 'server' -ElapsedMs 0 -BootId 'bad boot id!' } | Should -Throw '*bootId*'
    }
}

Describe 'Invoke-CtsG1bIdleNoiseSchedule' {
    It 'maintains fixed-anchor 3 x 60000 ms targets even when each capture takes 10000 ms' {
        $clock = @{ ms = 0L }
        $waits = [System.Collections.Generic.List[long]]::new()
        $res = Invoke-CtsG1bIdleNoiseSchedule `
            -GetElapsedMs { $clock.ms } `
            -WaitMs { param($ms) $waits.Add([long]$ms); $clock.ms += [long]$ms } `
            -CaptureCallback {
                param($idx, $pt, $startMs, $deadlineMs)
                $clock.ms += 10000L
                [pscustomobject]@{ capturePoint = $pt; startedAt = $startMs; deadline = $deadlineMs }
            }

        $res.outcome | Should -BeExactly 'Completed'
        $res.fixedIntervalValid | Should -BeTrue
        $res.complete | Should -BeTrue
        $res.intervalOverrun | Should -BeFalse
        $res.overrunMs | Should -Be 0
        $res.snapshots.Count | Should -Be 3
        @($res.timings | ForEach-Object scheduledStartMs) | Should -Be @(0L, 60000L, 120000L)
        @($res.timings | ForEach-Object actualStartMs) | Should -Be @(0L, 60000L, 120000L)
        @($res.timings | ForEach-Object durationMs) | Should -Be @(10000L, 10000L, 10000L)
        @($waits.ToArray()) | Should -Be @(50000L, 50000L)
    }

    It 'returns IntervalOverrun and preserves earlier snapshots when a capture exceeds the interval' {
        $clock = @{ ms = 0L }
        $res = Invoke-CtsG1bIdleNoiseSchedule `
            -GetElapsedMs { $clock.ms } `
            -WaitMs { param($ms) $clock.ms += [long]$ms } `
            -CaptureCallback {
                param($idx, $pt, $startMs, $deadlineMs)
                $clock.ms += 65000L
                [pscustomobject]@{ capturePoint = $pt }
            }

        $res.outcome | Should -BeExactly 'IntervalOverrun'
        $res.fixedIntervalValid | Should -BeFalse
        $res.complete | Should -BeFalse
        $res.intervalOverrun | Should -BeTrue
        $res.overrunMs | Should -Be 5000
        $res.snapshots.Count | Should -Be 1
        $res.snapshots[0].capturePoint | Should -BeExactly 'Noise0'
    }

    It 'returns IntervalOverrun and preserves earlier snapshots when WaitMs wakes past target' {
        $clock = @{ ms = 0L }
        $res = Invoke-CtsG1bIdleNoiseSchedule `
            -GetElapsedMs { $clock.ms } `
            -WaitMs { param($ms) $clock.ms += ([long]$ms + 1250L) } `
            -CaptureCallback {
                param($idx, $pt, $startMs, $deadlineMs)
                $clock.ms += 5000L
                [pscustomobject]@{ capturePoint = $pt }
            }

        $res.outcome | Should -BeExactly 'IntervalOverrun'
        $res.fixedIntervalValid | Should -BeFalse
        $res.complete | Should -BeFalse
        $res.intervalOverrun | Should -BeTrue
        $res.overrunMs | Should -Be 1250
        $res.snapshots.Count | Should -Be 1
        $res.snapshots[0].capturePoint | Should -BeExactly 'Noise0'
    }

    It 'returns CaptureOverrun when a capture exceeds MaxCaptureMs' {
        $clock = @{ ms = 0L }
        $res = Invoke-CtsG1bIdleNoiseSchedule `
            -GetElapsedMs { $clock.ms } `
            -WaitMs { param($ms) $clock.ms += [long]$ms } `
            -MaxCaptureMs 120000 `
            -CaptureCallback {
                param($idx, $pt, $startMs, $deadlineMs)
                $clock.ms += 125000L
                [pscustomobject]@{ capturePoint = $pt }
            }

        $res.outcome | Should -BeExactly 'CaptureOverrun'
        $res.fixedIntervalValid | Should -BeFalse
        $res.complete | Should -BeFalse
        $res.snapshots.Count | Should -Be 1
    }

    It 'throws on a backwards monotonic clock jump' {
        $clock = @{ ms = 5000L }
        {
            Invoke-CtsG1bIdleNoiseSchedule `
                -GetElapsedMs { $clock.ms } `
                -WaitMs { param($ms) $clock.ms = 1000L } `
                -CaptureCallback {
                    param($idx, $pt, $startMs, $deadlineMs)
                    $clock.ms += 1000L
                    [pscustomobject]@{ capturePoint = $pt }
                }
        } | Should -Throw '*non-monotonic clock jump*'
    }

    It 'stops cleanly when BudgetGuard denies a phase' {
        $clock = @{ ms = 0L }
        $res = Invoke-CtsG1bIdleNoiseSchedule `
            -GetElapsedMs { $clock.ms } `
            -WaitMs { param($ms) $clock.ms += [long]$ms } `
            -BudgetGuard {
                param($phase, $atMs)
                if ($phase -ceq 'NoiseWait1') {
                    return @{ admitted = $false; outcome = 'BudgetExhausted' }
                }
                return @{ admitted = $true; outcome = 'Admitted' }
            } `
            -CaptureCallback {
                param($idx, $pt, $startMs, $deadlineMs)
                $clock.ms += 2000L
                [pscustomobject]@{ capturePoint = $pt }
            }

        $res.outcome | Should -BeExactly 'BudgetExhausted'
        $res.refusedPhase | Should -BeExactly 'NoiseWait1'
        $res.fixedIntervalValid | Should -BeFalse
        $res.complete | Should -BeFalse
        $res.snapshots.Count | Should -Be 1
    }

    It 'stops cleanly when HealthCheck reports <kind>' -ForEach @(
        @{ kind = 'EndpointCrash'; health = @{ crashed = $true; rebooted = $false; detail = 'VM crashed' } }
        @{ kind = 'RebootDetected'; health = @{ crashed = $false; rebooted = $true; detail = 'VM rebooted' } }
    ) {
        $clock = @{ ms = 0L }
        $calls = @{ n = 0 }
        $res = Invoke-CtsG1bIdleNoiseSchedule `
            -GetElapsedMs { $clock.ms } `
            -WaitMs { param($ms) $clock.ms += [long]$ms } `
            -HealthCheck {
                param($atMs)
                $calls.n++
                if ($calls.n -ge 2) { return $health }
                return @{ crashed = $false; rebooted = $false }
            } `
            -CaptureCallback {
                param($idx, $pt, $startMs, $deadlineMs)
                $clock.ms += 2000L
                [pscustomobject]@{ capturePoint = $pt }
            }

        $res.outcome | Should -BeExactly 'HealthFailed'
        $res.healthFailureKind | Should -BeExactly $kind
        $res.fixedIntervalValid | Should -BeFalse
        $res.complete | Should -BeFalse
        $res.snapshots.Count | Should -Be 1
    }

    It 'completes cleanly at exact fixed targets when HealthCheck advances clock by 100 ms per call, and detects IntervalOverrun when HealthCheck advances past targetMs' {
        $clockOk = @{ ms = 0L }
        $ok = Invoke-CtsG1bIdleNoiseSchedule `
            -GetElapsedMs { $clockOk.ms } `
            -WaitMs { param($ms) $clockOk.ms += [long]$ms } `
            -HealthCheck {
                param($atMs)
                $clockOk.ms += 100L
                return @{ crashed = $false; rebooted = $false }
            } `
            -CaptureCallback {
                param($idx, $pt, $startMs, $deadlineMs)
                $clockOk.ms += 5000L
                [pscustomobject]@{ capturePoint = $pt; startedAt = $startMs }
            }

        $ok.outcome | Should -BeExactly 'Completed'
        $ok.fixedIntervalValid | Should -BeTrue
        $ok.intervalOverrun | Should -BeFalse
        $ok.overrunMs | Should -Be 0
        $ok.complete | Should -BeTrue
        $ok.snapshots.Count | Should -Be 3
        for ($k = 0; $k -lt 3; $k++) {
            $ok.timings[$k].actualStartMs | Should -Be $ok.timings[$k].scheduledStartMs
        }
        ($ok.timings[1].actualStartMs - $ok.timings[0].actualStartMs) | Should -Be 60000L
        ($ok.timings[2].actualStartMs - $ok.timings[1].actualStartMs) | Should -Be 60000L

        $clockOver = @{ ms = 0L }
        $hcCalls = @{ n = 0 }
        $over = Invoke-CtsG1bIdleNoiseSchedule `
            -GetElapsedMs { $clockOver.ms } `
            -WaitMs { param($ms) $clockOver.ms += [long]$ms } `
            -HealthCheck {
                param($atMs)
                $hcCalls.n++
                if ($hcCalls.n -eq 2) {
                    $clockOver.ms += 65000L
                }
                return @{ crashed = $false; rebooted = $false }
            } `
            -CaptureCallback {
                param($idx, $pt, $startMs, $deadlineMs)
                $clockOver.ms += 2000L
                [pscustomobject]@{ capturePoint = $pt; startedAt = $startMs }
            }

        $over.outcome | Should -BeExactly 'IntervalOverrun'
        $over.fixedIntervalValid | Should -BeFalse
        $over.intervalOverrun | Should -BeTrue
        $over.overrunMs | Should -BeGreaterThan 0
        $over.complete | Should -BeFalse
    }
}

Describe 'Test-CtsG1bQuiescence' {
    It 'passes after continuous 60000 ms of qualifying 5 s samples' {
        $clock = @{ ms = 10000L }
        $res = Test-CtsG1bQuiescence `
            -GetElapsedMs { $clock.ms } `
            -WaitMs { param($ms) $clock.ms += [long]$ms } `
            -ClientExitCode 0 `
            -ProbeCallback {
                param($now, $deadline)
                @{ clientsExited = $true; clientExitCode = 0; residualNonListenerTestPortCount = 0; cpuPercent = 2.5 }
            }

        $res.quiescent | Should -BeTrue
        $res.status | Should -BeExactly 'Quiescent'
        $res.timedOut | Should -BeFalse
        $res.elapsedMs | Should -Be 60000
        $res.settleElapsedMs | Should -Be 60000
        $res.sampleCount | Should -Be 13
        $res.missingSampleCount | Should -Be 0
        $res.clientExitCode | Should -Be 0
    }

    It 'enforces strict cpuPercent boundary: 5.0 fails while 4.99 passes' {
        $c1 = @{ ms = 0L }
        $fail = Test-CtsG1bQuiescence `
            -GetElapsedMs { $c1.ms } `
            -WaitMs { param($ms) $c1.ms += [long]$ms } `
            -ClientExitCode 0 `
            -ProbeCallback { @{ clientsExited = $true; clientExitCode = 0; residualNonListenerTestPortCount = 0; cpuPercent = 5.0 } }
        $fail.quiescent | Should -BeFalse
        $fail.timedOut | Should -BeTrue
        $fail.reason | Should -BeExactly 'CpuAboveThreshold'
        $fail.lastCpuPercent | Should -Be 5.0

        $c2 = @{ ms = 0L }
        $pass = Test-CtsG1bQuiescence `
            -GetElapsedMs { $c2.ms } `
            -WaitMs { param($ms) $c2.ms += [long]$ms } `
            -ClientExitCode 0 `
            -ProbeCallback { @{ clientsExited = $true; clientExitCode = 0; residualNonListenerTestPortCount = 0; cpuPercent = 4.99 } }
        $pass.quiescent | Should -BeTrue
        $pass.status | Should -BeExactly 'Quiescent'
        $pass.lastCpuPercent | Should -Be 4.99
    }

    It 'never passes on missing, null, string, NaN, or Infinity telemetry (<label>)' -ForEach @(
        @{ label = 'null-probe'; probe = $null }
        @{ label = 'null-cpu'; probe = @{ clientsExited = $true; clientExitCode = 0; residualNonListenerTestPortCount = 0; cpuPercent = $null } }
        @{ label = 'string-cpu'; probe = @{ clientsExited = $true; clientExitCode = 0; residualNonListenerTestPortCount = 0; cpuPercent = '1.0' } }
        @{ label = 'nan-cpu'; probe = @{ clientsExited = $true; clientExitCode = 0; residualNonListenerTestPortCount = 0; cpuPercent = [double]::NaN } }
        @{ label = 'inf-cpu'; probe = @{ clientsExited = $true; clientExitCode = 0; residualNonListenerTestPortCount = 0; cpuPercent = [double]::PositiveInfinity } }
        @{ label = 'string-residual'; probe = @{ clientsExited = $true; clientExitCode = 0; residualNonListenerTestPortCount = '0'; cpuPercent = 1.0 } }
        @{ label = 'null-clientsExited'; probe = @{ clientsExited = $null; clientExitCode = 0; residualNonListenerTestPortCount = 0; cpuPercent = 1.0 } }
    ) {
        $clock = @{ ms = 0L }
        $res = Test-CtsG1bQuiescence `
            -GetElapsedMs { $clock.ms } `
            -WaitMs { param($ms) $clock.ms += [long]$ms } `
            -ClientExitCode 0 `
            -ProbeCallback { $probe }

        $res.quiescent | Should -BeFalse
        $res.status | Should -BeExactly 'NotQuiescent'
        $res.timedOut | Should -BeTrue
        $res.missingSampleCount | Should -BeGreaterThan 0
    }

    It 'resets settle window and increments missingSampleCount on a single missing sample mid-window' {
        $clock = @{ ms = 0L }
        $res = Test-CtsG1bQuiescence `
            -GetElapsedMs { $clock.ms } `
            -WaitMs { param($ms) $clock.ms += [long]$ms } `
            -ClientExitCode 0 `
            -ProbeCallback {
                param($now, $deadline)
                if ($now -eq 40000L) {
                    return @{ clientsExited = $true; clientExitCode = 0; residualNonListenerTestPortCount = 0; cpuPercent = $null }
                }
                return @{ clientsExited = $true; clientExitCode = 0; residualNonListenerTestPortCount = 0; cpuPercent = 1.5 }
            }

        $res.quiescent | Should -BeTrue
        $res.missingSampleCount | Should -Be 1
        $res.elapsedMs | Should -Be 105000
        $res.settleElapsedMs | Should -Be 60000
    }

    It 'never passes when clientExitCode is missing or mismatched' {
        $c1 = @{ ms = 0L }
        $missingCode = Test-CtsG1bQuiescence `
            -GetElapsedMs { $c1.ms } `
            -WaitMs { param($ms) $c1.ms += [long]$ms } `
            -ProbeCallback { @{ clientsExited = $true; residualNonListenerTestPortCount = 0; cpuPercent = 1.0 } }
        $missingCode.quiescent | Should -BeFalse
        $missingCode.reason | Should -BeExactly 'MissingClientExitCode'
        $missingCode.missingSampleCount | Should -BeGreaterThan 0

        $c2 = @{ ms = 0L }
        $mismatch = Test-CtsG1bQuiescence `
            -GetElapsedMs { $c2.ms } `
            -WaitMs { param($ms) $c2.ms += [long]$ms } `
            -ClientExitCode 0 `
            -ProbeCallback { @{ clientsExited = $true; clientExitCode = 5; residualNonListenerTestPortCount = 0; cpuPercent = 1.0 } }
        $mismatch.quiescent | Should -BeFalse
        $mismatch.reason | Should -BeExactly 'ClientExitCodeMismatch'
    }

    It 'resets settle window when observation gap exceeds MaxSampleGapMs (two samples 60 s apart do not pass)' {
        $clock = @{ ms = 0L }
        $res = Test-CtsG1bQuiescence `
            -GetElapsedMs { $clock.ms } `
            -WaitMs { param($ms) $clock.ms += 60000L } `
            -ClientExitCode 0 `
            -PollIntervalMs 5000 `
            -SettleMs 60000 `
            -TimeoutMs 300000 `
            -ProbeCallback { @{ clientsExited = $true; clientExitCode = 0; residualNonListenerTestPortCount = 0; cpuPercent = 1.0 } }

        $res.quiescent | Should -BeFalse
        $res.status | Should -BeExactly 'NotQuiescent'
        $res.timedOut | Should -BeTrue
        $res.settleElapsedMs | Should -Be 0
    }

    It 'resets settle window on transient <spikeKind> spike' -ForEach @(
        @{ spikeKind = 'CPU'; spikeCpu = 12.5; spikeResidual = 0 }
        @{ spikeKind = 'residual-connection'; spikeCpu = 1.0; spikeResidual = 3 }
    ) {
        $clock = @{ ms = 0L }
        $res = Test-CtsG1bQuiescence `
            -GetElapsedMs { $clock.ms } `
            -WaitMs { param($ms) $clock.ms += [long]$ms } `
            -ClientExitCode 0 `
            -ProbeCallback {
                param($now, $deadline)
                if ($now -eq 50000L) {
                    return @{ clientsExited = $true; clientExitCode = 0; residualNonListenerTestPortCount = $spikeResidual; cpuPercent = $spikeCpu }
                }
                return @{ clientsExited = $true; clientExitCode = 0; residualNonListenerTestPortCount = 0; cpuPercent = 1.5 }
            }

        $res.quiescent | Should -BeTrue
        $res.elapsedMs | Should -Be 115000
        $res.settleElapsedMs | Should -Be 60000
    }

    It 'returns NotQuiescent with timedOut = true and last observed telemetry at 300 s timeout' {
        $clock = @{ ms = 0L }
        $res = Test-CtsG1bQuiescence `
            -GetElapsedMs { $clock.ms } `
            -WaitMs { param($ms) $clock.ms += [long]$ms } `
            -ClientExitCode 0 `
            -TimeoutMs 300000 `
            -ProbeCallback { @{ clientsExited = $true; clientExitCode = 0; residualNonListenerTestPortCount = 4; cpuPercent = 3.25 } }

        $res.quiescent | Should -BeFalse
        $res.status | Should -BeExactly 'NotQuiescent'
        $res.timedOut | Should -BeTrue
        $res.elapsedMs | Should -Be 300000
        $res.lastResidualConnectionCount | Should -Be 4
        $res.lastCpuPercent | Should -Be 3.25
        $res.reason | Should -BeExactly 'ResidualTestPortConnections'
    }

    It 'throws on backwards monotonic clock and aborts cleanly on HealthCheck crash or reboot' {
        $badClock = @{ ms = 5000L }
        {
            Test-CtsG1bQuiescence `
                -GetElapsedMs { $badClock.ms } `
                -WaitMs { param($ms) $badClock.ms = 2000L } `
                -ClientExitCode 0 `
                -ProbeCallback { @{ clientsExited = $true; clientExitCode = 0; residualNonListenerTestPortCount = 0; cpuPercent = 1.0 } }
        } | Should -Throw '*non-monotonic clock jump*'

        foreach ($case in @(
            @{ kind = 'EndpointCrash'; hc = @{ crashed = $true; rebooted = $false; detail = 'Server hung' } }
            @{ kind = 'RebootDetected'; hc = @{ crashed = $false; rebooted = $true; detail = 'Server rebooted' } }
        )) {
            $c = @{ ms = 0L }
            $n = @{ v = 0 }
            $res = Test-CtsG1bQuiescence `
                -GetElapsedMs { $c.ms } `
                -WaitMs { param($ms) $c.ms += [long]$ms } `
                -ClientExitCode 0 `
                -HealthCheck {
                    $n.v++
                    if ($n.v -ge 2) { return $case.hc }
                    return @{ crashed = $false; rebooted = $false }
                } `
                -ProbeCallback { @{ clientsExited = $true; clientExitCode = 0; residualNonListenerTestPortCount = 0; cpuPercent = 1.0 } }
            $res.quiescent | Should -BeFalse
            $res.status | Should -BeExactly 'NotQuiescent'
            $res.timedOut | Should -BeFalse
            $res.healthFailureKind | Should -BeExactly $case.kind
            $res.reason | Should -BeExactly $case.kind
        }
    }
}

Describe 'Get-CtsG1bLeakSeriesAnalysis' {
    It 'computes deltas, OLS slope, AvailableBytes decrease direction, work normalization, and absent pool tag metadata' {
        $snaps = @(for ($i = 0; $i -lt 6; $i++) {
            $tags = @(
                (New-TestPoolTagRow -Tag 'TcpE' -PagedUsed (4096L + $i * 1024L) -NonPagedUsed (8192L + $i * 2048L) -PagedDiff (10L + $i) -NonPagedDiff (20L + $i))
            )
            if ($i -ge 2) {
                $tags += (New-TestPoolTagRow -Tag 'Late' -PagedUsed (512L * $i) -NonPagedUsed (1024L * $i))
            }
            $p = New-CompleteTestBundleParams -CapturePoint "S$i" -DeviceId 'srv-01' -Role 'server' `
                -ElapsedMs (100000L + $i * 300000L) -BootId 'boot-srv-1' -ServerPid 4242 `
                -AvailableBytes (2147483648L - $i * 1048576L) `
                -ServerPrivateBytes (10485760L + $i * 2097152L) `
                -CompletedConnections (1000L + $i * 2000L) `
                -BytesSent (0L + $i * 536870912L) `
                -BytesRecv (0L + $i * 536870912L) `
                -PoolTags $tags
            New-CtsG1bSnapshotBundle @p
        })

        $analysis = Get-CtsG1bLeakSeriesAnalysis -Snapshots $snaps -Thresholds $null
        $analysis.outcome | Should -BeExactly 'Inconclusive'
        $analysis.characterizationOnly | Should -BeTrue
        $analysis.acceptanceEligible | Should -BeFalse
        $analysis.completedConnectionsDelta | Should -Be 10000
        $analysis.bytesTransferredDelta | Should -Be 5368709120L

        $avail = $analysis.metrics | Where-Object name -CEQ 'systemMemory.availableBytes'
        $avail.direction | Should -BeExactly 'Decrease'
        $avail.totalGrowth | Should -Be 5242880.0
        $avail.growingIntervals | Should -Be 5
        [Math]::Abs($avail.slope - 1048576.0) | Should -BeLessThan 0.001
        [Math]::Abs($avail.per1000Connections - 524288.0) | Should -BeLessThan 0.001
        [Math]::Abs($avail.perGiB - 1048576.0) | Should -BeLessThan 0.001

        $late = $analysis.metrics | Where-Object name -CEQ 'poolTag.Late.nonPagedUsed'
        $late.firstSeenCapturePoint | Should -BeExactly 'S2'
        ($null -eq $late.values[0]) | Should -BeTrue
        ($null -eq $late.values[1]) | Should -BeTrue
        $late.values[2] | Should -Be 2048.0
        $late.complete | Should -BeFalse
        $late.missingCount | Should -Be 2
        ($null -eq $late.totalGrowth) | Should -BeTrue

        # Zero work delta keeps normalized metrics null.
        $zeroWork = New-CleanServerSeries -ConnStep 0 -BytesStep 0
        $zwAnalysis = Get-CtsG1bLeakSeriesAnalysis -Snapshots $zeroWork.series -Thresholds $null
        $mPriv = $zwAnalysis.metrics | Where-Object name -CEQ 'serverProcess.privateBytes'
        ($null -eq $mPriv.per1000Connections) | Should -BeTrue
        ($null -eq $mPriv.perGiB) | Should -BeTrue
    }

    It 'always yields Inconclusive and characterizationOnly = true when thresholds are null or unapproved' {
        $data = New-CleanServerSeries
        foreach ($th in @($null, @{ approved = $false; classes = (New-ApprovedThresholds).classes })) {
            $res = Get-CtsG1bLeakSeriesAnalysis -Snapshots $data.series -NoiseSnapshots $data.noise `
                -NoiseScheduleValid $true -Thresholds $th
            $res.outcome | Should -BeExactly 'Inconclusive'
            $res.characterizationOnly | Should -BeTrue
            $res.acceptanceEligible | Should -BeFalse
            $res.inconclusiveReasons | Should -Contain 'UnapprovedThresholds'
            @($res.metrics | Where-Object { $_.flagState -cne 'CharacterizationOnly' }).Count | Should -Be 0
        }
    }

    It 'yields Inconclusive with approved thresholds when <caseName>' -ForEach @(
        @{ caseName = 'noise floor is missing'; mode = 'missingNoise' }
        @{ caseName = 'NoiseScheduleValid is null'; mode = 'noiseNull' }
        @{ caseName = 'NoiseScheduleValid is false'; mode = 'noiseFalse' }
        @{ caseName = 'work normalization delta is zero'; mode = 'zeroWork' }
        @{ caseName = 'a snapshot is non-quiescent'; mode = 'nonQuiescent' }
        @{ caseName = 'bootId is missing'; mode = 'missingBoot' }
        @{ caseName = 'bootId drifted (reboot)'; mode = 'bootDrift' }
        @{ caseName = 'server PID restarted across S0..S5'; mode = 'pidRestart' }
    ) {
        $data = if ($mode -eq 'zeroWork') { New-CleanServerSeries -ConnStep 0 -BytesStep 0 } else { New-CleanServerSeries }
        $noise = $data.noise
        $series = @($data.series)
        $noiseValid = $true

        switch ($mode) {
            'missingNoise' { $noise = @() }
            'noiseNull'    { $noiseValid = $null }
            'noiseFalse'   { $noiseValid = $false }
            'nonQuiescent' {
                $p = New-CompleteTestBundleParams -CapturePoint 'S3' -DeviceId 'srv-01' -Role 'server' `
                    -ElapsedMs 1400000 -BootId 'boot-srv-1' -ServerPid 4242 `
                    -CompletedConnections 4000 -BytesSent 2147483648 -BytesRecv 2147483648 `
                    -Quiescence @{ quiescent = $false; status = 'NotQuiescent'; elapsedMs = 300000; reason = 'CpuAboveThreshold' } `
                    -PoolTags @((New-TestPoolTagRow -Tag 'TcpE'))
                $series[3] = New-CtsG1bSnapshotBundle @p
            }
            'missingBoot' {
                $p = New-CompleteTestBundleParams -CapturePoint 'S2' -DeviceId 'srv-01' -Role 'server' `
                    -ElapsedMs 1000000 -BootId $null -ServerPid 4242 `
                    -CompletedConnections 3000 -BytesSent 1610612736 -BytesRecv 1610612736 `
                    -PoolTags @((New-TestPoolTagRow -Tag 'TcpE'))
                $p.Remove('BootId')
                $series[2] = New-CtsG1bSnapshotBundle @p
            }
            'bootDrift' {
                $p = New-CompleteTestBundleParams -CapturePoint 'S4' -DeviceId 'srv-01' -Role 'server' `
                    -ElapsedMs 1800000 -BootId 'boot-srv-2' -ServerPid 4242 `
                    -CompletedConnections 5000 -BytesSent 2684354560 -BytesRecv 2684354560 `
                    -PoolTags @((New-TestPoolTagRow -Tag 'TcpE'))
                $series[4] = New-CtsG1bSnapshotBundle @p
            }
            'pidRestart' {
                $p = New-CompleteTestBundleParams -CapturePoint 'S4' -DeviceId 'srv-01' -Role 'server' `
                    -ElapsedMs 1800000 -BootId 'boot-srv-1' -ServerPid 9999 `
                    -CompletedConnections 5000 -BytesSent 2684354560 -BytesRecv 2684354560 `
                    -PoolTags @((New-TestPoolTagRow -Tag 'TcpE'))
                $series[4] = New-CtsG1bSnapshotBundle @p
            }
        }

        $res = Get-CtsG1bLeakSeriesAnalysis -Snapshots $series -NoiseSnapshots $noise `
            -NoiseScheduleValid $noiseValid -Thresholds (New-ApprovedThresholds)
        $res.outcome | Should -BeExactly 'Inconclusive'
        $res.acceptanceEligible | Should -BeFalse
        $res.inconclusiveReasons.Count | Should -BeGreaterThan 0
    }

    It 'classifies NoLeakDetected (acceptanceEligible = true) vs SuspectedLeak including S0 == 0 omitting relative floor' {
        $thresholds = New-ApprovedThresholds -NoiseMultiple 3.0 -BytesAbs 1048576.0 -BytesRel 0.05 -CountsAbs 50.0 -CountsRel 0.05

        $clean = New-CleanServerSeries
        $ok = Get-CtsG1bLeakSeriesAnalysis -Snapshots $clean.series -NoiseSnapshots $clean.noise `
            -NoiseScheduleValid $true -Thresholds $thresholds
        $ok.outcome | Should -BeExactly 'NoLeakDetected'
        $ok.characterizationOnly | Should -BeFalse
        $ok.acceptanceEligible | Should -BeTrue
        $ok.flaggedMetrics.Count | Should -Be 0

        # SuspectedLeak: 4 of 5 growing intervals on serverProcess.privateBytes AND S0 == 0 on poolTag.Zero.nonPagedUsed.
        $noise = @(for ($i = 0; $i -lt 3; $i++) {
            $p = New-CompleteTestBundleParams -CapturePoint "Noise$i" -DeviceId 'srv-01' -Role 'server' `
                -ElapsedMs ($i * 60000L) -BootId 'boot-srv-1' -ServerPid 4242 `
                -PoolTags @(
                    (New-TestPoolTagRow -Tag 'Zero' -PagedUsed 0 -NonPagedUsed 0 -PagedDiff 0 -NonPagedDiff 0)
                )
            New-CtsG1bSnapshotBundle @p
        })
        $privSeries = @(10485760L, 12582912L, 12582912L, 14680064L, 16777216L, 18874368L) # 4 growing intervals, totalGrowth = 8 MiB
        $zeroTagSeries = @(0L, 400000L, 800000L, 1200000L, 1600000L, 2000000L) # S0 == 0 -> rel floor omitted, limit = abs 1 MiB
        $series = @(for ($i = 0; $i -lt 6; $i++) {
            $p = New-CompleteTestBundleParams -CapturePoint "S$i" -DeviceId 'srv-01' -Role 'server' `
                -ElapsedMs (200000L + $i * 400000L) -BootId 'boot-srv-1' -ServerPid 4242 `
                -ServerPrivateBytes $privSeries[$i] `
                -CompletedConnections (1000L + $i * 1000L) `
                -BytesSent (536870912L + $i * 536870912L) `
                -BytesRecv (536870912L + $i * 536870912L) `
                -PoolTags @(
                    (New-TestPoolTagRow -Tag 'Zero' -PagedUsed 0 -NonPagedUsed $zeroTagSeries[$i] -PagedDiff 0 -NonPagedDiff 0)
                )
            New-CtsG1bSnapshotBundle @p
        })

        $leak = Get-CtsG1bLeakSeriesAnalysis -Snapshots $series -NoiseSnapshots $noise `
            -NoiseScheduleValid $true -Thresholds $thresholds
        $leak.outcome | Should -BeExactly 'SuspectedLeak'
        $leak.acceptanceEligible | Should -BeFalse
        $leak.flaggedMetrics | Should -Contain 'serverProcess.privateBytes'
        $leak.flaggedMetrics | Should -Contain 'poolTag.Zero.nonPagedUsed'

        $zeroMetric = $leak.metrics | Where-Object name -CEQ 'poolTag.Zero.nonPagedUsed'
        $zeroMetric.thresholdLimit | Should -Be 1048576.0
        $zeroMetric.flagState | Should -BeExactly 'SuspectedLeak'
    }

    It 'evaluates client G1B-04 steady-state median and peak trends across iter1..iter5 and marks incomplete sampling Inconclusive' {
        $thresholds = New-ApprovedThresholds -NoiseMultiple 3.0 -BytesAbs 1048576.0 -BytesRel 0.05 -CountsAbs 50.0 -CountsRel 0.05
        $noise = @(for ($i = 0; $i -lt 3; $i++) {
            $p = New-CompleteTestBundleParams -CapturePoint "Noise$i" -DeviceId 'cli-01' -Role 'client' `
                -ElapsedMs ($i * 60000L) -BootId 'boot-cli-1' `
                -PoolTags @((New-TestPoolTagRow -Tag 'TcpE'))
            New-CtsG1bSnapshotBundle @p
        })
        $series = @(for ($i = 0; $i -lt 6; $i++) {
            $p = New-CompleteTestBundleParams -CapturePoint "S$i" -DeviceId 'cli-01' -Role 'client' `
                -ElapsedMs (200000L + $i * 400000L) -BootId 'boot-cli-1' `
                -CompletedConnections (1000L + $i * 1000L) `
                -BytesSent (536870912L + $i * 536870912L) `
                -BytesRecv (536870912L + $i * 536870912L) `
                -PoolTags @((New-TestPoolTagRow -Tag 'TcpE'))
            New-CtsG1bSnapshotBundle @p
        })

        # 5 measured iterations, 6 samples each -> second half is indices 3,4,5 (3 samples >= MinSteadyStateSamples 3).
        $iterations = @(for ($it = 0; $it -lt 5; $it++) {
            $base = 8000000L + $it * 1000000L
            @{
                slotName           = "iter$($it + 1)"
                missingSampleCount = 0
                samples            = @(
                    @{ clientProcess = @{ privateBytes = ($base - 500000L); handleCount = 40; threadCount = 6 } }
                    @{ clientProcess = @{ privateBytes = ($base - 200000L); handleCount = 42; threadCount = 6 } }
                    @{ clientProcess = @{ privateBytes = $base; handleCount = 44; threadCount = 6 } }
                    @{ clientProcess = @{ privateBytes = ($base + 100000L); handleCount = 45; threadCount = 6 } }
                    @{ clientProcess = @{ privateBytes = ($base + 300000L); handleCount = 45; threadCount = 6 } }
                    @{ clientProcess = @{ privateBytes = ($base + 200000L); handleCount = 45; threadCount = 6 } }
                )
            }
        })

        $leakClient = Get-CtsG1bLeakSeriesAnalysis -Snapshots $series -NoiseSnapshots $noise `
            -NoiseScheduleValid $true -IterationSummaries $iterations -MinSteadyStateSamples 3 -Thresholds $thresholds
        $steady = $leakClient.metrics | Where-Object name -CEQ 'clientProcess.privateBytes.steadyState'
        $peak = $leakClient.metrics | Where-Object name -CEQ 'clientProcess.privateBytes.peak'
        $steady.values | Should -Be @(8200000.0, 9200000.0, 10200000.0, 11200000.0, 12200000.0)
        $peak.values | Should -Be @(8300000.0, 9300000.0, 10300000.0, 11300000.0, 12300000.0)
        $leakClient.outcome | Should -BeExactly 'SuspectedLeak'
        $leakClient.flaggedMetrics | Should -Contain 'clientProcess.privateBytes.steadyState'

        # Incomplete steady-state sampling (missingSampleCount = 1 on iter3) -> Inconclusive.
        $incomplete = @($iterations)
        $incomplete[2] = @{
            slotName           = 'iter3'
            missingSampleCount = 1
            samples            = $iterations[2].samples
        }
        $incRes = Get-CtsG1bLeakSeriesAnalysis -Snapshots $series -NoiseSnapshots $noise `
            -NoiseScheduleValid $true -IterationSummaries $incomplete -MinSteadyStateSamples 3 -Thresholds $thresholds
        $incRes.outcome | Should -BeExactly 'Inconclusive'
        $incRes.acceptanceEligible | Should -BeFalse
        $incRes.inconclusiveReasons | Should -Contain 'IncompleteIterationSampling'
    }

    It 'marks client S0..S5 analysis Inconclusive (IncompleteIterationSampling) when only 2 IterationSummaries are provided' {
        $thresholds = New-ApprovedThresholds
        $noise = @(for ($i = 0; $i -lt 3; $i++) {
            $p = New-CompleteTestBundleParams -CapturePoint "Noise$i" -DeviceId 'cli-01' -Role 'client' `
                -ElapsedMs ($i * 60000L) -BootId 'boot-cli-1' `
                -PoolTags @((New-TestPoolTagRow -Tag 'TcpE'))
            New-CtsG1bSnapshotBundle @p
        })
        $series = @(for ($i = 0; $i -lt 6; $i++) {
            $p = New-CompleteTestBundleParams -CapturePoint "S$i" -DeviceId 'cli-01' -Role 'client' `
                -ElapsedMs (200000L + $i * 400000L) -BootId 'boot-cli-1' `
                -CompletedConnections (1000L + $i * 1000L) `
                -BytesSent (536870912L + $i * 536870912L) `
                -BytesRecv (536870912L + $i * 536870912L) `
                -PoolTags @((New-TestPoolTagRow -Tag 'TcpE'))
            New-CtsG1bSnapshotBundle @p
        })
        $twoIterations = @(for ($it = 0; $it -lt 2; $it++) {
            @{
                slotName           = "iter$($it + 1)"
                missingSampleCount = 0
                samples            = @(for ($s = 0; $s -lt 6; $s++) {
                    @{ clientProcess = @{ privateBytes = 8388608L; handleCount = 45; threadCount = 6 } }
                })
            }
        })

        $res = Get-CtsG1bLeakSeriesAnalysis -Snapshots $series -NoiseSnapshots $noise `
            -NoiseScheduleValid $true -IterationSummaries $twoIterations -MinSteadyStateSamples 3 -Thresholds $thresholds
        $res.outcome | Should -BeExactly 'Inconclusive'
        $res.acceptanceEligible | Should -BeFalse
        $res.inconclusiveReasons | Should -Contain 'IncompleteIterationSampling'
    }

    It 'rejects bare pool-tag override and applies unit-qualified TcpE.bytes only to *Used bytes while still flagging +2500 TcpE.nonPagedDiff leak' {
        $clean = New-CleanServerSeries
        $bareThresholds = New-ApprovedThresholds
        $bareThresholds['overrides'] = @{
            TcpE = @{ noiseMultiple = 3.0; absoluteFloor = 4194304.0; relativeFloor = 0.05 }
        }
        {
            Get-CtsG1bLeakSeriesAnalysis -Snapshots $clean.series -NoiseSnapshots $clean.noise `
                -NoiseScheduleValid $true -Thresholds $bareThresholds
        } | Should -Throw '*override key*'

        $unitThresholds = New-ApprovedThresholds -NoiseMultiple 3.0 -BytesAbs 1048576.0 -BytesRel 0.05 -CountsAbs 50.0 -CountsRel 0.05
        $unitThresholds['overrides'] = @{
            'TcpE.bytes' = @{ noiseMultiple = 3.0; absoluteFloor = 4194304.0; relativeFloor = 0.05 }
        }
        $noise = @(for ($i = 0; $i -lt 3; $i++) {
            $p = New-CompleteTestBundleParams -CapturePoint "Noise$i" -DeviceId 'srv-01' -Role 'server' `
                -ElapsedMs ($i * 60000L) -BootId 'boot-srv-1' -ServerPid 4242 `
                -PoolTags @((New-TestPoolTagRow -Tag 'TcpE' -PagedUsed 4096 -NonPagedUsed 8192 -PagedDiff 10 -NonPagedDiff 20))
            New-CtsG1bSnapshotBundle @p
        })
        # TcpE.nonPagedUsed grows +2 MiB (below 4 MiB TcpE.bytes override floor), while TcpE.nonPagedDiff grows +2500 counts.
        $series = @(for ($i = 0; $i -lt 6; $i++) {
            $p = New-CompleteTestBundleParams -CapturePoint "S$i" -DeviceId 'srv-01' -Role 'server' `
                -ElapsedMs (200000L + $i * 400000L) -BootId 'boot-srv-1' -ServerPid 4242 `
                -CompletedConnections (1000L + $i * 1000L) `
                -BytesSent (536870912L + $i * 536870912L) `
                -BytesRecv (536870912L + $i * 536870912L) `
                -PoolTags @((New-TestPoolTagRow -Tag 'TcpE' -PagedUsed 4096 -NonPagedUsed (8192L + $i * 419430L) -PagedDiff 10 -NonPagedDiff (20L + $i * 500L)))
            New-CtsG1bSnapshotBundle @p
        })

        $res = Get-CtsG1bLeakSeriesAnalysis -Snapshots $series -NoiseSnapshots $noise `
            -NoiseScheduleValid $true -Thresholds $unitThresholds
        $res.outcome | Should -BeExactly 'SuspectedLeak'
        $res.acceptanceEligible | Should -BeFalse
        $bytesMetric = $res.metrics | Where-Object name -CEQ 'poolTag.TcpE.nonPagedUsed'
        $diffMetric = $res.metrics | Where-Object name -CEQ 'poolTag.TcpE.nonPagedDiff'
        $bytesMetric.thresholdLimit | Should -Be 4194304.0
        $bytesMetric.flagState | Should -BeExactly 'NotFlagged'
        $diffMetric.totalGrowth | Should -Be 2500.0
        $diffMetric.flagState | Should -BeExactly 'SuspectedLeak'
        $res.flaggedMetrics | Should -Contain 'poolTag.TcpE.nonPagedDiff'
        $res.flaggedMetrics | Should -Not -Contain 'poolTag.TcpE.nonPagedUsed'
    }

    It 'rejects server NoiseSnapshots with capturePoint S0 or rotating serverProcess.pid as Inconclusive' -ForEach @(
        @{ label = 'capturePoint-S0'; mode = 'badCapturePoint' }
        @{ label = 'rotating-pid'; mode = 'rotatingPid' }
    ) {
        $data = New-CleanServerSeries
        $badNoise = @($data.noise)
        if ($mode -ceq 'badCapturePoint') {
            $p = New-CompleteTestBundleParams -CapturePoint 'S0' -DeviceId 'srv-01' -Role 'server' `
                -ElapsedMs 0 -BootId 'boot-srv-1' -ServerPid 4242 `
                -PoolTags @((New-TestPoolTagRow -Tag 'TcpE'))
            $badNoise[0] = New-CtsG1bSnapshotBundle @p
        } else {
            $p = New-CompleteTestBundleParams -CapturePoint 'Noise1' -DeviceId 'srv-01' -Role 'server' `
                -ElapsedMs 60000 -BootId 'boot-srv-1' -ServerPid 9999 `
                -PoolTags @((New-TestPoolTagRow -Tag 'TcpE'))
            $badNoise[1] = New-CtsG1bSnapshotBundle @p
        }

        $res = Get-CtsG1bLeakSeriesAnalysis -Snapshots $data.series -NoiseSnapshots $badNoise `
            -NoiseScheduleValid $true -Thresholds (New-ApprovedThresholds)
        $res.outcome | Should -BeExactly 'Inconclusive'
        $res.acceptanceEligible | Should -BeFalse
        $res.inconclusiveReasons | Should -Contain 'InvalidNoiseFloor'
        if ($mode -ceq 'rotatingPid') {
            $res.inconclusiveReasons | Should -Contain 'ServerRestartDetected'
        }
    }

    It 'records MissingBootId without spurious RebootDetected when raw S0.bootId is blank and S1..S2 have boot-1' {
        $s0Params = New-CompleteTestBundleParams -CapturePoint 'S0' -DeviceId 'srv-01' -Role 'server' `
            -ElapsedMs 100000 -BootId 'boot-1' -ServerPid 4242 `
            -CompletedConnections 1000 -BytesSent 536870912 -BytesRecv 536870912 `
            -PoolTags @((New-TestPoolTagRow -Tag 'TcpE'))
        $s0 = New-CtsG1bSnapshotBundle @s0Params
        $s0.bootId = ''

        $s1Params = New-CompleteTestBundleParams -CapturePoint 'S1' -DeviceId 'srv-01' -Role 'server' `
            -ElapsedMs 500000 -BootId 'boot-1' -ServerPid 4242 `
            -CompletedConnections 2000 -BytesSent 1073741824 -BytesRecv 1073741824 `
            -PoolTags @((New-TestPoolTagRow -Tag 'TcpE'))
        $s1 = New-CtsG1bSnapshotBundle @s1Params

        $s2Params = New-CompleteTestBundleParams -CapturePoint 'S2' -DeviceId 'srv-01' -Role 'server' `
            -ElapsedMs 900000 -BootId 'boot-1' -ServerPid 4242 `
            -CompletedConnections 3000 -BytesSent 1610612736 -BytesRecv 1610612736 `
            -PoolTags @((New-TestPoolTagRow -Tag 'TcpE'))
        $s2 = New-CtsG1bSnapshotBundle @s2Params

        $res = Get-CtsG1bLeakSeriesAnalysis -Snapshots @($s0, $s1, $s2) -Thresholds $null
        $res.outcome | Should -BeExactly 'Inconclusive'
        $res.inconclusiveReasons | Should -Contain 'MissingBootId'
        $res.inconclusiveReasons | Should -Not -Contain 'RebootDetected'
    }

    It 'preserves case-distinct kernel pool tags Abcd (first seen S0) and abcd (first seen S2)' {
        $snaps = @(for ($i = 0; $i -lt 3; $i++) {
            $tags = @((New-TestPoolTagRow -Tag 'Abcd' -PagedUsed (1024L * ($i + 1)) -NonPagedUsed (2048L * ($i + 1))))
            if ($i -ge 2) {
                $tags += (New-TestPoolTagRow -Tag 'abcd' -PagedUsed 512L -NonPagedUsed 1024L)
            }
            $p = New-CompleteTestBundleParams -CapturePoint "S$i" -DeviceId 'srv-01' -Role 'server' `
                -ElapsedMs (100000L + $i * 300000L) -BootId 'boot-srv-1' -ServerPid 4242 `
                -CompletedConnections (1000L + $i * 1000L) `
                -BytesSent (536870912L + $i * 536870912L) `
                -BytesRecv (536870912L + $i * 536870912L) `
                -PoolTags $tags
            New-CtsG1bSnapshotBundle @p
        })

        $res = Get-CtsG1bLeakSeriesAnalysis -Snapshots $snaps -Thresholds $null
        $upper = $res.metrics | Where-Object name -CEQ 'poolTag.Abcd.nonPagedUsed'
        $lower = $res.metrics | Where-Object name -CEQ 'poolTag.abcd.nonPagedUsed'
        $upper | Should -Not -BeNullOrEmpty
        $lower | Should -Not -BeNullOrEmpty
        $upper.firstSeenCapturePoint | Should -BeExactly 'S0'
        $lower.firstSeenCapturePoint | Should -BeExactly 'S2'
        $upper.values | Should -Be @(2048.0, 4096.0, 6144.0)
        ($null -eq $lower.values[0]) | Should -BeTrue
        ($null -eq $lower.values[1]) | Should -BeTrue
        $lower.values[2] | Should -Be 1024.0
    }

    It 'Fix 4: indexes pool tags across snapshots and noise in O(N) with exact deltas, perGiB, noiseSpread, and firstSeenCapturePoint' {
        $thresholds = New-ApprovedThresholds -NoiseMultiple 3.0 -BytesAbs 1048576.0 -BytesRel 0.05 -CountsAbs 50.0 -CountsRel 0.05

        # Case 1: Full tag coverage across Noise0..Noise2 and S0..S5 (including PSCustomObject rows on S1).
        $mkBundle = {
            param([string]$cp, [long]$el, [object[]]$tags, [int]$wIdx = 0)
            $p = New-CompleteTestBundleParams -CapturePoint $cp -DeviceId 'srv-01' -Role 'server' `
                -ElapsedMs $el -BootId 'boot-srv-1' -ServerPid 4242 `
                -CompletedConnections (1000L + $wIdx * 1000L) `
                -BytesSent (0L + $wIdx * 536870912L) `
                -BytesRecv (0L + $wIdx * 536870912L) `
                -PoolTags $tags
            New-CtsG1bSnapshotBundle @p
        }
        $fullNoise = @(
            (& $mkBundle 'Noise0' 0L @((New-TestPoolTagRow -Tag 'TcpE' -PagedUsed 4096 -NonPagedUsed 8192 -PagedDiff 10 -NonPagedDiff 20)))
            (& $mkBundle 'Noise1' 60000L @((New-TestPoolTagRow -Tag 'TcpE' -PagedUsed 4608 -NonPagedUsed 9216 -PagedDiff 14 -NonPagedDiff 26)))
            (& $mkBundle 'Noise2' 120000L @((New-TestPoolTagRow -Tag 'TcpE' -PagedUsed 4352 -NonPagedUsed 8704 -PagedDiff 12 -NonPagedDiff 23)))
        )
        $fullSeries = @(for ($i = 0; $i -lt 6; $i++) {
            $row = New-TestPoolTagRow -Tag 'TcpE' -PagedUsed (4096L + $i * 1024L) -NonPagedUsed (8192L + $i * 2048L) `
                -PagedDiff (10L + $i * 2L) -NonPagedDiff (20L + $i * 3L)
            if ($i -eq 1) { $row = [pscustomobject]$row }
            & $mkBundle "S$i" (200000L + $i * 400000L) @($row) $i
        })

        $fullRes = Get-CtsG1bLeakSeriesAnalysis -Snapshots $fullSeries -NoiseSnapshots $fullNoise `
            -NoiseScheduleValid $true -Thresholds $thresholds
        $fullRes.outcome | Should -BeExactly 'NoLeakDetected'
        $fullRes.acceptanceEligible | Should -BeTrue
        $fullRes.bytesTransferredDelta | Should -Be 5368709120L

        $tcpPaged = @($fullRes.metrics | Where-Object name -CEQ 'poolTag.TcpE.pagedUsed')[0]
        $tcpNonPaged = @($fullRes.metrics | Where-Object name -CEQ 'poolTag.TcpE.nonPagedUsed')[0]
        $tcpPagedDiff = @($fullRes.metrics | Where-Object name -CEQ 'poolTag.TcpE.pagedDiff')[0]
        $tcpNonPagedDiff = @($fullRes.metrics | Where-Object name -CEQ 'poolTag.TcpE.nonPagedDiff')[0]

        $tcpPaged.firstSeenCapturePoint | Should -BeExactly 'S0'
        $tcpPaged.values | Should -Be @(4096.0, 5120.0, 6144.0, 7168.0, 8192.0, 9216.0)
        $tcpPaged.deltas | Should -Be @(1024.0, 1024.0, 1024.0, 1024.0, 1024.0)
        $tcpPaged.totalGrowth | Should -Be 5120.0
        [Math]::Abs($tcpPaged.perGiB - 1024.0) | Should -BeLessThan 0.001
        $tcpPaged.noiseSpread | Should -Be 512.0

        $tcpNonPaged.totalGrowth | Should -Be 10240.0
        [Math]::Abs($tcpNonPaged.perGiB - 2048.0) | Should -BeLessThan 0.001
        $tcpNonPaged.noiseSpread | Should -Be 1024.0

        $tcpPagedDiff.totalGrowth | Should -Be 10.0
        [Math]::Abs($tcpPagedDiff.perGiB - 2.0) | Should -BeLessThan 0.001
        $tcpPagedDiff.noiseSpread | Should -Be 4.0

        $tcpNonPagedDiff.totalGrowth | Should -Be 15.0
        [Math]::Abs($tcpNonPagedDiff.perGiB - 3.0) | Should -BeLessThan 0.001
        $tcpNonPagedDiff.noiseSpread | Should -Be 6.0

        # Case 2: Mixed coverage - missing in one Noise snapshot ('Part'), missing in early S* ('Late'), and single S4 ('OnlyS4').
        $mixedNoise = @(
            (& $mkBundle 'Noise0' 0L @(
                (New-TestPoolTagRow -Tag 'TcpE' -PagedUsed 4096 -NonPagedUsed 8192 -PagedDiff 10 -NonPagedDiff 20)
                (New-TestPoolTagRow -Tag 'Part' -PagedUsed 1000 -NonPagedUsed 2000 -PagedDiff 1 -NonPagedDiff 2)
            ))
            (& $mkBundle 'Noise1' 60000L @(
                (New-TestPoolTagRow -Tag 'TcpE' -PagedUsed 4608 -NonPagedUsed 9216 -PagedDiff 14 -NonPagedDiff 26)
                (New-TestPoolTagRow -Tag 'Part' -PagedUsed 1250 -NonPagedUsed 2500 -PagedDiff 3 -NonPagedDiff 5)
            ))
            (& $mkBundle 'Noise2' 120000L @(
                (New-TestPoolTagRow -Tag 'TcpE' -PagedUsed 4352 -NonPagedUsed 8704 -PagedDiff 12 -NonPagedDiff 23)
            ))
        )
        $mixedSeries = @(for ($i = 0; $i -lt 6; $i++) {
            $rows = @(
                (New-TestPoolTagRow -Tag 'TcpE' -PagedUsed (4096L + $i * 1024L) -NonPagedUsed (8192L + $i * 2048L) -PagedDiff (10L + $i * 2L) -NonPagedDiff (20L + $i * 3L))
                (New-TestPoolTagRow -Tag 'Part' -PagedUsed (1000L + $i * 500L) -NonPagedUsed (2000L + $i * 1000L) -PagedDiff (1L + $i) -NonPagedDiff (2L + $i))
            )
            if ($i -ge 2) {
                $rows += (New-TestPoolTagRow -Tag 'Late' -PagedUsed ($i * 512L) -NonPagedUsed ($i * 1024L) -PagedDiff ($i * 2L) -NonPagedDiff ($i * 4L))
            }
            if ($i -eq 4) {
                $rows += [pscustomobject](New-TestPoolTagRow -Tag 'OnlyS4' -PagedUsed 777L -NonPagedUsed 888L -PagedDiff 7L -NonPagedDiff 8L)
            }
            & $mkBundle "S$i" (200000L + $i * 400000L) $rows $i
        })

        $mixRes = Get-CtsG1bLeakSeriesAnalysis -Snapshots $mixedSeries -NoiseSnapshots $mixedNoise `
            -NoiseScheduleValid $true -Thresholds $thresholds
        $mixRes.outcome | Should -BeExactly 'Inconclusive'
        $mixRes.inconclusiveReasons | Should -Contain 'MissingNoiseFloor'
        $mixRes.inconclusiveReasons | Should -Contain 'MissingMetricData'

        $mPart = @($mixRes.metrics | Where-Object name -CEQ 'poolTag.Part.pagedUsed')[0]
        $mPart.firstSeenCapturePoint | Should -BeExactly 'S0'
        $mPart.complete | Should -BeTrue
        $mPart.missingCount | Should -Be 0
        $mPart.totalGrowth | Should -Be 2500.0
        [Math]::Abs($mPart.perGiB - 500.0) | Should -BeLessThan 0.001
        ($null -eq $mPart.noiseSpread) | Should -BeTrue
        $mPart.flagState | Should -BeExactly 'Inconclusive'

        $mLate = @($mixRes.metrics | Where-Object name -CEQ 'poolTag.Late.nonPagedUsed')[0]
        $mLate.firstSeenCapturePoint | Should -BeExactly 'S2'
        $mLate.complete | Should -BeFalse
        $mLate.missingCount | Should -Be 2
        ($null -eq $mLate.values[0]) | Should -BeTrue
        ($null -eq $mLate.values[1]) | Should -BeTrue
        $mLate.values[2] | Should -Be 2048.0
        $mLate.values[5] | Should -Be 5120.0
        ($null -eq $mLate.totalGrowth) | Should -BeTrue
        ($null -eq $mLate.perGiB) | Should -BeTrue
        ($null -eq $mLate.noiseSpread) | Should -BeTrue

        $mOnlyS4 = @($mixRes.metrics | Where-Object name -CEQ 'poolTag.OnlyS4.pagedUsed')[0]
        $mOnlyS4.firstSeenCapturePoint | Should -BeExactly 'S4'
        $mOnlyS4.complete | Should -BeFalse
        $mOnlyS4.missingCount | Should -Be 5
        $mOnlyS4.values[4] | Should -Be 777.0
        ($null -eq $mOnlyS4.values[0]) | Should -BeTrue
        ($null -eq $mOnlyS4.values[5]) | Should -BeTrue
        ($null -eq $mOnlyS4.totalGrowth) | Should -BeTrue
        ($null -eq $mOnlyS4.perGiB) | Should -BeTrue
        ($null -eq $mOnlyS4.noiseSpread) | Should -BeTrue
    }

    It 'fills 0.0 for transient tags in Complete snapshots only when -TreatAbsentTagInCompleteSnapshotAsZero is specified while preserving firstSeenCapturePoint' {
        $mkBundle = {
            param([string]$cp, [long]$el, [object[]]$tags, [int]$wIdx = 0)
            $p = New-CompleteTestBundleParams -CapturePoint $cp -DeviceId 'srv-01' -Role 'server' `
                -ElapsedMs $el -BootId 'boot-srv-1' -ServerPid 4242 `
                -CompletedConnections (1000L + $wIdx * 1000L) `
                -BytesSent (0L + $wIdx * 536870912L) `
                -BytesRecv (0L + $wIdx * 536870912L) `
                -PoolTags $tags
            New-CtsG1bSnapshotBundle @p
        }

        $noise = @(
            (& $mkBundle 'Noise0' 0L @((New-TestPoolTagRow -Tag 'TcpE' -PagedUsed 4096 -NonPagedUsed 8192 -PagedDiff 10 -NonPagedDiff 20)))
            (& $mkBundle 'Noise1' 60000L @((New-TestPoolTagRow -Tag 'TcpE' -PagedUsed 4096 -NonPagedUsed 8192 -PagedDiff 10 -NonPagedDiff 20)))
            (& $mkBundle 'Noise2' 120000L @((New-TestPoolTagRow -Tag 'TcpE' -PagedUsed 4096 -NonPagedUsed 8192 -PagedDiff 10 -NonPagedDiff 20)))
        )
        $series = @(for ($i = 0; $i -lt 6; $i++) {
            $rows = @(
                (New-TestPoolTagRow -Tag 'TcpE' -PagedUsed 4096 -NonPagedUsed 8192 -PagedDiff 10 -NonPagedDiff 20)
            )
            if ($i -eq 2) {
                $rows += (New-TestPoolTagRow -Tag 'Trns' -PagedUsed 1024 -NonPagedUsed 2048 -PagedDiff 5 -NonPagedDiff 8)
            } elseif ($i -eq 4) {
                $rows += (New-TestPoolTagRow -Tag 'Trns' -PagedUsed 2048 -NonPagedUsed 4096 -PagedDiff 9 -NonPagedDiff 12)
                $rows += (New-TestPoolTagRow -Tag 'Late' -PagedUsed 512 -NonPagedUsed 1024 -PagedDiff 2 -NonPagedDiff 4)
            }
            & $mkBundle "S$i" (200000L + $i * 400000L) $rows $i
        })

        # Default ($false): absent in Noise and early/late S* triggers MissingNoiseFloor + MissingMetricData.
        $defaultRes = Get-CtsG1bLeakSeriesAnalysis -Snapshots $series -NoiseSnapshots $noise `
            -NoiseScheduleValid $true -Thresholds $null
        $defaultRes.outcome | Should -BeExactly 'Inconclusive'
        $defaultRes.inconclusiveReasons | Should -Contain 'UnapprovedThresholds'
        $defaultRes.inconclusiveReasons | Should -Contain 'MissingNoiseFloor'
        $defaultRes.inconclusiveReasons | Should -Contain 'MissingMetricData'

        $defTrns = @($defaultRes.metrics | Where-Object name -CEQ 'poolTag.Trns.nonPagedUsed')[0]
        $defTrns.firstSeenCapturePoint | Should -BeExactly 'S2'
        $defTrns.complete | Should -BeFalse
        $defTrns.missingCount | Should -Be 4
        ($null -eq $defTrns.noiseSpread) | Should -BeTrue
        ($null -eq $defTrns.values[0]) | Should -BeTrue
        ($null -eq $defTrns.values[1]) | Should -BeTrue
        $defTrns.values[2] | Should -Be 2048.0
        ($null -eq $defTrns.values[3]) | Should -BeTrue
        $defTrns.values[4] | Should -Be 4096.0
        ($null -eq $defTrns.values[5]) | Should -BeTrue

        # With -TreatAbsentTagInCompleteSnapshotAsZero on Complete snapshots: fills 0.0 and preserves firstSeenCapturePoint.
        $zeroRes = Get-CtsG1bLeakSeriesAnalysis -Snapshots $series -NoiseSnapshots $noise `
            -NoiseScheduleValid $true -Thresholds $null -TreatAbsentTagInCompleteSnapshotAsZero
        $zeroRes.outcome | Should -BeExactly 'Inconclusive'
        $zeroRes.inconclusiveReasons.Count | Should -Be 1
        $zeroRes.inconclusiveReasons[0] | Should -BeExactly 'UnapprovedThresholds'

        $zeroTrns = @($zeroRes.metrics | Where-Object name -CEQ 'poolTag.Trns.nonPagedUsed')[0]
        $zeroTrns.firstSeenCapturePoint | Should -BeExactly 'S2'
        $zeroTrns.complete | Should -BeTrue
        $zeroTrns.missingCount | Should -Be 0
        $zeroTrns.noiseSpread | Should -Be 0.0
        $zeroTrns.values | Should -Be @(0.0, 0.0, 2048.0, 0.0, 4096.0, 0.0)

        $zeroLate = @($zeroRes.metrics | Where-Object name -CEQ 'poolTag.Late.nonPagedUsed')[0]
        $zeroLate.firstSeenCapturePoint | Should -BeExactly 'S4'
        $zeroLate.complete | Should -BeTrue
        $zeroLate.missingCount | Should -Be 0
        $zeroLate.noiseSpread | Should -Be 0.0
        $zeroLate.values | Should -Be @(0.0, 0.0, 0.0, 0.0, 1024.0, 0.0)
    }

    It 'fails closed with -TreatAbsentTagInCompleteSnapshotAsZero when <caseName>' -ForEach @(
        @{ caseName = 'S1 has categoryStatus.poolTags = Partial'; target = 'S1'; mode = 'partialPoolTags'; expectedReason = 'MissingMetricData' }
        @{ caseName = 'S1 has non-empty errors'; target = 'S1'; mode = 'nonEmptyErrors'; expectedReason = 'MissingMetricData' }
        @{ caseName = 'Noise1 has categoryStatus.poolTags = Partial'; target = 'Noise1'; mode = 'partialPoolTags'; expectedReason = 'MissingNoiseFloor' }
        @{ caseName = 'Noise1 has non-empty errors'; target = 'Noise1'; mode = 'nonEmptyErrors'; expectedReason = 'MissingNoiseFloor' }
    ) {
        $mkBundle = {
            param([string]$cp, [long]$el, [object[]]$tags, [int]$wIdx = 0)
            $p = New-CompleteTestBundleParams -CapturePoint $cp -DeviceId 'srv-01' -Role 'server' `
                -ElapsedMs $el -BootId 'boot-srv-1' -ServerPid 4242 `
                -CompletedConnections (1000L + $wIdx * 1000L) `
                -BytesSent (0L + $wIdx * 536870912L) `
                -BytesRecv (0L + $wIdx * 536870912L) `
                -PoolTags $tags
            New-CtsG1bSnapshotBundle @p
        }

        $noise = @(
            (& $mkBundle 'Noise0' 0L @((New-TestPoolTagRow -Tag 'TcpE')))
            (& $mkBundle 'Noise1' 60000L @((New-TestPoolTagRow -Tag 'TcpE')))
            (& $mkBundle 'Noise2' 120000L @((New-TestPoolTagRow -Tag 'TcpE')))
        )
        $series = @(for ($i = 0; $i -lt 6; $i++) {
            $rows = @((New-TestPoolTagRow -Tag 'TcpE'))
            if ($i -eq 2 -or $i -eq 5) {
                $rows += (New-TestPoolTagRow -Tag 'Trns' -PagedUsed 1024 -NonPagedUsed 2048 -PagedDiff 5 -NonPagedDiff 10)
            }
            & $mkBundle "S$i" (200000L + $i * 400000L) $rows $i
        })

        $mutated = if ($target -ceq 'S1') { $series[1] } else { $noise[1] }
        if ($mode -ceq 'partialPoolTags') {
            $mutated.categoryStatus.poolTags = 'Partial'
        } else {
            $mutated.errors = @('poolTags collector warning')
        }

        $res = Get-CtsG1bLeakSeriesAnalysis -Snapshots $series -NoiseSnapshots $noise `
            -NoiseScheduleValid $true -Thresholds $null -TreatAbsentTagInCompleteSnapshotAsZero
        $res.outcome | Should -BeExactly 'Inconclusive'
        $res.inconclusiveReasons | Should -Contain $expectedReason

        $trns = @($res.metrics | Where-Object name -CEQ 'poolTag.Trns.nonPagedUsed')[0]
        if ($target -ceq 'S1') {
            $trns.complete | Should -BeFalse
            $trns.values[0] | Should -Be 0.0
            ($null -eq $trns.values[1]) | Should -BeTrue
        } else {
            $trns.complete | Should -BeTrue
            ($null -eq $trns.noiseSpread) | Should -BeTrue
        }
    }

    It 'fails closed with -TreatAbsentTagInCompleteSnapshotAsZero on Complete snapshot when <caseName>' -ForEach @(
        @{ caseName = 'S1 has missing categoryStatus'; target = 'S1'; mode = 'missingCategoryStatus'; expectedReason = 'MissingMetricData' }
        @{ caseName = 'S1 has null categoryStatus'; target = 'S1'; mode = 'nullCategoryStatus'; expectedReason = 'MissingMetricData' }
        @{ caseName = 'S1 has missing errors'; target = 'S1'; mode = 'missingErrors'; expectedReason = 'MissingMetricData' }
        @{ caseName = 'S1 has null errors'; target = 'S1'; mode = 'nullErrors'; expectedReason = 'MissingMetricData' }
        @{ caseName = 'S1 has scalar int poolTags'; target = 'S1'; mode = 'scalarIntPoolTags'; expectedReason = 'MissingMetricData' }
        @{ caseName = 'S1 has scalar string poolTags'; target = 'S1'; mode = 'scalarStringPoolTags'; expectedReason = 'MissingMetricData' }
        @{ caseName = 'Noise1 has missing categoryStatus'; target = 'Noise1'; mode = 'missingCategoryStatus'; expectedReason = 'MissingNoiseFloor' }
        @{ caseName = 'Noise1 has null categoryStatus'; target = 'Noise1'; mode = 'nullCategoryStatus'; expectedReason = 'MissingNoiseFloor' }
        @{ caseName = 'Noise1 has missing errors'; target = 'Noise1'; mode = 'missingErrors'; expectedReason = 'MissingNoiseFloor' }
        @{ caseName = 'Noise1 has null errors'; target = 'Noise1'; mode = 'nullErrors'; expectedReason = 'MissingNoiseFloor' }
        @{ caseName = 'Noise1 has scalar int poolTags'; target = 'Noise1'; mode = 'scalarIntPoolTags'; expectedReason = 'MissingNoiseFloor' }
        @{ caseName = 'Noise1 has scalar string poolTags'; target = 'Noise1'; mode = 'scalarStringPoolTags'; expectedReason = 'MissingNoiseFloor' }
    ) {
        $mkBundle = {
            param([string]$cp, [long]$el, [object[]]$tags, [int]$wIdx = 0)
            $p = New-CompleteTestBundleParams -CapturePoint $cp -DeviceId 'srv-01' -Role 'server' `
                -ElapsedMs $el -BootId 'boot-srv-1' -ServerPid 4242 `
                -CompletedConnections (1000L + $wIdx * 1000L) `
                -BytesSent (0L + $wIdx * 536870912L) `
                -BytesRecv (0L + $wIdx * 536870912L) `
                -PoolTags $tags
            New-CtsG1bSnapshotBundle @p
        }

        $noise = @(
            (& $mkBundle 'Noise0' 0L @((New-TestPoolTagRow -Tag 'TcpE')))
            (& $mkBundle 'Noise1' 60000L @((New-TestPoolTagRow -Tag 'TcpE')))
            (& $mkBundle 'Noise2' 120000L @((New-TestPoolTagRow -Tag 'TcpE')))
        )
        $series = @(for ($i = 0; $i -lt 6; $i++) {
            $rows = @((New-TestPoolTagRow -Tag 'TcpE'))
            if ($i -eq 2 -or $i -eq 5) {
                $rows += (New-TestPoolTagRow -Tag 'Trns' -PagedUsed 1024 -NonPagedUsed 2048 -PagedDiff 5 -NonPagedDiff 10)
            }
            & $mkBundle "S$i" (200000L + $i * 400000L) $rows $i
        })

        $mutated = if ($target -ceq 'S1') { $series[1] } else { $noise[1] }
        $mutated.status | Should -BeExactly 'Complete'
        switch ($mode) {
            'missingCategoryStatus' { $null = $mutated.PSObject.Properties.Remove('categoryStatus') }
            'nullCategoryStatus'    { $mutated.categoryStatus = $null }
            'missingErrors'         { $null = $mutated.PSObject.Properties.Remove('errors') }
            'nullErrors'            { $mutated.errors = $null }
            'scalarIntPoolTags'     { $mutated.poolTags = 42 }
            'scalarStringPoolTags'  { $mutated.poolTags = 'foo' }
        }

        $res = Get-CtsG1bLeakSeriesAnalysis -Snapshots $series -NoiseSnapshots $noise `
            -NoiseScheduleValid $true -Thresholds $null -TreatAbsentTagInCompleteSnapshotAsZero
        $res.outcome | Should -BeExactly 'Inconclusive'
        $res.inconclusiveReasons | Should -Contain $expectedReason

        $trns = @($res.metrics | Where-Object name -CEQ 'poolTag.Trns.nonPagedUsed')[0]
        if ($target -ceq 'S1') {
            $trns.complete | Should -BeFalse
            $trns.values[0] | Should -Be 0.0
            ($null -eq $trns.values[1]) | Should -BeTrue
        } else {
            $trns.complete | Should -BeTrue
            ($null -eq $trns.noiseSpread) | Should -BeTrue
        }
    }
}
