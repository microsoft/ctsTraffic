#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

<#
.SYNOPSIS
    Offline Pester unit and contract tests for G1bSeriesOrchestrator.ps1.

.DESCRIPTION
    Purpose:
        Verifies Invoke-CtsG1bOfflineSeries PlanOnly defaults, -Apply approval
        validation, atomic run directory locking and reparse-point safety,
        happy-path series execution, abort/watchdog/stop ladders, handle-relative
        artifact commits, -TreatAbsentTagInCompleteSnapshotAsZero forwarding,
        and Series 1 calibration-readiness regressions.

    Preconditions:
        - Windows PowerShell 5.1 or PowerShell 7+ on Windows with Pester >= 5.0.
        - Sibling module ..\CtsReliability.psm1 present.
        - Scratch path C:\ctsReliability\cts-pilot-scratch writable unelevated.

    Post-conditions:
        - Removes per-run scratch directories and test junctions under
          C:\ctsReliability\cts-pilot-scratch in AfterAll.
        - Performs zero D: drive access, zero HKLM writes, and zero live VM ops.
#>

BeforeAll {
    Set-StrictMode -Version Latest
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force

    $script:ScratchParent = 'C:\ctsReliability\cts-pilot-scratch'
    if (-not [IO.Directory]::Exists($script:ScratchParent)) {
        [IO.Directory]::CreateDirectory($script:ScratchParent) | Out-Null
    }
    $script:TestRoot = Join-Path $script:ScratchParent ('g1b-r4-' + [guid]::NewGuid().ToString('N'))
    [IO.Directory]::CreateDirectory($script:TestRoot) | Out-Null
    $script:CreatedJunctions = [System.Collections.Generic.List[string]]::new()

    if (-not ('CtsG1bTestLongPathHelper' -as [type])) {
        Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class CtsG1bTestLongPathHelper
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes,
        uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeleteFileW(string lpFileName);

    private static string ToExtendedPath(string path)
    {
        return path.StartsWith(@"\\?\", StringComparison.Ordinal) ? path : @"\\?\" + path;
    }

    public static byte[] ReadAllBytes(string path)
    {
        SafeFileHandle h = CreateFileW(
            ToExtendedPath(path),
            0x80000000u,
            0x00000007u,
            IntPtr.Zero,
            3u,
            0x00000080u,
            IntPtr.Zero);
        if (h.IsInvalid)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateFileW failed for '" + path + "'.");
        }
        using (FileStream fs = new FileStream(h, FileAccess.Read))
        using (MemoryStream ms = new MemoryStream())
        {
            fs.CopyTo(ms);
            return ms.ToArray();
        }
    }

    public static bool DeleteFile(string path)
    {
        return DeleteFileW(ToExtendedPath(path));
    }
}
'@
    }

    function Get-TestFileSha256 {
        param([Parameter(Mandatory)][string]$Path)
        $bytes = [IO.File]::ReadAllBytes($Path)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            $hash = $sha.ComputeHash($bytes)
            return [System.BitConverter]::ToString($hash).Replace('-', '').ToLowerInvariant()
        } finally {
            $sha.Dispose()
        }
    }

    function New-G1bApproval {
        param(
            [string]$RunId = 'run-01',
            [string]$AttemptId = 'attempt-01',
            [bool]$Approved = $true,
            [int]$ScenarioVersion = 3,
            [long]$WatchdogMs = 6000000
        )
        @{
            approved        = $Approved
            runId           = $RunId
            attemptId       = $AttemptId
            scenarioVersion = $ScenarioVersion
            watchdogMs      = $WatchdogMs
        }
    }

    function New-TestSnapshotPair {
        param(
            [Parameter(Mandatory)][string]$PointName,
            [Parameter(Mandatory)][long]$ElapsedMs,
            $Quiescence = $null,
            [string]$ServerBootId = 'boot-server-1',
            [string]$ClientBootId = 'boot-client-1',
            [long]$ServerPid = 5150,
            [int]$WorkIndex = 0
        )
        $isS = $PointName -cmatch '\AS[0-5]\z'
        $commonTags = @(
            @{
                Tag = 'TcpE'; PagedAllocs = 100; PagedFrees = 90; PagedDiff = 10; PagedUsed = 4096
                NonPagedAllocs = 200; NonPagedFrees = 180; NonPagedDiff = 20; NonPagedUsed = 8192
            }
        )
        $srvArgs = @{
            CapturePoint  = $PointName
            DeviceId      = 'vm-server'
            Role          = 'server'
            ElapsedMs     = $ElapsedMs
            BootId        = $ServerBootId
            PoolTags      = $commonTags
            PoolTotals    = @{ pagedBytes = 104857600L; nonPagedBytes = 52428800L }
            SystemMemory  = @{ committedBytes = 536870912L; availableBytes = 2147483648L }
            SystemObjects = @{ handleCount = 24000L; processCount = 75L; threadCount = 850L }
            ServerProcess = @{ pid = $ServerPid; privateBytes = 12582912L; workingSetBytes = 16777216L; handleCount = 110L; threadCount = 10L }
            NetworkState  = @{ tcpStates = @{ Listen = 1L; Established = 0L }; residualNonListenerTestPortCount = 0L }
        }
        $cliArgs = @{
            CapturePoint  = $PointName
            DeviceId      = 'vm-client'
            Role          = 'client'
            ElapsedMs     = $ElapsedMs
            BootId        = $ClientBootId
            PoolTags      = $commonTags
            PoolTotals    = @{ pagedBytes = 94371840L; nonPagedBytes = 41943040L }
            SystemMemory  = @{ committedBytes = 402653184L; availableBytes = 2684354560L }
            SystemObjects = @{ handleCount = 21000L; processCount = 65L; threadCount = 720L }
            NetworkState  = @{ tcpStates = @{ Established = 0L }; residualNonListenerTestPortCount = 0L }
        }
        if ($isS) {
            $work = @{
                completedConnections = 1000L + ($WorkIndex * 1000L)
                bytesSent            = 536870912L + ($WorkIndex * 536870912L)
                bytesRecv            = 536870912L + ($WorkIndex * 536870912L)
            }
            $srvArgs['Quiescence'] = $Quiescence
            $cliArgs['Quiescence'] = $Quiescence
            $srvArgs['CumulativeWork'] = $work
            $cliArgs['CumulativeWork'] = $work
        }
        return @{
            server = (New-CtsG1bSnapshotBundle @srvArgs)
            client = (New-CtsG1bSnapshotBundle @cliArgs)
        }
    }

    function New-G1bHarness {
        param(
            [long]$InitialElapsedMs = 0L,
            [int]$ClientPollsPerSlot = 6,
            [long]$CaptureCostMs = 5000L,
            [hashtable]$Overrides = @{}
        )
        $makePair = ${function:New-TestSnapshotPair}
        $state = @{
            clockMs         = $InitialElapsedMs
            calls           = [System.Collections.Generic.List[string]]::new()
            startedSlots    = [System.Collections.Generic.List[string]]::new()
            stoppedClients  = [System.Collections.Generic.List[object]]::new()
            dispatchedStops = [System.Collections.Generic.List[object]]::new()
            capturedPoints  = [System.Collections.Generic.List[string]]::new()
            slotPolls       = @{}
            stopRequested   = $false
            serverExited    = $false
            startCount      = 0
            workIdx         = 0
        }

        $adapters = @{
            StartServer = {
                param($atMs, $deadlineMs)
                $state.calls.Add('StartServer')
                $state.startCount++
                $state.clockMs += 1000L
                @{ started = $true; pid = 5150; bootIds = @{ server = 'boot-server-1'; client = 'boot-client-1' } }
            }.GetNewClosure()
            CheckListener = {
                param($atMs)
                $state.calls.Add('CheckListener')
                @{ listening = $true; pid = 5150 }
            }.GetNewClosure()
            StartClient = {
                param($idx, $slotName, $atMs, $deadlineMs)
                $state.calls.Add("StartClient:$slotName")
                $state.startedSlots.Add($slotName)
                $state.slotPolls[$slotName] = 0
                $state.clockMs += 1000L
                @{ started = $true }
            }.GetNewClosure()
            SampleIteration = {
                param($idx, $slotName, $atMs)
                $state.calls.Add("SampleIteration:$slotName")
                @{
                    elapsedMs     = $atMs
                    clientProcess = @{ privateBytes = 8388608L; handleCount = 45L; threadCount = 6L }
                }
            }.GetNewClosure()
            PollClient = {
                param($idx, $slotName, $atMs)
                $state.calls.Add("PollClient:$slotName")
                $state.slotPolls[$slotName] = [int]$state.slotPolls[$slotName] + 1
                if ($state.slotPolls[$slotName] -ge $ClientPollsPerSlot) {
                    return @{ exited = $true; exitCode = 0; summary = "Completed $slotName" }
                }
                return @{ exited = $false }
            }.GetNewClosure()
            StopClient = {
                param($idx, $slotName, $atMs, $reason)
                $state.calls.Add("StopClient:$slotName`:$reason")
                $state.stoppedClients.Add([pscustomobject]@{ slotIndex = $idx; slotName = $slotName; elapsedMs = $atMs; reason = $reason })
                $state.clockMs += 500L
                @{ exitProven = $true }
            }.GetNewClosure()
            ProbeQuiescence = {
                param($idx, $slotName, $atMs, $deadlineMs)
                $state.calls.Add("ProbeQuiescence:$slotName")
                @{ clientsExited = $true; clientExitCode = 0; residualNonListenerTestPortCount = 0; cpuPercent = 1.5 }
            }.GetNewClosure()
            CaptureSnapshot = {
                param($pointName, $atMs, $quiescence)
                $state.calls.Add("CaptureSnapshot:$pointName")
                $state.capturedPoints.Add($pointName)
                $state.clockMs += $CaptureCostMs
                $w = 0
                if ($pointName -cmatch '\AS([0-5])\z') { $w = [int]$Matches[1] }
                & $makePair -PointName $pointName -ElapsedMs $state.clockMs -Quiescence $quiescence -WorkIndex $w
            }.GetNewClosure()
            DispatchStop = {
                param($intent, $atMs)
                $state.calls.Add("DispatchStop:$($intent.kind)")
                $state.dispatchedStops.Add([pscustomobject]@{ kind = $intent.kind; id = $intent.id; elapsedMs = $atMs })
                $state.stopRequested = $true
                $state.clockMs += 1000L
                @{ acknowledged = $true; exitProven = $false }
            }.GetNewClosure()
            PollServerExit = {
                param($atMs)
                $state.calls.Add('PollServerExit')
                if ($state.stopRequested) {
                    $state.serverExited = $true
                    return @{ exitProven = $true; exitCode = 0; summary = 'Server clean summary' }
                }
                return @{ exitProven = $false }
            }.GetNewClosure()
            CheckRebootOrCrash = {
                param($atMs)
                $state.calls.Add('CheckRebootOrCrash')
                @{ rebooted = $false; crashed = $false; bootIds = @{ server = 'boot-server-1'; client = 'boot-client-1' } }
            }.GetNewClosure()
        }

        foreach ($k in $Overrides.Keys) {
            $adapters[$k] = $Overrides[$k]
        }

        return @{
            state        = $state
            adapters     = $adapters
            getElapsedMs = { $state.clockMs }.GetNewClosure()
            waitMs       = { param($ms) $state.clockMs += [long]$ms }.GetNewClosure()
        }
    }
}

AfterAll {
    foreach ($j in $script:CreatedJunctions) {
        if ([IO.Directory]::Exists($j)) {
            [IO.Directory]::Delete($j, $false)
        }
    }
    if ($null -ne $script:TestRoot -and [IO.Directory]::Exists($script:TestRoot)) {
        Remove-Item -LiteralPath $script:TestRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Describe 'Invoke-CtsG1bOfflineSeries' {
    Context 'PlanOnly default and -Apply approval validation' {
        It 'returns PlanOnly without calling any adapter or writing to disk when -Apply is omitted' {
            $planOut = Join-Path $script:TestRoot 'plan-only-out'
            [IO.Directory]::CreateDirectory($planOut) | Out-Null
            $h = New-G1bHarness
            $res = Invoke-CtsG1bOfflineSeries -RunId 'plan-01' -AttemptId 'att-01' `
                -OutputDirectory $planOut -GetElapsedMs $h.getElapsedMs -WaitMs $h.waitMs -Adapters $h.adapters

            $res.mode | Should -BeExactly 'PlanOnly'
            $res.executed | Should -BeFalse
            $res.scenarioId | Should -BeExactly 'G1B-CLEAN-BASELINE'
            $res.scenarioVersion | Should -Be 3
            $res.watchdog.watchdogMs | Should -Be 6000000
            $res.slots | Should -Be @('warmup', 'iter1', 'iter2', 'iter3', 'iter4', 'iter5')
            $h.state.calls.Count | Should -Be 0
            [IO.Directory]::Exists((Join-Path $planOut 'baseline-plan-01')) | Should -BeFalse
        }

        It 'rejects invalid -Apply approval (<label>) before calling any adapter or creating a directory' -ForEach @(
            @{ label = 'null'; approval = $null }
            @{ label = 'approved-false'; approval = @{ approved = $false; runId = 'app-01'; attemptId = 'att-01'; scenarioVersion = 3; watchdogMs = 6000000 } }
            @{ label = 'runId-mismatch'; approval = @{ approved = $true; runId = 'other'; attemptId = 'att-01'; scenarioVersion = 3; watchdogMs = 6000000 } }
            @{ label = 'attemptId-mismatch'; approval = @{ approved = $true; runId = 'app-01'; attemptId = 'other'; scenarioVersion = 3; watchdogMs = 6000000 } }
            @{ label = 'scenarioVersion-mismatch'; approval = @{ approved = $true; runId = 'app-01'; attemptId = 'att-01'; scenarioVersion = 1; watchdogMs = 6000000 } }
            @{ label = 'watchdogMs-mismatch'; approval = @{ approved = $true; runId = 'app-01'; attemptId = 'att-01'; scenarioVersion = 3; watchdogMs = 3000000 } }
        ) {
            $outDir = Join-Path $script:TestRoot "approval-$label"
            [IO.Directory]::CreateDirectory($outDir) | Out-Null
            $h = New-G1bHarness

            {
                Invoke-CtsG1bOfflineSeries -RunId 'app-01' -AttemptId 'att-01' -Apply `
                    -Approval $approval -OutputDirectory $outDir `
                    -GetElapsedMs $h.getElapsedMs -WaitMs $h.waitMs -Adapters $h.adapters
            } | Should -Throw '*approval*'

            $h.state.calls.Count | Should -Be 0
            [IO.Directory]::Exists((Join-Path $outDir 'baseline-app-01')) | Should -BeFalse
        }
    }

    Context 'Atomic directory reservation and reparse-point safety' {
        It 'fails atomically on a pre-existing baseline-RunId directory before invoking any adapter' {
            $outDir = Join-Path $script:TestRoot 'collision-root'
            [IO.Directory]::CreateDirectory((Join-Path $outDir 'baseline-dup-01')) | Out-Null
            $h = New-G1bHarness

            {
                Invoke-CtsG1bOfflineSeries -RunId 'dup-01' -AttemptId 'att-dup' -Apply `
                    -Approval (New-G1bApproval -RunId 'dup-01' -AttemptId 'att-dup') `
                    -OutputDirectory $outDir -GetElapsedMs $h.getElapsedMs -WaitMs $h.waitMs -Adapters $h.adapters
            } | Should -Throw '*already exists*'

            $h.state.calls.Count | Should -Be 0
        }

        It 'rejects a junction/reparse-point OutputDirectory before invoking any adapter' {
            $targetDir = Join-Path $script:TestRoot 'junction-target'
            $junctionDir = Join-Path $script:TestRoot 'junction-link'
            [IO.Directory]::CreateDirectory($targetDir) | Out-Null
            & cmd.exe /c mklink /J "`"$junctionDir`"" "`"$targetDir`"" | Out-Null
            $LASTEXITCODE | Should -Be 0
            $script:CreatedJunctions.Add($junctionDir)
            (([IO.File]::GetAttributes($junctionDir) -band [IO.FileAttributes]::ReparsePoint) -ne 0) | Should -BeTrue

            $h = New-G1bHarness
            try {
                {
                    Invoke-CtsG1bOfflineSeries -RunId 'junc-01' -AttemptId 'att-junc' -Apply `
                        -Approval (New-G1bApproval -RunId 'junc-01' -AttemptId 'att-junc') `
                        -OutputDirectory $junctionDir -GetElapsedMs $h.getElapsedMs -WaitMs $h.waitMs -Adapters $h.adapters
                } | Should -Throw '*non-reparse directory*'

                $h.state.calls.Count | Should -Be 0
                @(Get-ChildItem -LiteralPath $targetDir -Force).Count | Should -Be 0
            } finally {
                if ([IO.Directory]::Exists($junctionDir)) {
                    [IO.Directory]::Delete($junctionDir, $false)
                }
            }
        }

        It 'rejects forward-slash traversal, forward-slash junction, and ADS colon OutputDirectory before calling any adapter' {
            $h1 = New-G1bHarness
            {
                Invoke-CtsG1bOfflineSeries -RunId 'fstrav-01' -AttemptId 'att-fstrav' -Apply `
                    -Approval (New-G1bApproval -RunId 'fstrav-01' -AttemptId 'att-fstrav') `
                    -OutputDirectory 'C:\ctsReliability/../../Windows\Temp' `
                    -GetElapsedMs $h1.getElapsedMs -WaitMs $h1.waitMs -Adapters $h1.adapters
            } | Should -Throw '*invalid path characters*'
            $h1.state.calls.Count | Should -Be 0

            $targetDir = Join-Path $script:TestRoot 'fs-junc-target'
            $targetSub = Join-Path $targetDir 'sub'
            $junctionDir = Join-Path $script:TestRoot 'fs-junc-link'
            [IO.Directory]::CreateDirectory($targetSub) | Out-Null
            & cmd.exe /c mklink /J "`"$junctionDir`"" "`"$targetDir`"" | Out-Null
            $LASTEXITCODE | Should -Be 0
            $script:CreatedJunctions.Add($junctionDir)

            $h2 = New-G1bHarness
            try {
                $forwardJunction = "$($script:TestRoot)/fs-junc-link/sub"
                {
                    Invoke-CtsG1bOfflineSeries -RunId 'fsjunc-01' -AttemptId 'att-fsjunc' -Apply `
                        -Approval (New-G1bApproval -RunId 'fsjunc-01' -AttemptId 'att-fsjunc') `
                        -OutputDirectory $forwardJunction `
                        -GetElapsedMs $h2.getElapsedMs -WaitMs $h2.waitMs -Adapters $h2.adapters
                } | Should -Throw '*invalid path characters*'
                $h2.state.calls.Count | Should -Be 0
                @(Get-ChildItem -LiteralPath $targetSub -Force).Count | Should -Be 0
            } finally {
                if ([IO.Directory]::Exists($junctionDir)) {
                    [IO.Directory]::Delete($junctionDir, $false)
                }
            }

            $adsBase = Join-Path $script:TestRoot 'ads-root'
            [IO.Directory]::CreateDirectory($adsBase) | Out-Null
            $h3 = New-G1bHarness
            {
                Invoke-CtsG1bOfflineSeries -RunId 'ads-01' -AttemptId 'att-ads' -Apply `
                    -Approval (New-G1bApproval -RunId 'ads-01' -AttemptId 'att-ads') `
                    -OutputDirectory "${adsBase}:hidden" `
                    -GetElapsedMs $h3.getElapsedMs -WaitMs $h3.waitMs -Adapters $h3.adapters
            } | Should -Throw '*colons*'
            $h3.state.calls.Count | Should -Be 0
        }

        It 'pins runDir without FILE_SHARE_DELETE during execution, verifies closeout hashes, and unlocks directory on completion' {
            $outDir = Join-Path $script:TestRoot 'pin-root'
            [IO.Directory]::CreateDirectory($outDir) | Out-Null
            $expectedRunDir = Join-Path $outDir 'baseline-pin-01'
            $swappedDir = "$expectedRunDir-swapped"
            $moveProbe = @{ attempted = $false; failed = $false; error = $null }

            $h = New-G1bHarness -ClientPollsPerSlot 6
            $origStartServer = $h.adapters['StartServer']
            $h.adapters['StartServer'] = {
                param($atMs, $deadlineMs)
                $moveProbe.attempted = $true
                try {
                    [IO.Directory]::Move($expectedRunDir, $swappedDir)
                } catch {
                    $moveProbe.failed = $true
                    $moveProbe.error = $_.Exception.Message
                }
                & $origStartServer $atMs $deadlineMs
            }.GetNewClosure()

            try {
                $res = Invoke-CtsG1bOfflineSeries -RunId 'pin-01' -AttemptId 'att-pin' -Apply `
                    -Approval (New-G1bApproval -RunId 'pin-01' -AttemptId 'att-pin') `
                    -OutputDirectory $outDir -GetElapsedMs $h.getElapsedMs -WaitMs $h.waitMs -Adapters $h.adapters

                $moveProbe.attempted | Should -BeTrue
                $moveProbe.failed | Should -BeTrue
                [IO.Directory]::Exists($swappedDir) | Should -BeFalse
                $res.seriesOutcome | Should -BeExactly 'CompletedCharacterization'
                $res.offlineContractChecksPassed | Should -BeTrue

                [IO.File]::Exists($res.closeoutPath) | Should -BeTrue
                (Get-TestFileSha256 -Path $res.closeoutPath) | Should -BeExactly $res.closeoutSha256
                $closeout = Get-Content -LiteralPath $res.closeoutPath -Raw -Encoding UTF8 | ConvertFrom-Json
                foreach ($art in $closeout.artifacts) {
                    $fullPath = Join-Path $res.runDirectory ($art.relativePath -replace '/', '\')
                    [IO.File]::Exists($fullPath) | Should -BeTrue
                    ([IO.FileInfo]::new($fullPath)).Length | Should -Be $art.bytes
                    (Get-TestFileSha256 -Path $fullPath) | Should -BeExactly $art.sha256
                }

                # After completion, pinned handles are released so directory can be moved/cleaned up.
                # An on-access scanner can briefly hold a just-read child file (access denied).
                # A retained runDir pin is a sharing violation instead and fails at once.
                $retry = [Diagnostics.Stopwatch]::StartNew()
                while ($true) {
                    try {
                        [IO.Directory]::Move($res.runDirectory, $swappedDir)
                        break
                    } catch {
                        if ($_.Exception.GetBaseException().HResult -ne 0x80070005 -or $retry.ElapsedMilliseconds -ge 2000) { throw }
                        Start-Sleep -Milliseconds 20
                    }
                }
                [IO.Directory]::Exists($swappedDir) | Should -BeTrue
                [IO.Directory]::Exists($res.runDirectory) | Should -BeFalse
            } finally {
                if ([IO.Directory]::Exists($swappedDir)) {
                    Remove-Item -LiteralPath $swappedDir -Recurse -Force -ErrorAction SilentlyContinue
                }
            }
        }

        It 'rejects ADS colon, forward slash, and non-allowlisted names in Write-CtsG1bArtifactFile' {
            $outDir = Join-Path $script:TestRoot 'sec-s4-02-root'
            [IO.Directory]::CreateDirectory($outDir) | Out-Null

            InModuleScope CtsReliability -Parameters @{ OutDir = $outDir } {
                $pin = New-CtsG1bRunDirectory -OutputDirectory $OutDir -RunId 'art-01'
                try {
                    foreach ($badPath in @('report.md:stream', 'snapshots/s0.json', 'evil.txt', 'other\foo.json')) {
                        {
                            Write-CtsG1bArtifactFile -RunPin $pin -RelativePath $badPath -Content 'payload'
                        } | Should -Throw
                    }
                    @(Get-ChildItem -LiteralPath $pin.RunDirectory -File -Force).Count | Should -Be 0
                    @(Get-ChildItem -LiteralPath $pin.SnapshotsDirectory -File -Force).Count | Should -Be 0
                } finally {
                    $pin.Dispose()
                }
            }
        }
    }

    Context 'Full happy-path offline series' {
        It 'executes warmup + iter1..iter5, Noise0..2, S0..S5, PostCooldown, and writes verified hashed closeout artifacts' {
            $outDir = Join-Path $script:TestRoot 'happy-root'
            [IO.Directory]::CreateDirectory($outDir) | Out-Null
            $h = New-G1bHarness -ClientPollsPerSlot 6

            $res = Invoke-CtsG1bOfflineSeries -RunId 'happy-01' -AttemptId 'att-happy' -Apply `
                -Approval (New-G1bApproval -RunId 'happy-01' -AttemptId 'att-happy') `
                -OutputDirectory $outDir -GetElapsedMs $h.getElapsedMs -WaitMs $h.waitMs -Adapters $h.adapters

            $res.mode | Should -BeExactly 'Apply'
            $res.executed | Should -BeTrue
            $res.seriesOutcome | Should -BeExactly 'CompletedCharacterization'
            $res.validForCalibration | Should -BeFalse
            $res.offlineSimulationOnly | Should -BeTrue
            $res.evidenceProvenance | Should -BeExactly 'InjectedOfflineAdapters'
            $res.offlineContractChecksPassed | Should -BeTrue
            $res.calibrationDisqualifiers | Should -Contain 'InjectedOfflineAdapters'
            $res.partial | Should -BeFalse
            ($null -eq $res.error) | Should -BeTrue
            $res.stopState.stopOutcome | Should -BeExactly 'StoppedClean'
            $res.stopState.acceptanceEligible | Should -BeFalse
            $res.leakAnalysis.server.acceptanceEligible | Should -BeFalse
            $res.leakAnalysis.server.characterizationOnly | Should -BeTrue
            $res.leakAnalysis.server.outcome | Should -BeExactly 'Inconclusive'
            $res.leakAnalysis.client.acceptanceEligible | Should -BeFalse
            $res.leakAnalysis.client.characterizationOnly | Should -BeTrue
            $res.leakAnalysis.client.outcome | Should -BeExactly 'Inconclusive'

            $res.snapshots.noise.server.Count | Should -Be 3
            $res.snapshots.noise.client.Count | Should -Be 3
            $res.snapshots.series.server.Count | Should -Be 6
            $res.snapshots.series.client.Count | Should -Be 6
            $res.snapshots.postCooldown | Should -Not -BeNullOrEmpty
            $res.slots.Count | Should -Be 6
            @($h.state.startedSlots.ToArray()) | Should -Be @('warmup', 'iter1', 'iter2', 'iter3', 'iter4', 'iter5')
            $h.state.capturedPoints | Should -Contain 'PostCooldown'

            # Verify closeout.json, SHA-256 of every sibling artifact, manifestSelfExcluded, and report.md.
            [IO.File]::Exists($res.closeoutPath) | Should -BeTrue
            (Get-TestFileSha256 -Path $res.closeoutPath) | Should -BeExactly $res.closeoutSha256

            $closeout = Get-Content -LiteralPath $res.closeoutPath -Raw -Encoding UTF8 | ConvertFrom-Json
            $closeout.manifestSelfExcluded | Should -BeTrue
            $closeout.validForCalibration | Should -BeFalse
            $closeout.offlineSimulationOnly | Should -BeTrue
            $closeout.evidenceProvenance | Should -BeExactly 'InjectedOfflineAdapters'
            $closeout.offlineContractChecksPassed | Should -BeTrue
            $closeout.calibrationDisqualifiers | Should -Contain 'InjectedOfflineAdapters'
            $closeout.partial | Should -BeFalse
            @($closeout.artifacts | Where-Object { $_.relativePath -ceq 'closeout.json' }).Count | Should -Be 0
            $closeout.artifacts.Count | Should -BeGreaterOrEqual 23 # 20 snapshots + iteration-samples + leak-analysis + report.md

            foreach ($art in $closeout.artifacts) {
                $fullPath = Join-Path $res.runDirectory ($art.relativePath -replace '/', '\')
                [IO.File]::Exists($fullPath) | Should -BeTrue
                ([IO.FileInfo]::new($fullPath)).Length | Should -Be $art.bytes
                (Get-TestFileSha256 -Path $fullPath) | Should -BeExactly $art.sha256
            }

            $reportPath = Join-Path $res.runDirectory 'report.md'
            $reportText = Get-Content -LiteralPath $reportPath -Raw -Encoding UTF8
            $reportText | Should -Not -BeNullOrEmpty
            $reportText | Should -Match 'happy-01'
            $reportText | Should -Match 'CompletedCharacterization'
        }
    }

    Context 'Failure and abort ladders' {
        It 'terminates immediately on StartUnknown with zero retries and no stop intent' {
            $h = New-G1bHarness
            $st = $h.state
            $h.adapters['StartServer'] = {
                param($atMs, $deadlineMs)
                $st.calls.Add('StartServer')
                $st.startCount++
                $st.clockMs += 5000L
                @{ started = $false; detail = 'Listener failed to bind' }
            }.GetNewClosure()

            $res = Invoke-CtsG1bOfflineSeries -RunId 'su-01' -AttemptId 'att-su' -Apply `
                -Approval (New-G1bApproval -RunId 'su-01' -AttemptId 'att-su') `
                -GetElapsedMs $h.getElapsedMs -WaitMs $h.waitMs -Adapters $h.adapters

            $res.seriesOutcome | Should -BeExactly 'StartUnknown'
            $res.stopState.runOutcome | Should -BeExactly 'StartUnknown'
            $res.stopState.terminal | Should -BeTrue
            $res.validForCalibration | Should -BeFalse
            $st.startCount | Should -Be 1
            $st.dispatchedStops.Count | Should -Be 0
            $st.startedSlots.Count | Should -Be 0
        }

        It 'refuses Client4 on BudgetExhausted and runs the server stop ladder cleanly' {
            $h = New-G1bHarness -ClientPollsPerSlot 2
            $st = $h.state
            $s3Done = @{ flag = $false }
            $origCapture = $h.adapters['CaptureSnapshot']
            $h.adapters['CaptureSnapshot'] = {
                param($pointName, $atMs, $quiescence)
                $pair = & $origCapture $pointName $atMs $quiescence
                if ($pointName -ceq 'S3') { $s3Done.flag = $true }
                return $pair
            }.GetNewClosure()
            $h.adapters['CheckRebootOrCrash'] = {
                param($atMs)
                $st.calls.Add('CheckRebootOrCrash')
                if ($s3Done.flag -and $st.clockMs -lt 4380001L) {
                    $st.clockMs = 4380001L
                }
                @{ rebooted = $false; crashed = $false; bootIds = @{ server = 'boot-server-1'; client = 'boot-client-1' } }
            }.GetNewClosure()

            $res = Invoke-CtsG1bOfflineSeries -RunId 'bex-01' -AttemptId 'att-bex' -Apply `
                -Approval (New-G1bApproval -RunId 'bex-01' -AttemptId 'att-bex') `
                -GetElapsedMs $h.getElapsedMs -WaitMs $h.waitMs -Adapters $h.adapters

            $res.seriesOutcome | Should -BeExactly 'BudgetExhausted'
            $res.abortReason | Should -BeExactly 'BudgetExhausted'
            $res.refusedPhase | Should -BeExactly 'Client4'
            $res.stopState.runOutcome | Should -BeExactly 'BudgetExhausted'
            $res.stopState.stopOutcome | Should -BeExactly 'StoppedClean'
            $res.validForCalibration | Should -BeFalse
            @($st.startedSlots.ToArray()) | Should -Be @('warmup', 'iter1', 'iter2', 'iter3')
            $st.startedSlots | Should -Not -Contain 'iter4'
            $st.dispatchedStops.Count | Should -Be 1
            $st.dispatchedStops[0].kind | Should -BeExactly 'GracefulStop'
        }

        It 'handles WatchdogExpired at 6000000 ms -> ForcedStop at 6030000 -> StopUnknown at 6060000 without PostCooldown' {
            $h = New-G1bHarness -ClientPollsPerSlot 2
            $st = $h.state
            $h.adapters['StartClient'] = {
                param($idx, $slotName, $atMs, $deadlineMs)
                $st.calls.Add("StartClient:$slotName")
                $st.startedSlots.Add($slotName)
                $st.clockMs = 6000000L
                @{ started = $true }
            }.GetNewClosure()
            $h.adapters['StopClient'] = {
                param($idx, $slotName, $atMs, $reason)
                $st.stoppedClients.Add([pscustomobject]@{ slotName = $slotName; elapsedMs = $atMs; reason = $reason })
                @{ exitProven = $true }
            }.GetNewClosure()
            $h.adapters['DispatchStop'] = {
                param($intent, $atMs)
                $st.dispatchedStops.Add([pscustomobject]@{ kind = $intent.kind; elapsedMs = $atMs })
                @{ acknowledged = $true; exitProven = $false }
            }.GetNewClosure()
            $h.adapters['PollServerExit'] = {
                param($atMs)
                @{ exitProven = $false }
            }

            $res = Invoke-CtsG1bOfflineSeries -RunId 'wd-01' -AttemptId 'att-wd' -Apply `
                -Approval (New-G1bApproval -RunId 'wd-01' -AttemptId 'att-wd') `
                -GetElapsedMs $h.getElapsedMs -WaitMs $h.waitMs -Adapters $h.adapters

            $res.seriesOutcome | Should -BeExactly 'WatchdogExpired'
            $res.stopState.watchdogExpired | Should -BeTrue
            $res.stopState.runOutcome | Should -BeExactly 'WatchdogExpired'
            $res.stopState.stopOutcome | Should -BeExactly 'StopUnknown'
            $res.stopState.terminal | Should -BeTrue
            $res.validForCalibration | Should -BeFalse
            $st.dispatchedStops.Count | Should -Be 1
            $st.dispatchedStops[0].kind | Should -BeExactly 'ForcedStop'
            $st.dispatchedStops[0].elapsedMs | Should -Be 6030000
            $res.stopState.elapsedMs | Should -Be 6060000
            ($null -eq $res.snapshots.postCooldown) | Should -BeTrue
            $st.capturedPoints | Should -Not -Contain 'PostCooldown'
        }

        It 'captures S5 as NotQuiescent on S5 quiescence timeout, runs AbortStop(S5NotQuiescent), and marks calibration invalid' {
            $h = New-G1bHarness -ClientPollsPerSlot 2
            $h.adapters['ProbeQuiescence'] = {
                param($idx, $slotName, $atMs, $deadlineMs)
                if ($idx -eq 5) {
                    return @{ clientsExited = $true; clientExitCode = 0; residualNonListenerTestPortCount = 0; cpuPercent = 18.0 }
                }
                return @{ clientsExited = $true; clientExitCode = 0; residualNonListenerTestPortCount = 0; cpuPercent = 1.5 }
            }

            $res = Invoke-CtsG1bOfflineSeries -RunId 's5q-01' -AttemptId 'att-s5q' -Apply `
                -Approval (New-G1bApproval -RunId 's5q-01' -AttemptId 'att-s5q') `
                -GetElapsedMs $h.getElapsedMs -WaitMs $h.waitMs -Adapters $h.adapters

            $res.snapshots.series.server.Count | Should -Be 6
            $s5 = $res.snapshots.series.server[5]
            $s5.capturePoint | Should -BeExactly 'S5'
            $s5.quiescenceStatus | Should -BeExactly 'NotQuiescent'
            $s5.quiescent | Should -BeFalse
            $res.stopState.runOutcome | Should -BeExactly 'S5NotQuiescent'
            $res.stopState.stopOutcome | Should -BeExactly 'StoppedClean'
            $res.validForCalibration | Should -BeFalse
            $res.leakAnalysis.server.outcome | Should -BeExactly 'Inconclusive'
            $res.leakAnalysis.server.inconclusiveReasons | Should -Contain 'NonQuiescentSnapshot'
        }

        It 'invokes StopClient and server AbortStop on ClientOverrun' {
            $h = New-G1bHarness -ClientPollsPerSlot 2
            $st = $h.state
            $h.adapters['PollClient'] = {
                param($idx, $slotName, $atMs)
                if ($slotName -ceq 'iter1') {
                    return @{ exited = $false }
                }
                $st.slotPolls[$slotName] = [int]$st.slotPolls[$slotName] + 1
                if ($st.slotPolls[$slotName] -ge 2) {
                    return @{ exited = $true; exitCode = 0; summary = "Done $slotName" }
                }
                return @{ exited = $false }
            }.GetNewClosure()

            $res = Invoke-CtsG1bOfflineSeries -RunId 'cor-01' -AttemptId 'att-cor' -Apply `
                -Approval (New-G1bApproval -RunId 'cor-01' -AttemptId 'att-cor') `
                -GetElapsedMs $h.getElapsedMs -WaitMs $h.waitMs -Adapters $h.adapters

            $res.seriesOutcome | Should -BeExactly 'Failed'
            $res.abortReason | Should -BeExactly 'ClientOverrun'
            $res.stopState.runOutcome | Should -BeExactly 'ClientOverrun'
            $res.stopState.stopOutcome | Should -BeExactly 'StoppedClean'
            $res.validForCalibration | Should -BeFalse
            $st.stoppedClients.Count | Should -Be 1
            $st.stoppedClients[0].slotName | Should -BeExactly 'iter1'
            $st.stoppedClients[0].reason | Should -BeExactly 'ClientOverrun'
            $st.dispatchedStops.Count | Should -Be 1
            $st.dispatchedStops[0].kind | Should -BeExactly 'GracefulStop'
        }

        It 'latches RebootDetected and Failed when bootId drifts during S5 capture' {
            $h = New-G1bHarness -ClientPollsPerSlot 2
            $st = $h.state
            $makePair = ${function:New-TestSnapshotPair}
            $h.adapters['CaptureSnapshot'] = {
                param($pointName, $atMs, $quiescence)
                $st.capturedPoints.Add($pointName)
                $st.clockMs += 5000L
                $w = if ($pointName -cmatch '\AS([0-5])\z') { [int]$Matches[1] } else { 0 }
                $srvBoot = if ($pointName -ceq 'S5') { 'boot-server-2' } else { 'boot-server-1' }
                & $makePair -PointName $pointName -ElapsedMs $st.clockMs -Quiescence $quiescence `
                    -ServerBootId $srvBoot -WorkIndex $w
            }.GetNewClosure()

            $res = Invoke-CtsG1bOfflineSeries -RunId 'reb-01' -AttemptId 'att-reb' -Apply `
                -Approval (New-G1bApproval -RunId 'reb-01' -AttemptId 'att-reb') `
                -GetElapsedMs $h.getElapsedMs -WaitMs $h.waitMs -Adapters $h.adapters

            $res.seriesOutcome | Should -BeExactly 'Failed'
            $res.abortReason | Should -BeExactly 'RebootDetected'
            $res.stopState.runOutcome | Should -BeExactly 'RebootDetected'
            $res.validForCalibration | Should -BeFalse
            $res.leakAnalysis.server.inconclusiveReasons | Should -Contain 'RebootDetected'
        }

        It 'cleans up active client and server on unhandled adapter exception and writes partial closeout.json' {
            $outDir = Join-Path $script:TestRoot 'exception-root'
            [IO.Directory]::CreateDirectory($outDir) | Out-Null
            $h = New-G1bHarness -ClientPollsPerSlot 3
            $st = $h.state
            $h.adapters['SampleIteration'] = {
                param($idx, $slotName, $atMs)
                if ($slotName -ceq 'iter2') {
                    throw [InvalidOperationException]::new('Simulated guest transport drop')
                }
                @{
                    elapsedMs     = $atMs
                    clientProcess = @{ privateBytes = 8388608L; handleCount = 45L; threadCount = 6L }
                }
            }

            $res = Invoke-CtsG1bOfflineSeries -RunId 'exc-01' -AttemptId 'att-exc' -Apply `
                -Approval (New-G1bApproval -RunId 'exc-01' -AttemptId 'att-exc') `
                -OutputDirectory $outDir -GetElapsedMs $h.getElapsedMs -WaitMs $h.waitMs -Adapters $h.adapters

            $res.seriesOutcome | Should -BeExactly 'Failed'
            $res.partial | Should -BeTrue
            $res.error | Should -Match 'Simulated guest transport drop'
            $res.abortReason | Should -BeExactly 'AdapterException'
            $res.validForCalibration | Should -BeFalse
            $res.stopState.runOutcome | Should -BeExactly 'AdapterException'
            $res.stopState.stopOutcome | Should -BeExactly 'StoppedClean'
            $res.stopState.terminal | Should -BeTrue

            $st.stoppedClients.Count | Should -Be 1
            $st.stoppedClients[0].slotName | Should -BeExactly 'iter2'
            $st.stoppedClients[0].reason | Should -BeExactly 'AdapterException'
            $st.dispatchedStops.Count | Should -Be 1
            $st.dispatchedStops[0].kind | Should -BeExactly 'GracefulStop'

            [IO.File]::Exists($res.closeoutPath) | Should -BeTrue
            (Get-TestFileSha256 -Path $res.closeoutPath) | Should -BeExactly $res.closeoutSha256
            $doc = Get-Content -LiteralPath $res.closeoutPath -Raw -Encoding UTF8 | ConvertFrom-Json
            $doc.partial | Should -BeTrue
            $doc.error | Should -Match 'Simulated guest transport drop'
            $doc.seriesOutcome | Should -BeExactly 'Failed'
            $doc.manifestSelfExcluded | Should -BeTrue
        }
    }

    Context 'Stage 4 R2 offline contract, stop-ladder, and watchdog regressions' {
        It 'fails offlineContractChecksPassed on non-zero client exit (42), non-zero server exit (99), whitespace client summary, and fewer than 6 steady-state samples (<caseName>)' -ForEach @(
            @{ caseName = 'nonzero-client-exit-42'; mode = 'clientExit' }
            @{ caseName = 'nonzero-server-exit-99'; mode = 'serverExit' }
            @{ caseName = 'whitespace-client-summary'; mode = 'wsSummary' }
            @{ caseName = 'under-6-samples'; mode = 'fewSamples' }
        ) {
            $polls = if ($mode -ceq 'fewSamples') { 4 } else { 6 }
            $h = New-G1bHarness -ClientPollsPerSlot $polls
            $st = $h.state

            switch ($mode) {
                'clientExit' {
                    $h.adapters['PollClient'] = {
                        param($idx, $slotName, $atMs)
                        $st.slotPolls[$slotName] = [int]$st.slotPolls[$slotName] + 1
                        if ($st.slotPolls[$slotName] -ge 6) {
                            $code = if ($slotName -ceq 'iter2') { 42 } else { 0 }
                            return @{ exited = $true; exitCode = $code; summary = "Done $slotName" }
                        }
                        return @{ exited = $false }
                    }.GetNewClosure()
                    $h.adapters['ProbeQuiescence'] = {
                        param($idx, $slotName, $atMs, $deadlineMs)
                        $code = if ($slotName -ceq 'iter2') { 42 } else { 0 }
                        @{ clientsExited = $true; clientExitCode = $code; residualNonListenerTestPortCount = 0; cpuPercent = 1.5 }
                    }
                }
                'serverExit' {
                    $h.adapters['PollServerExit'] = {
                        param($atMs)
                        if ($st.stopRequested) {
                            $st.serverExited = $true
                            return @{ exitProven = $true; exitCode = 99; summary = 'Server exited 99' }
                        }
                        return @{ exitProven = $false }
                    }.GetNewClosure()
                }
                'wsSummary' {
                    $h.adapters['PollClient'] = {
                        param($idx, $slotName, $atMs)
                        $st.slotPolls[$slotName] = [int]$st.slotPolls[$slotName] + 1
                        if ($st.slotPolls[$slotName] -ge 6) {
                            $sum = if ($slotName -ceq 'iter3') { '   ' } else { "Done $slotName" }
                            return @{ exited = $true; exitCode = 0; summary = $sum }
                        }
                        return @{ exited = $false }
                    }.GetNewClosure()
                }
            }

            $res = Invoke-CtsG1bOfflineSeries -RunId "cc-$mode" -AttemptId "att-$mode" -Apply `
                -Approval (New-G1bApproval -RunId "cc-$mode" -AttemptId "att-$mode") `
                -GetElapsedMs $h.getElapsedMs -WaitMs $h.waitMs -Adapters $h.adapters

            $res.seriesOutcome | Should -BeExactly 'CompletedCharacterization'
            $res.offlineContractChecksPassed | Should -BeFalse
            $res.validForCalibration | Should -BeFalse
            if ($mode -ceq 'wsSummary') {
                $iter3 = $res.slots | Where-Object slotName -CEQ 'iter3'
                $iter3.summaryStatus | Should -BeExactly 'Missing'
                ($null -eq $iter3.summary) | Should -BeTrue
            } elseif ($mode -ceq 'fewSamples') {
                $iter1 = $res.slots | Where-Object slotName -CEQ 'iter1'
                $iter1.samplingComplete | Should -BeFalse
            } elseif ($mode -ceq 'clientExit') {
                ($res.slots | Where-Object slotName -CEQ 'iter2').clientExitCode | Should -Be 42
            } elseif ($mode -ceq 'serverExit') {
                $res.stopState.exitCode | Should -Be 99
            }
        }

        It 'reaches StoppedGraceful-NoSummary without crashing when PollServerExit returns empty or whitespace summary (<label>)' -ForEach @(
            @{ label = 'empty'; rawSummary = '' }
            @{ label = 'whitespace'; rawSummary = '   ' }
        ) {
            $h = New-G1bHarness -ClientPollsPerSlot 6
            $st = $h.state
            $sumVal = $rawSummary
            $h.adapters['PollServerExit'] = {
                param($atMs)
                if ($st.stopRequested) {
                    $st.serverExited = $true
                    return @{ exitProven = $true; exitCode = 0; summary = $sumVal }
                }
                return @{ exitProven = $false }
            }.GetNewClosure()

            $res = Invoke-CtsG1bOfflineSeries -RunId "nosum-$label" -AttemptId "att-nosum-$label" -Apply `
                -Approval (New-G1bApproval -RunId "nosum-$label" -AttemptId "att-nosum-$label") `
                -GetElapsedMs $h.getElapsedMs -WaitMs $h.waitMs -Adapters $h.adapters

            $res.stopState.terminal | Should -BeTrue
            $res.stopState.exitProven | Should -BeTrue
            $res.stopState.stopOutcome | Should -BeExactly 'StoppedGraceful-NoSummary'
            $res.stopState.summaryStatus | Should -BeExactly 'Missing'
            ($null -eq $res.stopState.summary) | Should -BeTrue
            ($null -eq $res.error) | Should -BeTrue
            $res.errors.Count | Should -Be 0
            $res.offlineContractChecksPassed | Should -BeFalse
            $res.validForCalibration | Should -BeFalse
        }

        It 'records exitProven and terminal without dispatching ForcedStop when GracefulStop DispatchStop advances clock to forceAtMs' {
            $h = New-G1bHarness -ClientPollsPerSlot 6
            $st = $h.state
            $h.adapters['DispatchStop'] = {
                param($intent, $atMs)
                $st.calls.Add("DispatchStop:$($intent.kind)")
                $st.dispatchedStops.Add([pscustomobject]@{ kind = $intent.kind; id = $intent.id; elapsedMs = $atMs })
                $st.stopRequested = $true
                if ($intent.kind -ceq 'GracefulStop') {
                    # Advance exactly to forceAtMs = atMs + gracefulStopMs (30000 ms).
                    $st.clockMs = $atMs + 30000L
                    return @{ acknowledged = $true; exitProven = $true; exitCode = 0; summary = 'done' }
                }
                return @{ acknowledged = $true; exitProven = $false }
            }.GetNewClosure()

            $res = Invoke-CtsG1bOfflineSeries -RunId 'bh-s4-04' -AttemptId 'att-bh04' -Apply `
                -Approval (New-G1bApproval -RunId 'bh-s4-04' -AttemptId 'att-bh04') `
                -GetElapsedMs $h.getElapsedMs -WaitMs $h.waitMs -Adapters $h.adapters

            $res.stopState.exitProven | Should -BeTrue
            $res.stopState.terminal | Should -BeTrue
            $res.stopState.exitCode | Should -Be 0
            $res.stopState.summary | Should -BeExactly 'done'
            $st.dispatchedStops.Count | Should -Be 1
            $st.dispatchedStops[0].kind | Should -BeExactly 'GracefulStop'
            @($st.dispatchedStops | Where-Object kind -CEQ 'ForcedStop').Count | Should -Be 0
        }

        It 'reports pre-start WatchdogExpired (6000000) and BudgetExhausted (750001) and refuses StartServer at 30000 ms without orphan server (<label>)' -ForEach @(
            @{ label = 'watchdog-6000000'; startMs = 6000000L; expectedOutcome = 'WatchdogExpired'; expectedRefused = 'ListenerReady' }
            @{ label = 'budget-750001'; startMs = 750001L; expectedOutcome = 'BudgetExhausted'; expectedRefused = 'ListenerReady' }
            @{ label = 'listener-deadline-30000'; startMs = 30000L; expectedOutcome = 'StartUnknown'; expectedRefused = $null }
        ) {
            $h = New-G1bHarness -InitialElapsedMs $startMs
            $res = Invoke-CtsG1bOfflineSeries -RunId "pre-$label" -AttemptId "att-pre-$label" -Apply `
                -Approval (New-G1bApproval -RunId "pre-$label" -AttemptId "att-pre-$label") `
                -GetElapsedMs $h.getElapsedMs -WaitMs $h.waitMs -Adapters $h.adapters

            $res.seriesOutcome | Should -BeExactly $expectedOutcome
            if ($label -ne 'listener-deadline-30000') {
                $res.seriesOutcome | Should -Not -BeExactly 'StartUnknown'
                $res.refusedPhase | Should -BeExactly $expectedRefused
            }
            $h.state.startCount | Should -Be 0
            $h.state.calls.Count | Should -Be 0
            $h.state.dispatchedStops.Count | Should -Be 0
            $res.stopState.terminal | Should -BeTrue
            $res.validForCalibration | Should -BeFalse
        }

        It 'never passes <= 0 to WaitMs when client poll loop crosses 6000000 ms after StartClient and PollClient' {
            $h = New-G1bHarness -ClientPollsPerSlot 2
            $st = $h.state
            $waitedValues = [System.Collections.Generic.List[long]]::new()
            $h.adapters['StartClient'] = {
                param($idx, $slotName, $atMs, $deadlineMs)
                $st.calls.Add("StartClient:$slotName")
                $st.startedSlots.Add($slotName)
                $st.slotPolls[$slotName] = 0
                if ($slotName -ceq 'iter1') {
                    $st.clockMs = 5998500L
                } else {
                    $st.clockMs += 1000L
                }
                @{ started = $true }
            }.GetNewClosure()
            $h.adapters['PollClient'] = {
                param($idx, $slotName, $atMs)
                $st.calls.Add("PollClient:$slotName")
                if ($slotName -ceq 'iter1') {
                    $st.clockMs = 6000250L
                    return @{ exited = $false }
                }
                $st.slotPolls[$slotName] = [int]$st.slotPolls[$slotName] + 1
                if ($st.slotPolls[$slotName] -ge 2) {
                    return @{ exited = $true; exitCode = 0; summary = "Done $slotName" }
                }
                return @{ exited = $false }
            }.GetNewClosure()
            $trackedWait = {
                param($ms)
                $waitedValues.Add([long]$ms)
                $st.clockMs += [long]$ms
            }.GetNewClosure()

            $res = Invoke-CtsG1bOfflineSeries -RunId 'bh-s4-02' -AttemptId 'att-bh02' -Apply `
                -Approval (New-G1bApproval -RunId 'bh-s4-02' -AttemptId 'att-bh02') `
                -GetElapsedMs $h.getElapsedMs -WaitMs $trackedWait -Adapters $h.adapters

            @($waitedValues | Where-Object { $_ -le 0 }).Count | Should -Be 0
            $res.seriesOutcome | Should -BeExactly 'WatchdogExpired'
            $res.stopState.watchdogExpired | Should -BeTrue
            $st.stoppedClients.Count | Should -Be 1
            $st.stoppedClients[0].slotName | Should -BeExactly 'iter1'
            $st.stoppedClients[0].reason | Should -BeExactly 'WatchdogExpired'
        }

        It 'does not capture PostCooldown on a WatchdogExpired run even when server exit is proven at 6036000 ms' {
            $h = New-G1bHarness -ClientPollsPerSlot 2
            $st = $h.state
            $h.adapters['StartClient'] = {
                param($idx, $slotName, $atMs, $deadlineMs)
                $st.calls.Add("StartClient:$slotName")
                $st.startedSlots.Add($slotName)
                $st.clockMs = 6000000L
                @{ started = $true }
            }.GetNewClosure()
            $h.adapters['StopClient'] = {
                param($idx, $slotName, $atMs, $reason)
                $st.stoppedClients.Add([pscustomobject]@{ slotName = $slotName; elapsedMs = $atMs; reason = $reason })
                @{ exitProven = $true }
            }.GetNewClosure()
            $h.adapters['PollServerExit'] = {
                param($atMs)
                $st.calls.Add('PollServerExit')
                if ($st.stopRequested -and $atMs -ge 6036000L) {
                    $st.serverExited = $true
                    return @{ exitProven = $true; exitCode = 1; summary = $null }
                }
                return @{ exitProven = $false }
            }.GetNewClosure()

            $res = Invoke-CtsG1bOfflineSeries -RunId 'bh-s4-08' -AttemptId 'att-bh08' -Apply `
                -Approval (New-G1bApproval -RunId 'bh-s4-08' -AttemptId 'att-bh08') `
                -GetElapsedMs $h.getElapsedMs -WaitMs $h.waitMs -Adapters $h.adapters

            $res.seriesOutcome | Should -BeExactly 'WatchdogExpired'
            $res.stopState.watchdogExpired | Should -BeTrue
            $res.stopState.exitProven | Should -BeTrue
            $res.stopState.elapsedMs | Should -Be 6036000
            $res.stopState.stopOutcome | Should -BeExactly 'StoppedForced'
            ($null -eq $res.snapshots.postCooldown) | Should -BeTrue
            $st.capturedPoints | Should -Not -Contain 'PostCooldown'
        }

        It 'emits CaptureFailed (not S5NotQuiescent) and never CompletedCharacterization when S5 is Partial with quiescent = true' {
            $h = New-G1bHarness -ClientPollsPerSlot 6
            $st = $h.state
            $origCapture = $h.adapters['CaptureSnapshot']
            $h.adapters['CaptureSnapshot'] = {
                param($pointName, $atMs, $quiescence)
                $pair = & $origCapture $pointName $atMs $quiescence
                if ($pointName -ceq 'S5') {
                    $partialSrv = New-CtsG1bSnapshotBundle -CapturePoint 'S5' -DeviceId 'vm-server' -Role 'server' `
                        -ElapsedMs $st.clockMs -BootId 'boot-server-1' -Quiescence $quiescence `
                        -PoolTotals @{ pagedBytes = 104857600L; nonPagedBytes = $null } `
                        -ServerProcess @{ pid = 5150; privateBytes = 12582912L; workingSetBytes = 16777216L; handleCount = 110L; threadCount = 10L }
                    return @{ server = $partialSrv; client = $pair.client }
                }
                return $pair
            }.GetNewClosure()

            $res = Invoke-CtsG1bOfflineSeries -RunId 'bh-s4-10' -AttemptId 'att-bh10' -Apply `
                -Approval (New-G1bApproval -RunId 'bh-s4-10' -AttemptId 'att-bh10') `
                -GetElapsedMs $h.getElapsedMs -WaitMs $h.waitMs -Adapters $h.adapters

            $res.snapshots.series.server[5].status | Should -BeExactly 'Partial'
            $res.snapshots.series.server[5].quiescent | Should -BeTrue
            $res.abortReason | Should -BeExactly 'CaptureFailed'
            $res.stopState.runOutcome | Should -BeExactly 'CaptureFailed'
            $res.stopState.runOutcome | Should -Not -BeExactly 'S5NotQuiescent'
            $res.seriesOutcome | Should -Not -BeExactly 'CompletedCharacterization'
            $res.seriesOutcome | Should -BeExactly 'Failed'
            $res.offlineContractChecksPassed | Should -BeFalse
            $res.validForCalibration | Should -BeFalse
        }
    }

    Context 'Stage 4 R3 security and behavioral regressions' {
        It 'SEC-S4-01: enforces handle-relative non-overwrite with zero leftover .tmp files and protected DACLs' {
            $outDir = Join-Path $script:TestRoot 'sec-s4-01-root'
            [IO.Directory]::CreateDirectory($outDir) | Out-Null

            InModuleScope CtsReliability -Parameters @{ OutDir = $outDir } {
                $pin = New-CtsG1bRunDirectory -OutputDirectory $OutDir -RunId 'sec-s4-01'
                try {
                    $content = "# G1B Report`nfirst write`n"
                    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
                    $expectedBytes = $utf8NoBom.GetBytes($content)
                    $sha = [System.Security.Cryptography.SHA256]::Create()
                    try {
                        $expectedSha256 = [System.BitConverter]::ToString($sha.ComputeHash($expectedBytes)).Replace('-', '').ToLowerInvariant()
                    } finally {
                        $sha.Dispose()
                    }

                    $meta = Write-CtsG1bArtifactFile -RunPin $pin -RelativePath 'report.md' -Content $content
                    $meta.relativePath | Should -BeExactly 'report.md'
                    $meta.bytes | Should -Be $expectedBytes.Length
                    $meta.sha256 | Should -BeExactly $expectedSha256

                    $reportPath = Join-Path $pin.RunDirectory 'report.md'
                    [IO.File]::Exists($reportPath) | Should -BeTrue
                    ([IO.FileInfo]::new($reportPath)).Length | Should -Be $expectedBytes.Length

                    {
                        Write-CtsG1bArtifactFile -RunPin $pin -RelativePath 'report.md' -Content 'overwrite attempt'
                    } | Should -Throw '*already exists*'

                    @(Get-ChildItem -LiteralPath $pin.RunDirectory -Filter '*.tmp' -Force).Count | Should -Be 0
                    @(Get-ChildItem -LiteralPath $pin.SnapshotsDirectory -Filter '*.tmp' -Force).Count | Should -Be 0
                    [IO.File]::ReadAllText($reportPath, $utf8NoBom) | Should -BeExactly $content

                    (Get-Acl -LiteralPath $pin.RunDirectory).AreAccessRulesProtected | Should -BeTrue
                    (Get-Acl -LiteralPath $reportPath).AreAccessRulesProtected | Should -BeTrue
                } finally {
                    $pin.Dispose()
                }
            }
        }

        It 'BH-S4-R2-01: emits ForcedStop immediately at forceAtMs with PollIntervalMs = 30000 when clock reaches forceAtMs at loop re-read' {
            $h = New-G1bHarness -ClientPollsPerSlot 2
            $st = $h.state
            $stopProbe = @{
                gracefulAtMs                 = $null
                readsAfterGraceful           = -1
                waitsBetweenGracefulAndForce = 0
            }

            $customGetElapsedMs = {
                if ($stopProbe.readsAfterGraceful -ge 0) {
                    $stopProbe.readsAfterGraceful++
                    if ($stopProbe.readsAfterGraceful -eq 2) {
                        # 1st read after DispatchStop is StopLadder:AfterDispatch (< forceAtMs);
                        # 2nd read is StopLadder:Loop re-read reaching forceAtMs.
                        $st.clockMs = $stopProbe.gracefulAtMs + 30000L
                        $stopProbe.readsAfterGraceful = -1
                    }
                }
                $st.clockMs
            }.GetNewClosure()

            $customWaitMs = {
                param($ms)
                if ($null -ne $stopProbe.gracefulAtMs -and
                    @($st.dispatchedStops | Where-Object kind -CEQ 'ForcedStop').Count -eq 0) {
                    $stopProbe.waitsBetweenGracefulAndForce++
                }
                $st.clockMs += [long]$ms
            }.GetNewClosure()

            $h.adapters['DispatchStop'] = {
                param($intent, $atMs)
                $st.calls.Add("DispatchStop:$($intent.kind)")
                $st.dispatchedStops.Add([pscustomobject]@{ kind = $intent.kind; id = $intent.id; elapsedMs = $atMs })
                $st.stopRequested = $true
                if ($intent.kind -ceq 'GracefulStop') {
                    $stopProbe.gracefulAtMs = $atMs
                    $st.clockMs = $atMs + 29000L
                    $stopProbe.readsAfterGraceful = 0
                    return @{ acknowledged = $true; exitProven = $false }
                }
                $st.clockMs += 1000L
                return @{ acknowledged = $true; exitProven = $true; exitCode = 1; summary = $null }
            }.GetNewClosure()

            $h.adapters['PollServerExit'] = {
                param($atMs)
                $st.calls.Add('PollServerExit')
                return @{ exitProven = $false }
            }.GetNewClosure()

            $res = Invoke-CtsG1bOfflineSeries -RunId 'bh-s4-r2-01' -AttemptId 'att-r2-01' -Apply `
                -Approval (New-G1bApproval -RunId 'bh-s4-r2-01' -AttemptId 'att-r2-01') `
                -PollIntervalMs 30000 `
                -GetElapsedMs $customGetElapsedMs -WaitMs $customWaitMs -Adapters $h.adapters

            $stopProbe.gracefulAtMs | Should -Not -BeNullOrEmpty
            $stopProbe.waitsBetweenGracefulAndForce | Should -Be 0
            $st.dispatchedStops.Count | Should -Be 2
            $st.dispatchedStops[0].kind | Should -BeExactly 'GracefulStop'
            $st.dispatchedStops[1].kind | Should -BeExactly 'ForcedStop'
            $st.dispatchedStops[1].elapsedMs | Should -Be ($stopProbe.gracefulAtMs + 30000L)
            $res.stopState.forcedRequested | Should -BeTrue
            $res.stopState.stopOutcome | Should -BeExactly 'StoppedForced'
            $res.stopState.stopOutcome | Should -Not -BeExactly 'StopUnknown'
            $res.stopState.terminal | Should -BeTrue
        }

        It 'BH-S4-R2-02: transitions to terminal StartUnknown and persists partial closeout.json when StartServer throws' {
            $outDir = Join-Path $script:TestRoot 'bh-s4-r2-02-root'
            [IO.Directory]::CreateDirectory($outDir) | Out-Null
            $h = New-G1bHarness
            $st = $h.state
            $h.adapters['StartServer'] = {
                param($atMs, $deadlineMs)
                $st.calls.Add('StartServer')
                $st.startCount++
                throw 'transport boom'
            }.GetNewClosure()

            $res = Invoke-CtsG1bOfflineSeries -RunId 'bh-s4-r2-02' -AttemptId 'att-r2-02' -Apply `
                -Approval (New-G1bApproval -RunId 'bh-s4-r2-02' -AttemptId 'att-r2-02') `
                -OutputDirectory $outDir -GetElapsedMs $h.getElapsedMs -WaitMs $h.waitMs -Adapters $h.adapters

            $res.stopState.phase | Should -BeExactly 'StartUnknown'
            $res.stopState.terminal | Should -BeTrue
            $res.stopState.runOutcome | Should -BeExactly 'StartUnknown'
            $res.seriesOutcome | Should -BeExactly 'StartUnknown'
            $res.error | Should -BeLike '*transport boom*'
            $res.partial | Should -BeTrue
            $st.dispatchedStops.Count | Should -Be 0

            [IO.File]::Exists($res.closeoutPath) | Should -BeTrue
            (Get-TestFileSha256 -Path $res.closeoutPath) | Should -BeExactly $res.closeoutSha256
            $doc = Get-Content -LiteralPath $res.closeoutPath -Raw -Encoding UTF8 | ConvertFrom-Json
            $doc.partial | Should -BeTrue
            $doc.seriesOutcome | Should -BeExactly 'StartUnknown'
            $doc.error | Should -BeLike '*transport boom*'
            $doc.stopState.phase | Should -BeExactly 'StartUnknown'
            $doc.stopState.terminal | Should -BeTrue
            $doc.stopState.runOutcome | Should -BeExactly 'StartUnknown'
        }

        It 'BH-S4-R2-03: skips StartClient and runs server stop ladder cleanly when CheckListener advances clock to watchdogMs' {
            $h = New-G1bHarness -ClientPollsPerSlot 2
            $st = $h.state
            $h.adapters['CheckListener'] = {
                param($atMs)
                $st.calls.Add('CheckListener')
                $st.clockMs = 6000000L
                @{ listening = $true; pid = 5150 }
            }.GetNewClosure()

            $res = Invoke-CtsG1bOfflineSeries -RunId 'bh-s4-r2-03' -AttemptId 'att-r2-03' -Apply `
                -Approval (New-G1bApproval -RunId 'bh-s4-r2-03' -AttemptId 'att-r2-03') `
                -GetElapsedMs $h.getElapsedMs -WaitMs $h.waitMs -Adapters $h.adapters

            @($st.calls | Where-Object { $_ -like 'StartClient:*' }).Count | Should -Be 0
            $st.startedSlots.Count | Should -Be 0
            $res.seriesOutcome | Should -BeExactly 'WatchdogExpired'
            $res.stopState.watchdogExpired | Should -BeTrue
            $res.stopState.runOutcome | Should -BeExactly 'WatchdogExpired'
            $res.stopState.terminal | Should -BeTrue
            $res.stopState.exitProven | Should -BeTrue
            $res.stopState.stopOutcome | Should -BeExactly 'StoppedForced'
            $st.dispatchedStops.Count | Should -Be 1
            $st.dispatchedStops[0].kind | Should -BeExactly 'ForcedStop'
            $st.dispatchedStops[0].elapsedMs | Should -Be 6030000
            ($null -eq $res.snapshots.postCooldown) | Should -BeTrue
            $st.capturedPoints | Should -Not -Contain 'PostCooldown'
        }

        It 'BH-S4-R2-04: flags missingSampleCount, samplingComplete=false, and IncompleteIterationSampling when SampleIteration returns status Missing without error' {
            $outDir = Join-Path $script:TestRoot 'bh-s4-r2-04-root'
            [IO.Directory]::CreateDirectory($outDir) | Out-Null
            $h = New-G1bHarness -ClientPollsPerSlot 7
            $st = $h.state
            $iter1Injected = @{ done = $false }
            $h.adapters['SampleIteration'] = {
                param($idx, $slotName, $atMs)
                $st.calls.Add("SampleIteration:$slotName")
                if ($slotName -ceq 'iter1' -and -not $iter1Injected.done) {
                    $iter1Injected.done = $true
                    return @{ elapsedMs = $atMs; status = 'Missing' }
                }
                @{
                    elapsedMs     = $atMs
                    clientProcess = @{ privateBytes = 8388608L; handleCount = 45L; threadCount = 6L }
                }
            }.GetNewClosure()

            $res = Invoke-CtsG1bOfflineSeries -RunId 'bh-s4-r2-04' -AttemptId 'att-r2-04' -Apply `
                -Approval (New-G1bApproval -RunId 'bh-s4-r2-04' -AttemptId 'att-r2-04') `
                -OutputDirectory $outDir -GetElapsedMs $h.getElapsedMs -WaitMs $h.waitMs -Adapters $h.adapters

            $iter1 = $res.slots | Where-Object slotName -CEQ 'iter1'
            $iter1.missingSampleCount | Should -BeGreaterOrEqual 1
            $iter1.samplingComplete | Should -BeFalse
            $res.offlineContractChecksPassed | Should -BeFalse
            $res.validForCalibration | Should -BeFalse
            $res.leakAnalysis.client.inconclusiveReasons | Should -Contain 'IncompleteIterationSampling'

            $samplesPath = Join-Path $res.runDirectory 'iteration-samples.json'
            $leakPath = Join-Path $res.runDirectory 'leak-analysis.json'
            [IO.File]::Exists($samplesPath) | Should -BeTrue
            [IO.File]::Exists($leakPath) | Should -BeTrue

            $samplesDoc = Get-Content -LiteralPath $samplesPath -Raw -Encoding UTF8 | ConvertFrom-Json
            $leakDoc = Get-Content -LiteralPath $leakPath -Raw -Encoding UTF8 | ConvertFrom-Json
            $iter1Doc = @($samplesDoc | Where-Object { $_.slotName -ceq 'iter1' })[0]
            $iter1Doc.missingSampleCount | Should -Be $iter1.missingSampleCount
            $iter1Doc.missingSampleCount | Should -BeGreaterOrEqual 1
            $iter1Doc.samplingComplete | Should -BeFalse
            @($iter1Doc.samples | Where-Object { ($null -ne $_.PSObject.Properties['status']) -and ($_.status -ceq 'Missing') }).Count | Should -Be 1
            $leakDoc.client.inconclusiveReasons | Should -Contain 'IncompleteIterationSampling'
        }
    }

    Context 'Stage 4 R4 regressions' {
        It 'R4-01: commits a 1-char leaf name via RenameHandleRelative with exact SHA-256, matching bytes, and zero leftover .tmp files' {
            $outDir = Join-Path $script:ScratchParent ('g1b-r4-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
            [IO.Directory]::CreateDirectory($outDir) | Out-Null
            try {
                InModuleScope CtsReliability -Parameters @{ OutDir = $outDir } {
                    $pin = New-CtsG1bRunDirectory -OutputDirectory $OutDir -RunId 'r4-01'
                    try {
                        $payload = [byte[]]@(65, 66)
                        $sha = [System.Security.Cryptography.SHA256]::Create()
                        try {
                            $expectedSha256 = [System.BitConverter]::ToString($sha.ComputeHash($payload)).Replace('-', '').ToLowerInvariant()
                        } finally {
                            $sha.Dispose()
                        }

                        $actualSha256 = [CtsReliability.G1bSecureArtifactStore]::WritePinnedArtifact($pin, $false, 'a', $payload)
                        $actualSha256 | Should -BeExactly $expectedSha256

                        $destPath = Join-Path $pin.RunDirectory 'a'
                        [IO.File]::Exists($destPath) | Should -BeTrue
                        $diskBytes = [IO.File]::ReadAllBytes($destPath)
                        $diskBytes.Length | Should -Be $payload.Length
                        for ($bi = 0; $bi -lt $payload.Length; $bi++) {
                            $diskBytes[$bi] | Should -Be $payload[$bi]
                        }

                        @(Get-ChildItem -LiteralPath $pin.RunDirectory -Filter '*.tmp' -Force).Count | Should -Be 0
                        @(Get-ChildItem -LiteralPath $pin.SnapshotsDirectory -Filter '*.tmp' -Force).Count | Should -Be 0
                    } finally {
                        $pin.Dispose()
                    }
                }
            } finally {
                if ([IO.Directory]::Exists($outDir)) {
                    Remove-Item -LiteralPath $outDir -Recurse -Force -ErrorAction SilentlyContinue
                }
            }
        }

        It 'R4-02: commits a 240-char leaf name via WritePinnedArtifact with exact SHA-256, matching bytes, and zero leftover .tmp files' {
            $outDir = Join-Path $script:ScratchParent ('g1b-r4-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
            [IO.Directory]::CreateDirectory($outDir) | Out-Null
            $leafName = 'x' * 240
            try {
                InModuleScope CtsReliability -Parameters @{ OutDir = $outDir; LeafName = $leafName } {
                    $pin = New-CtsG1bRunDirectory -OutputDirectory $OutDir -RunId 'r4'
                    $destPath = Join-Path $pin.RunDirectory $LeafName
                    try {
                        $payload = [byte[]]@(67, 68)
                        $sha = [System.Security.Cryptography.SHA256]::Create()
                        try {
                            $expectedSha256 = [System.BitConverter]::ToString($sha.ComputeHash($payload)).Replace('-', '').ToLowerInvariant()
                        } finally {
                            $sha.Dispose()
                        }

                        $actualSha256 = [CtsReliability.G1bSecureArtifactStore]::WritePinnedArtifact($pin, $false, $LeafName, $payload)
                        $actualSha256 | Should -BeExactly $expectedSha256

                        $diskBytes = [CtsG1bTestLongPathHelper]::ReadAllBytes($destPath)
                        $diskBytes.Length | Should -Be $payload.Length
                        for ($bi = 0; $bi -lt $payload.Length; $bi++) {
                            $diskBytes[$bi] | Should -Be $payload[$bi]
                        }

                        @(Get-ChildItem -LiteralPath $pin.RunDirectory -Filter '*.tmp' -Force).Count | Should -Be 0
                        @(Get-ChildItem -LiteralPath $pin.SnapshotsDirectory -Filter '*.tmp' -Force).Count | Should -Be 0
                    } finally {
                        $pin.Dispose()
                        $null = [CtsG1bTestLongPathHelper]::DeleteFile($destPath)
                    }
                }
            } finally {
                if ([IO.Directory]::Exists($outDir)) {
                    Remove-Item -LiteralPath $outDir -Recurse -Force -ErrorAction SilentlyContinue
                }
            }
        }

        It 'R4-03: aborts with ClientOverrun without calling StartClient or StopClient when CheckListener advances clock past Client0 deadline while below watchdogMs' {
            $h = New-G1bHarness -ClientPollsPerSlot 2
            $st = $h.state
            $h.adapters['CheckListener'] = {
                param($atMs)
                $st.calls.Add('CheckListener')
                $st.clockMs += 400000L
                @{ listening = $true; pid = 5150 }
            }.GetNewClosure()

            $res = Invoke-CtsG1bOfflineSeries -RunId 'r4-03' -AttemptId 'att-r4-03' -Apply `
                -Approval (New-G1bApproval -RunId 'r4-03' -AttemptId 'att-r4-03') `
                -GetElapsedMs $h.getElapsedMs -WaitMs $h.waitMs -Adapters $h.adapters

            @($st.calls | Where-Object { $_ -like 'StartClient:*' }).Count | Should -Be 0
            $st.startedSlots.Count | Should -Be 0
            @($st.calls | Where-Object { $_ -like 'StopClient:*' }).Count | Should -Be 0
            $st.stoppedClients.Count | Should -Be 0
            $res.stopState.runOutcome | Should -BeExactly 'ClientOverrun'
            $res.stopState.stopOutcome | Should -BeExactly 'StoppedClean'
            $res.seriesOutcome | Should -BeExactly 'Failed'
            $res.stopState.watchdogExpired | Should -BeFalse
            $res.stopState.terminal | Should -BeTrue
        }
    }

    Context 'Series 1 calibration-readiness regressions' {
        It 'Fix 1: pops a single Missing sample on the exact tick PollClient returns exited=true and exitCode=0' {
            $h = New-G1bHarness -ClientPollsPerSlot 7
            $st = $h.state
            $h.adapters['SampleIteration'] = {
                param($idx, $slotName, $atMs)
                $st.calls.Add("SampleIteration:$slotName")
                $nextPoll = ([int]$st.slotPolls[$slotName]) + 1
                if ($slotName -ceq 'iter2' -and $nextPoll -eq 7) {
                    return @{ elapsedMs = $atMs; status = 'Missing'; error = 'Transient process-exit sample race' }
                }
                @{
                    elapsedMs     = $atMs
                    clientProcess = @{ privateBytes = 8388608L; handleCount = 45L; threadCount = 6L }
                }
            }.GetNewClosure()

            $res = Invoke-CtsG1bOfflineSeries -RunId 's1-fix1-pop' -AttemptId 'att-s1-fix1-pop' -Apply `
                -Approval (New-G1bApproval -RunId 's1-fix1-pop' -AttemptId 'att-s1-fix1-pop') `
                -GetElapsedMs $h.getElapsedMs -WaitMs $h.waitMs -Adapters $h.adapters

            $iter2 = @($res.slots | Where-Object slotName -CEQ 'iter2')[0]
            $iter2.clientExitConfirmed | Should -BeTrue
            $iter2.clientExitCode | Should -Be 0
            $iter2.missingSampleCount | Should -Be 0
            $iter2.samplingComplete | Should -BeTrue
            $iter2.samples.Count | Should -Be 6
            @($iter2.samples | Where-Object { ($null -ne $_.PSObject.Properties['status']) -and ($_.status -ceq 'Missing') }).Count | Should -Be 0
            $res.seriesOutcome | Should -BeExactly 'CompletedCharacterization'
            $res.offlineContractChecksPassed | Should -BeTrue
        }

        It 'Fix 1: does not pop Missing sample on <caseName>' -ForEach @(
            @{ caseName = 'mid-run exited=false'; mode = 'midRun' }
            @{ caseName = 'non-zero exitCode=7 on exit tick'; mode = 'nonZeroExit' }
        ) {
            $h = New-G1bHarness -ClientPollsPerSlot 7
            $st = $h.state
            $caseMode = $mode
            $h.adapters['SampleIteration'] = {
                param($idx, $slotName, $atMs)
                $st.calls.Add("SampleIteration:$slotName")
                $nextPoll = ([int]$st.slotPolls[$slotName]) + 1
                if ($slotName -ceq 'iter2' -and (($caseMode -ceq 'midRun' -and $nextPoll -eq 3) -or ($caseMode -ceq 'nonZeroExit' -and $nextPoll -eq 7))) {
                    return @{ elapsedMs = $atMs; status = 'Missing'; error = "Injected missing ($caseMode)" }
                }
                @{
                    elapsedMs     = $atMs
                    clientProcess = @{ privateBytes = 8388608L; handleCount = 45L; threadCount = 6L }
                }
            }.GetNewClosure()
            if ($caseMode -ceq 'nonZeroExit') {
                $h.adapters['PollClient'] = {
                    param($idx, $slotName, $atMs)
                    $st.calls.Add("PollClient:$slotName")
                    $st.slotPolls[$slotName] = [int]$st.slotPolls[$slotName] + 1
                    if ($st.slotPolls[$slotName] -ge 7) {
                        $ec = if ($slotName -ceq 'iter2') { 7 } else { 0 }
                        return @{ exited = $true; exitCode = $ec; summary = "Completed $slotName" }
                    }
                    return @{ exited = $false }
                }.GetNewClosure()
                $h.adapters['ProbeQuiescence'] = {
                    param($idx, $slotName, $atMs, $deadlineMs)
                    $ec = if ($slotName -ceq 'iter2') { 7 } else { 0 }
                    @{ clientsExited = $true; clientExitCode = $ec; residualNonListenerTestPortCount = 0; cpuPercent = 1.5 }
                }.GetNewClosure()
            }

            $res = Invoke-CtsG1bOfflineSeries -RunId "s1-fix1-$caseMode" -AttemptId "att-s1-fix1-$caseMode" -Apply `
                -Approval (New-G1bApproval -RunId "s1-fix1-$caseMode" -AttemptId "att-s1-fix1-$caseMode") `
                -GetElapsedMs $h.getElapsedMs -WaitMs $h.waitMs -Adapters $h.adapters

            $iter2 = @($res.slots | Where-Object slotName -CEQ 'iter2')[0]
            $iter2.missingSampleCount | Should -Be 1
            $iter2.samplingComplete | Should -BeFalse
            @($iter2.samples | Where-Object { ($null -ne $_.PSObject.Properties['status']) -and ($_.status -ceq 'Missing') }).Count | Should -Be 1
            $res.offlineContractChecksPassed | Should -BeFalse
            $res.calibrationDisqualifiers | Should -Contain 'IncompleteMeasuredIterations'
            if ($caseMode -ceq 'nonZeroExit') {
                $iter2.clientExitCode | Should -Be 7
                $res.calibrationDisqualifiers | Should -Contain 'IncompleteOrFailedClientSlots'
            }
        }

        It 'Fix 3a: MaxExpectedTimeLimitServerResets handles serverExitCode=<serverExit> with max=<maxResets>' -ForEach @(
            @{ serverExit = 48; maxResets = $null; expectedPassed = $false; expectedDisq = 'ServerStopNotCleanZero:StoppedClean:48' }
            @{ serverExit = 48; maxResets = 48; expectedPassed = $true; expectedDisq = $null }
            @{ serverExit = 49; maxResets = 48; expectedPassed = $false; expectedDisq = 'ServerStopOutOfBounds:StoppedClean:49:max=48' }
        ) {
            $h = New-G1bHarness -ClientPollsPerSlot 6
            $st = $h.state
            $srvExitVal = $serverExit
            $h.adapters['PollServerExit'] = {
                param($atMs)
                $st.calls.Add('PollServerExit')
                if ($st.stopRequested) {
                    $st.serverExited = $true
                    return @{ exitProven = $true; exitCode = $srvExitVal; summary = "Server exited $srvExitVal" }
                }
                return @{ exitProven = $false }
            }.GetNewClosure()

            $params = @{
                RunId        = "s1-fix3a-$serverExit-$maxResets"
                AttemptId    = "att-s1-fix3a-$serverExit-$maxResets"
                Approval     = (New-G1bApproval -RunId "s1-fix3a-$serverExit-$maxResets" -AttemptId "att-s1-fix3a-$serverExit-$maxResets")
                GetElapsedMs = $h.getElapsedMs
                WaitMs       = $h.waitMs
                Adapters     = $h.adapters
                Apply        = $true
            }
            if ($null -ne $maxResets) {
                $params['MaxExpectedTimeLimitServerResets'] = [int]$maxResets
            }
            $res = Invoke-CtsG1bOfflineSeries @params

            $res.seriesOutcome | Should -BeExactly 'CompletedCharacterization'
            $res.stopState.stopOutcome | Should -BeExactly 'StoppedClean'
            $res.stopState.exitCode | Should -Be $serverExit
            $res.offlineContractChecksPassed | Should -Be $expectedPassed
            if ($expectedPassed) {
                @($res.calibrationDisqualifiers | Where-Object { $_ -like 'ServerStop*' }).Count | Should -Be 0
            } else {
                $res.calibrationDisqualifiers | Should -Contain $expectedDisq
            }
        }

        It 'forwards -TreatAbsentTagInCompleteSnapshotAsZero to Server and Client leak analysis while preserving default false' {
            $makePairWithTransient = {
                param([string]$PointName, [long]$ElapsedMs, $Quiescence = $null, [int]$WorkIndex = 0)
                $isS = $PointName -cmatch '\AS[0-5]\z'
                $tags = @(
                    @{
                        Tag = 'TcpE'; PagedAllocs = 100; PagedFrees = 90; PagedDiff = 10; PagedUsed = 4096
                        NonPagedAllocs = 200; NonPagedFrees = 180; NonPagedDiff = 20; NonPagedUsed = 8192
                    }
                )
                if ($PointName -ceq 'S2' -or $PointName -ceq 'S4') {
                    $tags += @{
                        Tag = 'Trns'; PagedAllocs = 10; PagedFrees = 5; PagedDiff = 5; PagedUsed = 1024
                        NonPagedAllocs = 20; NonPagedFrees = 10; NonPagedDiff = 10; NonPagedUsed = 2048
                    }
                }
                $srvArgs = @{
                    CapturePoint  = $PointName; DeviceId = 'vm-server'; Role = 'server'; ElapsedMs = $ElapsedMs; BootId = 'boot-server-1'
                    PoolTags      = $tags
                    PoolTotals    = @{ pagedBytes = 104857600L; nonPagedBytes = 52428800L }
                    SystemMemory  = @{ committedBytes = 536870912L; availableBytes = 2147483648L }
                    SystemObjects = @{ handleCount = 24000L; processCount = 75L; threadCount = 850L }
                    ServerProcess = @{ pid = 5150L; privateBytes = 12582912L; workingSetBytes = 16777216L; handleCount = 110L; threadCount = 10L }
                    NetworkState  = @{ tcpStates = @{ Listen = 1L; Established = 0L }; residualNonListenerTestPortCount = 0L }
                }
                $cliArgs = @{
                    CapturePoint  = $PointName; DeviceId = 'vm-client'; Role = 'client'; ElapsedMs = $ElapsedMs; BootId = 'boot-client-1'
                    PoolTags      = $tags
                    PoolTotals    = @{ pagedBytes = 94371840L; nonPagedBytes = 41943040L }
                    SystemMemory  = @{ committedBytes = 402653184L; availableBytes = 2684354560L }
                    SystemObjects = @{ handleCount = 21000L; processCount = 65L; threadCount = 720L }
                    NetworkState  = @{ tcpStates = @{ Established = 0L }; residualNonListenerTestPortCount = 0L }
                }
                if ($isS) {
                    $work = @{
                        completedConnections = 1000L + ($WorkIndex * 1000L)
                        bytesSent            = 536870912L + ($WorkIndex * 536870912L)
                        bytesRecv            = 536870912L + ($WorkIndex * 536870912L)
                    }
                    $srvArgs['Quiescence'] = $Quiescence
                    $cliArgs['Quiescence'] = $Quiescence
                    $srvArgs['CumulativeWork'] = $work
                    $cliArgs['CumulativeWork'] = $work
                }
                return @{
                    server = (New-CtsG1bSnapshotBundle @srvArgs)
                    client = (New-CtsG1bSnapshotBundle @cliArgs)
                }
            }

            # 1) Omitting -TreatAbsentTagInCompleteSnapshotAsZero preserves default ($false) fail-closed behavior.
            $hDef = New-G1bHarness -ClientPollsPerSlot 6
            $stDef = $hDef.state
            $hDef.adapters['CaptureSnapshot'] = {
                param($pointName, $atMs, $quiescence)
                $stDef.calls.Add("CaptureSnapshot:$pointName")
                $stDef.capturedPoints.Add($pointName)
                $stDef.clockMs += 5000L
                $w = if ($pointName -cmatch '\AS([0-5])\z') { [int]$Matches[1] } else { 0 }
                & $makePairWithTransient -PointName $pointName -ElapsedMs $stDef.clockMs -Quiescence $quiescence -WorkIndex $w
            }.GetNewClosure()

            $resDef = Invoke-CtsG1bOfflineSeries -RunId 'orch-absent-def' -AttemptId 'att-orch-def' -Apply `
                -Approval (New-G1bApproval -RunId 'orch-absent-def' -AttemptId 'att-orch-def') `
                -GetElapsedMs $hDef.getElapsedMs -WaitMs $hDef.waitMs -Adapters $hDef.adapters

            $resDef.seriesOutcome | Should -BeExactly 'CompletedCharacterization'
            $resDef.offlineContractChecksPassed | Should -BeFalse
            $resDef.leakAnalysis.server.inconclusiveReasons | Should -Contain 'MissingNoiseFloor'
            $resDef.leakAnalysis.server.inconclusiveReasons | Should -Contain 'MissingMetricData'
            $resDef.leakAnalysis.client.inconclusiveReasons | Should -Contain 'MissingNoiseFloor'
            $resDef.leakAnalysis.client.inconclusiveReasons | Should -Contain 'MissingMetricData'
            $resDef.calibrationDisqualifiers | Should -Contain 'ServerLeak:MissingNoiseFloor'
            $resDef.calibrationDisqualifiers | Should -Contain 'ServerLeak:MissingMetricData'
            $resDef.calibrationDisqualifiers | Should -Contain 'ClientLeak:MissingNoiseFloor'
            $resDef.calibrationDisqualifiers | Should -Contain 'ClientLeak:MissingMetricData'

            $defSrvTrns = @($resDef.leakAnalysis.server.metrics | Where-Object name -CEQ 'poolTag.Trns.nonPagedUsed')[0]
            $defSrvTrns.complete | Should -BeFalse
            ($null -eq $defSrvTrns.noiseSpread) | Should -BeTrue
            $defSrvTrns.firstSeenCapturePoint | Should -BeExactly 'S2'

            # 2) Passing -TreatAbsentTagInCompleteSnapshotAsZero forwards the switch to both Server & Client analyses.
            $hZero = New-G1bHarness -ClientPollsPerSlot 6
            $stZero = $hZero.state
            $hZero.adapters['CaptureSnapshot'] = {
                param($pointName, $atMs, $quiescence)
                $stZero.calls.Add("CaptureSnapshot:$pointName")
                $stZero.capturedPoints.Add($pointName)
                $stZero.clockMs += 5000L
                $w = if ($pointName -cmatch '\AS([0-5])\z') { [int]$Matches[1] } else { 0 }
                & $makePairWithTransient -PointName $pointName -ElapsedMs $stZero.clockMs -Quiescence $quiescence -WorkIndex $w
            }.GetNewClosure()

            $resZero = Invoke-CtsG1bOfflineSeries -RunId 'orch-absent-zero' -AttemptId 'att-orch-zero' -Apply `
                -Approval (New-G1bApproval -RunId 'orch-absent-zero' -AttemptId 'att-orch-zero') `
                -GetElapsedMs $hZero.getElapsedMs -WaitMs $hZero.waitMs -Adapters $hZero.adapters `
                -TreatAbsentTagInCompleteSnapshotAsZero

            $resZero.seriesOutcome | Should -BeExactly 'CompletedCharacterization'
            $resZero.offlineContractChecksPassed | Should -BeTrue
            $resZero.calibrationDisqualifiers.Count | Should -Be 1
            $resZero.calibrationDisqualifiers[0] | Should -BeExactly 'InjectedOfflineAdapters'
            $resZero.leakAnalysis.server.inconclusiveReasons.Count | Should -Be 1
            $resZero.leakAnalysis.server.inconclusiveReasons[0] | Should -BeExactly 'UnapprovedThresholds'
            $resZero.leakAnalysis.client.inconclusiveReasons.Count | Should -Be 1
            $resZero.leakAnalysis.client.inconclusiveReasons[0] | Should -BeExactly 'UnapprovedThresholds'

            foreach ($roleRes in @($resZero.leakAnalysis.server, $resZero.leakAnalysis.client)) {
                $trns = @($roleRes.metrics | Where-Object name -CEQ 'poolTag.Trns.nonPagedUsed')[0]
                $trns.complete | Should -BeTrue
                $trns.noiseSpread | Should -Be 0.0
                $trns.firstSeenCapturePoint | Should -BeExactly 'S2'
                $trns.values | Should -Be @(0.0, 0.0, 2048.0, 0.0, 2048.0, 0.0)
            }
        }
    }
}
