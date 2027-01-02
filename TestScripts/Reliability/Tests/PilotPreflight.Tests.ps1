#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force
    . (Join-Path $PSScriptRoot 'CtsTestLab.Fixture.ps1')
    $script:Definition = New-CtsTestLab -VmCount 2
    $script:ScenarioPath = Join-Path $PSScriptRoot '..\scenarios\g1b-clean-baseline.v3.json'

    function New-PreflightSnapshotDirectory {
        param([string]$Path, [string]$SnapshotId, [int]$CaptureOffsetMinutes = 0, [scriptblock]$Mutate)
        $topology = Get-CtsLabTopology -Definition $script:Definition -VmCount 2
        $start = ([DateTimeOffset]::Parse('2026-01-01T00:00:00Z')).AddMinutes($CaptureOffsetMinutes)
        $captureStart = $start.ToString('o')
        $captureEnd = $start.AddMinutes(1).ToString('o')
        $section = [ordered]@{ status = 'ok'; source = 'test'; capturedUtc = $captureEnd; data = @{} }
        $hyperVData = [ordered]@{
            missingVms = @()
            vms = @($topology.Vms | ForEach-Object { [ordered]@{ name = $_.Name; state = 'Running' } })
        }
        $hostSections = [ordered]@{
            identity = $section
            hyperV = [ordered]@{ status = 'ok'; source = 'test'; capturedUtc = $captureEnd; data = $hyperVData }
        }
        $devices = @([ordered]@{
            deviceId = 'HOST1'; role = 'host'; vmName = $null; status = 'complete'; reason = $null
            inventory = [ordered]@{ schema = 'ctsReliability.deviceInventory/1'; sections = $hostSections }
        })
        foreach ($vm in $topology.Vms) {
            $devices += [ordered]@{
                deviceId = $vm.ComputerName; role = 'guest'; vmName = $vm.Name; status = 'complete'; reason = $null
                inventory = [ordered]@{
                    schema = 'ctsReliability.deviceInventory/1'
                    sections = [ordered]@{
                        identity = [ordered]@{
                            status = 'ok'; source = 'test'; capturedUtc = $captureEnd
                            data = [ordered]@{ computerName = $vm.ComputerName; lastBootUtc = '2025-12-31T12:00:00Z' }
                        }
                        windowsUpdate = [ordered]@{
                            status = 'ok'; source = 'test'; capturedUtc = $captureEnd
                            data = [ordered]@{ wuauservStartMode = 'Manual'; policy = [ordered]@{ NoAutoUpdate = 1 }; deliveryOptimizationPolicy = [ordered]@{ DODownloadMode = 99 } }
                        }
                        tools = [ordered]@{
                            status = 'ok'; source = 'test'; capturedUtc = $captureEnd
                            data = @([ordered]@{
                                path = 'C:\ctsReliability\tools\ctsTraffic.exe'
                                present = $true; bytes = 1024; sha256 = ('A' * 64)
                            })
                        }
                    }
                }
            }
        }
        $snapshot = [ordered]@{
            schemaVersion = 1; snapshotId = $SnapshotId; labId = $script:Definition.labId
            captureStartUtc = $captureStart; captureEndUtc = $captureEnd; complete = $true; hostOnly = $false
            topology = $topology; devices = $devices
        }
        if ($Mutate) { & $Mutate $snapshot }
        $null = New-Item -ItemType Directory -Path $Path -Force
        $snapshotPath = Join-Path $Path 'snapshot.json'
        $json = $snapshot | ConvertTo-Json -Depth 30
        [IO.File]::WriteAllText($snapshotPath, $json, [Text.UTF8Encoding]::new($false))
        $file = Get-Item -LiteralPath $snapshotPath
        $manifest = [ordered]@{
            createdUtc = $captureEnd
            files = @([ordered]@{
                name = 'snapshot.json'; bytes = $file.Length
                sha256 = (Get-FileHash -LiteralPath $snapshotPath -Algorithm SHA256).Hash
            })
        }
        $manifest | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $Path 'manifest.json')
    }

    function New-PreflightCaptureSample($Target) {
        [pscustomobject]@{
            Guest = $Target.ToUpperInvariant(); BootBeforeUtc = '2025-12-31T12:00:00Z'; BootAfterUtc = '2025-12-31T12:00:00Z'
            CrashDumpEnabled = 1; DumpFile = 'C:\Windows\MEMORY.DMP'; AutoReboot = 1; NMICrashDump = 1
            TotalMemoryBytes = 1L; FreeDiskBytes = 3GB; AutomaticManagedPagefile = $false
            PageFileSettings = @([pscustomobject]@{ Name = 'C:\pagefile.sys'; InitialMB = 1025L; MaximumMB = 1025L })
            ActivePageFiles = @([pscustomobject]@{ Name = 'C:\pagefile.sys'; AllocatedMB = 1025L })
        }
    }

    function Invoke-Preflight($Reference, $Current, [string[]]$Targets = @('ctsRel-A', 'ctsRel-B'), [string]$Output = $TestDrive, [object[]]$Sessions = @()) {
        Test-CtsPilotPreflight -ScenarioPath $script:ScenarioPath `
            -ReferenceSnapshotPath $Reference -CurrentSnapshotPath $Current `
            -SnapshotId 'snap-20260101T000000Z-HOST1' -SystemClass 'desktop' `
            -TargetAllowlist $Targets -OutputDirectory $Output -Mode characterization `
            -ExecutablePath 'C:\ctsReliability\tools\ctsTraffic.exe' -ExpectedSha256 ('A' * 64) `
            -GuestSessions $Sessions
    }
}

Describe 'pilot capture baselines' {
    BeforeEach {
        $script:BaselineEndpoints = @(
            @{
                Role = 'Server'; GuestSession = [pscustomobject]@{
                    VMName = 'ctsRel-A'; Target = 'ctsRel-A'; Channel = 'Direct'; Session = [pscustomobject]@{}; LogPath = ''
                }
                Executable = 'C:\ctsReliability\tools\ctsTraffic.exe'
                WerDirectory = 'C:\ctsReliability\dumps'; SystemDumpPaths = @('C:\Windows\MEMORY.DMP')
                CrashContext = @{ ExpectedGuest = 'CTSREL-A'; ExpectedBootUtc = '2026-01-01T00:00:00Z'; Executable = 'C:\ctsReliability\tools\ctsTraffic.exe'; ObservationSeconds = 10 }
            }
            @{
                Role = 'Client'; GuestSession = [pscustomobject]@{
                    VMName = 'ctsRel-B'; Target = 'ctsRel-B'; Channel = 'Direct'; Session = [pscustomobject]@{}; LogPath = ''
                }
                Executable = 'C:\ctsReliability\tools\ctsTraffic.exe'
                WerDirectory = 'C:\ctsReliability\dumps'; SystemDumpPaths = @('C:\Windows\MEMORY.DMP')
                CrashContext = @{ ExpectedGuest = 'CTSREL-B'; ExpectedBootUtc = '2026-01-01T00:00:00Z'; Executable = 'C:\ctsReliability\tools\ctsTraffic.exe'; ObservationSeconds = 10 }
            }
        )
        Mock -ModuleName CtsReliability Get-CtsPilotWerInventory {
            [pscustomobject]@{ Target = $GuestSession.Target; Guest = $GuestSession.Target.ToUpperInvariant(); BootUtc = '2026-01-01T00:00:00Z'; Directory = $Directory }
        }
        Mock -ModuleName CtsReliability Get-CtsPilotSystemDumpInventory {
            [pscustomobject]@{ Target = $GuestSession.Target; Guest = $GuestSession.Target.ToUpperInvariant(); BootUtc = '2026-01-01T00:00:00Z'; Paths = $Paths }
        }
        Mock -ModuleName CtsReliability Get-VM { [pscustomobject]@{ Name = $Name; Id = [guid]::NewGuid() } }
        Mock -ModuleName CtsReliability Get-CtsPilotRebootSample {
            $guest = $GuestSession.Target.ToUpperInvariant()
            [pscustomobject]@{
                Guest = $guest; ObservedUtc = '2026-01-01T00:00:00Z'
                LatestXml = "<Event><System><Provider Name='Microsoft-Windows-Kernel-General'/><EventID>12</EventID><EventRecordID>100</EventRecordID><Channel>System</Channel><Computer>$guest</Computer></System></Event>"
            }
        }
    }

    It 'collects both before inventories and crash contexts without authorizing traffic' {
        InModuleScope CtsReliability -Parameters @{ Endpoints = $script:BaselineEndpoints } {
            param($Endpoints)
            $result = Get-CtsPilotCaptureBaselines -Endpoints $Endpoints -TimeoutSeconds 10
            $result.Outcome | Should -Be 'Ready'
            $result.NoMutation | Should -BeTrue
            $result.WorkloadAuthorized | Should -BeFalse
            $result.Endpoints.Count | Should -Be 2
            $result.Endpoints[0].WerBefore.Target | Should -Be 'ctsRel-A'
            $result.Endpoints[1].SystemDumpBefore.Target | Should -Be 'ctsRel-B'
            $result.Endpoints[1].CrashContext.ExpectedGuest | Should -Be 'CTSREL-B'
            $result.Endpoints[1].RebootBaseline.VMId | Should -Not -Be ([guid]::Empty)
        }
        Should -Invoke -ModuleName CtsReliability Get-CtsPilotWerInventory -Times 2 -Exactly
        Should -Invoke -ModuleName CtsReliability Get-CtsPilotSystemDumpInventory -Times 2 -Exactly
    }

    It 'retains partial evidence and refuses a changed boot or failed inventory' {
        Mock -ModuleName CtsReliability Get-CtsPilotSystemDumpInventory {
            if ($GuestSession.Target -eq 'ctsRel-B') { throw 'inventory unavailable' }
            [pscustomobject]@{ Target = $GuestSession.Target; Guest = 'CTSREL-A'; BootUtc = '2026-01-01T00:01:00Z' }
        }
        InModuleScope CtsReliability -Parameters @{ Endpoints = $script:BaselineEndpoints } {
            param($Endpoints)
            $result = Get-CtsPilotCaptureBaselines -Endpoints $Endpoints -TimeoutSeconds 10
            $result.Outcome | Should -Be 'Incomplete'
            $result.Endpoints[0].Error | Should -Match 'expected guest and boot'
            $result.Endpoints[0].WerBefore | Should -Not -BeNullOrEmpty
            $result.Endpoints[1].Error | Should -Match 'inventory unavailable'
            $result.Endpoints[1].WerBefore | Should -Not -BeNullOrEmpty
        }
    }

    It 'rejects aliased sessions before any inventory' {
        $script:BaselineEndpoints[1].GuestSession.Session = $script:BaselineEndpoints[0].GuestSession.Session
        InModuleScope CtsReliability -Parameters @{ Endpoints = $script:BaselineEndpoints } {
            param($Endpoints)
            { Get-CtsPilotCaptureBaselines -Endpoints $Endpoints -TimeoutSeconds 10 } | Should -Throw '*distinct targets and sessions*'
        }
        Should -Invoke -ModuleName CtsReliability Get-CtsPilotWerInventory -Times 0
    }

    It 'rejects missing system-dump paths before any inventory' {
        $script:BaselineEndpoints[1].SystemDumpPaths = $null
        InModuleScope CtsReliability -Parameters @{ Endpoints = $script:BaselineEndpoints } {
            param($Endpoints)
            { Get-CtsPilotCaptureBaselines -Endpoints $Endpoints -TimeoutSeconds 10 } | Should -Throw '*System-dump paths are required*'
        }
        Should -Invoke -ModuleName CtsReliability Get-CtsPilotWerInventory -Times 0
    }

    It 'does not accept an inventory from a different guest' {
        Mock -ModuleName CtsReliability Get-CtsPilotWerInventory {
            [pscustomobject]@{ Target = $GuestSession.Target; Guest = 'WRONG'; BootUtc = '2026-01-01T00:00:00Z' }
        }
        InModuleScope CtsReliability -Parameters @{ Endpoints = $script:BaselineEndpoints } {
            param($Endpoints)
            $result = Get-CtsPilotCaptureBaselines -Endpoints $Endpoints -TimeoutSeconds 10
            $result.Outcome | Should -Be 'Incomplete'
            $result.Endpoints[0].Error | Should -Match 'expected guest and boot'
            $result.Endpoints[1].Error | Should -Match 'expected guest and boot'
        }
    }

    It 'marks baselines incomplete when reboot evidence cannot be captured' {
        Mock -ModuleName CtsReliability Get-CtsPilotRebootSample { throw 'event log unavailable' }
        InModuleScope CtsReliability -Parameters @{ Endpoints = $script:BaselineEndpoints } {
            param($Endpoints)
            $result = Get-CtsPilotCaptureBaselines -Endpoints $Endpoints -TimeoutSeconds 10
            $result.Outcome | Should -Be 'Incomplete'
            $result.Endpoints[0].Error | Should -Match 'event log unavailable'
        }
    }
}

Describe 'Test-CtsPilotPreflight' {
    BeforeEach {
        $script:Reference = Join-Path $TestDrive 'reference'
        $script:Current = Join-Path $TestDrive 'current'
        New-PreflightSnapshotDirectory -Path $script:Reference -SnapshotId 'snap-20260101T000000Z-HOST1'
        New-PreflightSnapshotDirectory -Path $script:Current -SnapshotId 'snap-20260101T000200Z-HOST1' -CaptureOffsetMinutes 2
        $script:Sessions = @(
            [pscustomobject]@{ VMName = 'ctsRel-A'; Target = 'ctsRel-A'; Channel = 'Direct'; Session = (New-MockObject -Type ([System.Management.Automation.Runspaces.PSSession])) }
            [pscustomobject]@{ VMName = 'ctsRel-B'; Target = 'ctsRel-B'; Channel = 'Direct'; Session = (New-MockObject -Type ([System.Management.Automation.Runspaces.PSSession])) }
        )
        Mock -ModuleName CtsReliability Get-CtsPilotLiveBinary {
            [pscustomobject]@{ VMName = $GuestSession.VMName; ComputerName = $ExpectedComputerName; WorkloadAuthorized = $false }
        }

        Mock -ModuleName CtsReliability Get-CtsPilotGuestSample {
            [pscustomobject]@{
                Guest = $GuestSession.Target.ToUpperInvariant()
                BootUtc = '2025-12-31T12:00:00Z'
                FreeMemoryBytes = [long]0
                FreeDiskBytes = [long]0
            }
        }
        Mock -ModuleName CtsReliability Get-CtsPilotLiveUpdate {
            [pscustomobject]@{ Guest = $GuestSession.Target.ToUpperInvariant(); StartMode = 'Manual'; State = 'Running'; NoAutoUpdate = 1; DODownloadMode = 99; UpdateRebootPending = $false }
        }
        Mock -ModuleName CtsReliability Get-CtsPilotCrashCaptureSample { New-PreflightCaptureSample $GuestSession.Target }
        Mock -ModuleName CtsReliability Get-CtsPilotCrashCaptureHostFreeBytes { 10GB }
    }

    It 'validates snapshots and targets without mutation, but leaves draft scenario gates blocking' {
        $result = Invoke-Preflight $script:Reference $script:Current
        $result.Outcome | Should -Be 'Blocked'
        $result.Stage | Should -Be 'InputAndSnapshotGate'
        $result.NoMutation | Should -BeTrue
        $result.ApprovalRequired | Should -BeTrue
        $result.WorkloadAuthorized | Should -BeFalse
        $result.Blockers | Should -Contain 'Scenario: scenario execution validation is incomplete; execution is not supported'
        $result.Blockers | Should -Not -Contain 'Target allowlist must exactly match the reference snapshot VM set'
        @($result.Blockers | Where-Object { $_ -like "*executable:*" }).Count | Should -Be 0
        $result.Blockers | Should -Contain 'Live executable checks require a PowerShell Direct session for each target'
        @(Get-ChildItem -LiteralPath $TestDrive -Directory -Filter 'pilot-*').Count | Should -Be 0
    }

    It 'reports malformed scenario JSON as an SCN-JSON-INVALID blocker instead of throwing' {
        $original = $script:ScenarioPath
        $malformed = Join-Path $TestDrive 'malformed-scenario.json'
        [System.IO.File]::WriteAllBytes($malformed, [System.Text.UTF8Encoding]::new($false).GetBytes('{"schemaVersion": 2,'))
        try {
            $script:ScenarioPath = $malformed
            $script:Malformed = $null
            { $script:Malformed = Invoke-Preflight $script:Reference $script:Current } | Should -Not -Throw
        }
        finally { $script:ScenarioPath = $original }
        $script:Malformed.Outcome | Should -Be 'Blocked'
        @($script:Malformed.Blockers | Where-Object { $_ -like 'Scenario: SCN-JSON-INVALID *' }).Count | Should -Be 1 -Because ($script:Malformed.Blockers -join '; ')
        $script:Malformed.Blockers | Should -Contain 'Scenario: scenario execution validation is incomplete; execution is not supported'
        $script:Malformed.WorkloadAuthorized | Should -BeFalse
        $script:Malformed.ScenarioId | Should -BeNullOrEmpty
    }

    It 'reports the scenarioId of the supplied scenario file without changing the output shape (BS11)' {
        $original = $script:ScenarioPath
        $copy = Join-Path $TestDrive 'renamed-scenario.json'
        $json = (Get-Content -LiteralPath $original -Raw).Replace('"G1B-CLEAN-BASELINE"', '"G1B-RENAMED-COPY"')
        [IO.File]::WriteAllText($copy, $json, [Text.UTF8Encoding]::new($false))
        try {
            $script:ScenarioPath = $copy
            $result = Invoke-Preflight $script:Reference $script:Current
        }
        finally { $script:ScenarioPath = $original }
        $result.ScenarioId | Should -BeExactly 'G1B-RENAMED-COPY'
        $result.Blockers | Should -Not -Contain 'Requested system class does not match the scenario'
        ($result.PSObject.Properties.Name -join ',') | Should -BeExactly (
            'Outcome,Stage,Mode,ScenarioId,ReferenceSnapshotId,CurrentSnapshotId,TargetAllowlist,OutputDirectory,' +
            'NoMutation,ApprovalRequired,WorkloadAuthorized,Blockers,NonBlockingDrift,LiveBinaryObservations,' +
            'LiveGuestObservations,LiveUpdateObservations,LiveCrashCaptures,HostCrashCapacity')
    }

    It 'blocks a system class that does not match the scenario (BS11)' {
        $result = Test-CtsPilotPreflight -ScenarioPath $script:ScenarioPath `
            -ReferenceSnapshotPath $script:Reference -CurrentSnapshotPath $script:Current `
            -SnapshotId 'snap-20260101T000000Z-HOST1' -SystemClass 'server' `
            -TargetAllowlist 'ctsRel-A', 'ctsRel-B' -OutputDirectory $TestDrive -Mode characterization `
            -ExecutablePath 'C:\ctsReliability\tools\ctsTraffic.exe' -ExpectedSha256 ('A' * 64)
        $result.Blockers | Should -Contain 'Requested system class does not match the scenario'
    }

    It 'skips live guest checks when the G1B system class is not desktop' {
        $result = Test-CtsPilotPreflight -ScenarioPath $script:ScenarioPath `
            -ReferenceSnapshotPath $script:Reference -CurrentSnapshotPath $script:Current `
            -SnapshotId 'snap-20260101T000000Z-HOST1' -SystemClass 'server' `
            -TargetAllowlist 'ctsRel-A', 'ctsRel-B' -OutputDirectory $TestDrive -Mode characterization `
            -ExecutablePath 'C:\ctsReliability\tools\ctsTraffic.exe' -ExpectedSha256 ('A' * 64) `
            -GuestSessions $script:Sessions
        $result.Outcome | Should -Be 'Blocked'
        $result.Blockers | Should -Contain 'Requested system class does not match the scenario'
        $result.Blockers | Should -Contain 'Live executable checks were not attempted because input validation failed'
        foreach ($probe in 'Get-CtsPilotLiveBinary', 'Get-CtsPilotGuestSample', 'Get-CtsPilotLiveUpdate', 'Get-CtsPilotCrashCaptureSample') {
            Should -Invoke -ModuleName CtsReliability $probe -Times 0 -Exactly
        }
    }

    It 'checks each approved guest live and retains the observations without authorizing traffic' {
        $result = Invoke-Preflight $script:Reference $script:Current -Sessions $script:Sessions
        $result.Outcome | Should -Be 'Blocked'
        $result.WorkloadAuthorized | Should -BeFalse
        $result.LiveBinaryObservations.Count | Should -Be 2
        $result.LiveGuestObservations.Count | Should -Be 2
        $result.LiveUpdateObservations.Count | Should -Be 2
        $result.LiveCrashCaptures.Count | Should -Be 2
        $result.HostCrashCapacity.FreeBytes | Should -Be 10GB
        @($result.LiveUpdateObservations | Where-Object { -not $_.Valid }).Count | Should -Be 0
        @($result.LiveGuestObservations | Where-Object { -not $_.Valid }).Count | Should -Be 0
        @($result.LiveBinaryObservations.ComputerName) | Should -Contain 'CTSREL-A'
        @($result.LiveBinaryObservations.ComputerName) | Should -Contain 'CTSREL-B'
        Should -Invoke -ModuleName CtsReliability Get-CtsPilotLiveBinary -Times 2 -Exactly
        Should -Invoke -ModuleName CtsReliability Get-CtsPilotGuestSample -Times 2 -Exactly -ParameterFilter { $null -eq $GuestSession.LogPath }
        Should -Invoke -ModuleName CtsReliability Get-CtsPilotLiveUpdate -Times 2 -Exactly
        Should -Invoke -ModuleName CtsReliability Get-CtsPilotCrashCaptureSample -Times 2 -Exactly
    }

    It 'checks the finite pilot environment without requiring acceptance thresholds or authorizing traffic' {
        Mock -ModuleName CtsReliability Test-CtsScenario { throw 'acceptance scenario must not be used' }
        InModuleScope CtsReliability -Parameters @{
            Reference = $script:Reference; Current = $script:Current; Sessions = $script:Sessions; Output = $TestDrive
        } {
            param($Reference, $Current, $Sessions, $Output)
            $result = Test-CtsFinitePilotPreflight -ReferenceSnapshotPath $Reference -CurrentSnapshotPath $Current `
                -SnapshotId 'snap-20260101T000000Z-HOST1' -SystemClass 'desktop' `
                -TargetAllowlist @('ctsRel-A', 'ctsRel-B') -OutputDirectory $Output `
                -ExecutablePath 'C:\ctsReliability\tools\ctsTraffic.exe' -ExpectedSha256 ('A' * 64) -GuestSessions $Sessions
            $result.Outcome | Should -Be 'InputsValid'
            $result.Mode | Should -Be 'characterization'
            $result.WorkloadAuthorized | Should -BeFalse
            $result.ApprovalRequired | Should -BeTrue
            @($result.Blockers).Count | Should -Be 0
            $result.LiveBinaryObservations.Count | Should -Be 2
            $result.LiveCrashCaptures.Count | Should -Be 2
        }
        Should -Invoke -ModuleName CtsReliability Test-CtsScenario -Times 0
        Should -Invoke -ModuleName CtsReliability Get-CtsPilotLiveBinary -Times 2 -Exactly
    }

    It 'blocks on low capacity at the D: evidence parent rather than using free space from C:' {
        Mock -ModuleName CtsReliability Test-Path {
            Microsoft.PowerShell.Management\Test-Path -LiteralPath $LiteralPath -PathType $PathType
        }
        Mock -ModuleName CtsReliability Test-Path { $true } -ParameterFilter {
            $LiteralPath -eq 'D:\ctsReliability\runs' -and $PathType -eq 'Container'
        }
        Mock -ModuleName CtsReliability Get-CtsPilotCrashCaptureHostFreeBytes {
            if ($OutputDirectory -eq 'D:\ctsReliability\runs') { return 1GB }
            return 10GB
        }
        InModuleScope CtsReliability -Parameters @{ Reference = $script:Reference; Current = $script:Current; Sessions = $script:Sessions } {
            param($Reference, $Current, $Sessions)
            $result = Test-CtsFinitePilotPreflight -ReferenceSnapshotPath $Reference -CurrentSnapshotPath $Current `
                -SnapshotId 'snap-20260101T000000Z-HOST1' -SystemClass 'desktop' `
                -TargetAllowlist @('ctsRel-A', 'ctsRel-B') -OutputDirectory 'D:\ctsReliability\runs' `
                -ExecutablePath 'C:\ctsReliability\tools\ctsTraffic.exe' -ExpectedSha256 ('A' * 64) -GuestSessions $Sessions
            $result.Outcome | Should -Be 'Blocked'
            $result.HostCrashCapacity.Directory | Should -BeExactly 'D:\ctsReliability\runs'
            $result.HostCrashCapacity.FreeBytes | Should -Be 1GB
            $result.Blockers | Should -Contain 'Host evidence drive lacks space for guest dump copies and a 1 GiB margin'
        }
        Should -Invoke -ModuleName CtsReliability Get-CtsPilotCrashCaptureHostFreeBytes -Times 1 -Exactly
        Should -Invoke -ModuleName CtsReliability Get-CtsPilotCrashCaptureHostFreeBytes -Times 1 -Exactly -ParameterFilter {
            $OutputDirectory -eq 'D:\ctsReliability\runs'
        }
    }

    It 'retains environment safety checks for finite-pilot preflight' {
        Mock -ModuleName CtsReliability Get-CtsPilotCrashCaptureSample {
            $sample = New-PreflightCaptureSample $GuestSession.Target
            if ($GuestSession.Target -eq 'ctsRel-A') { $sample.DumpFile = 'C:\other.dmp' }
            $sample
        }
        InModuleScope CtsReliability -Parameters @{
            Reference = $script:Reference; Current = $script:Current; Sessions = $script:Sessions; Output = $TestDrive
        } {
            param($Reference, $Current, $Sessions, $Output)
            $result = Test-CtsFinitePilotPreflight -ReferenceSnapshotPath $Reference -CurrentSnapshotPath $Current `
                -SnapshotId 'snap-20260101T000000Z-HOST1' -SystemClass 'desktop' `
                -TargetAllowlist @('ctsRel-A', 'ctsRel-B') -OutputDirectory $Output `
                -ExecutablePath 'C:\ctsReliability\tools\ctsTraffic.exe' -ExpectedSha256 ('A' * 64) -GuestSessions $Sessions
            $result.Blockers | Should -Contain "Target 'ctsRel-A' crash capture: Crash-capture dump path must be C:\Windows\MEMORY.DMP"
            $result.Outcome | Should -Be 'Blocked'
            $result.WorkloadAuthorized | Should -BeFalse
        }
    }

    It 'rejects a finite pilot with the wrong system class before live probes' {
        InModuleScope CtsReliability -Parameters @{
            Reference = $script:Reference; Current = $script:Current; Sessions = $script:Sessions; Output = $TestDrive
        } {
            param($Reference, $Current, $Sessions, $Output)
            $result = Test-CtsFinitePilotPreflight -ReferenceSnapshotPath $Reference -CurrentSnapshotPath $Current `
                -SnapshotId 'snap-20260101T000000Z-HOST1' -SystemClass 'server' `
                -TargetAllowlist @('ctsRel-A', 'ctsRel-B') -OutputDirectory $Output `
                -ExecutablePath 'C:\ctsReliability\tools\ctsTraffic.exe' -ExpectedSha256 ('A' * 64) -GuestSessions $Sessions
            $result.Blockers | Should -Contain 'Finite pilot requires characterization mode, desktop system class, and exactly two targets'
            $result.Blockers | Should -Contain 'Live executable checks were not attempted because input validation failed'
        }
        Should -Invoke -ModuleName CtsReliability Get-CtsPilotLiveBinary -Times 0
    }

    It 'blocks an incorrect dump path or insufficient host capacity' {
        Mock -ModuleName CtsReliability Get-CtsPilotCrashCaptureSample {
            $sample = New-PreflightCaptureSample $GuestSession.Target
            if ($GuestSession.Target -eq 'ctsRel-A') { $sample.DumpFile = 'C:\other.dmp' }
            $sample
        }
        $result = Invoke-Preflight $script:Reference $script:Current -Sessions $script:Sessions
        $result.Blockers | Should -Contain "Target 'ctsRel-A' crash capture: Crash-capture dump path must be C:\Windows\MEMORY.DMP"
        $result.Blockers | Should -Contain 'Host crash-capture capacity was not checked without valid guest crash-capture samples'
        Mock -ModuleName CtsReliability Get-CtsPilotCrashCaptureSample { New-PreflightCaptureSample $GuestSession.Target }
        Mock -ModuleName CtsReliability Get-CtsPilotCrashCaptureHostFreeBytes { 1L }
        $result = Invoke-Preflight $script:Reference $script:Current -Sessions $script:Sessions
        $result.Blockers | Should -Contain 'Host evidence drive lacks space for guest dump copies and a 1 GiB margin'
    }

    It 'clears only the input stage after both live checks, not workload authorization' {
        Mock -ModuleName CtsReliability Test-CtsScenario { }
        $result = Invoke-Preflight $script:Reference $script:Current -Sessions $script:Sessions
        $result.Outcome | Should -Be 'InputsValid'
        $result.WorkloadAuthorized | Should -BeFalse
        $result.ApprovalRequired | Should -BeTrue
        $result.LiveBinaryObservations.Count | Should -Be 2
        $result.LiveGuestObservations.Count | Should -Be 2
    }

    It 'records a failed live probe while retaining the other guest observation' {
        Mock -ModuleName CtsReliability Test-CtsScenario { }
        Mock -ModuleName CtsReliability Get-CtsPilotLiveBinary {
            if ($GuestSession.VMName -eq 'ctsRel-A') { throw 'hash mismatch' }
            [pscustomobject]@{ VMName = $GuestSession.VMName; ComputerName = $ExpectedComputerName }
        }
        $result = Invoke-Preflight $script:Reference $script:Current -Sessions $script:Sessions
        $result.Outcome | Should -Be 'Blocked'
        $result.Blockers | Should -Contain "Target 'ctsRel-A' live executable: hash mismatch"
        $result.LiveBinaryObservations.Count | Should -Be 1
        $result.LiveBinaryObservations[0].VMName | Should -Be 'ctsRel-B'
        Should -Invoke -ModuleName CtsReliability Get-CtsPilotLiveBinary -Times 2 -Exactly
    }

    It 'does not probe if an allowlist is wider than the snapshot' {
        $result = Invoke-Preflight $script:Reference $script:Current -Targets @('ctsRel-A', 'ctsRel-B', 'other-vm') -Sessions $script:Sessions
        $result.Blockers | Should -Contain 'Live executable checks were not attempted because input validation failed'
        Should -Invoke -ModuleName CtsReliability Get-CtsPilotLiveBinary -Times 0
        Should -Invoke -ModuleName CtsReliability Get-CtsPilotGuestSample -Times 0
    }

    It 'blocks a reboot after the current snapshot while retaining the guest observation' {
        Mock -ModuleName CtsReliability Test-CtsScenario { }
        Mock -ModuleName CtsReliability Get-CtsPilotGuestSample {
            $boot = if ($GuestSession.Target -eq 'ctsRel-A') { '2026-01-01T00:01:00Z' } else { '2025-12-31T12:00:00Z' }
            [pscustomobject]@{ Guest = $GuestSession.Target; BootUtc = $boot; FreeMemoryBytes = 1; FreeDiskBytes = 1 }
        }
        $result = Invoke-Preflight $script:Reference $script:Current -Sessions $script:Sessions
        $result.Outcome | Should -Be 'Blocked'
        $result.Blockers | Should -Contain "Target 'ctsRel-A' live health: Guest boot time changed since the current snapshot"
        @($result.LiveGuestObservations | Where-Object { $_.VMName -eq 'ctsRel-A' -and -not $_.Valid }).Count | Should -Be 1
    }

    It 'blocks missing or failed guest observations without discarding other results' {
        Mock -ModuleName CtsReliability Get-CtsPilotGuestSample {
            if ($GuestSession.Target -eq 'ctsRel-A') { throw 'probe failed' }
            [pscustomobject]@{ Guest = 'CTSREL-B'; BootUtc = '2025-12-31T12:00:00Z'; FreeMemoryBytes = $null; FreeDiskBytes = -1 }
        }
        $result = Invoke-Preflight $script:Reference $script:Current -Sessions $script:Sessions
        $result.Blockers | Should -Contain "Target 'ctsRel-A' live health: probe failed"
        $result.Blockers | Should -Contain "Target 'ctsRel-B' live health: Guest FreeMemoryBytes is missing or invalid"
        $result.Blockers | Should -Contain "Target 'ctsRel-B' live health: Guest FreeDiskBytes is missing or invalid"
        $result.LiveGuestObservations.Count | Should -Be 1
    }

    It 'blocks update changes or probe failures after a compliant snapshot and retains other observations' {
        Mock -ModuleName CtsReliability Test-CtsScenario { }
        Mock -ModuleName CtsReliability Get-CtsPilotLiveUpdate {
            if ($GuestSession.Target -eq 'ctsRel-A') {
                [pscustomobject]@{ Guest = 'CTSREL-A'; StartMode = 'Manual'; State = 'Running'; NoAutoUpdate = 1; UpdateRebootPending = $false }
            }
            else { throw 'probe failed' }
        }
        $result = Invoke-Preflight $script:Reference $script:Current -Sessions $script:Sessions
        $result.Outcome | Should -Be 'Blocked'
        $result.Blockers | Should -Contain "Target 'ctsRel-A' live update: Automatic updates must be off by policy (NoAutoUpdate=1, DODownloadMode=99)"
        $result.Blockers | Should -Contain "Target 'ctsRel-B' live update: probe failed"
        $result.LiveUpdateObservations.Count | Should -Be 1
        $result.LiveUpdateObservations[0].Valid | Should -BeFalse
        $result.LiveGuestObservations.Count | Should -Be 2
        $result.WorkloadAuthorized | Should -BeFalse
    }

    It 'rejects duplicate or shared remote sessions before probing either guest' {
        $script:Sessions[1].Session = $script:Sessions[0].Session
        $result = Invoke-Preflight $script:Reference $script:Current -Sessions $script:Sessions
        $result.Blockers | Should -Contain 'Guest sessions must not share a remote session'
        Should -Invoke -ModuleName CtsReliability Get-CtsPilotLiveBinary -Times 0
        $duplicate = @($script:Sessions[0], $script:Sessions[0])
        $result = Invoke-Preflight $script:Reference $script:Current -Sessions $duplicate
        $result.Blockers | Should -Contain "Target 'ctsRel-A' requires exactly one matching PowerShell Direct session"
        $result.Blockers | Should -Contain "Target 'ctsRel-B' requires exactly one matching PowerShell Direct session"
    }

    It 'rejects distinct wrappers with the same remote session instance ID' {
        $id = [guid]::NewGuid()
        $script:Sessions[0].Session = [pscustomobject]@{ InstanceId = $id }
        $script:Sessions[1].Session = [pscustomobject]@{ InstanceId = $id }
        $result = Invoke-Preflight $script:Reference $script:Current -Sessions $script:Sessions
        $result.Blockers | Should -Contain 'Guest sessions must not share a remote session'
        Should -Invoke -ModuleName CtsReliability Get-CtsPilotLiveBinary -Times 0
    }

    It 'blocks a target allowlist that widens beyond the snapshot VM set' {
        $result = Invoke-Preflight $script:Reference $script:Current -Targets @('ctsRel-A', 'ctsRel-B', 'other-vm')
        $result.Outcome | Should -Be 'Blocked'
        $result.Blockers | Should -Contain 'Target allowlist must exactly match the reference snapshot VM set'
    }

    It 'blocks a target VM that is not running' {
        New-PreflightSnapshotDirectory -Path $script:Current -SnapshotId 'snap-20260101T000200Z-HOST1' -CaptureOffsetMinutes 2 -Mutate {
            param($snapshot)
            $snapshot.devices[0].inventory.sections.hyperV.data.vms[0].state = 'Off'
        }
        $result = Invoke-Preflight $script:Reference $script:Current
        $result.Blockers | Should -Contain "Target VM 'ctsRel-A' must be running"
        $result.Blockers | Should -Not -Contain "Target VM 'ctsRel-B' must be running"
    }

    # P2 (missing-do-policy, string-do-policy) plus the earlier cases with the Manual start type now required.
    It 'blocks noncompliant or missing update settings even when both snapshots agree' {
        foreach ($case in @('disabled', 'missing-policy', 'missing-do-policy', 'string-do-policy', 'missing-section')) {
            $mutate = {
                param($snapshot)
                $sections = $snapshot.devices[1].inventory.sections
                switch ($case) {
                    'disabled' { $sections.windowsUpdate.data.wuauservStartMode = 'Disabled' }
                    'missing-policy' { $sections.windowsUpdate.data.policy.Remove('NoAutoUpdate') }
                    'missing-do-policy' { $sections.windowsUpdate.data.Remove('deliveryOptimizationPolicy') }
                    'string-do-policy' { $sections.windowsUpdate.data.deliveryOptimizationPolicy.DODownloadMode = '99' }
                    'missing-section' { $sections.Remove('windowsUpdate') }
                }
            }
            New-PreflightSnapshotDirectory -Path $script:Reference -SnapshotId 'snap-20260101T000000Z-HOST1' -Mutate $mutate
            New-PreflightSnapshotDirectory -Path $script:Current -SnapshotId 'snap-20260101T000200Z-HOST1' -CaptureOffsetMinutes 2 -Mutate $mutate
            $result = Invoke-Preflight $script:Reference $script:Current -Sessions $script:Sessions
            $result.Blockers | Should -Contain "Target 'ctsRel-A' snapshot must show automatic updates off by policy (NoAutoUpdate=1, DODownloadMode=99) and Windows Update Manual" -Because $case
            $result.Blockers | Should -Not -Contain "Target 'ctsRel-B' snapshot must show automatic updates off by policy (NoAutoUpdate=1, DODownloadMode=99) and Windows Update Manual" -Because $case
            @($result.Blockers | Where-Object { $_ -like 'Unexplained snapshot drift:*' }).Count | Should -Be 0 -Because $case
            $result.Blockers | Should -Contain 'Live executable checks were not attempted because input validation failed'
        }
        Should -Invoke -ModuleName CtsReliability Get-CtsPilotLiveBinary -Times 0
        Should -Invoke -ModuleName CtsReliability Get-CtsPilotLiveUpdate -Times 0
    }

    # P1: deadline and pause policy are recorded but never classified (decision U-1).
    It 'accepts a Manual service with both policies when the snapshots also record deadline and pause policy' {
        $mutate = {
            param($snapshot)
            $guests = @($snapshot.devices | Where-Object { $_.role -eq 'guest' })
            if ($guests.Count -ne 2) { throw "expected two guest devices, found $($guests.Count)" }
            foreach ($device in $guests) {
                $device.inventory.sections.windowsUpdate.data.updatePolicy = [ordered]@{
                    ConfigureDeadlineForQualityUpdates = 2
                    PauseQualityUpdatesStartTime       = '2026-12-01'
                }
            }
        }
        New-PreflightSnapshotDirectory -Path $script:Reference -SnapshotId 'snap-20260101T000000Z-HOST1' -Mutate $mutate
        New-PreflightSnapshotDirectory -Path $script:Current -SnapshotId 'snap-20260101T000200Z-HOST1' -CaptureOffsetMinutes 2 -Mutate $mutate
        $result = Invoke-Preflight $script:Reference $script:Current -Sessions $script:Sessions
        @($result.Blockers | Where-Object { $_ -like '*snapshot must show*' -or $_ -like '*update*' -or $_ -like '*drift*' }) | Should -BeNullOrEmpty
        $result.LiveUpdateObservations.Count | Should -Be 2
        @($result.LiveUpdateObservations | Where-Object { -not $_.Valid }).Count | Should -Be 0
    }

    # P3
    It 'blocks a guest whose live sample shows a pending update reboot, with the new finding text' {
        Mock -ModuleName CtsReliability Get-CtsPilotLiveUpdate {
            $pending = $GuestSession.Target -eq 'ctsRel-A'
            [pscustomobject]@{ Guest = $GuestSession.Target.ToUpperInvariant(); StartMode = 'Manual'; State = 'Running'; NoAutoUpdate = 1; DODownloadMode = 99; UpdateRebootPending = $pending }
        }
        $result = Invoke-Preflight $script:Reference $script:Current -Sessions $script:Sessions
        $result.Outcome | Should -Be 'Blocked'
        @($result.Blockers | Where-Object { $_ -like '*live update:*' }) | Should -Be @("Target 'ctsRel-A' live update: A Windows Update or servicing reboot is pending, or its state is unknown")
        @($result.Blockers | Where-Object { $_ -like '*Windows Update must be disabled*' }) | Should -BeNullOrEmpty
        $result.WorkloadAuthorized | Should -BeFalse
    }

    It 'blocks a mismatched reference ID and reports configuration drift' {
        New-PreflightSnapshotDirectory -Path $script:Current -SnapshotId 'snap-20260101T000200Z-HOST2' -CaptureOffsetMinutes 2 -Mutate {
            param($snapshot)
            $snapshot.devices[1].inventory.sections.identity.data.computerName = 'OTHER'
        }
        $result = Test-CtsPilotPreflight -ScenarioPath $script:ScenarioPath `
            -ReferenceSnapshotPath $script:Reference -CurrentSnapshotPath $script:Current `
            -SnapshotId 'snap-20260101T000200Z-HOST2' -SystemClass 'desktop' `
            -TargetAllowlist @('ctsRel-A', 'ctsRel-B') -OutputDirectory $TestDrive -Mode acceptance
        $result.Blockers | Should -Contain 'Requested snapshot ID does not match the reference snapshot'
        @($result.Blockers | Where-Object { $_ -like 'Unexplained snapshot drift:*' }).Count | Should -BeGreaterThan 0
    }

    It 'records host VPN address churn without blocking live checks' {
        Mock -ModuleName CtsReliability Test-CtsScenario { }
        $makeAddress = {
            param($snapshot, $address)
            $snapshot.devices[0].inventory.sections.ipAddresses = [ordered]@{
                status = 'ok'; source = 'test'; capturedUtc = $snapshot.captureEndUtc
                data = @([ordered]@{
                    interfaceAlias = 'MSFT-AzVPN-Auto'; ipAddress = $address; addressFamily = 'IPv4'
                    addressState = 'Preferred'; prefixLength = 32; prefixOrigin = 'Manual'; suffixOrigin = 'Manual'
                })
            }
        }
        New-PreflightSnapshotDirectory -Path $script:Reference -SnapshotId 'snap-20260101T000000Z-HOST1' -Mutate {
            param($snapshot) & $makeAddress $snapshot '100.94.64.187'
        }
        New-PreflightSnapshotDirectory -Path $script:Current -SnapshotId 'snap-20260101T000200Z-HOST1' -CaptureOffsetMinutes 2 -Mutate {
            param($snapshot) & $makeAddress $snapshot '100.94.32.27'
        }
        $result = Invoke-Preflight $script:Reference $script:Current -Sessions $script:Sessions
        $result.Outcome | Should -Be 'InputsValid'
        $result.WorkloadAuthorized | Should -BeFalse
        $result.NonBlockingDrift.Count | Should -Be 14
        @($result.NonBlockingDrift | Where-Object Change -eq 'added').Count | Should -Be 7
        @($result.NonBlockingDrift | Where-Object Change -eq 'removed').Count | Should -Be 7
        $result.LiveBinaryObservations.Count | Should -Be 2
    }

    It 'treats a host VPN interfaceIndex change between schema 2 snapshots as non-blocking and still blocks it elsewhere' {
        Mock -ModuleName CtsReliability Test-CtsScenario { }
        $makeAddress = {
            param($snapshot, $deviceIndex, $alias, $interfaceIndex)
            $snapshot.schemaVersion = 2
            $snapshot.devices[$deviceIndex].inventory.sections.ipAddresses = [ordered]@{
                status = 'ok'; source = 'test'; capturedUtc = $snapshot.captureEndUtc
                data = @([ordered]@{
                    interfaceAlias = $alias; interfaceIndex = $interfaceIndex; ipAddress = '100.94.64.187'; addressFamily = 'IPv4'
                    addressState = 'Preferred'; prefixLength = 32; prefixOrigin = 'Manual'; suffixOrigin = 'Manual'
                })
            }
        }
        foreach ($case in @(
                @{ Name = 'host-vpn'; Index = 0; Alias = 'MSFT-AzVPN-Auto'; Blocks = $false }
                @{ Name = 'guest-vpn'; Index = 1; Alias = 'MSFT-AzVPN-Auto'; Blocks = $true }
                @{ Name = 'host-management'; Index = 0; Alias = 'vEthernet (ctsRel-Mgmt)'; Blocks = $true })) {
            New-PreflightSnapshotDirectory -Path $script:Reference -SnapshotId 'snap-20260101T000000Z-HOST1' -Mutate {
                param($snapshot) & $makeAddress $snapshot $case.Index $case.Alias 11
            }
            New-PreflightSnapshotDirectory -Path $script:Current -SnapshotId 'snap-20260101T000200Z-HOST1' -CaptureOffsetMinutes 2 -Mutate {
                param($snapshot) & $makeAddress $snapshot $case.Index $case.Alias 14
            }
            $result = Invoke-Preflight $script:Reference $script:Current -Sessions $script:Sessions
            $unexplained = @($result.Blockers | Where-Object { $_ -like 'Unexplained snapshot drift:*interfaceIndex*' })
            if ($case.Blocks) {
                $unexplained.Count | Should -Be 1 -Because $case.Name
            }
            else {
                $unexplained.Count | Should -Be 0 -Because $case.Name
                $result.Outcome | Should -Be 'InputsValid' -Because $case.Name
                @($result.NonBlockingDrift).Count | Should -Be 1 -Because $case.Name
                $result.NonBlockingDrift[0].Path | Should -BeLike '*.interfaceIndex' -Because $case.Name
                $result.NonBlockingDrift[0].Change | Should -Be 'changed' -Because $case.Name
            }
        }
    }

    It 'still blocks guest VPN, host management IP, and host VPN section drift' {
        Mock -ModuleName CtsReliability Test-CtsScenario { }
        foreach ($case in @('guest-vpn', 'host-management', 'host-vpn-status')) {
            New-PreflightSnapshotDirectory -Path $script:Reference -SnapshotId 'snap-20260101T000000Z-HOST1' -Mutate {
                param($snapshot)
                $index = if ($case -eq 'guest-vpn') { 1 } else { 0 }
                $alias = if ($case -eq 'host-management') { 'vEthernet (ctsRel-Mgmt)' } else { 'MSFT-AzVPN-Auto' }
                $snapshot.devices[$index].inventory.sections.ipAddresses = [ordered]@{
                    status = 'ok'; source = 'test'; capturedUtc = $snapshot.captureEndUtc
                    data = @([ordered]@{ interfaceAlias = $alias; ipAddress = '192.0.2.1'; addressFamily = 'IPv4' })
                }
            }
            New-PreflightSnapshotDirectory -Path $script:Current -SnapshotId 'snap-20260101T000200Z-HOST1' -CaptureOffsetMinutes 2 -Mutate {
                param($snapshot)
                $index = if ($case -eq 'guest-vpn') { 1 } else { 0 }
                $alias = if ($case -eq 'host-management') { 'vEthernet (ctsRel-Mgmt)' } else { 'MSFT-AzVPN-Auto' }
                $snapshot.devices[$index].inventory.sections.ipAddresses = [ordered]@{
                    status = 'ok'; source = $(if ($case -eq 'host-vpn-status') { 'different' } else { 'test' })
                    capturedUtc = $snapshot.captureEndUtc
                    data = @([ordered]@{
                        interfaceAlias = $alias; ipAddress = $(if ($case -eq 'host-vpn-status') { '192.0.2.1' } else { '192.0.2.2' })
                        addressFamily = 'IPv4'
                    })
                }
            }
            $result = Invoke-Preflight $script:Reference $script:Current -Sessions $script:Sessions
            @($result.Blockers | Where-Object { $_ -like 'Unexplained snapshot drift:*' }).Count | Should -BeGreaterThan 0 -Because $case
            $result.Blockers | Should -Contain 'Live executable checks were not attempted because input validation failed' -Because $case
        }
        Should -Invoke -ModuleName CtsReliability Get-CtsPilotLiveBinary -Times 0
    }

    It 'blocks Defender exclusions that became unreadable on the host and on a guest, and never treats them as non-blocking' {
        Mock -ModuleName CtsReliability Test-CtsScenario { }
        $defender = {
            param([string]$ReadStatus, $Paths, $Processes)
            [ordered]@{
                status = 'ok'; source = 'test'; capturedUtc = '2026-01-01T00:01:00Z'
                data = [ordered]@{
                    realTimeProtectionEnabled = $true; isTamperProtected = $true
                    exclusions = [ordered]@{ readStatus = $ReadStatus; reason = $null; labPaths = $Paths; labProcesses = $Processes }
                }
            }
        }
        New-PreflightSnapshotDirectory -Path $script:Reference -SnapshotId 'snap-20260101T000000Z-HOST1' -Mutate {
            param($snapshot)
            $snapshot.devices[0].inventory.sections.defender = & $defender 'ok' @() @()
            $snapshot.devices[1].inventory.sections.defender = & $defender 'ok' @('C:\ctsReliability\dumps') @('C:\ctsReliability\tools\ctsTraffic.exe')
        }
        New-PreflightSnapshotDirectory -Path $script:Current -SnapshotId 'snap-20260101T000200Z-HOST1' -CaptureOffsetMinutes 2 -Mutate {
            param($snapshot)
            $snapshot.devices[0].inventory.sections.defender = & $defender 'notReadable' $null $null
            $snapshot.devices[1].inventory.sections.defender = & $defender 'notReadable' $null $null
        }
        $result = Invoke-Preflight $script:Reference $script:Current -Sessions $script:Sessions
        $result.Blockers | Should -Contain 'Unexplained snapshot drift: HOST1 HOST1.sections.defender.data.exclusions.readStatus (changed)'
        $result.Blockers | Should -Contain 'Unexplained snapshot drift: HOST1 HOST1.sections.defender.data.exclusions.labPaths (added)'
        $result.Blockers | Should -Contain 'Unexplained snapshot drift: CTSREL-A CTSREL-A.sections.defender.data.exclusions.readStatus (changed)'
        $result.Blockers | Should -Contain 'Unexplained snapshot drift: CTSREL-A CTSREL-A.sections.defender.data.exclusions.labPaths[0] (removed)'
        @($result.NonBlockingDrift | Where-Object { $_.Path -like '*defender*' }).Count | Should -Be 0
        $result.Blockers | Should -Contain 'Live executable checks were not attempted because input validation failed'
    }

    It 'blocks a missing output directory without creating it' {
        $output = Join-Path $TestDrive 'missing-output'
        $result = Invoke-Preflight $script:Reference $script:Current -Output $output
        $result.Blockers | Should -Contain 'Output directory must already exist; preflight does not create it'
        Test-Path -LiteralPath $output | Should -BeFalse
    }

    It 'does not accept the same snapshot directory as reference and current state' {
        $result = Invoke-Preflight $script:Reference $script:Reference
        $result.Blockers | Should -Contain 'Reference and current snapshots must be separate captures'
    }

    It 'blocks a current snapshot captured before the reference snapshot' {
        New-PreflightSnapshotDirectory -Path $script:Current -SnapshotId 'snap-20251231T235800Z-HOST1' -CaptureOffsetMinutes -2
        $result = Invoke-Preflight $script:Reference $script:Current
        $result.Blockers | Should -Contain 'Current snapshot must be captured after the reference snapshot'
    }

    It 'blocks an endpoint with a different executable hash' {
        New-PreflightSnapshotDirectory -Path $script:Current -SnapshotId 'snap-20260101T000200Z-HOST1' -CaptureOffsetMinutes 2 -Mutate {
            param($snapshot)
            $snapshot.devices[2].inventory.sections.tools.data[0].sha256 = 'B' * 64
        }
        $result = Invoke-Preflight $script:Reference $script:Current
        $result.Blockers | Should -Contain "Target 'ctsRel-B' executable: Executable SHA-256 does not match"
        @($result.Blockers | Where-Object { $_ -eq "Target 'ctsRel-B' executable: Executable SHA-256 does not match" }).Count | Should -Be 1
    }

    It 'blocks omitted executable identity' {
        $result = Test-CtsPilotPreflight -ScenarioPath $script:ScenarioPath `
            -ReferenceSnapshotPath $script:Reference -CurrentSnapshotPath $script:Current `
            -SnapshotId 'snap-20260101T000000Z-HOST1' -SystemClass 'desktop' `
            -TargetAllowlist @('ctsRel-A', 'ctsRel-B') -OutputDirectory $TestDrive -Mode characterization
        $result.Blockers | Should -Contain 'Approved executable path and SHA-256 are required'
    }
}

Describe 'combined pilot run review' {
    BeforeEach {
        $script:Reference = Join-Path $TestDrive 'review-reference'
        $script:Current = Join-Path $TestDrive 'review-current'
        New-PreflightSnapshotDirectory -Path $script:Reference -SnapshotId 'snap-20260101T000000Z-HOST1'
        New-PreflightSnapshotDirectory -Path $script:Current -SnapshotId 'snap-20260101T000200Z-HOST1' -CaptureOffsetMinutes 2
        $script:Sessions = @(
            [pscustomobject]@{ VMName = 'ctsRel-A'; Target = 'ctsRel-A'; Channel = 'Direct'; Session = [pscustomobject]@{}; LogPath = '' }
            [pscustomobject]@{ VMName = 'ctsRel-B'; Target = 'ctsRel-B'; Channel = 'Direct'; Session = [pscustomobject]@{}; LogPath = '' }
        )
        $script:Specs = & (Get-Module CtsReliability) {
            foreach ($role in 'Server', 'Client') {
                New-CtsPilotProcessSpec -Role $role -Executable 'C:\ctsReliability\tools\ctsTraffic.exe' `
                    -RunDirectory 'C:\ctsReliability\runs\pilot-test' -ServerAddress '192.168.1.1' -ClientAddress '192.168.1.2'
            }
        }
        $script:Definition = New-CtsTestLab -VmCount 2
        $script:IsolationStatus = 'Isolated'
        $script:ReadinessStatus = 'Ready'
        $script:FailedReach = @()
        Mock -ModuleName CtsReliability Get-CtsTestNetworkObservation { [pscustomobject]@{ Host = [pscustomobject]@{}; Guests = @() } }
        Mock -ModuleName CtsReliability Test-CtsExternalIsolation {
            [pscustomobject]@{ Status = $script:IsolationStatus; Findings = @(); Insufficient = @()
                HostInformation = @([pscustomobject]@{ Rule = 'H4'; State = 'Present' }, [pscustomobject]@{ Rule = 'H9'; State = 'Present' }) }
        }
        Mock -ModuleName CtsReliability Test-CtsTestNetworkReadiness { [pscustomobject]@{ Status = $script:ReadinessStatus } }
        # Reachability runs for real; only the guest probe is mocked. A VM name in FailedReach gets no echo reply.
        Mock -ModuleName CtsReliability Invoke-CtsTestNetworkGuest {
            $from = $GuestSession.VMName
            $index = if ($from -eq 'ctsRel-A') { 11 } else { 21 }
            $source = if ($from -eq 'ctsRel-A') { '192.168.1.1' } else { '192.168.1.2' }
            $peer = $ArgumentList[5]
            [pscustomobject]@{
                Adapter = [pscustomobject]@{ Ok = $true; Data = @([pscustomobject]@{ Name = 'test'; ifIndex = $index }) }
                Route = [pscustomobject]@{ Completed = $true; Routes = @([pscustomobject]@{ InterfaceIndex = $index; SourceAddress = $source; NextHop = '0.0.0.0'; DestinationPrefix = '192.168.1.0/24' }) }
                Ping = [pscustomobject]@{ Ok = $true; Data = @([pscustomobject]@{ StatusCode = $(if ($script:FailedReach -contains $from) { 11010 } else { 0 }); ProtocolAddress = $peer }) }
                Neighbor = [pscustomobject]@{ Ok = $true; Data = @([pscustomobject]@{ InterfaceIndex = $index; State = 'Reachable' }) }
            }
        }
        Mock -ModuleName CtsReliability Get-CtsPilotLiveBinary {
            [pscustomobject]@{ VMName = $GuestSession.VMName; ComputerName = $ExpectedComputerName }
        }
        Mock -ModuleName CtsReliability Get-CtsPilotGuestSample {
            [pscustomobject]@{
                Guest = $GuestSession.Target.ToUpperInvariant(); BootUtc = '2025-12-31T12:00:00Z'
                FreeMemoryBytes = 1L; FreeDiskBytes = 1L
            }
        }
        Mock -ModuleName CtsReliability Get-CtsPilotLiveUpdate {
            [pscustomobject]@{ Guest = $GuestSession.Target.ToUpperInvariant(); StartMode = 'Manual'; State = 'Running'; NoAutoUpdate = 1; DODownloadMode = 99; UpdateRebootPending = $false }
        }
        Mock -ModuleName CtsReliability Get-CtsPilotCrashCaptureSample { New-PreflightCaptureSample $GuestSession.Target }
        Mock -ModuleName CtsReliability Get-CtsPilotCrashCaptureHostFreeBytes { 10GB }
        Mock -ModuleName CtsReliability Get-CtsPilotNetworkSample {
            [pscustomobject]@{
                Role = $Role; Guest = $GuestSession.Target.ToUpperInvariant(); ObservedUtc = '2026-01-01T00:00:00Z'
                ServerAddress = $ServerAddress; SelectedAddress = if ($Role -eq 'Server') { '192.168.1.1' } else { '192.168.1.2' }
                AddressState = 'Preferred'; InterfaceIndex = 4; InterfaceAlias = $(if ($Role -eq 'Server') { 'NIC-AB' } else { 'NIC-BA' }); AdapterStatus = 'Up'
                RoutePrefix = '192.168.1.0/24'; NextHop = '0.0.0.0'; RouteMetric = 1
            }
        }
        Mock -ModuleName CtsReliability Get-CtsPilotWerInventory {
            [pscustomobject]@{ Target = $GuestSession.Target; Guest = $GuestSession.Target.ToUpperInvariant(); BootUtc = '2025-12-31T12:00:00Z' }
        }
        Mock -ModuleName CtsReliability Get-CtsPilotSystemDumpInventory {
            [pscustomobject]@{ Target = $GuestSession.Target; Guest = $GuestSession.Target.ToUpperInvariant(); BootUtc = '2025-12-31T12:00:00Z' }
        }
        Mock -ModuleName CtsReliability Get-VM { [pscustomobject]@{ Name = $Name; Id = [guid]::NewGuid() } }
        Mock -ModuleName CtsReliability Get-CtsPilotRebootSample {
            $guest = $GuestSession.Target.ToUpperInvariant()
            [pscustomobject]@{
                Guest = $guest; ObservedUtc = '2026-01-01T00:00:00Z'
                LatestXml = "<Event><System><Provider Name='Microsoft-Windows-Kernel-General'/><EventID>12</EventID><EventRecordID>100</EventRecordID><Channel>System</Channel><Computer>$guest</Computer></System></Event>"
            }
        }
        function Invoke-RunReview {
            Test-CtsPilotRunReview -ScenarioPath $script:ScenarioPath -ReferenceSnapshotPath $script:Reference `
                -CurrentSnapshotPath $script:Current -SnapshotId 'snap-20260101T000000Z-HOST1' `
                -SystemClass 'desktop' -OutputDirectory $TestDrive -ServerSession $script:Sessions[0] `
                -ClientSession $script:Sessions[1] -ServerSpec $script:Specs[0] -ClientSpec $script:Specs[1] `
                -Executable 'C:\ctsReliability\tools\ctsTraffic.exe' -ExpectedSha256 ('A' * 64) `
                -ServerAddress '192.168.1.1' -ClientAddress '192.168.1.2' `
                -ServerRunDirectory 'C:\ctsReliability\runs\pilot-test' -ClientRunDirectory 'C:\ctsReliability\runs\pilot-test' `
                -WerDirectory 'C:\ctsReliability\dumps' -SystemDumpPaths @('C:\Windows\MEMORY.DMP') -Definition $script:Definition
        }
        function Invoke-FiniteRunReview {
            Test-CtsPilotRunReview -FinitePilot -ReferenceSnapshotPath $script:Reference `
                -CurrentSnapshotPath $script:Current -SnapshotId 'snap-20260101T000000Z-HOST1' `
                -SystemClass 'desktop' -OutputDirectory $TestDrive -ServerSession $script:Sessions[0] `
                -ClientSession $script:Sessions[1] -ServerSpec $script:Specs[0] -ClientSpec $script:Specs[1] `
                -Executable 'C:\ctsReliability\tools\ctsTraffic.exe' -ExpectedSha256 ('A' * 64) `
                -ServerAddress '192.168.1.1' -ClientAddress '192.168.1.2' `
                -ServerRunDirectory 'C:\ctsReliability\runs\pilot-test' -ClientRunDirectory 'C:\ctsReliability\runs\pilot-test' `
                -WerDirectory 'C:\ctsReliability\dumps' -SystemDumpPaths @('C:\Windows\MEMORY.DMP') -Definition $script:Definition
        }
    }

    It 'combines endpoint evidence and command checks without authorizing execution' {
        $result = Invoke-RunReview
        $result.Outcome | Should -Be 'Blocked'
        $result.WorkloadAuthorized | Should -BeFalse
        $result.NoMutation | Should -BeTrue
        $result.ApprovalRequired | Should -BeTrue
        $result.Blockers | Should -Contain 'Command: Pilot execution validation is incomplete; execution is not supported'
        $result.Preflight.LiveBinaryObservations.Count | Should -Be 2
        $result.NetworkObservations.Count | Should -Be 2
        $result.CaptureBaselines.Outcome | Should -Be 'Ready'
        $result.CaptureBaselines.Endpoints[1].CrashContext.ExpectedGuest | Should -Be 'CTSREL-B'
        $result.CaptureBaselines.Endpoints[1].RebootBaseline.Guest | Should -Be 'CTSREL-B'
        Should -Invoke -ModuleName CtsReliability Get-CtsPilotNetworkSample -Times 2 -Exactly
    }

    It 'combines finite-pilot preflight, network, commands, and capture baselines without acceptance thresholds' {
        Mock -ModuleName CtsReliability Test-CtsScenario { throw 'acceptance scenario must not be used' }
        $result = Invoke-FiniteRunReview
        $result.ReviewKind | Should -Be 'FiniteCharacterizationPilot'
        $result.Outcome | Should -Be 'ReviewInputsValid'
        $result.WorkloadAuthorized | Should -BeFalse
        @($result.Blockers).Count | Should -Be 0
        $result.Preflight.LiveBinaryObservations.Count | Should -Be 2
        $result.NetworkObservations.Count | Should -Be 2
        $result.CaptureBaselines.Outcome | Should -Be 'Ready'
        Should -Invoke -ModuleName CtsReliability Test-CtsScenario -Times 0
    }

    It 'preserves finite-pilot command and network blockers' {
        $script:Specs[1].Arguments = @('-TimeLimit:1')
        Mock -ModuleName CtsReliability Get-CtsPilotNetworkSample { [pscustomobject]@{ Guest = 'WRONG' } }
        $result = Invoke-FiniteRunReview
        $result.Blockers | Should -Contain 'Command: Client arguments do not match the selected pilot template'
        $result.Blockers | Should -Contain 'Client network: Network sample guest does not match the live guest observation'
        $result.Outcome | Should -Be 'Blocked'
        $result.WorkloadAuthorized | Should -BeFalse
    }

    It 'reports altered commands and mismatched network identity' {
        $script:Specs[1].Arguments = @('-TimeLimit:1')
        Mock -ModuleName CtsReliability Get-CtsPilotNetworkSample {
            [pscustomobject]@{ Guest = 'WRONG' }
        }
        $result = Invoke-RunReview
        $result.Blockers | Should -Contain 'Command: Client arguments do not match the selected pilot template'
        $result.Blockers | Should -Contain 'Client network: Network sample guest does not match the live guest observation'
        $result.Outcome | Should -Be 'Blocked'
    }

    It 'blocks a baseline that omits the required system dump path' {
        $args = @{
            ScenarioPath = $script:ScenarioPath; ReferenceSnapshotPath = $script:Reference; CurrentSnapshotPath = $script:Current
            SnapshotId = 'snap-20260101T000000Z-HOST1'; SystemClass = 'desktop'; OutputDirectory = $TestDrive
            ServerSession = $script:Sessions[0]; ClientSession = $script:Sessions[1]
            ServerSpec = $script:Specs[0]; ClientSpec = $script:Specs[1]
            Executable = 'C:\ctsReliability\tools\ctsTraffic.exe'; ExpectedSha256 = ('A' * 64)
            ServerAddress = '192.168.1.1'; ClientAddress = '192.168.1.2'
            ServerRunDirectory = 'C:\ctsReliability\runs\pilot-test'; ClientRunDirectory = 'C:\ctsReliability\runs\pilot-test'
            WerDirectory = 'C:\ctsReliability\dumps'; SystemDumpPaths = @('C:\other.dmp')
        }
        (Test-CtsPilotRunReview @args).Blockers | Should -Contain 'System-dump baseline must include C:\Windows\MEMORY.DMP exactly once'
    }

    It 'withholds capture baselines when boot continuity is invalid' {
        Mock -ModuleName CtsReliability Get-CtsPilotGuestSample {
            [pscustomobject]@{
                Guest = $GuestSession.Target.ToUpperInvariant()
                BootUtc = if ($GuestSession.Target -eq 'ctsRel-A') { '2026-01-01T01:00:00Z' } else { '2025-12-31T12:00:00Z' }
                FreeMemoryBytes = 1L; FreeDiskBytes = 1L
            }
        }
        $result = Invoke-RunReview
        $result.Blockers | Should -Contain 'Server: a valid live guest and boot observation is required'
        $result.Blockers | Should -Contain 'Capture baselines were not attempted without both live guest observations'
        $result.CaptureBaselines | Should -BeNullOrEmpty
        Should -Invoke -ModuleName CtsReliability Get-CtsPilotWerInventory -Times 0
    }

    It 'records the resolved link, isolation, readiness and reachability in both directions' {
        $result = Invoke-FiniteRunReview
        $result.Outcome | Should -Be 'ReviewInputsValid'
        $result.AddressFamily | Should -Be 'IPv4'
        $result.Link | Should -Be 'AB'
        $result.Endpoint.ClientNic | Should -Be 'NIC-BA'
        $result.Reachability.Status | Should -Be 'Reachable'
        @($result.Reachability.Results | ForEach-Object From) | Should -Be @('ctsRel-B', 'ctsRel-A')
    }

    It 'blocks when reachability fails from <From> only' -ForEach @(@{ From = 'ctsRel-A' }, @{ From = 'ctsRel-B' }) {
        $script:FailedReach = @($From)
        $result = Invoke-FiniteRunReview
        $result.Outcome | Should -Be 'Blocked'
        $result.Blockers | Should -Contain 'Test network: reachability is Blocked'
        @($result.Reachability.Results | Where-Object Outcome -eq 'Failed').From | Should -Be $From
    }

    It 'blocks when isolation is <Isolation> or readiness is <Readiness>' -ForEach @(
        @{ Isolation = 'Blocked'; Readiness = 'Ready'; Blocker = 'Test network: isolation is Blocked' }
        @{ Isolation = 'InsufficientEvidence'; Readiness = 'Ready'; Blocker = 'Test network: isolation is InsufficientEvidence' }
        @{ Isolation = 'RemediationPlanned'; Readiness = 'Ready'; Blocker = 'Test network: isolation is RemediationPlanned' }
        @{ Isolation = 'Isolated'; Readiness = 'Blocked'; Blocker = 'Test network: readiness is Blocked' }
    ) {
        $script:IsolationStatus = $Isolation
        $script:ReadinessStatus = $Readiness
        $result = Invoke-FiniteRunReview
        $result.Outcome | Should -Be 'Blocked'
        $result.Blockers | Should -Contain $Blocker
    }

    It 'does not block on host information findings alone' {
        $result = Invoke-FiniteRunReview
        @($result.Isolation.HostInformation | Where-Object State -eq 'Present').Count | Should -Be 2
        @($result.Blockers).Count | Should -Be 0
    }

    It 'blocks addresses that are not the declared ends of the link without observing the network' {
        $result = Test-CtsPilotRunReview -FinitePilot -ReferenceSnapshotPath $script:Reference `
            -CurrentSnapshotPath $script:Current -SnapshotId 'snap-20260101T000000Z-HOST1' `
            -SystemClass 'desktop' -OutputDirectory $TestDrive -ServerSession $script:Sessions[0] `
            -ClientSession $script:Sessions[1] -ServerSpec $script:Specs[0] -ClientSpec $script:Specs[1] `
            -Executable 'C:\ctsReliability\tools\ctsTraffic.exe' -ExpectedSha256 ('A' * 64) `
            -ServerAddress '192.168.2.1' -ClientAddress '192.168.2.3' `
            -ServerRunDirectory 'C:\ctsReliability\runs\pilot-test' -ClientRunDirectory 'C:\ctsReliability\runs\pilot-test' `
            -WerDirectory 'C:\ctsReliability\dumps' -SystemDumpPaths @('C:\Windows\MEMORY.DMP') -Definition $script:Definition
        $result.Outcome | Should -Be 'Blocked'
        $result.Blockers | Should -Contain "Test network: pilot addresses are not the declared IPv4 ends of link 'AB'"
        Should -Invoke -ModuleName CtsReliability Get-CtsTestNetworkObservation -Times 0
    }

    It 'blocks without a lab definition' {
        $result = Test-CtsPilotRunReview -FinitePilot -ReferenceSnapshotPath $script:Reference `
            -CurrentSnapshotPath $script:Current -SnapshotId 'snap-20260101T000000Z-HOST1' `
            -SystemClass 'desktop' -OutputDirectory $TestDrive -ServerSession $script:Sessions[0] `
            -ClientSession $script:Sessions[1] -ServerSpec $script:Specs[0] -ClientSpec $script:Specs[1] `
            -Executable 'C:\ctsReliability\tools\ctsTraffic.exe' -ExpectedSha256 ('A' * 64) `
            -ServerAddress '192.168.1.1' -ClientAddress '192.168.1.2' `
            -ServerRunDirectory 'C:\ctsReliability\runs\pilot-test' -ClientRunDirectory 'C:\ctsReliability\runs\pilot-test' `
            -WerDirectory 'C:\ctsReliability\dumps' -SystemDumpPaths @('C:\Windows\MEMORY.DMP')
        $result.Outcome | Should -Be 'Blocked'
        $result.Blockers | Should -Contain 'Test network: a lab definition is required for the isolation and reachability checks'
    }
}
