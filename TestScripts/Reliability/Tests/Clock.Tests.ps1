#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
# Focused, offline tests for clock math, all-target plan construction, and fail-closed apply behavior.

<#
Purpose:
    Pester 5 offline regression suite for `CtsReliability` clock-alignment math,
    observation candidate selection, plan/apply safeguards, atomic evidence
    persistence (`Write-CtsClockEvidence`), and pre-traffic sample-burst
    freshness decisions.

Preconditions:
    - Windows PowerShell 5.1 or PowerShell 7+ on Windows with Pester 5+.
    - Sibling module `..\CtsReliability.psm1` and `..\lab.v1.json` exist; no
      live Hyper-V VMs, network, or elevation required.

Post-conditions:
    - Exercises clock helpers strictly offline with mocked host/Hyper-V/guest
      boundaries and local `$TestDrive` files; leaves no persistent state
      outside `$TestDrive` and disposes all temporary file locks in `finally`.
#>

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force
    . (Join-Path $PSScriptRoot 'CtsTestLab.Fixture.ps1')
    # Pinned to an in-memory 2-VM lab: the checked-in lab.v1.json declares 3 VMs.
    $script:Definition = New-CtsTestLab -VmCount 2
    InModuleScope CtsReliability {
        # Hyper-V-only time-source evidence as the guest reader reports it; tests change one field at a time.
        $script:ClockTestTimeSource = {
            param([string]$Activation = 'None')
            [pscustomobject]@{
                providers = @(
                    [pscustomobject]@{
                        name = 'NtpClient'; localExists = $true; policyExists = $false
                        localEnabled = 0; localInputProvider = 1; policyEnabled = $null; policyInputProvider = $null
                    }
                    [pscustomobject]@{
                        name = 'VMICTimeProvider'; localExists = $true; policyExists = $false
                        localEnabled = 1; localInputProvider = 1; policyEnabled = $null; policyInputProvider = $null
                    }
                )
                utilizeSslTimeData = [pscustomobject]@{ local = 0; policy = $null }
                ntp = [pscustomobject]@{ localType = 'NTP'; localNtpServer = 'time.windows.com,0x9' }
                activation = $Activation
                readError = $null
            }
        }
        $script:ClockTestRuntime = {
            [pscustomobject]@{
                configurationExitCode = 0; sourceExitCode = 0; source = 'VM IC Time Synchronization Provider'
                utilizeSslTimeData = '0'; problems = @(); passed = $true
            }
        }
        $script:ClockTestHostSource = 'time.windows.com,0x9'
        # Healthy host NTP is synthetic: observed host source/stratum plus the native Sync, success and age line format.
        $script:ClockTestHostStatus = {
            param(
                [string]$Source = $script:ClockTestHostSource, [string]$Fault, [switch]$VerboseStatus,
                [switch]$NativeLeapIndicator
            )
            if ($Fault -eq 'local') {
                'Leap Indicator: 3 (not synchronized)'
                'Stratum: 0 (unspecified)'
                "Source: $Source"
                'Poll Interval: 10 (1024s)'
                if ($VerboseStatus) {
                    'Phase Offset: 0.0000000s'
                    'State Machine: 1 (Hold)'
                    'Last Sync Error: 1 (The computer did not resync because no time data was available.)'
                    'Time since Last Good Sync Time: 3042.0961401s'
                }
                return
            }
            if ($NativeLeapIndicator) { 'Leap Indicator: 0(no warning)' } else { 'Leap Indicator: 0 (no warning)' }
            'Stratum: 5 (secondary reference - syncd by (S)NTP)'
            if ($Fault -eq 'mismatch') { 'Source: other.example' } else { "Source: $Source" }
            switch ($Fault) {
                'poll-age' { 'Poll Interval: 4 (16s)' }
                'capped-age' { 'Poll Interval: 11 (2048s)' }
                default { 'Poll Interval: 10 (1024s)' }
            }
            if (-not $VerboseStatus) { return }
            'Phase Offset: 0.0496950s'
            if ($Fault -eq 'hold') {
                'State Machine: 1 (Hold)'
                'Last Sync Error: 2 (The computer did not resync because only stale time data was available.)'
                'Time since Last Good Sync Time: 3042.0961401s'
            } else {
                'State Machine: 2 (Sync)'
                'Last Sync Error: 0 (The command completed successfully.)'
                switch ($Fault) {
                    'poll-age' { 'Time since Last Good Sync Time: 61.25s' }
                    'capped-age' { 'Time since Last Good Sync Time: 3042.0961401s' }
                    'ambiguous-age' {
                        'Time since Last Good Sync Time: 5.8817099s'
                        'Time since Last Good Sync Time: 3042.0961401s'
                    }
                    default { 'Time since Last Good Sync Time: 5.8817099s' }
                }
            }
        }
        $script:ClockTestHealthyHostMock = {
            Mock w32tm.exe {
                $global:LASTEXITCODE = 0
                if ($args -contains '/source') { return $script:ClockTestHostSource }
                & $script:ClockTestHostStatus -VerboseStatus:($args -contains '/verbose')
            }
        }
    }
}

Describe 'Clock offset and tolerance' {
    It 'brackets host and guest readings and includes half-round-trip uncertainty' {
        InModuleScope CtsReliability {
            $t0 = [DateTimeOffset]::Parse('2026-01-01T00:00:00.000Z')
            $t2 = [DateTimeOffset]::Parse('2026-01-01T00:00:00.105Z')
            $t3 = [DateTimeOffset]::Parse('2026-01-01T00:00:00.155Z')
            $t4 = [DateTimeOffset]::Parse('2026-01-01T00:00:00.200Z')
            $sample = Get-CtsClockOffsetMeasurement -HostSendUtc $t0 -GuestReceiveUtc $t2 -GuestSendUtc $t3 -HostReceiveUtc $t4
            $sample.OffsetMilliseconds | Should -Be 30
            $sample.NetworkDelayMilliseconds | Should -Be 150
            $sample.UncertaintyMilliseconds | Should -Be 139
            (Test-CtsClockWithinTolerance -OffsetMilliseconds $sample.OffsetMilliseconds `
                -UncertaintyMilliseconds $sample.UncertaintyMilliseconds -ToleranceMilliseconds 169) | Should -BeTrue
            (Test-CtsClockWithinTolerance -OffsetMilliseconds $sample.OffsetMilliseconds `
                -UncertaintyMilliseconds $sample.UncertaintyMilliseconds -ToleranceMilliseconds 168) | Should -BeFalse
        }
    }

    It 'rejects inconsistent ordering and host wall/monotonic discontinuity' {
        InModuleScope CtsReliability {
            $t0 = [DateTimeOffset]::Parse('2026-01-01T00:00:00.200Z')
            $t1 = [DateTimeOffset]::Parse('2026-01-01T00:00:00.100Z')
            { Get-CtsClockOffsetMeasurement -HostSendUtc $t0 -GuestReceiveUtc $t1 -GuestSendUtc $t1 -HostReceiveUtc $t1 } |
                Should -Throw '*inconsistent*'
            { Get-CtsClockOffsetMeasurement -HostSendUtc $t1 -GuestReceiveUtc $t1 -GuestSendUtc $t1 `
                -HostReceiveUtc $t0 -MonotonicHostMilliseconds 1 } | Should -Throw '*inconsistent*'
        }
    }

    It 'rejects a guest wall-clock step that makes an otherwise passing uncertainty bound invalid' {
        InModuleScope CtsReliability {
            $t0 = [DateTimeOffset]::Parse('2026-01-01T00:00:00.000Z')
            $hostReceive = $t0.AddMilliseconds(1000)
            $guestReceive = $t0.AddMilliseconds(100)
            $guestSend = $t0.AddMilliseconds(1000)
            $unchecked = Get-CtsClockOffsetMeasurement -HostSendUtc $t0 -GuestReceiveUtc $guestReceive `
                -GuestSendUtc $guestSend -HostReceiveUtc $hostReceive -MonotonicHostMilliseconds 1000
            $unchecked.OffsetMilliseconds | Should -Be 50
            $unchecked.UncertaintyMilliseconds | Should -Be 114
            (Test-CtsClockWithinTolerance -OffsetMilliseconds $unchecked.OffsetMilliseconds `
                -UncertaintyMilliseconds $unchecked.UncertaintyMilliseconds -ToleranceMilliseconds 250) | Should -BeTrue

            {
                Get-CtsClockOffsetMeasurement -HostSendUtc $t0 -GuestReceiveUtc $guestReceive `
                    -GuestSendUtc $guestSend -HostReceiveUtc $hostReceive `
                    -MonotonicHostMilliseconds 1000 -MonotonicGuestMilliseconds 300
            } | Should -Throw '*inconsistent*'
        }
    }

    It 'accounts for opposite host and guest steps when applying the uncertainty boundary' {
        InModuleScope CtsReliability {
            $t0 = [DateTimeOffset]::Parse('2026-01-01T00:00:00.000Z')
            $hostReceive = $t0.AddMilliseconds(1000)
            $guestReceive = $t0.AddMilliseconds(190)
            $guestSend = $t0.AddMilliseconds(1090)

            $sample = $null
            $threw = $false
            try {
                $sample = Get-CtsClockOffsetMeasurement -HostSendUtc $t0 -GuestReceiveUtc $guestReceive `
                    -GuestSendUtc $guestSend -HostReceiveUtc $hostReceive `
                    -MonotonicHostMilliseconds 1032 -MonotonicGuestMilliseconds 868
            } catch {
                $threw = $true
                $_.Exception.Message | Should -Match 'inconsistent'
            }

            # Either a rejection or a bounded sample; returning nothing is neither.
            if (-not $threw) {
                $sample | Should -Not -BeNullOrEmpty
                $sample.OffsetMilliseconds | Should -Be 140
                $sample.UncertaintyMilliseconds | Should -BeGreaterOrEqual 114
                (Test-CtsClockWithinTolerance -OffsetMilliseconds $sample.OffsetMilliseconds `
                    -UncertaintyMilliseconds $sample.UncertaintyMilliseconds -ToleranceMilliseconds 250) |
                    Should -BeFalse
            }
        }
    }

    It 'accepts the guest monotonic discrepancy boundary but rejects values beyond it' {
        InModuleScope CtsReliability {
            $t0 = [DateTimeOffset]::Parse('2026-01-01T00:00:00.000Z')
            $arguments = @{
                HostSendUtc = $t0
                GuestReceiveUtc = $t0.AddMilliseconds(100)
                GuestSendUtc = $t0.AddMilliseconds(200)
                HostReceiveUtc = $t0.AddMilliseconds(200)
                MonotonicHostMilliseconds = 200
            }
            { Get-CtsClockOffsetMeasurement @arguments -MonotonicGuestMilliseconds 132 } | Should -Not -Throw
            { Get-CtsClockOffsetMeasurement @arguments -MonotonicGuestMilliseconds 132.001 } |
                Should -Throw '*inconsistent*'
        }
    }
}

Describe 'Clock observation monotonic evidence' {
    It 'rejects <Case> guest monotonic elapsed through the observation path' -ForEach @(
        @{ Case = 'missing'; IncludeValue = $false; Value = $null; ExpectedError = 'missing' }
        @{ Case = 'nonnumeric'; IncludeValue = $true; Value = 'not-a-number'; ExpectedError = 'invalid' }
        @{ Case = 'NaN'; IncludeValue = $true; Value = [double]::NaN; ExpectedError = 'invalid' }
        @{ Case = 'infinite'; IncludeValue = $true; Value = [double]::PositiveInfinity; ExpectedError = 'invalid' }
        @{ Case = 'negative'; IncludeValue = $true; Value = -1.0; ExpectedError = 'invalid' }
        @{ Case = 'wall-clock mismatch'; IncludeValue = $true; Value = 33.0; ExpectedError = 'inconsistent' }
    ) {
        InModuleScope CtsReliability -Parameters @{
            Case = $Case; IncludeValue = $IncludeValue; Value = $Value; ExpectedError = $ExpectedError
        } {
            param($Case, $IncludeValue, $Value, $ExpectedError)
            $script:ClockObservationMonotonicFixture = @{
                IncludeValue = $IncludeValue; Value = $Value
            }
            Mock Invoke-CtsClockGuestOperation {
                param(
                    $GuestSession, $ExpectedComputerName, $ExpectedMachineGuid, $ExpectedTimeZoneId,
                    $ExpectedWindowsTimeState, $ExpectedWindowsTimeStartMode, $SetClock,
                    $TargetUtcTicks, $TimeoutSeconds
                )
                $instant = [DateTimeOffset]::UtcNow.ToString('o')
                $state = [pscustomobject]@{
                    computerName = $ExpectedComputerName; machineGuid = $ExpectedMachineGuid; utc = $instant
                }
                $data = [pscustomobject]@{ before = $state; after = $state }
                if ($script:ClockObservationMonotonicFixture.IncludeValue) {
                    $data | Add-Member -NotePropertyName monotonicGuestMilliseconds `
                        -NotePropertyValue $script:ClockObservationMonotonicFixture.Value
                }
                [pscustomobject]@{ outcome = 'Completed'; data = $data }
            }

            {
                Get-CtsClockObservation -GuestSession ([pscustomobject]@{ Session = $null }) `
                    -ExpectedComputerName 'CTSREL-A' -ExpectedMachineGuid 'machine-guid'
            } | Should -Throw "*$ExpectedError*"
            Should -Invoke Invoke-CtsClockGuestOperation -Times 1 -Exactly
        }
    }

    It 'returns a valid guest monotonic elapsed measurement' {
        InModuleScope CtsReliability {
            Mock Invoke-CtsClockGuestOperation {
                param(
                    $GuestSession, $ExpectedComputerName, $ExpectedMachineGuid, $ExpectedTimeZoneId,
                    $ExpectedWindowsTimeState, $ExpectedWindowsTimeStartMode, $SetClock,
                    $TargetUtcTicks, $TimeoutSeconds
                )
                $instant = [DateTimeOffset]::UtcNow.ToString('o')
                $state = [pscustomobject]@{
                    computerName = $ExpectedComputerName; machineGuid = $ExpectedMachineGuid; utc = $instant
                }
                [pscustomobject]@{
                    outcome = 'Completed'
                    data = [pscustomobject]@{
                        before = $state; after = $state; monotonicGuestMilliseconds = 0
                    }
                }
            }

            $sample = Get-CtsClockObservation -GuestSession ([pscustomobject]@{ Session = $null }) `
                -ExpectedComputerName 'CTSREL-A' -ExpectedMachineGuid 'machine-guid'
            $sample.monotonicGuestMilliseconds | Should -Be 0
            $sample.guestState.computerName | Should -Be 'CTSREL-A'
        }
    }
}

Describe 'Clock guest script (HKCU time-source fixture)' {
    BeforeAll {
        InModuleScope CtsReliability {
            # Runs the real guest script on this host against a private HKCU copy of the W32Time layout.
            $script:ClockGuestInvoke = {
                param([string]$TimeZoneId = 'UTC', [string]$StartMode = 'Auto', [bool]$SetClock = $false, [long]$Ticks = 0)
                & $script:CtsClockGuestScript $env:COMPUTERNAME 'guest-machine-guid' $TimeZoneId 'Running' $StartMode `
                    $SetClock $Ticks $false -W32TimeRegistryPath "$script:ClockGuestRoot\W32Time" `
                    -PolicyRegistryPath "$script:ClockGuestRoot\Policy" -ActivationRegistryPath "$script:ClockGuestRoot\Activation"
            }
        }
    }
    BeforeEach {
        InModuleScope CtsReliability {
            $relative = "Software\ctsReliabilityPester-$([guid]::NewGuid().ToString('n'))"
            $script:ClockGuestRelative = $relative
            $script:ClockGuestRoot = "HKCU:\$relative"
            $hive = [Microsoft.Win32.Registry]::CurrentUser
            $set = {
                param($Path, $Values)
                $k = $hive.CreateSubKey("$relative\$Path")
                foreach ($n in $Values.Keys) { $k.SetValue($n, $Values[$n], [Microsoft.Win32.RegistryValueKind]::DWord) }
                $k.Close()
            }
            & $set 'W32Time' @{ Start = 2 }
            & $set 'W32Time\TimeProviders\NtpClient' @{ Enabled = 0; InputProvider = 1 }
            & $set 'W32Time\TimeProviders\VMICTimeProvider' @{ Enabled = 1; InputProvider = 1 }
            & $set 'W32Time\Config' @{ UtilizeSslTimeData = 0 }
            Mock Get-Service { [pscustomobject]@{ Status = 'Running' } }
            Mock Get-CimInstance { throw 'The clock guest script must not use WMI.' }
            Mock Get-ItemProperty { [pscustomobject]@{ MachineGuid = 'guest-machine-guid' } }
            Mock Get-TimeZone { [pscustomobject]@{ Id = 'UTC' } }
            Mock Set-Date { }
        }
    }
    AfterEach {
        InModuleScope CtsReliability {
            [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($script:ClockGuestRelative, $false)
        }
    }

    It 'sets only the pinned guest clock and refuses policy drift before Set-Date' {
        InModuleScope CtsReliability {
            $ticks = [DateTimeOffset]::Parse('2026-03-08T10:00:00Z').UtcDateTime.Ticks
            $result = & $script:ClockGuestInvoke -SetClock $true -Ticks $ticks
            $result.before.computerName | Should -Be $env:COMPUTERNAME
            $result.after.timeSource.activation | Should -Be 'None'
            Should -Invoke Set-Date -Times 1 -Exactly

            { & $script:ClockGuestInvoke -TimeZoneId 'Pacific Standard Time' -SetClock $true -Ticks $ticks } |
                Should -Throw '*policy changed*'
            Should -Invoke Set-Date -Times 1 -Exactly
        }
    }

    It 'takes the receive edge before and the send edge after every guest read' {
        InModuleScope CtsReliability {
            $script:ClockGuestReads = [System.Collections.Generic.List[DateTimeOffset]]::new()
            # Slow service read; Get-CimInstance is the same read in the WMI-based script.
            Mock Get-Service {
                $script:ClockGuestReads.Add([DateTimeOffset]::UtcNow); Start-Sleep -Milliseconds 300
                [pscustomobject]@{ Status = 'Running' }
            }
            Mock Get-CimInstance {
                $script:ClockGuestReads.Add([DateTimeOffset]::UtcNow); Start-Sleep -Milliseconds 300
                [pscustomobject]@{ State = 'Running'; StartMode = 'Auto' }
            }
            Mock Get-TimeZone { $script:ClockGuestReads.Add([DateTimeOffset]::UtcNow); [pscustomobject]@{ Id = 'UTC' } }
            $start = [DateTimeOffset]::UtcNow
            $result = & $script:ClockGuestInvoke
            $receive = [DateTimeOffset]::Parse($result.before.utc)
            $send = [DateTimeOffset]::Parse($result.after.utc)
            ($receive - $start).TotalMilliseconds | Should -BeLessThan 100
            ($send - $receive).TotalMilliseconds | Should -BeGreaterOrEqual 300
            $result.monotonicGuestMilliseconds | Should -BeGreaterOrEqual 300
            foreach ($read in $script:ClockGuestReads) {
                $read | Should -BeGreaterOrEqual $receive
                $read | Should -BeLessOrEqual $send
            }
        }
    }

    It 'reads W32Time start <Value> as <Mode> without WMI and applies only an equal pin' -ForEach @(
        @{ Value = 2; Kind = 'DWord'; Delayed = $true; Mode = 'Auto' }
        @{ Value = 3; Kind = 'DWord'; Delayed = $false; Mode = 'Manual' }
        @{ Value = 4; Kind = 'DWord'; Delayed = $false; Mode = 'Disabled' }
        @{ Value = 7; Kind = 'DWord'; Delayed = $false; Mode = 'Invalid:7' }
        @{ Value = '2'; Kind = 'String'; Delayed = $false; Mode = 'Invalid:String' }
        @{ Value = $null; Kind = $null; Delayed = $false; Mode = 'Invalid:missing' }
    ) {
        InModuleScope CtsReliability -Parameters @{ Value = $Value; Kind = $Kind; Delayed = $Delayed; Mode = $Mode } {
            param($Value, $Kind, $Delayed, $Mode)
            $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("$script:ClockGuestRelative\W32Time", $true)
            if ($null -eq $Value) { $key.DeleteValue('Start') } else { $key.SetValue('Start', $Value, $Kind) }
            if ($Delayed) { $key.SetValue('DelayedAutostart', 1, [Microsoft.Win32.RegistryValueKind]::DWord) }
            $key.Close()

            $result = & $script:ClockGuestInvoke
            $result.after.windowsTimeStartMode | Should -BeExactly $Mode
            Should -Invoke Get-CimInstance -Times 0

            # A plan pins Auto; any other reading must refuse the correction before Set-Date.
            $ticks = [DateTime]::UtcNow.Ticks
            if ($Mode -eq 'Auto') {
                $null = & $script:ClockGuestInvoke -SetClock $true -Ticks $ticks
                Should -Invoke Set-Date -Times 1 -Exactly
            } else {
                { & $script:ClockGuestInvoke -SetClock $true -Ticks $ticks } | Should -Throw '*policy changed*'
                Should -Invoke Set-Date -Times 0
            }
        }
    }

    It 'compensates SetClock for guest time since the receive edge, and only that time' {
        InModuleScope CtsReliability {
            Mock Get-TimeZone { Start-Sleep -Milliseconds 200; [pscustomobject]@{ Id = 'UTC' } }
            Mock Set-Date {
                $script:ClockGuestElapsedAtSet = $script:ClockGuestStopwatch.Elapsed
                $script:ClockGuestSetDate = $Date
            }
            $target = [DateTime]::new(2026, 3, 8, 10, 0, 0, [DateTimeKind]::Utc)
            $script:ClockGuestStopwatch = [Diagnostics.Stopwatch]::StartNew()
            $null = & $script:ClockGuestInvoke -SetClock $true -Ticks $target.Ticks
            Should -Invoke Set-Date -Times 1 -Exactly
            $applied = ($script:ClockGuestSetDate.ToUniversalTime() - $target).TotalMilliseconds
            $applied | Should -BeGreaterOrEqual 200
            $applied | Should -BeLessOrEqual ($script:ClockGuestElapsedAtSet.TotalMilliseconds + 5)
        }
    }

    It 'refuses SetClock before Set-Date when <Case>' -ForEach @(
        @{ Case = 'the activation is PendingSameBoot'; Fault = 'PendingSameBoot'; Expected = "*activation is pending*'PendingSameBoot'*" }
        @{ Case = 'the activation is PendingRebooted'; Fault = 'PendingRebooted'; Expected = "*activation is pending*'PendingRebooted'*" }
        @{ Case = 'NtpClient is enabled'; Fault = 'Ntp'; Expected = "*external time source configured: 'NtpClient'*" }
        @{ Case = 'policy enables Secure Time Seeding'; Fault = 'PolicySts'; Expected = "*Secure Time Seeding is not disabled (policy*" }
    ) {
        InModuleScope CtsReliability -Parameters @{ Fault = $Fault; Expected = $Expected } {
            param($Fault, $Expected)
            $hive = [Microsoft.Win32.Registry]::CurrentUser
            $relative = $script:ClockGuestRelative
            switch ($Fault) {
                'PendingSameBoot' { $hive.CreateSubKey("$relative\Activation\CurrentBoot").Close() }
                'PendingRebooted' { $hive.CreateSubKey("$relative\Activation").Close() }
                'Ntp' {
                    $k = $hive.OpenSubKey("$relative\W32Time\TimeProviders\NtpClient", $true)
                    $k.SetValue('Enabled', 1, [Microsoft.Win32.RegistryValueKind]::DWord); $k.Close()
                }
                'PolicySts' {
                    $k = $hive.CreateSubKey("$relative\Policy\Config")
                    $k.SetValue('UtilizeSslTimeData', 1, [Microsoft.Win32.RegistryValueKind]::DWord); $k.Close()
                }
            }
            { & $script:ClockGuestInvoke -SetClock $true -Ticks ([DateTime]::UtcNow.Ticks) } |
                Should -Throw "Guest time source is not Hyper-V only*$($Expected.TrimStart('*'))"
            Should -Invoke Set-Date -Times 0
        }
    }

    It 'passes its W32Time registry path to runtime verification when w32tm prints no UtilizeSslTimeData line' {
        InModuleScope CtsReliability {
            # Build 26300 output shape: no UtilizeSslTimeData line, so only the fixture's Config DWORD 0 can satisfy it.
            Mock w32tm.exe {
                if ($args -contains '/source') { $global:LASTEXITCODE = 0; return 'VM IC Time Synchronization Provider' }
                $global:LASTEXITCODE = 0
                @('[Configuration]', '', 'EventLogFlags: 2 (Local)', '', '[TimeProviders]', '', 'NtpClient (Local)', 'Enabled: 0 (Local)',
                    'InputProvider: 1 (Local)', '', 'VMICTimeProvider (Local)', 'Enabled: 1 (Local)', 'InputProvider: 1 (Local)')
            }
            $result = & $script:CtsClockGuestScript $env:COMPUTERNAME 'guest-machine-guid' 'UTC' 'Running' 'Auto' `
                $false 0 $true -W32TimeRegistryPath "$script:ClockGuestRoot\W32Time" `
                -PolicyRegistryPath "$script:ClockGuestRoot\Policy" -ActivationRegistryPath "$script:ClockGuestRoot\Activation"
            $runtime = $result.timeSourceRuntime
            $runtime.passed | Should -BeTrue -Because ($runtime.problems -join '; ')
            $runtime.utilizeSslTimeData | Should -Be '0'
            $runtime.utilizeSslTimeDataSource | Should -Be 'registry'
            { Assert-CtsClockGuestTimeSource -State $result.after -VmName 'ctsRel-A' -RequireRuntime -Runtime $runtime } |
                Should -Not -Throw
        }
    }
}

Describe 'Clock observation candidates and selection' {
    BeforeAll {
        InModuleScope CtsReliability {
            # One guest response; the delay before the guest timestamps lengthens the send leg.
            $script:ClockCandidateResult = {
                param([string]$ComputerName, [int]$SendDelayMilliseconds = 0, $TimeSource = (& $script:ClockTestTimeSource), $Runtime = $null)
                if ($SendDelayMilliseconds -gt 0) { Start-Sleep -Milliseconds $SendDelayMilliseconds }
                $instant = [DateTimeOffset]::UtcNow.ToString('o')
                $state = [pscustomobject]@{
                    computerName = $ComputerName; machineGuid = 'machine-guid'; timeZoneId = 'UTC'
                    windowsTimeState = 'Running'; windowsTimeStartMode = 'Auto'; utc = $instant; timeSource = $TimeSource
                }
                [pscustomobject]@{
                    outcome = 'Completed'
                    data = [pscustomobject]@{
                        before = $state; after = $state; monotonicGuestMilliseconds = 0; timeSourceRuntime = $Runtime
                    }
                }
            }
        }
    }

    It 'takes three candidates and selects the one with the smallest uncertainty' {
        InModuleScope CtsReliability {
            $script:ClockCandidateCall = 0
            Mock Invoke-CtsClockGuestOperation {
                $script:ClockCandidateCall++
                & $script:ClockCandidateResult $ExpectedComputerName $(if ($script:ClockCandidateCall -eq 1) { 300 } else { 0 })
            }
            $sample = Get-CtsClockObservation -GuestSession ([pscustomobject]@{ Session = $null }) `
                -ExpectedComputerName 'CTSREL-A' -ExpectedMachineGuid 'machine-guid'
            Should -Invoke Invoke-CtsClockGuestOperation -Times 3 -Exactly
            $sample.sampleCount | Should -Be 3
            @($sample.candidateNetworkDelaysMilliseconds).Count | Should -Be 3
            $sample.candidateNetworkDelaysMilliseconds[0] | Should -BeGreaterOrEqual 290
            $sample.networkDelayMilliseconds | Should -BeLessThan 290
            $sample.uncertaintyMilliseconds |
                Should -Be ([Math]::Ceiling(($sample.networkDelayMilliseconds / 2) + 64))
        }
    }

    It 'throws when candidate 2 of 3 has <Case>, although candidates 1 and 3 are good' -ForEach @(
        @{ Case = 'a guest monotonic mismatch'; Fault = 'monotonic'; Expected = '*inconsistent*' }
        @{ Case = 'an identity mismatch'; Fault = 'identity'; Expected = '*identity mismatch*' }
        @{ Case = 'a policy-field change'; Fault = 'policy'; Expected = '*changed between clock samples*' }
        @{ Case = 'a time-source change'; Fault = 'timeSource'; Expected = '*changed between clock samples*' }
        @{ Case = 'a timeout'; Fault = 'timeout'; Expected = '*did not complete*' }
    ) {
        InModuleScope CtsReliability -Parameters @{ Fault = $Fault; Expected = $Expected } {
            param($Fault, $Expected)
            $script:ClockCandidateCall = 0
            $script:ClockCandidateFault = $Fault
            Mock Invoke-CtsClockGuestOperation {
                $script:ClockCandidateCall++
                $result = & $script:ClockCandidateResult $ExpectedComputerName
                if ($script:ClockCandidateCall -ne 2) { return $result }
                switch ($script:ClockCandidateFault) {
                    'monotonic' { $result.data.monotonicGuestMilliseconds = 100 }
                    'identity' { $result.data.after = $result.data.after | Select-Object *; $result.data.after.computerName = 'OTHER' }
                    'policy' { $result.data.after = $result.data.after | Select-Object *; $result.data.after.timeZoneId = 'Pacific Standard Time' }
                    'timeSource' {
                        $result.data.after = $result.data.after | Select-Object *
                        $result.data.after.timeSource = & $script:ClockTestTimeSource -Activation 'PendingRebooted'
                    }
                    'timeout' { throw 'Guest clock observation did not complete within 60 seconds.' }
                }
                $result
            }
            { Get-CtsClockObservation -GuestSession ([pscustomobject]@{ Session = $null }) `
                -ExpectedComputerName 'CTSREL-A' -ExpectedMachineGuid 'machine-guid' } | Should -Throw $Expected
            Should -Invoke Invoke-CtsClockGuestOperation -Times 2 -Exactly
        }
    }

    It 'encloses the true offset for every candidate and selects the smallest delay, latest send on a tie' {
        InModuleScope CtsReliability {
            $theta = 40.0
            $hostSend = [DateTimeOffset]::new(2026, 1, 1, 0, 0, 0, [TimeSpan]::Zero)
            $legs = @(@{ Send = 300; Return = 5 }, @{ Send = 5; Return = 5 }, @{ Send = 20; Return = 5 })
            $script:ClockSyntheticCandidates = [System.Collections.Generic.List[object]]::new()
            for ($i = 0; $i -lt $legs.Count; $i++) {
                $send = $hostSend.AddSeconds($i)
                $guestReceive = $send.AddMilliseconds($legs[$i].Send + $theta)
                $guestSend = $guestReceive.AddMilliseconds(2)
                $receive = $send.AddMilliseconds($legs[$i].Send + 2 + $legs[$i].Return)
                $m = Get-CtsClockOffsetMeasurement -HostSendUtc $send -GuestReceiveUtc $guestReceive `
                    -GuestSendUtc $guestSend -HostReceiveUtc $receive
                [Math]::Abs($m.OffsetMilliseconds - $theta) | Should -BeLessOrEqual ($m.UncertaintyMilliseconds)
                $script:ClockSyntheticCandidates.Add([pscustomobject]@{
                    Observation = [pscustomobject]@{
                        hostSendMonotonicTimestamp = 1000 * ($i + 1); offsetMilliseconds = $m.OffsetMilliseconds
                        uncertaintyMilliseconds = $m.UncertaintyMilliseconds; networkDelayMilliseconds = $m.NetworkDelayMilliseconds
                        guestState = [pscustomobject]@{ computerName = 'CTSREL-A'; timeSource = & $script:ClockTestTimeSource }
                    }
                    TimeSourceRuntime = $null
                })
            }
            $script:ClockSyntheticCall = 0
            Mock Get-CtsClockObservationCandidate { $script:ClockSyntheticCandidates[$script:ClockSyntheticCall++] }
            $selected = Get-CtsClockObservation -GuestSession ([pscustomobject]@{ Session = $null }) -ExpectedComputerName 'CTSREL-A'
            $selected.hostSendMonotonicTimestamp | Should -Be 2000
            [Math]::Abs($selected.offsetMilliseconds - $theta) | Should -BeLessOrEqual ($selected.uncertaintyMilliseconds)

            # Equal uncertainty: the latest host send wins, wherever it is in call order.
            foreach ($c in $script:ClockSyntheticCandidates) { $c.Observation.uncertaintyMilliseconds = 70 }
            $script:ClockSyntheticCandidates[0].Observation.hostSendMonotonicTimestamp = 5000
            $script:ClockSyntheticCall = 0
            $tie = Get-CtsClockObservation -GuestSession ([pscustomobject]@{ Session = $null }) -ExpectedComputerName 'CTSREL-A'
            $tie.hostSendMonotonicTimestamp | Should -Be 5000
        }
    }

    It 'rejects <Case> runtime evidence on candidate 1 before requesting candidate 2' -ForEach @(
        @{ Case = 'missing'; Fault = 'missing'; Expected = '*runtime time-source verification evidence is missing*' }
        @{ Case = 'wrong-source'; Fault = 'source'; Expected = "*runtime: the running time source is 'time.windows.com'*" }
        @{ Case = 'non-zero-exit'; Fault = 'exit'; Expected = '*runtime: w32tm /query /configuration exited with 5*' }
        @{ Case = 'registry-disagreeing'; Fault = 'disagree'; Expected = "*runtime: the running service reports NtpClient Enabled '1'*" }
    ) {
        InModuleScope CtsReliability -Parameters @{ Fault = $Fault; Expected = $Expected } {
            param($Fault, $Expected)
            $script:ClockRuntimeFault = $Fault
            Mock Invoke-CtsClockGuestOperation {
                $runtime = & $script:ClockTestRuntime
                $runtime.passed = $false
                switch ($script:ClockRuntimeFault) {
                    'missing' { $runtime = $null }
                    'source' { $runtime.problems = @("the running time source is 'time.windows.com', not 'VM IC Time Synchronization Provider'") }
                    'exit' { $runtime.problems = @('w32tm /query /configuration exited with 5') }
                    'disagree' { $runtime.problems = @("the running service reports NtpClient Enabled '1', not 0") }
                }
                & $script:ClockCandidateResult $ExpectedComputerName -Runtime $(if ($VerifyTimeSourceRuntime) { $runtime })
            }
            { Get-CtsClockObservation -GuestSession ([pscustomobject]@{ Session = $null }) `
                -ExpectedComputerName 'CTSREL-A' -VerifyTimeSourceRuntime } | Should -Throw $Expected
            Should -Invoke Invoke-CtsClockGuestOperation -Times 1 -Exactly
        }
    }

    It 'keeps candidate 1 runtime evidence when candidate 2 is selected, and verifies only candidate 1' {
        InModuleScope CtsReliability {
            $script:ClockCandidateCall = 0
            Mock Invoke-CtsClockGuestOperation {
                $script:ClockCandidateCall++
                $runtime = if ($VerifyTimeSourceRuntime) {
                    $r = & $script:ClockTestRuntime
                    $r | Add-Member -NotePropertyName call -NotePropertyValue $script:ClockCandidateCall
                    $r
                }
                & $script:ClockCandidateResult $ExpectedComputerName $(if ($script:ClockCandidateCall -eq 2) { 0 } else { 150 }) -Runtime $runtime
            }
            $sample = Get-CtsClockObservation -GuestSession ([pscustomobject]@{ Session = $null }) `
                -ExpectedComputerName 'CTSREL-A' -VerifyTimeSourceRuntime
            Should -Invoke Invoke-CtsClockGuestOperation -Times 3 -Exactly
            Should -Invoke Invoke-CtsClockGuestOperation -Times 1 -Exactly -ParameterFilter { $VerifyTimeSourceRuntime }
            $sample.networkDelayMilliseconds | Should -Be ([double]($sample.candidateNetworkDelaysMilliseconds | Measure-Object -Minimum).Minimum)
            $sample.candidateNetworkDelaysMilliseconds[0] | Should -BeGreaterThan $sample.networkDelayMilliseconds
            $sample.timeSourceRuntime.candidateIndex | Should -Be 1
            $sample.timeSourceRuntime.result.call | Should -Be 1
            $sample.timeSourceRuntime.hostSendMonotonicTimestamp | Should -BeLessThan $sample.hostSendMonotonicTimestamp
        }
    }

    It 'returns Unknown when a SetClock job fails before Set-Date' {
        InModuleScope CtsReliability {
            Mock Invoke-Command { Start-Job { throw 'Guest time source is not Hyper-V only; no correction was applied.' } } -RemoveParameterType Session
            $result = Invoke-CtsClockGuestOperation -GuestSession ([pscustomobject]@{ Session = [pscustomobject]@{} }) `
                -ExpectedComputerName 'CTSREL-A' -ExpectedMachineGuid 'machine-guid' -SetClock -TargetUtcTicks 638712864000000000
            $result.outcome | Should -Be 'Unknown'
            Should -Invoke Invoke-Command -Times 1 -Exactly
        }
    }

    It 'reports a guest job that fails early as a failure with its reason, not a timeout (<Mode>)' -ForEach @(
        @{ Mode = 'observation' }, @{ Mode = 'SetClock' }
    ) {
        InModuleScope CtsReliability -Parameters @{ Mode = $Mode } {
            param($Mode)
            Mock Invoke-Command { Start-Job { throw 'simulated guest-side failure' } } -RemoveParameterType Session
            $call = @{
                GuestSession = [pscustomobject]@{ Session = [pscustomobject]@{} }; ExpectedComputerName = 'CTSREL-A'
                ExpectedMachineGuid = 'machine-guid'; TimeoutSeconds = 120
            }
            if ($Mode -eq 'SetClock') {
                $result = Invoke-CtsClockGuestOperation @call -SetClock -TargetUtcTicks 638712864000000000
                $result.outcome | Should -Be 'Unknown'
                $result.reason | Should -BeLike 'Clock command failed*simulated guest-side failure*'
                $result.reason | Should -Not -BeLike '*did not complete within*'
            } else {
                $message = $null
                try { $null = Invoke-CtsClockGuestOperation @call } catch { $message = $_.Exception.Message }
                $message | Should -BeLike '*failed*simulated guest-side failure*'
                $message | Should -Not -BeLike '*did not complete within*'
            }
        }
    }

    It 'keeps the timeout wording when the guest job is still running at the timeout (<Mode>)' -ForEach @(
        @{ Mode = 'observation' }, @{ Mode = 'SetClock' }
    ) {
        InModuleScope CtsReliability -Parameters @{ Mode = $Mode } {
            param($Mode)
            Mock Invoke-Command { Start-Job { Start-Sleep -Seconds 60 } } -RemoveParameterType Session
            $call = @{
                GuestSession = [pscustomobject]@{ Session = [pscustomobject]@{} }; ExpectedComputerName = 'CTSREL-A'
                ExpectedMachineGuid = 'machine-guid'; TimeoutSeconds = 1
            }
            if ($Mode -eq 'SetClock') {
                $result = Invoke-CtsClockGuestOperation @call -SetClock -TargetUtcTicks 638712864000000000
                $result.outcome | Should -Be 'Unknown'
                $result.reason | Should -BeLike 'Clock command did not complete within 1 seconds*'
            } else {
                { Invoke-CtsClockGuestOperation @call } | Should -Throw 'Guest clock observation did not complete within 1 seconds.'
            }
        }
    }
}

Describe 'Guest time-source evidence' {
    It 'refuses <Case> and names the VM and the setting' -ForEach @(
        @{ Case = 'an enabled NtpClient'; Expected = "*external time source configured: 'NtpClient'*NtpServer time.windows.com*" }
        @{ Case = 'a third-party input provider'; Expected = "*external time source configured: 'VendorProvider'*" }
        @{ Case = 'policy enabling NtpClient'; Expected = "*external time source configured: 'NtpClient'*" }
        @{ Case = 'VMIC disabled'; Expected = '*VMICTimeProvider is not an enabled input provider*' }
        @{ Case = 'VMIC InputProvider missing'; Expected = "*time provider 'VMICTimeProvider' has a missing or malformed*" }
        @{ Case = 'STS enabled locally'; Expected = "*Secure Time Seeding is not disabled (local UtilizeSslTimeData '1')*" }
        @{ Case = 'STS enabled by policy'; Expected = "*Secure Time Seeding is not disabled (policy UtilizeSslTimeData '1')*" }
        @{ Case = 'STS missing'; Expected = '*UtilizeSslTimeData (Secure Time Seeding) is not set*' }
        @{ Case = 'a malformed DWORD'; Expected = "*time provider 'NtpClient' has a missing or malformed*" }
        @{ Case = 'missing timeSource'; Expected = '*time-source evidence is missing*' }
        @{ Case = 'an access-denied read'; Expected = '*could not be read (Cannot read*Access is denied*' }
        @{ Case = 'a runtime disagreement'; Expected = "*runtime: the running service reports NtpClient Enabled '1', not 0*" }
        @{ Case = 'a non-zero runtime exit'; Expected = '*runtime: w32tm /query /source exited with 1*' }
        @{ Case = 'a runtime source other than VMIC'; Expected = "*runtime: the running time source is 'Local CMOS Clock'*" }
        @{ Case = 'activation PendingSameBoot'; Expected = "*activation is pending or unreadable ('PendingSameBoot')*" }
        @{ Case = 'activation PendingRebooted'; Expected = "*activation is pending or unreadable ('PendingRebooted')*" }
        @{ Case = 'activation Unreadable'; Expected = "*activation is pending or unreadable ('Unreadable')*" }
        @{ Case = 'activation missing'; Expected = "*activation is pending or unreadable ('')*" }
    ) {
        InModuleScope CtsReliability -Parameters @{ Case = $Case; Expected = $Expected } {
            param($Case, $Expected)
            $source = & $script:ClockTestTimeSource
            $runtime = & $script:ClockTestRuntime
            $ntp = $source.providers[0]; $vmic = $source.providers[1]
            switch ($Case) {
                'an enabled NtpClient' { $ntp.localEnabled = 1 }
                'a third-party input provider' {
                    $source.providers += [pscustomobject]@{
                        name = 'VendorProvider'; localExists = $true; policyExists = $false; localEnabled = 1
                        localInputProvider = 1; policyEnabled = $null; policyInputProvider = $null
                    }
                }
                'policy enabling NtpClient' { $ntp.policyExists = $true; $ntp.policyEnabled = 1; $ntp.policyInputProvider = 1 }
                'VMIC disabled' { $vmic.localEnabled = 0 }
                'VMIC InputProvider missing' { $vmic.localInputProvider = 'Missing' }
                'STS enabled locally' { $source.utilizeSslTimeData.local = 1 }
                'STS enabled by policy' { $source.utilizeSslTimeData.policy = 1 }
                'STS missing' { $source.utilizeSslTimeData.local = $null }
                'a malformed DWORD' { $ntp.localEnabled = 'Malformed:String' }
                'missing timeSource' { $source = $null }
                'an access-denied read' { $source.readError = "Cannot read 'HKLM:\SOFTWARE\Policies\Microsoft\W32Time\TimeProviders': Access is denied." }
                'a runtime disagreement' { $runtime.passed = $false; $runtime.problems = @("the running service reports NtpClient Enabled '1', not 0") }
                'a non-zero runtime exit' { $runtime.passed = $false; $runtime.problems = @('w32tm /query /source exited with 1') }
                'a runtime source other than VMIC' {
                    $runtime.passed = $false
                    $runtime.problems = @("the running time source is 'Local CMOS Clock', not 'VM IC Time Synchronization Provider'")
                }
                'activation PendingSameBoot' { $source.activation = 'PendingSameBoot' }
                'activation PendingRebooted' { $source.activation = 'PendingRebooted' }
                'activation Unreadable' { $source.activation = 'Unreadable' }
                'activation missing' { $source.activation = $null }
            }
            $state = [pscustomobject]@{ timeSource = $source }
            { Assert-CtsClockGuestTimeSource -State $state -VmName 'ctsRel-A' -RequireRuntime -Runtime $runtime } |
                Should -Throw "Guest 'ctsRel-A' time source is not Hyper-V only*$($Expected.TrimStart('*'))"
        }
    }

    It 'accepts Hyper-V-only settings with activation None and passing runtime evidence' {
        InModuleScope CtsReliability {
            $state = [pscustomobject]@{ timeSource = & $script:ClockTestTimeSource }
            { Assert-CtsClockGuestTimeSource -State $state -VmName 'ctsRel-A' -RequireRuntime -Runtime (& $script:ClockTestRuntime) } |
                Should -Not -Throw
        }
    }

    It 'parses w32tm output: <Case>' -ForEach @(
        @{ Case = 'compliant'; Mutate = ''; ConfigExit = 0; Source = 'VM IC Time Synchronization Provider'; SourceExit = 0; Expected = $null }
        @{ Case = 'UtilizeSslTimeData line missing'; Mutate = 'NoSsl'; ConfigExit = 0; Source = 'VM IC Time Synchronization Provider'; SourceExit = 0; Expected = 'output could not be parsed' }
        @{ Case = 'NtpClient enabled'; Mutate = 'Ntp'; ConfigExit = 0; Source = 'VM IC Time Synchronization Provider'; SourceExit = 0; Expected = "NtpClient Enabled '1'" }
        @{ Case = 'Secure Time Seeding on'; Mutate = 'Ssl'; ConfigExit = 0; Source = 'VM IC Time Synchronization Provider'; SourceExit = 0; Expected = "UtilizeSslTimeData '1'" }
        @{ Case = 'configuration query failed'; Mutate = ''; ConfigExit = 5; Source = 'VM IC Time Synchronization Provider'; SourceExit = 0; Expected = 'configuration exited with 5' }
        @{ Case = 'source other than VMIC'; Mutate = ''; ConfigExit = 0; Source = 'time.windows.com,0x9'; SourceExit = 0; Expected = "running time source is 'time.windows.com,0x9'" }
        @{ Case = 'source query failed'; Mutate = ''; ConfigExit = 0; Source = 'error'; SourceExit = 1; Expected = 'source exited with 1' }
    ) {
        InModuleScope CtsReliability -Parameters @{
            Mutate = $Mutate; ConfigExit = $ConfigExit; Source = $Source; SourceExit = $SourceExit; Expected = $Expected
        } {
            param($Mutate, $ConfigExit, $Source, $SourceExit, $Expected)
            $script:ClockW32tm = @{ Mutate = $Mutate; ConfigExit = $ConfigExit; Source = $Source; SourceExit = $SourceExit }
            Mock w32tm.exe {
                if ($args -contains '/source') {
                    $global:LASTEXITCODE = $script:ClockW32tm.SourceExit
                    return $script:ClockW32tm.Source
                }
                $global:LASTEXITCODE = $script:ClockW32tm.ConfigExit
                $f = $script:ClockW32tm.Mutate
                @('[Configuration]', '', 'EventLogFlags: 2 (Local)')
                if ($f -ne 'NoSsl') { "UtilizeSslTimeData: $(if ($f -eq 'Ssl') { 1 } else { 0 }) (Local)" }
                @('', '[TimeProviders]', '', 'NtpClient (Local)', 'DllName: C:\WINDOWS\system32\w32time.dll (Local)',
                    "Enabled: $(if ($f -eq 'Ntp') { 1 } else { 0 }) (Local)", 'InputProvider: 1 (Local)', '',
                    'VMICTimeProvider (Local)', 'Enabled: 1 (Local)', 'InputProvider: 1 (Local)')
            }
            $runtime = Get-CtsTimeSourceRuntime
            if ($null -eq $Expected) {
                $runtime.passed | Should -BeTrue
                @($runtime.problems).Count | Should -Be 0
            } else {
                $runtime.passed | Should -BeFalse
                ($runtime.problems -join '; ') | Should -BeLike "*$Expected*"
            }
        }
    }

    It 'uses registry Config\UtilizeSslTimeData only as a readable DWORD 0 when w32tm prints no line: <Case>' -ForEach @(
        @{ Case = 'registry DWORD 0'; Line = $false; Exit = 0; Value = 0; Kind = 'DWord'; Deny = $false; Ssl = '0'; SslSource = 'registry'; Expected = $null }
        @{ Case = 'registry value missing'; Line = $false; Exit = 0; Value = $null; Kind = $null; Deny = $false; Ssl = $null; SslSource = $null; Expected = 'output could not be parsed' }
        @{ Case = 'registry DWORD 1'; Line = $false; Exit = 0; Value = 1; Kind = 'DWord'; Deny = $false; Ssl = $null; SslSource = $null; Expected = 'output could not be parsed' }
        @{ Case = 'registry string 0'; Line = $false; Exit = 0; Value = '0'; Kind = 'String'; Deny = $false; Ssl = $null; SslSource = $null; Expected = 'output could not be parsed' }
        @{ Case = 'registry key unreadable'; Line = $false; Exit = 0; Value = 0; Kind = 'DWord'; Deny = $true; Ssl = $null; SslSource = $null; Expected = 'output could not be parsed' }
        @{ Case = 'w32tm exits non-zero'; Line = $false; Exit = 5; Value = 0; Kind = 'DWord'; Deny = $false; Ssl = $null; SslSource = $null; Expected = 'configuration exited with 5' }
        @{ Case = 'w32tm line present (registry 1 ignored)'; Line = $true; Exit = 0; Value = 1; Kind = 'DWord'; Deny = $false; Ssl = '0'; SslSource = 'w32tm'; Expected = $null }
    ) {
        InModuleScope CtsReliability -Parameters @{
            Line = $Line; Exit = $Exit; Value = $Value; Kind = $Kind; Deny = $Deny; Ssl = $Ssl; SslSource = $SslSource; Expected = $Expected
        } {
            param($Line, $Exit, $Value, $Kind, $Deny, $Ssl, $SslSource, $Expected)
            $relative = "Software\ctsReliabilityPester-$([guid]::NewGuid().ToString('n'))"
            try {
                $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey("$relative\W32Time\Config")
                try {
                    if ($null -ne $Value) { $key.SetValue('UtilizeSslTimeData', $Value, [Microsoft.Win32.RegistryValueKind]$Kind) }
                }
                finally { $key.Close() }
                $script:ClockSslW32tm = @{ Line = $Line; Exit = $Exit }
                Mock w32tm.exe {
                    if ($args -contains '/source') { $global:LASTEXITCODE = 0; return 'VM IC Time Synchronization Provider' }
                    $global:LASTEXITCODE = $script:ClockSslW32tm.Exit
                    @('[Configuration]', '', 'EventLogFlags: 2 (Local)')
                    if ($script:ClockSslW32tm.Line) { 'UtilizeSslTimeData: 0 (Local)' }
                    @('', '[TimeProviders]', '', 'NtpClient (Local)', 'Enabled: 0 (Local)', 'InputProvider: 1 (Local)', '',
                        'VMICTimeProvider (Local)', 'Enabled: 1 (Local)', 'InputProvider: 1 (Local)')
                }
                $script:ClockSslDenied = if ($Deny) { "HKCU:\$relative\W32Time\Config" } else { $null }
                Mock Get-Item {
                    if ($script:ClockSslDenied -and $LiteralPath -eq $script:ClockSslDenied) { throw [System.UnauthorizedAccessException]::new('Access is denied.') }
                    & $ExecutionContext.InvokeCommand.GetCmdlet('Microsoft.PowerShell.Management\Get-Item') -LiteralPath $LiteralPath -ErrorAction Stop
                }
                $runtime = Get-CtsTimeSourceRuntime -W32TimeRegistryPath "HKCU:\$relative\W32Time"
                if ($null -eq $Expected) {
                    $runtime.passed | Should -BeTrue -Because ($runtime.problems -join '; ')
                } else {
                    $runtime.passed | Should -BeFalse
                    ($runtime.problems -join '; ') | Should -BeLike "*$Expected*"
                }
                $runtime.utilizeSslTimeData | Should -Be $Ssl
                $runtime.utilizeSslTimeDataSource | Should -Be $SslSource
                if ($Deny) { Should -Invoke Get-Item -ParameterFilter { $LiteralPath -eq $script:ClockSslDenied } -Times 1 -Exactly }
            }
            finally { [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($relative, $false) }
        }
    }
}

Describe 'Host Windows Time reference policy' {
    BeforeAll {
        function Assert-HostClockHealthFixture([hashtable]$Fixture) {
            InModuleScope CtsReliability -Parameters @{ Fixture = $Fixture } {
                param($Fixture)
                $script:ClockPolicyStatus = $Fixture
                Mock Get-CtsClockHostSyncAgeSeconds { param($ReportedAgeSeconds) $ReportedAgeSeconds }
                Mock w32tm.exe {
                    $f = $script:ClockPolicyStatus
                    $global:LASTEXITCODE = 0
                    if ($args -contains '/source') { return $f.Source }
                    'Leap Indicator: 0(no warning)'
                    'Stratum: 5 (secondary reference - syncd by (S)NTP)'
                    "Source: $($f.Source)"
                    'Poll Interval: 10 (1024s)'
                    if ($null -ne $f.Phase) { "Phase Offset: $($f.Phase)" }
                    "State Machine: $($f.State)"
                    "Last Sync Error: $($f.SyncError)"
                    "Time since Last Good Sync Time: $($f.Age)s"
                }
                if ($Fixture.ContainsKey('Expected')) {
                    { Get-CtsClockHostHealth -RequireHealthy } | Should -Throw -ExpectedMessage $Fixture.Expected
                } else {
                    $health = Get-CtsClockHostHealth -RequireHealthy
                    $health.synchronizationState | Should -BeExactly 'Synchronized'
                    $health.reason | Should -BeNullOrEmpty
                    $health.stateMachine | Should -Be $Fixture.Code
                    $health.lastGoodSyncAgeSeconds | Should -Be $Fixture.Age
                    $offset = $health.PSObject.Properties['phaseOffsetMilliseconds']
                    $offset | Should -Not -BeNullOrEmpty
                    [Math]::Round($offset.Value, 3) | Should -Be $Fixture.Milliseconds
                }
            }
        }
    }

    It 'accepts <Case> and records state, age and signed phase offset' -ForEach @(
        @{ Case = 'observed Hold +68.756 ms at 40 s'; State = '1 (Hold)'; Code = 1; Age = 40; Phase = '+0.0687560s'; Milliseconds = 68.756 }
        @{ Case = 'observed Hold +49.695 ms at 38 s'; State = '1 (Hold)'; Code = 1; Age = 38; Phase = '+0.0496950s'; Milliseconds = 49.695 }
        @{ Case = 'observed Hold +71.806 ms at 38 s'; State = '1 (Hold)'; Code = 1; Age = 38; Phase = '+0.0718060s'; Milliseconds = 71.806 }
        @{ Case = 'Sync exactly +100 ms'; State = '2 (Sync)'; Code = 2; Age = 40; Phase = '+0.1000000s'; Milliseconds = 100 }
        @{ Case = 'Sync exactly -100 ms'; State = '2 (Sync)'; Code = 2; Age = 40; Phase = '-0.1000000s'; Milliseconds = -100 }
    ) {
        Assert-HostClockHealthFixture @{
            Source = 'time.windows.com,0x9'; State = $State; SyncError = '0 (The command completed successfully.)'
            Age = $Age; Phase = $Phase; Code = $Code; Milliseconds = $Milliseconds
        }
    }

    It 'fails closed for <Case>' -ForEach @(
        @{ Case = 'phase just above +100 ms'; Override = @{ Phase = '+0.1000010s' }; Expected = '*phase offset*' }
        @{ Case = 'phase just below -100 ms'; Override = @{ Phase = '-0.1000010s' }; Expected = '*phase offset*' }
        @{ Case = 'missing phase offset'; Override = @{ Phase = $null }; Expected = '*Host Windows Time*' }
        @{ Case = 'unparseable phase offset'; Override = @{ Phase = 'not-a-duration' }; Expected = '*Host Windows Time*' }
        @{ Case = 'unapproved external source'; Override = @{ Source = 'other.example,0x9' }; Expected = '*source*' }
        @{ Case = 'Unsync state'; Override = @{ State = '0 (Unsync)' }; Expected = '*synchronization state*' }
        @{ Case = 'nonzero last sync error'; Override = @{ SyncError = '2 (The computer did not resync because only stale time data was available.)' }; Expected = '*Host Windows Time*' }
        @{ Case = 'last good sample beyond the unchanged 2048 s limit'; Override = @{ Age = 2049 }; Expected = '*last good synchronization is too old*' }
    ) {
        $fixture = @{ Source = 'time.windows.com,0x9'; State = '2 (Sync)'; SyncError = '0'; Age = 40; Phase = '0.0496950s'; Expected = $Expected }
        foreach ($key in $Override.Keys) { $fixture[$key] = $Override[$key] }
        Assert-HostClockHealthFixture $fixture
    }
}

Describe 'UTC clock plan and apply safeguards' {
    It 'plans every declared VM and does not invoke a guest mutation' {
        InModuleScope CtsReliability -Parameters @{ D = $script:Definition } {
            param($D)
            Mock Get-CtsClockHostIdentity {
                [pscustomobject]@{
                    name = 'HOST'; computerName = 'HOST'; machineUuid = 'HOST-UUID'
                    timeZoneId = 'UTC'; windowsTimeState = 'Running'; windowsTimeStartMode = 'Auto'
                }
            }
            . $script:ClockTestHealthyHostMock
            Mock Get-CtsStoredCredential {
                param($Target)
                [pscredential]::new('ctsadmin', (ConvertTo-SecureString 'not-used' -AsPlainText -Force))
            }
            Mock Get-CtsClockHyperVTarget {
                param($Vm, $ExpectedVmName)
                [pscustomobject]@{
                    name = $ExpectedVmName; id = ([guid]::NewGuid()).ToString(); state = 'Running'
                    timeSyncEnabled = $true; timeSyncStatus = 'OK'; vm = $null
                }
            }
            Mock New-CtsGuestSession {
                param($VMName, $Channel, $Credential, $ComputerName, $LogPath)
                [pscustomobject]@{ Session = [pscustomobject]@{} }
            }
            Mock Get-CtsClockObservation {
                param($GuestSession, $ExpectedComputerName, $ExpectedMachineGuid, $TimeoutSeconds)
                [pscustomobject]@{
                    hostSendUtc = '2026-01-01T00:00:00Z'; hostReceiveUtc = '2026-01-01T00:00:00.010Z'
                    guestReceiveUtc = '2026-01-01T00:00:00Z'; guestSendUtc = '2026-01-01T00:00:00.001Z'
                    offsetMilliseconds = 0; uncertaintyMilliseconds = 36; networkDelayMilliseconds = 9; monotonicHostMilliseconds = 10
                    guestState = [pscustomobject]@{
                        computerName = $ExpectedComputerName; machineGuid = ([guid]::NewGuid()).ToString()
                        timeZoneId = 'UTC'; windowsTimeState = 'Running'; windowsTimeStartMode = 'Auto'
                        timeSource = & $script:ClockTestTimeSource
                    }
                    timeSourceRuntime = [pscustomobject]@{ candidateIndex = 1; result = & $script:ClockTestRuntime }
                }
            }
            Mock Invoke-CtsClockGuestOperation { throw 'plan must not call a mutation operation' }
            Mock Remove-PSSession { } -RemoveParameterType Session

            $plan = Get-CtsGuestClockPlan -Definition $D -ToleranceMilliseconds 250
            @($plan.targets).Count | Should -Be $D.vm.count
            @($plan.targets | ForEach-Object vmName) | Should -Be @('ctsRel-A', 'ctsRel-B')
            $plan.targets[0].vmId | Should -Not -BeNullOrEmpty
            $plan.targets[0].guestMachineGuid | Should -Not -BeNullOrEmpty
            Should -Invoke Get-CtsClockHyperVTarget -Times $D.vm.count -Exactly
            Should -Invoke Invoke-CtsClockGuestOperation -Times 0
            Should -Invoke Get-CtsClockObservation -Times $D.vm.count -Exactly -ParameterFilter { $VerifyTimeSourceRuntime }
            $plan.targets[0].guestTimeSource.registry.activation | Should -Be 'None'
            $plan.targets[0].guestTimeSource.runtime.candidateIndex | Should -Be 1
            $plan.targets[0].guestTimeSource.runtime.result.source | Should -Be 'VM IC Time Synchronization Provider'
        }
    }

    It 'refuses a plan when <Case>' -ForEach @(
        @{ Case = 'Hyper-V time sync is disabled'; Fault = 'timeSyncDisabled'; Expected = '*Hyper-V Time Synchronization is disabled*' }
        @{ Case = 'W32Time is Manual'; Fault = 'manual'; Expected = '*W32Time must be Automatic and Running*' }
        @{ Case = 'W32Time is Stopped'; Fault = 'stopped'; Expected = '*W32Time must be Automatic and Running*' }
        @{ Case = 'an activation is PendingSameBoot'; Fault = 'PendingSameBoot'; Expected = "*activation is pending or unreadable ('PendingSameBoot')*" }
        @{ Case = 'an activation is PendingRebooted'; Fault = 'PendingRebooted'; Expected = "*activation is pending or unreadable ('PendingRebooted')*" }
        @{ Case = 'runtime evidence is missing'; Fault = 'noRuntime'; Expected = '*runtime time-source verification evidence is missing*' }
    ) {
        InModuleScope CtsReliability -Parameters @{ D = $script:Definition; Fault = $Fault; Expected = $Expected } {
            param($D, $Fault, $Expected)
            $script:ClockPlanFault = $Fault
            Mock Get-CtsClockHostIdentity {
                [pscustomobject]@{
                    name = 'HOST'; computerName = 'HOST'; machineUuid = 'HOST-UUID'
                    timeZoneId = 'UTC'; windowsTimeState = 'Running'; windowsTimeStartMode = 'Auto'
                }
            }
            . $script:ClockTestHealthyHostMock
            Mock Get-CtsStoredCredential { [pscredential]::new('ctsadmin', (ConvertTo-SecureString 'not-used' -AsPlainText -Force)) }
            Mock Get-CtsClockHyperVTarget {
                param($Vm, $ExpectedVmName)
                [pscustomobject]@{
                    name = $ExpectedVmName; id = ([guid]::NewGuid()).ToString(); state = 'Running'
                    timeSyncEnabled = $script:ClockPlanFault -ne 'timeSyncDisabled'; timeSyncStatus = 'OK'; vm = $null
                }
            }
            Mock New-CtsGuestSession { [pscustomobject]@{ Session = [pscustomobject]@{} } }
            Mock Get-CtsClockObservation {
                param($GuestSession, $ExpectedComputerName, $ExpectedMachineGuid, $TimeoutSeconds, $VerifyTimeSourceRuntime)
                $source = & $script:ClockTestTimeSource
                if ($script:ClockPlanFault -like 'Pending*') { $source.activation = $script:ClockPlanFault }
                $runtime = & $script:ClockTestRuntime
                [pscustomobject]@{
                    hostSendUtc = '2026-01-01T00:00:00Z'; hostReceiveUtc = '2026-01-01T00:00:00.010Z'
                    guestReceiveUtc = '2026-01-01T00:00:00Z'; guestSendUtc = '2026-01-01T00:00:00.001Z'
                    offsetMilliseconds = 0; uncertaintyMilliseconds = 69; networkDelayMilliseconds = 9; monotonicHostMilliseconds = 10
                    guestState = [pscustomobject]@{
                        computerName = $ExpectedComputerName; machineGuid = 'guest-guid'; timeZoneId = 'UTC'
                        windowsTimeState = if ($script:ClockPlanFault -eq 'stopped') { 'Stopped' } else { 'Running' }
                        windowsTimeStartMode = if ($script:ClockPlanFault -eq 'manual') { 'Manual' } else { 'Auto' }
                        timeSource = $source
                    }
                    timeSourceRuntime = if ($script:ClockPlanFault -eq 'noRuntime') { $null } else {
                        [pscustomobject]@{ candidateIndex = 1; result = $runtime }
                    }
                }
            }
            Mock Remove-PSSession { } -RemoveParameterType Session

            { Get-CtsGuestClockPlan -Definition $D -ToleranceMilliseconds 250 } | Should -Throw $Expected
        }
    }

    It 'allows a readable <Case> host for relative planning and records health without accuracy proof' -ForEach @(
        @{ Case = 'local unsynchronized'; Fault = 'local'; Source = 'Local CMOS Clock'; Stratum = 0 }
        @{ Case = 'external Hold with stale data'; Fault = 'hold'; Source = 'time.windows.com,0x9'; Stratum = 5 }
    ) {
        InModuleScope CtsReliability -Parameters @{
            D = $script:Definition; Fault = $Fault; Source = $Source; Stratum = $Stratum
        } {
            param($D, $Fault, $Source, $Stratum)
            $script:ClockReportHost = @{ Fault = $Fault; Source = $Source }
            Mock Get-CtsClockHostIdentity {
                [pscustomobject]@{
                    name = 'HOST'; computerName = 'HOST'; machineUuid = 'HOST-UUID'
                    timeZoneId = 'UTC'; windowsTimeState = 'Running'; windowsTimeStartMode = 'Auto'
                }
            }
            Mock w32tm.exe {
                $global:LASTEXITCODE = 0
                if ($args -contains '/source') { return $script:ClockReportHost.Source }
                $hostReport = $script:ClockReportHost
                & $script:ClockTestHostStatus @hostReport -VerboseStatus:($args -contains '/verbose')
            }
            Mock Get-CtsStoredCredential {
                [pscredential]::new('ctsadmin', (ConvertTo-SecureString 'not-used' -AsPlainText -Force))
            }
            Mock Get-CtsClockHyperVTarget {
                param($Vm, $ExpectedVmName)
                [pscustomobject]@{
                    name = $ExpectedVmName; id = ([guid]::NewGuid()).ToString(); state = 'Running'
                    timeSyncEnabled = $true; timeSyncStatus = 'OK'; vm = $null
                }
            }
            Mock New-CtsGuestSession { [pscustomobject]@{ Session = [pscustomobject]@{} } }
            Mock Get-CtsClockObservation {
                param($GuestSession, $ExpectedComputerName, $ExpectedMachineGuid, $TimeoutSeconds)
                [pscustomobject]@{
                    hostSendUtc = '2026-01-01T00:00:00Z'; hostReceiveUtc = '2026-01-01T00:00:00.010Z'
                    guestReceiveUtc = '2026-01-01T00:00:00Z'; guestSendUtc = '2026-01-01T00:00:00.001Z'
                    offsetMilliseconds = 0; uncertaintyMilliseconds = 36; networkDelayMilliseconds = 9
                    monotonicHostMilliseconds = 10
                    guestState = [pscustomobject]@{
                        computerName = $ExpectedComputerName; machineGuid = ([guid]::NewGuid()).ToString()
                        timeZoneId = 'UTC'; windowsTimeState = 'Running'; windowsTimeStartMode = 'Auto'
                        timeSource = & $script:ClockTestTimeSource
                    }
                    timeSourceRuntime = [pscustomobject]@{ candidateIndex = 1; result = & $script:ClockTestRuntime }
                }
            }
            Mock Remove-PSSession { } -RemoveParameterType Session
            Mock Invoke-CtsClockGuestOperation { throw 'Diagnostic planning must not dispatch a clock write.' }

            $plan = Get-CtsGuestClockPlan -Definition $D -ToleranceMilliseconds 250

            @($plan.targets).Count | Should -Be $D.vm.count
            $plan.hostTimeHealth.source | Should -Be $Source
            $plan.hostTimeHealth.stratum | Should -Be $Stratum
            $plan.hostTimeHealth.status | Should -Match "Stratum: $Stratum"
            $plan.hostTimeHealth.externalAccuracyProven | Should -BeFalse
            Should -Invoke Invoke-CtsClockGuestOperation -Times 0 -Exactly
        }
    }

    It 'classifies native no-space leap status for <Case>' -ForEach @(
        @{
            Case = 'Hold with stale data'; Fault = 'hold'
            ExpectedFailure = 'Host Windows Time does not report a healthy synchronization state.'
        }
        @{
            Case = 'Sync with recent good data'; Fault = $null; ExpectedFailure = $null
        }
        @{
            Case = 'conflicting good-sync ages'; Fault = 'ambiguous-age'
            ExpectedFailure = 'Host Windows Time source or verbose status is missing, ambiguous, or cannot be interpreted.'
        }
    ) {
        InModuleScope CtsReliability -Parameters @{ Fault = $Fault; ExpectedFailure = $ExpectedFailure } {
            param($Fault, $ExpectedFailure)
            $script:ClockNativeStatusFault = $Fault
            Mock Get-CtsClockHostSyncAgeSeconds { param($ReportedAgeSeconds) $ReportedAgeSeconds }
            Mock w32tm.exe {
                $global:LASTEXITCODE = 0
                if ($args -contains '/source') { return $script:ClockTestHostSource }
                & $script:ClockTestHostStatus -Fault $script:ClockNativeStatusFault `
                    -VerboseStatus:($args -contains '/verbose') -NativeLeapIndicator
            }

            if ($ExpectedFailure) {
                { Get-CtsClockHostHealth -RequireHealthy } | Should -Throw -ExpectedMessage $ExpectedFailure
            } else {
                $health = Get-CtsClockHostHealth -RequireHealthy
                $health.source | Should -BeExactly $script:ClockTestHostSource
                $health.synchronizationState | Should -BeExactly 'Synchronized'
                $health.reason | Should -BeNullOrEmpty
            }
        }
    }

    It 'blocks <Case> W32Time query results before guest access' -ForEach @(
        @{
            Case = 'failed source query'; SourceExit = 1; SourceOutput = 'simulated query failure'
            StatusExit = 0; StatusOutput = "Leap Indicator: 0`nStratum: 3"
        }
        @{
            Case = 'unavailable status'; SourceExit = 0; SourceOutput = 'time.example'
            StatusExit = 0; StatusOutput = ''
        }
    ) {
        InModuleScope CtsReliability -Parameters @{
            D = $script:Definition; SourceExit = $SourceExit; SourceOutput = $SourceOutput
            StatusExit = $StatusExit; StatusOutput = $StatusOutput
        } {
            param($D, $SourceExit, $SourceOutput, $StatusExit, $StatusOutput)
            $script:ClockW32TimeFixture = @{
                SourceExit = $SourceExit; SourceOutput = $SourceOutput
                StatusExit = $StatusExit; StatusOutput = $StatusOutput
            }
            Mock Get-CtsClockHostIdentity {
                [pscustomobject]@{
                    name = 'HOST'; computerName = 'HOST'; machineUuid = 'HOST-UUID'
                    timeZoneId = 'UTC'; windowsTimeState = 'Running'; windowsTimeStartMode = 'Auto'
                }
            }
            Mock w32tm.exe {
                if ($args -contains '/source') {
                    $global:LASTEXITCODE = $script:ClockW32TimeFixture.SourceExit
                    return $script:ClockW32TimeFixture.SourceOutput
                }
                $global:LASTEXITCODE = $script:ClockW32TimeFixture.StatusExit
                $script:ClockW32TimeFixture.StatusOutput
            }
            Mock Get-CtsStoredCredential { throw 'W32Time query failure must precede stored credential access.' }
            Mock New-CtsGuestSession { throw 'W32Time health failure must precede guest access.' }

            { Get-CtsGuestClockPlan -Definition $D -ToleranceMilliseconds 250 } |
                Should -Throw '*Host Windows Time health is unavailable*'
            Should -Invoke Get-CtsStoredCredential -Times 0 -Exactly
            Should -Invoke New-CtsGuestSession -Times 0 -Exactly
        }
    }

    It 'refuses a plan with a missing declared VM or a mismatched approval hash' {
        InModuleScope CtsReliability -Parameters @{ D = $script:Definition; Root = $TestDrive } {
            param($D, $Root)
            $topology = Get-CtsLabTopology -Definition $D
            $targets = @($topology.Vms | ForEach-Object {
                [ordered]@{
                    vmName = $_.Name; vmId = ([guid]::NewGuid()).ToString()
                    guestComputerName = $_.ComputerName; guestMachineGuid = ([guid]::NewGuid()).ToString()
                }
            })
            $plan = [ordered]@{
                schema = 'ctsReliability.clockAlignmentPlan/1'; createdUtc = '2026-01-01T00:00:00Z'
                labId = $D.labId; toleranceMilliseconds = 250
                host = [ordered]@{ name = 'HOST'; computerName = 'HOST'; machineUuid = 'HOST-UUID' }
                hostTimeHealth = [ordered]@{ source = 'time.example' }; targets = @($targets | Select-Object -First ($targets.Count - 1))
            }
            $path = Join-Path $Root 'incomplete-plan.json'
            $saved = Save-CtsGuestClockPlan -Plan $plan -Path $path
            { Read-CtsApprovedClockPlan -PlanPath $path -ApprovedPlanSha256 $saved.ApprovalSha256 `
                -ToleranceMilliseconds 250 -Definition $D } | Should -Throw '*every declared lab VM*'
            { Read-CtsApprovedClockPlan -PlanPath $path -ApprovedPlanSha256 ('0' * 64) `
                -ToleranceMilliseconds 250 -Definition $D } | Should -Throw '*hash does not match*'
        }
    }

    It 'classifies a failed clock-command submission as unknown and does not retry' {
        InModuleScope CtsReliability {
            Mock Invoke-Command { throw 'simulated transport timeout' } -RemoveParameterType Session
            Mock Remove-Job { }
            $result = Invoke-CtsClockGuestOperation -GuestSession ([pscustomobject]@{ Session = [pscustomobject]@{} }) `
                -ExpectedComputerName 'CTSREL-A' -ExpectedMachineGuid 'machine-guid' -SetClock -TargetUtcTicks 638712864000000000
            $result.outcome | Should -Be 'Unknown'
            Should -Invoke Invoke-Command -Times 1 -Exactly
        }
    }

    It 'creates a one-shot apply claim and blocks a blind retry of the same plan' {
        InModuleScope CtsReliability -Parameters @{ Root = $TestDrive } {
            param($Root)
            $first = New-CtsClockApplyClaim -LabRoot $Root -PlanHash ('A' * 64)
            $first.State.status | Should -Be 'Applying'
            { New-CtsClockApplyClaim -LabRoot $Root -PlanHash ('A' * 64) } | Should -Throw '*outcome may be unknown*'
            { New-CtsClockApplyClaim -LabRoot $Root -PlanHash ('B' * 64) } | Should -Throw '*unresolved*'
        }
    }

    It 'retains an interrupted replacement marker and blocks repeat or competing claims' {
        InModuleScope CtsReliability -Parameters @{ Root = $TestDrive } {
            param($Root)
            $violations = @()
            Mock Write-CtsClockEvidence {
                param($Path, $Evidence, $Create)
                $marker = "$Path.$([guid]::NewGuid().ToString('N')).writing"
                [IO.File]::WriteAllText($marker, 'interrupted replacement')
                [IO.File]::Delete($Path)
                $script:ClockReplacementFailureFixture.marker = $marker
                $script:ClockReplacementFailureFixture.originalRemoved = -not [IO.File]::Exists($Path)
                if ($script:ClockReplacementFailureFixture.mode -eq 'nonterminating') {
                    Write-Error 'simulated non-terminating replacement failure'
                    return
                }
                throw 'simulated replacement failure after original removal'
            }

            foreach ($scenario in @(
                [pscustomobject]@{ Kind = 'repeat'; FailureMode = 'terminating'; RetryHash = 'A' * 64 }
                [pscustomobject]@{ Kind = 'competing'; FailureMode = 'nonterminating'; RetryHash = 'B' * 64 }
            )) {
                $labRoot = Join-Path $Root "replacement-$($scenario.Kind)"
                $claim = New-CtsClockApplyClaim -LabRoot $labRoot -PlanHash ('A' * 64)
                $script:ClockReplacementFailureFixture = @{
                    marker = $null; originalRemoved = $false; mode = $scenario.FailureMode
                }
                $previousErrorActionPreference = $ErrorActionPreference
                $updateFailed = $false
                try {
                    if ($scenario.FailureMode -eq 'nonterminating') { $ErrorActionPreference = 'Continue' }
                    Update-CtsClockApplyClaim -Claim $claim -Status 'Ready'
                } catch { $updateFailed = $true }
                finally { $ErrorActionPreference = $previousErrorActionPreference }

                if (-not $updateFailed) { $violations += "$($scenario.Kind) replacement failure was not surfaced" }
                if (-not $script:ClockReplacementFailureFixture.originalRemoved) {
                    $violations += "$($scenario.Kind) failure did not remove the original claim"
                }
                if (-not $script:ClockReplacementFailureFixture.marker -or
                    -not (Test-Path -LiteralPath $script:ClockReplacementFailureFixture.marker)) {
                    $violations += "$($scenario.Kind) failure did not retain the writing marker"
                }
                $retryBlocked = $false
                try { $null = New-CtsClockApplyClaim -LabRoot $labRoot -PlanHash $scenario.RetryHash }
                catch { $retryBlocked = $true }
                if (-not $retryBlocked) { $violations += "$($scenario.Kind) claim retry was allowed" }
            }

            ($violations -join '; ') | Should -BeNullOrEmpty
        }
    }

    It 'serializes clock operations and refuses malformed claims' {
        InModuleScope CtsReliability -Parameters @{ Root = $TestDrive } {
            param($Root)
            $root = Join-Path $Root 'lock-test'
            $lock = Enter-CtsClockOperation -LabRoot $root
            try { { Enter-CtsClockOperation -LabRoot $root } | Should -Throw '*operation lock*' }
            finally { $lock.Dispose() }
            $claimDirectory = Join-Path $root 'clock-alignment\claims'
            $null = New-Item -ItemType Directory -Path $claimDirectory -Force
            '{"status":"Ready"}' | Set-Content -LiteralPath (Join-Path $claimDirectory 'bad.json')
            { Assert-CtsClockNoUnresolvedClaim -LabRoot $root } | Should -Throw '*outcome is unknown*'
        }
    }

    It 'requires explicit apply on the exported mutation function' {
        { Set-CtsGuestClock -Definition $script:Definition -PlanPath 'unused' `
            -ApprovedPlanSha256 ('A' * 64) -ToleranceMilliseconds 250 -EvidencePath 'unused' } |
            Should -Throw '*explicit -Apply*'
    }

    It 'refuses an existing <Operation> evidence file under a caller Continue preference' -ForEach @(
        @{ Operation = 'apply' }
        @{ Operation = 'preTrafficCheck' }
    ) {
        InModuleScope CtsReliability -Parameters @{ D = $script:Definition; Root = $TestDrive; Operation = $Operation } {
            param($D, $Root, $Operation)
            $evidencePath = Join-Path $Root "existing-$Operation-evidence.json"
            # Known bytes: ASCII {"kept":1} followed by CR LF.
            $originalBytes = [byte[]](0x7B, 0x22, 0x6B, 0x65, 0x70, 0x74, 0x22, 0x3A, 0x31, 0x7D, 0x0D, 0x0A)
            [IO.File]::WriteAllBytes($evidencePath, $originalBytes)
            $script:ClockExistingEvidenceApproved = [pscustomobject]@{
                Hash = 'A' * 64
                Plan = [pscustomobject]@{
                    host = [pscustomobject]@{ name = 'HOST'; machineUuid = 'HOST-UUID' }
                    hostTimeHealth = [pscustomobject]@{ source = 'time.example' }
                    targets = @([pscustomobject]@{ vmName = 'ctsRel-A'; vmId = 'vm-id'; guestComputerName = 'CTSREL-A' })
                }
            }
            $script:ClockExistingEvidenceProbe = @{ returned = $false }
            Mock Read-CtsApprovedClockPlan { $script:ClockExistingEvidenceApproved }
            Mock Enter-CtsClockOperation { throw 'operation lock must not be requested' }
            Mock New-CtsClockApplyClaim { throw 'apply claim must not be created' }
            Mock Open-CtsApprovedClockTargets { throw 'guests must not be contacted' }
            Mock Invoke-CtsClockGuestOperation { throw 'guest clock must not be changed' }
            $common = @{
                Definition = $D; PlanPath = (Join-Path $Root 'unused-plan.json'); ApprovedPlanSha256 = 'A' * 64
                ToleranceMilliseconds = 250; EvidencePath = $evidencePath
            }
            $body = {
                param($Operation, $Common)
                $ErrorActionPreference = 'Continue'
                if ($Operation -eq 'apply') { $null = Set-CtsGuestClock @Common -Apply }
                else { $null = Test-CtsGuestClock @Common }
                $script:ClockExistingEvidenceProbe.returned = $true
            }
            # It runs inside try/catch, which makes statement-terminating errors abort the caller anyway; a nested
            # pipeline on the current runspace has no enclosing handler, so the caller's Continue preference applies.
            $failure = $null
            $nested = [powershell]::Create([System.Management.Automation.RunspaceMode]::CurrentRunspace)
            try {
                $null = $nested.AddScript('param($Body, $Operation, $Common) & $Body $Operation $Common').
                    AddArgument($body).AddArgument($Operation).AddArgument($common)
                try { $null = $nested.Invoke() } catch { $failure = $_.Exception.GetBaseException() }
            } finally { $nested.Dispose() }

            $script:ClockExistingEvidenceProbe.returned | Should -BeFalse
            $failure | Should -Not -BeNullOrEmpty
            $failure.Message | Should -BeExactly "Evidence file '$evidencePath' already exists; evidence is never overwritten."
            [BitConverter]::ToString([IO.File]::ReadAllBytes($evidencePath)) |
                Should -BeExactly ([BitConverter]::ToString($originalBytes))
            @(Get-ChildItem -LiteralPath $Root | Where-Object Name -like "existing-$Operation-evidence.json?*").Count | Should -Be 0
            Should -Invoke Enter-CtsClockOperation -Times 0 -Exactly
            Should -Invoke New-CtsClockApplyClaim -Times 0 -Exactly
            Should -Invoke Open-CtsApprovedClockTargets -Times 0 -Exactly
            Should -Invoke Invoke-CtsClockGuestOperation -Times 0 -Exactly
        }
    }

    It 'resolves relative plan and evidence paths against the PowerShell location' {
        InModuleScope CtsReliability -Parameters @{ D = $script:Definition; Root = $TestDrive } {
            param($D, $Root)
            $location = Join-Path $Root 'ps-location'
            $processDirectory = Join-Path $Root 'process-directory'
            $null = New-Item -ItemType Directory -Path $location, $processDirectory -Force
            $targets = @((Get-CtsLabTopology -Definition $D).Vms | ForEach-Object {
                [ordered]@{
                    vmName = $_.Name; vmId = ([guid]::NewGuid()).ToString()
                    guestComputerName = $_.ComputerName; guestMachineGuid = ([guid]::NewGuid()).ToString()
                }
            })
            $plan = [ordered]@{
                schema = 'ctsReliability.clockAlignmentPlan/1'; labId = $D.labId; toleranceMilliseconds = 250
                host = [ordered]@{ name = 'HOST'; machineUuid = 'HOST-UUID' }
                hostTimeHealth = [ordered]@{ source = 'time.example' }; targets = $targets
            }
            $planPath = Join-Path $location 'relative-plan.json'
            $evidencePath = Join-Path $location 'relative-evidence.json'
            $violations = @()
            $previousDirectory = [Environment]::CurrentDirectory
            Push-Location -LiteralPath $location
            try {
                [Environment]::CurrentDirectory = $processDirectory
                $saved = Save-CtsGuestClockPlan -Plan $plan -Path 'relative-plan.json'
                if ($saved.Path -cne $planPath) { $violations += "saved plan path was '$($saved.Path)'" }
                if (-not (Test-Path -LiteralPath $planPath -PathType Leaf)) { $violations += 'plan was not written at the PowerShell location' }
                try {
                    $approved = Read-CtsApprovedClockPlan -PlanPath 'relative-plan.json' -ApprovedPlanSha256 $saved.ApprovalSha256 `
                        -ToleranceMilliseconds 250 -Definition $D
                    if ($approved.Hash -cne $saved.ApprovalSha256.ToUpperInvariant()) { $violations += 'approved hash changed' }
                } catch { $violations += "relative plan read failed: $($_.Exception.Message)" }
                try {
                    Write-CtsClockEvidence -Path 'relative-evidence.json' -Evidence ([ordered]@{ status = 'Checking' }) -Create
                    Write-CtsClockEvidence -Path 'relative-evidence.json' -Evidence ([ordered]@{ status = 'Ready' })
                } catch { $violations += "relative evidence write failed: $($_.Exception.Message)" }
                if (-not (Test-Path -LiteralPath $evidencePath -PathType Leaf) -or
                    (Get-Content -LiteralPath $evidencePath -Raw | ConvertFrom-Json).status -cne 'Ready') {
                    $violations += 'evidence was not written at the PowerShell location'
                }
                $stray = @(Get-ChildItem -LiteralPath $processDirectory -Force | ForEach-Object Name)
                if ($stray.Count -gt 0) { $violations += "files written to the process directory: $($stray -join ', ')" }
                $unsaved = Save-CtsGuestClockPlan -Plan $plan
                if ($null -ne $unsaved.Path) { $violations += "unsaved plan path was '$($unsaved.Path)' instead of null" }
            } finally {
                [Environment]::CurrentDirectory = $previousDirectory
                Pop-Location
            }

            ($violations -join '; ') | Should -BeNullOrEmpty
        }
    }

    It 'retries transient <Kind> replacement contention in Write-CtsClockEvidence and succeeds when it clears' -ForEach @(
        @{ Kind = 'SharingViolation' }
        @{ Kind = 'AccessDenied' }
    ) {
        InModuleScope CtsReliability -Parameters @{ D = $script:Definition; Root = $TestDrive; Kind = $Kind } {
            param($D, $Root, $Kind)
            $dir = Join-Path $Root "evidence-retry-$Kind"
            $null = New-Item -ItemType Directory -Path $dir -Force
            $path = Join-Path $dir 'evidence.json'
            Write-CtsClockEvidence -Path $path -Evidence ([ordered]@{ status = 'Checking' }) -Create

            $script:RetryKind = $Kind
            $script:RetryTargetPath = $path
            $script:RetryLockStream = $null
            $script:ValidationCalls = 0
            try {
                if ($Kind -eq 'SharingViolation') {
                    # Hold a read handle without FileShare.Delete so File.Replace hits ERROR_SHARING_VIOLATION (0x80070020).
                    $script:RetryLockStream = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
                } else {
                    # ReadOnly target causes File.Replace to hit UnauthorizedAccessException (0x80070005).
                    [IO.File]::SetAttributes($path, [IO.FileAttributes]::ReadOnly)
                }

                # Deterministic validation hook: attempt 0 runs calls 3-4 under fault, then call 5 clears the fault for attempt 1.
                Mock Assert-CtsClockValidationEvidencePath {
                    param($Path, $Definition)
                    $script:ValidationCalls++
                    if ($script:ValidationCalls -eq 5) {
                        if ($script:RetryKind -eq 'SharingViolation') {
                            if ($script:RetryLockStream) {
                                $script:RetryLockStream.Dispose()
                                $script:RetryLockStream = $null
                            }
                        } else {
                            [IO.File]::SetAttributes($script:RetryTargetPath, [IO.FileAttributes]::Normal)
                        }
                    }
                    return $Path
                }

                Write-CtsClockEvidence -Path $path -Evidence ([ordered]@{ status = 'Ready' }) -ValidationDefinition $D
                $script:ValidationCalls | Should -Be 6
                (Get-Content -LiteralPath $path -Raw | ConvertFrom-Json).status | Should -BeExactly 'Ready'
                @(Get-ChildItem -LiteralPath $dir -Filter '*.writing' -File).Count | Should -Be 0
            } finally {
                if ($script:RetryLockStream) {
                    try { $script:RetryLockStream.Dispose() } catch {}
                    $script:RetryLockStream = $null
                }
                if (Test-Path -LiteralPath $path) {
                    try { [IO.File]::SetAttributes($path, [IO.FileAttributes]::Normal) } catch {}
                }
            }
        }
    }

    It 'fails closed and preserves the .writing file for Get-CtsClockClaims when Write-CtsClockEvidence retries are exhausted' {
        InModuleScope CtsReliability -Parameters @{ Root = $TestDrive } {
            param($Root)
            $labRoot = Join-Path $Root 'evidence-retry-exhausted'
            $claim = New-CtsClockApplyClaim -LabRoot $labRoot -PlanHash ('a' * 64)
            $claimsDir = Join-Path $labRoot 'clock-alignment\claims'
            $lockStream = [IO.File]::Open($claim.Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
            $watch = [Diagnostics.Stopwatch]::StartNew()
            try {
                { Update-CtsClockApplyClaim -Claim $claim -Status 'Ready' } | Should -Throw
                $watch.Stop()
            } finally {
                $lockStream.Dispose()
            }

            $watch.ElapsedMilliseconds | Should -BeGreaterOrEqual 200
            @(Get-ChildItem -LiteralPath $claimsDir -Filter '*.writing' -File).Count | Should -Be 1
            (Get-Content -LiteralPath $claim.Path -Raw | ConvertFrom-Json).status | Should -BeExactly 'Applying'
            { Get-CtsClockClaims -LabRoot $labRoot } | Should -Throw '*Interrupted clock claim replacement*leaves the apply outcome unknown*'
        }
    }

    It 'does not retry <Case> errors in Write-CtsClockEvidence' -ForEach @(
        @{ Case = 'non-transient IOException' }
        @{ Case = 'validation reparse-point' }
    ) {
        InModuleScope CtsReliability -Parameters @{ D = $script:Definition; Root = $TestDrive; Case = $Case } {
            param($D, $Root, $Case)
            $dir = Join-Path $Root ("evidence-no-retry-" + ($Case -replace '[^a-zA-Z0-9]+', '-'))
            $null = New-Item -ItemType Directory -Path $dir -Force
            $path = Join-Path $dir 'evidence.json'
            $script:ValidationCalls = 0
            $script:NoRetryCase = $Case
            Mock Assert-CtsClockValidationEvidencePath {
                param($Path, $Definition)
                $script:ValidationCalls++
                if ($script:ValidationCalls -eq 3) {
                    if ($script:NoRetryCase -eq 'validation reparse-point') {
                        throw 'Evidence path contains a reparse point.'
                    }
                    # Delete the temp file after write and before File.Move so Move throws FileNotFoundException (0x80070002, non-transient).
                    [IO.File]::Delete($Path)
                }
                return $Path
            }

            if ($Case -eq 'validation reparse-point') {
                { Write-CtsClockEvidence -Path $path -Evidence ([ordered]@{ status = 'Ready' }) -ValidationDefinition $D } |
                    Should -Throw '*reparse point*'
                $script:ValidationCalls | Should -Be 3
            } else {
                { Write-CtsClockEvidence -Path $path -Evidence ([ordered]@{ status = 'Ready' }) -ValidationDefinition $D } |
                    Should -Throw '*Could not find file*'
                $script:ValidationCalls | Should -Be 4
            }
        }
    }

    It 'blocks pre-traffic checks without a successful apply claim before contacting a guest' {
        InModuleScope CtsReliability -Parameters @{ D = $script:Definition; Root = $TestDrive } {
            param($D, $Root)
            $D = $D | ConvertTo-Json -Depth 10 | ConvertFrom-Json
            $D.labRoot = Join-Path $Root 'no-apply'
            $targets = @(Get-CtsLabTopology -Definition $D | ForEach-Object { $_.Vms } | ForEach-Object {
                [ordered]@{
                    vmName = $_.Name; vmId = ([guid]::NewGuid()).ToString()
                    guestComputerName = $_.ComputerName; guestMachineGuid = ([guid]::NewGuid()).ToString()
                }
            })
            $plan = [ordered]@{
                schema = 'ctsReliability.clockAlignmentPlan/1'; labId = $D.labId; toleranceMilliseconds = 250
                host = [ordered]@{ name = 'HOST'; machineUuid = 'HOST-UUID' }
                hostTimeHealth = [ordered]@{ source = 'time.example' }; targets = $targets
            }
            $planPath = Join-Path $Root 'pretraffic-plan.json'
            $saved = Save-CtsGuestClockPlan -Plan $plan -Path $planPath
            Mock Open-CtsApprovedClockTargets { throw 'must not contact guest' }
            $result = Test-CtsGuestClock -Definition $D -PlanPath $planPath `
                -ApprovedPlanSha256 $saved.ApprovalSha256 -ToleranceMilliseconds 250 `
                -EvidencePath (Join-Path $Root 'pretraffic-evidence.json')
            $result.status | Should -Be 'Blocked'
            $result.failure | Should -Match 'completed stability-checked apply'
            Should -Invoke Open-CtsApprovedClockTargets -Times 0
        }
    }

    It 'blocks readiness when host UTC progression disagrees with monotonic time between guests' {
        InModuleScope CtsReliability {
            $wallBase = [DateTimeOffset]::UtcNow.AddMilliseconds(-200)
            $tickBase = [Diagnostics.Stopwatch]::GetTimestamp() -
                [long][Math]::Round([Diagnostics.Stopwatch]::Frequency * 200.0 / 1000.0)
            $sampleTicks = [long][Math]::Round([Diagnostics.Stopwatch]::Frequency * 5.0 / 1000.0)
            $betweenTicks = [long][Math]::Round([Diagnostics.Stopwatch]::Frequency * 100.0 / 1000.0)
            $firstReceiveUtc = $wallBase
            $secondReceiveUtc = $wallBase.AddMilliseconds(-100)
            $targets = @(
                [pscustomobject]@{
                    Vm = [pscustomobject]@{ Name = 'ctsRel-A' }
                    Observation = [pscustomobject]@{
                        hostSendUtc = $firstReceiveUtc.AddMilliseconds(-5).ToString('o')
                        hostReceiveUtc = $firstReceiveUtc.ToString('o')
                        guestReceiveUtc = $firstReceiveUtc.AddMilliseconds(-5).ToString('o')
                        guestSendUtc = $firstReceiveUtc.ToString('o')
                        offsetMilliseconds = 0; uncertaintyMilliseconds = 32
                        hostSendMonotonicTimestamp = $tickBase - $sampleTicks
                        hostReceiveMonotonicTimestamp = $tickBase
                        monotonicHostMilliseconds = 5; monotonicGuestMilliseconds = 5
                    }
                }

                [pscustomobject]@{
                    Vm = [pscustomobject]@{ Name = 'ctsRel-B' }
                    Observation = [pscustomobject]@{
                        hostSendUtc = $secondReceiveUtc.AddMilliseconds(-5).ToString('o')
                        hostReceiveUtc = $secondReceiveUtc.ToString('o')
                        guestReceiveUtc = $wallBase.AddMilliseconds(95).ToString('o')
                        guestSendUtc = $wallBase.AddMilliseconds(100).ToString('o')
                        offsetMilliseconds = 200; uncertaintyMilliseconds = 32
                        hostSendMonotonicTimestamp = $tickBase + $betweenTicks - $sampleTicks
                        hostReceiveMonotonicTimestamp = $tickBase + $betweenTicks
                        monotonicHostMilliseconds = 5; monotonicGuestMilliseconds = 5
                    }
                }
            )

            $freshness = Test-CtsClockSampleFreshness -Targets $targets

            foreach ($target in $targets) {
                (Test-CtsClockWithinTolerance -OffsetMilliseconds $target.Observation.offsetMilliseconds `
                    -UncertaintyMilliseconds $target.Observation.uncertaintyMilliseconds `
                    -ToleranceMilliseconds 250) | Should -BeTrue
            }
            $freshness.sampleSpanPassed | Should -BeTrue
            $freshness.targets.Count | Should -Be 2
            $freshness.passed | Should -BeFalse
        }
    }

    It 'blocks readiness when host UTC steps before the final freshness decision' {
        InModuleScope CtsReliability {
            $sampleReceiveUtc = [DateTimeOffset]::UtcNow.AddMilliseconds(-200)
            $sampleReceiveTick = [Diagnostics.Stopwatch]::GetTimestamp() -
                [long][Math]::Round([Diagnostics.Stopwatch]::Frequency * 5.0 / 1000.0)
            $sampleTicks = [long][Math]::Round([Diagnostics.Stopwatch]::Frequency * 5.0 / 1000.0)
            $target = [pscustomobject]@{
                Vm = [pscustomobject]@{ Name = 'ctsRel-A' }
                Observation = [pscustomobject]@{
                    hostSendUtc = $sampleReceiveUtc.AddMilliseconds(-5).ToString('o')
                    hostReceiveUtc = $sampleReceiveUtc.ToString('o')
                    guestReceiveUtc = $sampleReceiveUtc.AddMilliseconds(-5).ToString('o')
                    guestSendUtc = $sampleReceiveUtc.ToString('o')
                    hostSendMonotonicTimestamp = $sampleReceiveTick - $sampleTicks
                    hostReceiveMonotonicTimestamp = $sampleReceiveTick
                    monotonicHostMilliseconds = 5; monotonicGuestMilliseconds = 5
                }
            }

            $freshness = Test-CtsClockSampleFreshness -Targets @($target)

            $freshness.targets[0].sampleAgeMilliseconds |
                Should -BeLessThan $script:CtsClockPreTrafficMaxSampleAgeMilliseconds
            $freshness.hostClockContinuityPassed | Should -BeFalse
            $freshness.passed | Should -BeFalse
            $freshness.reason | Should -Match 'Host UTC progression'
        }
    }

    It 'handles <Case> apply evidence safely' -ForEach @(
        @{ Case = 'successful'; ApplyOutcome = 'Completed'; ExpectedStatus = 'Ready'; ExpectedWrites = 2 }
        @{ Case = 'unknown'; ApplyOutcome = 'Unknown'; ExpectedStatus = 'Unknown'; ExpectedWrites = 1 }
        @{ Case = 'unsafe-immediate-after'; ApplyOutcome = 'Completed'; ExpectedStatus = $null; ExpectedWrites = 1 }
        @{ Case = 'orphaned-claim-update'; ApplyOutcome = 'Completed'; ExpectedStatus = 'Blocked'; ExpectedWrites = 0 }
        @{ Case = 'noncompliant-after'; ApplyOutcome = 'Completed'; ExpectedStatus = 'Unknown'; ExpectedWrites = 1 }
        @{ Case = 'host-before-write'; ApplyOutcome = 'Completed'; ExpectedStatus = 'Blocked'; ExpectedWrites = 0 }
        @{ Case = 'host-after-write'; ApplyOutcome = 'Completed'; ExpectedStatus = 'Unknown'; ExpectedWrites = 1 }
    ) {
        InModuleScope CtsReliability -Parameters @{
            D = $script:Definition; Root = $TestDrive; Case = $Case
            ApplyOutcome = $ApplyOutcome; ExpectedStatus = $ExpectedStatus; ExpectedWrites = $ExpectedWrites
        } {
            param($D, $Root, $Case, $ApplyOutcome, $ExpectedStatus, $ExpectedWrites)
            $D = $D | ConvertTo-Json -Depth 10 | ConvertFrom-Json
            $D.labRoot = Join-Path $Root "apply-$Case"
            $topology = Get-CtsLabTopology -Definition $D
            $hostIdentity = [pscustomobject]@{
                name = 'HOST'; machineUuid = 'HOST-UUID'; timeZoneId = 'UTC'
                windowsTimeState = 'Running'; windowsTimeStartMode = 'Auto'
            }
            $hostHealth = [pscustomobject]@{ source = $script:ClockTestHostSource }
            $targets = @($topology.Vms | ForEach-Object {
                [pscustomobject]@{
                    vmName = $_.Name; vmId = ([guid]::NewGuid()).ToString()
                    guestComputerName = $_.ComputerName; guestMachineGuid = ([guid]::NewGuid()).ToString()
                    timeZoneId = 'UTC'; windowsTimeState = 'Running'; windowsTimeStartMode = 'Auto'
                    hyperVTimeSyncEnabled = $true
                }
            })
            $plan = [ordered]@{
                schema = 'ctsReliability.clockAlignmentPlan/1'; labId = $D.labId; toleranceMilliseconds = 250
                host = $hostIdentity; hostTimeHealth = $hostHealth; targets = @($targets[1], $targets[0])
            }
            $contextTargets = @(for ($i = 0; $i -lt $topology.Vms.Count; $i++) {
                $target = $targets[$i]
                $sample = [pscustomobject]@{
                    offsetMilliseconds = 0; uncertaintyMilliseconds = 32
                    guestState = [pscustomobject]@{
                        computerName = $target.guestComputerName; machineGuid = $target.guestMachineGuid
                        timeZoneId = 'UTC'; windowsTimeState = 'Running'; windowsTimeStartMode = 'Auto'
                        timeSource = & $script:ClockTestTimeSource
                    }
                }
                [pscustomobject]@{
                    Vm = $topology.Vms[$i]; Live = [pscustomobject]@{ id = $target.vmId }
                    Approved = $target; Session = [pscustomobject]@{ Session = $null }; Observation = $sample
                }
            })
            $script:ClockFixtureContext = [pscustomobject]@{
                HostIdentity = $hostIdentity; HostHealth = $hostHealth; Targets = $contextTargets
            }
            $script:ClockFixtureOutcome = $ApplyOutcome
            $script:ClockFixtureCase = $Case
            $script:ClockObservationCount = 0
            $script:ClockMutationGuests = @()
            $script:ClockOpenTargetCount = 0
            $script:ClockApplyRecheckCount = 0
            Mock w32tm.exe {
                $global:LASTEXITCODE = 0
                if ($args -contains '/source') { return $script:ClockTestHostSource }
                $fault = if (
                    ($script:ClockFixtureCase -eq 'host-before-write' -and $script:ClockApplyRecheckCount -gt 0) -or
                    ($script:ClockFixtureCase -eq 'host-after-write' -and $script:ClockMutationGuests.Count -gt 0)
                ) { 'hold' }
                & $script:ClockTestHostStatus -Fault $fault -VerboseStatus:($args -contains '/verbose')
            }
            Mock Open-CtsApprovedClockTargets {
                $script:ClockOpenTargetCount++
                $script:ClockFixtureContext.HostHealth = Get-CtsClockHostHealth
                foreach ($target in $script:ClockFixtureContext.Targets) {
                    $receiveUtc = [DateTimeOffset]::UtcNow
                    $receiveTick = [Diagnostics.Stopwatch]::GetTimestamp()
                    $elapsedTicks = [long][Math]::Round([Diagnostics.Stopwatch]::Frequency * 5.0 / 1000.0)
                    $sendUtc = $receiveUtc.AddMilliseconds(-5)
                    $sendTick = $receiveTick - $elapsedTicks
                    $target.Observation = [pscustomobject]@{
                        hostSendUtc = $sendUtc.ToString('o')
                        hostReceiveUtc = $receiveUtc.ToString('o')
                        hostSendMonotonicTimestamp = $sendTick
                        hostReceiveMonotonicTimestamp = $receiveTick
                        guestReceiveUtc = $sendUtc.ToString('o')
                        guestSendUtc = $receiveUtc.ToString('o')
                        offsetMilliseconds = 0; uncertaintyMilliseconds = 32
                        networkDelayMilliseconds = 0; monotonicHostMilliseconds = 5
                        monotonicGuestMilliseconds = 5
                        guestState = $target.Observation.guestState
                    }
                }
                $script:ClockFixtureContext
            }
            Mock Get-CtsClockHostIdentity { $script:ClockFixtureContext.HostIdentity }
            Mock Get-CtsClockHyperVTarget {
                param($Vm, $ExpectedVmName)
                $script:ClockApplyRecheckCount++
                $t = @($script:ClockFixtureContext.Targets | Where-Object { $_.Vm.Name -eq $ExpectedVmName })[0]
                [pscustomobject]@{ id = $t.Live.id; timeSyncEnabled = $true }
            }
            Mock Invoke-CtsClockGuestOperation {
                param(
                    $GuestSession, $ExpectedComputerName, $ExpectedMachineGuid, $ExpectedTimeZoneId,
                    $ExpectedWindowsTimeState, $ExpectedWindowsTimeStartMode, $SetClock,
                    $TargetUtcTicks, $TimeoutSeconds
                )
                $script:ClockMutationGuests += $ExpectedComputerName
                [pscustomobject]@{ outcome = $script:ClockFixtureOutcome; reason = 'simulated uncertainty' }
            }
            Mock Get-CtsClockObservation {
                param($GuestSession, $ExpectedComputerName, $ExpectedMachineGuid, $TimeoutSeconds)
                $script:ClockObservationCount++
                $observation = @($script:ClockFixtureContext.Targets |
                    Where-Object { $_.Approved.guestComputerName -eq $ExpectedComputerName })[0].Observation
                if ($script:ClockFixtureCase -eq 'unsafe-immediate-after' -and $script:ClockObservationCount -eq 1) {
                    $unsafe = $observation | Select-Object *
                    $unsafe.offsetMilliseconds = 1000
                    return $unsafe
                }
                if ($script:ClockFixtureCase -eq 'noncompliant-after' -and $script:ClockObservationCount -eq 1) {
                    # The guest's Windows Time picked up an NTP provider after the correction.
                    $drifted = $observation | Select-Object *
                    $drifted.guestState = $observation.guestState | Select-Object *
                    $drifted.guestState.timeSource = & $script:ClockTestTimeSource
                    $drifted.guestState.timeSource.providers[0].localEnabled = 1
                    return $drifted
                }
                $observation
            }
            Mock Start-Sleep { }
            $planPath = Join-Path $Root "apply-plan-$Case.json"
            $saved = Save-CtsGuestClockPlan -Plan $plan -Path $planPath
            if ($Case -eq 'orphaned-claim-update') {
                $claimsDirectory = Join-Path $D.labRoot 'clock-alignment\claims'
                $null = New-Item -ItemType Directory -Path $claimsDirectory -Force
                $orphan = Join-Path $claimsDirectory (
                    "$($saved.ApprovalSha256.ToLowerInvariant()).json.00000000000000000000000000000000.writing"
                )
                [IO.File]::WriteAllText($orphan, '{"status":"Ready"')
            }
            $result = Set-CtsGuestClock -Definition $D -PlanPath $planPath -ApprovedPlanSha256 $saved.ApprovalSha256 `
                -ToleranceMilliseconds 250 -EvidencePath (Join-Path $Root "apply-evidence-$Case.json") -Apply
            if ($Case -eq 'orphaned-claim-update') {
                $violations = @()
                if ($result.status -ne 'Blocked') { $violations += "orphan artifact allowed status $($result.status)" }
                if ($script:ClockOpenTargetCount -ne 0) { $violations += 'guest targets were opened' }
                if ($script:ClockMutationGuests.Count -ne 0) { $violations += 'a clock write was attempted' }
                if (@($result.targets | Where-Object { $null -ne $_.before }).Count -ne 0) {
                    $violations += 'guest observation evidence was recorded before the claim check'
                }
                ($violations -join '; ') | Should -BeNullOrEmpty
            } elseif ($Case -eq 'unsafe-immediate-after') {
                $violations = @()
                if ($result.status -eq 'Ready') { $violations += 'unsafe immediate sample produced Ready' }
                if ($script:ClockMutationGuests.Count -ne 1) {
                    $violations += "mutation count was $($script:ClockMutationGuests.Count), expected 1"
                }
                if (@($result.targets | Where-Object vmName -CEQ 'ctsRel-A')[0].applyStatus -ne 'Applied') {
                    $violations += 'first guest correction was not recorded'
                }
                if (@($result.targets | Where-Object vmName -CEQ 'ctsRel-B')[0].applyStatus -ne 'Pending') {
                    $violations += 'second guest was mutated despite unsafe first-guest evidence'
                }
                ($violations -join '; ') | Should -BeNullOrEmpty
            } elseif ($Case -in 'host-before-write', 'host-after-write') {
                $persisted = Get-Content -LiteralPath (Join-Path $Root "apply-evidence-$Case.json") -Raw |
                    ConvertFrom-Json
                $claim = @(Get-CtsClockClaims -LabRoot $D.labRoot)
                $actual = @($result.status, $persisted.status, $script:ClockMutationGuests.Count, @($claim | Where-Object status -eq 'Ready').Count)
                if ($Case -eq 'host-before-write') {
                    $script:ClockApplyRecheckCount | Should -Be 1
                    $result.failure | Should -BeExactly 'Host Windows Time does not report a healthy synchronization state.'
                    Should -Invoke Invoke-CtsClockGuestOperation -Times $ExpectedWrites -Exactly -ParameterFilter { $SetClock }
                    $claimStatuses = ($claim | ForEach-Object status) -join ', '
                    "$($result.status)/$($persisted.status)/$($claim.Count)" | Should -Be "$ExpectedStatus/$ExpectedStatus/0" `
                        -Because "a known pre-submission rejection must leave no claim (claim statuses: $claimStatuses)"
                } else {
                    $result.status | Should -Be $ExpectedStatus -Because "result/evidence/writes/Ready claims: $($actual -join '/')"
                    $script:ClockMutationGuests[0] | Should -Be 'CTSREL-A'
                }
                $result.failure | Should -Match 'host|w32time'
                $persisted.status | Should -Be $result.status
                @($claim | Where-Object status -eq 'Ready').Count | Should -Be 0
                Should -Invoke Invoke-CtsClockGuestOperation -Times $ExpectedWrites -Exactly -ParameterFilter { $SetClock }
                return
            } else {
                $result.status | Should -Be $ExpectedStatus
            }
            if ($Case -eq 'noncompliant-after') {
                $result.failure | Should -Match "external time source configured: 'NtpClient'"
                @($result.targets | Where-Object vmName -CEQ 'ctsRel-B')[0].applyStatus | Should -Be 'Pending'
            }
            if ($Case -ne 'orphaned-claim-update') {
                foreach ($record in $result.targets) {
                    $record.before.guestState.computerName | Should -Be $record.guestComputerName
                }
            }
            Should -Invoke Invoke-CtsClockGuestOperation -Times $ExpectedWrites -Exactly
            if ($Case -eq 'orphaned-claim-update') { return }
            $check = Test-CtsGuestClock -Definition $D -PlanPath $planPath -ApprovedPlanSha256 $saved.ApprovalSha256 `
                -ToleranceMilliseconds 250 -EvidencePath (Join-Path $Root "check-evidence-$Case.json")
            if ($Case -eq 'successful') {
                $check.status | Should -Be 'Ready'
                @($check.targets).Count | Should -Be 2
            } else {
                $check.status | Should -Be 'Blocked'
                $check.failure | Should -Match 'unresolved'
            }
        }
    }

    It 'blocks apply before any SetClock call while the guest activation is <Activation>' -ForEach @(
        @{ Activation = 'PendingSameBoot' }
        @{ Activation = 'PendingRebooted' }
    ) {
        InModuleScope CtsReliability -Parameters @{ D = $script:Definition; Root = $TestDrive; Activation = $Activation } {
            param($D, $Root, $Activation)
            $D = $D | ConvertTo-Json -Depth 10 | ConvertFrom-Json
            $D.labRoot = Join-Path $Root "pending-apply-$Activation"
            $topology = Get-CtsLabTopology -Definition $D
            $script:ClockPendingActivation = $Activation
            $script:ClockPendingHost = [pscustomobject]@{
                name = 'HOST'; machineUuid = 'HOST-UUID'; timeZoneId = 'UTC'
                windowsTimeState = 'Running'; windowsTimeStartMode = 'Auto'
            }
            $script:ClockPendingTargets = @($topology.Vms | ForEach-Object {
                [pscustomobject]@{
                    vmName = $_.Name; vmId = ([guid]::NewGuid()).ToString()
                    guestComputerName = $_.ComputerName; guestMachineGuid = ([guid]::NewGuid()).ToString()
                    timeZoneId = 'UTC'; windowsTimeState = 'Running'; windowsTimeStartMode = 'Auto'
                    hyperVTimeSyncEnabled = $true
                }
            })
            $plan = [ordered]@{
                schema = 'ctsReliability.clockAlignmentPlan/1'; labId = $D.labId; toleranceMilliseconds = 250
                host = $script:ClockPendingHost; hostTimeHealth = [pscustomobject]@{ source = $script:ClockTestHostSource }
                targets = $script:ClockPendingTargets
            }
            Mock Get-CtsClockHostIdentity { $script:ClockPendingHost }
            . $script:ClockTestHealthyHostMock
            Mock Get-CtsStoredCredential { [pscredential]::new('ctsadmin', (ConvertTo-SecureString 'not-used' -AsPlainText -Force)) }
            Mock Get-CtsClockHyperVTarget {
                param($Vm, $ExpectedVmName)
                $t = @($script:ClockPendingTargets | Where-Object vmName -CEQ $ExpectedVmName)[0]
                [pscustomobject]@{ name = $ExpectedVmName; id = $t.vmId; timeSyncEnabled = $true }
            }
            Mock New-CtsGuestSession { [pscustomobject]@{ Session = $null } }
            Mock Get-CtsClockObservation {
                param($GuestSession, $ExpectedComputerName, $ExpectedMachineGuid, $TimeoutSeconds, $VerifyTimeSourceRuntime)
                $t = @($script:ClockPendingTargets | Where-Object guestComputerName -CEQ $ExpectedComputerName)[0]
                [pscustomobject]@{
                    offsetMilliseconds = 0; uncertaintyMilliseconds = 65
                    guestState = [pscustomobject]@{
                        computerName = $t.guestComputerName; machineGuid = $t.guestMachineGuid; timeZoneId = 'UTC'
                        windowsTimeState = 'Running'; windowsTimeStartMode = 'Auto'
                        timeSource = & $script:ClockTestTimeSource -Activation $script:ClockPendingActivation
                    }
                    timeSourceRuntime = [pscustomobject]@{ candidateIndex = 1; result = & $script:ClockTestRuntime }
                }
            }
            Mock Invoke-CtsClockGuestOperation { throw 'apply must not set a clock while an activation is pending' }
            Mock Remove-PSSession { } -RemoveParameterType Session
            $planPath = Join-Path $Root "pending-plan-$Activation.json"
            $saved = Save-CtsGuestClockPlan -Plan $plan -Path $planPath

            $result = Set-CtsGuestClock -Definition $D -PlanPath $planPath -ApprovedPlanSha256 $saved.ApprovalSha256 `
                -ToleranceMilliseconds 250 -EvidencePath (Join-Path $Root "pending-evidence-$Activation.json") -Apply
            $result.status | Should -Be 'Blocked'
            $result.failure | Should -BeLike "*activation is pending or unreadable ('$Activation')*"
            Should -Invoke Invoke-CtsClockGuestOperation -Times 0
        }
    }

    It 'blocks host time-zone or Windows Time policy drift' {
        InModuleScope CtsReliability {
            $approved = [pscustomobject]@{
                name = 'HOST'; machineUuid = 'HOST-UUID'; timeZoneId = 'UTC'
                windowsTimeState = 'Running'; windowsTimeStartMode = 'Auto'
            }
            $same = [pscustomobject]@{
                name = 'HOST'; machineUuid = 'HOST-UUID'; timeZoneId = 'UTC'
                windowsTimeState = 'Running'; windowsTimeStartMode = 'Auto'
            }
            { Assert-CtsClockHostPolicy -Current $same -Approved $approved } | Should -Not -Throw
            $changed = $same | Select-Object *
            $changed.timeZoneId = 'Pacific Standard Time'
            { Assert-CtsClockHostPolicy -Current $changed -Approved $approved } | Should -Throw '*policy changed*'
        }
    }
}

Describe 'Pre-traffic readiness over a sample burst' {
    BeforeAll {
        InModuleScope CtsReliability {
            # Drives the real Open-CtsApprovedClockTargets, sample burst and readiness decision. Only the host,
            # Hyper-V, credential, session and guest-invoke boundaries are mocked; delays are real sleeps.
            # Dot-source it inside InModuleScope so the mocks belong to the calling test.
            $script:ClockBurstFixture = {
                param(
                    [Parameter(Mandatory)]$Definition,
                    [Parameter(Mandatory)][string]$Root,
                    [Parameter(Mandatory)][string]$Name,
                    [ValidateSet('Ready', 'None', 'Unknown')][string]$LegacyClaim = 'Ready',
                    [ValidateSet('Valid', 'Missing', 'Malformed', 'Mismatch')][string]$Ownership = 'Valid',
                    [int]$ToleranceMilliseconds = 250,
                    [ValidateSet('Legacy', 'Baseline')][string]$Policy = 'Legacy',
                    [hashtable]$SessionDelay = @{},
                    # VM name -> per-candidate send-leg delays (ms), slept before the guest edges, so they
                    # raise that candidate's uncertainty. Setup is calls 1..N, the burst is calls N+1..2N.
                    [hashtable]$SetupDelay = @{},
                    [hashtable]$BurstDelay = @{},
                    [int]$CleanupDelay = 0,
                    # VM name -> fault applied to every burst call (or setup call for SetupFault).
                    [hashtable]$BurstFault = @{},
                    [hashtable]$SetupFault = @{},
                    [hashtable]$BurstOffset = @{},
                    [string]$CleanupFailVm,
                    [string]$HostChange,
                    [string]$HostHealthFault,
                    [hashtable]$FixedSample,
                    [switch]$CaptureWrites,
                    [int]$WriteDelay = 0,
                    [ValidateSet('PostBurst', 'Ready')][string]$WriteDelayOn = 'Ready',
                    [ValidateRange(2, 5)][int]$VmCount = 2
                )
                $fixtureDefinition = $Definition | ConvertTo-Json -Depth 10 | ConvertFrom-Json
                $fixtureDefinition.labRoot = Join-Path $Root "burst-$Name"
                $fixtureDefinition.vm.count = $VmCount
                $topology = Get-CtsLabTopology -Definition $fixtureDefinition -VmCount $VmCount
                $hostIdentity = [ordered]@{
                    name = 'HOST'; computerName = 'HOST'; machineUuid = 'HOST-UUID'; timeZoneId = 'UTC'
                    windowsTimeState = 'Running'; windowsTimeStartMode = 'Auto'
                }
                $planTargets = @($topology.Vms | ForEach-Object {
                    [ordered]@{
                        vmName = $_.Name; vmId = ([guid]::NewGuid()).ToString()
                        guestComputerName = $_.ComputerName; guestMachineGuid = ([guid]::NewGuid()).ToString()
                        timeZoneId = 'UTC'; windowsTimeState = 'Running'; windowsTimeStartMode = 'Auto'
                        hyperVTimeSyncEnabled = $true
                    }
                })
                $approvedByVm = @{}
                foreach ($target in $planTargets) { $approvedByVm[$target.vmName] = $target }

                $evidencePath = Join-Path $Root "burst-$Name-evidence.json"
                $invoke = @{
                    Definition = $fixtureDefinition; ToleranceMilliseconds = $ToleranceMilliseconds
                    EvidencePath = $evidencePath; TimeoutSeconds = 5
                }
                # Exercise the original read-only behavior on a pre-fix checkout, not a missing-switch error.
                if ($Policy -eq 'Baseline' -and (Get-Command Test-CtsGuestClock).Parameters.ContainsKey('Policy')) {
                    $invoke.Policy = $Policy
                }
                if ($LegacyClaim -ne 'Ready' -and $Ownership -ne 'Missing') {
                    foreach ($target in $planTargets) {
                        $id = $target.vmId
                        if ($target.vmName -ceq $planTargets[1].vmName) {
                            if ($Ownership -eq 'Malformed') { $id = 'not-a-guid' }
                            if ($Ownership -eq 'Mismatch') { $id = [guid]::NewGuid().ToString() }
                        }
                        Add-CtsOwnershipRecord -Definition $fixtureDefinition -Kind VM -Name $target.vmName -Id $id
                    }
                }
                if ($LegacyClaim -eq 'Ready') {
                    $plan = [ordered]@{
                        schema = 'ctsReliability.clockAlignmentPlan/1'; labId = $fixtureDefinition.labId
                        toleranceMilliseconds = $ToleranceMilliseconds; host = $hostIdentity
                        hostTimeHealth = [ordered]@{ source = $script:ClockTestHostSource }; targets = $planTargets
                    }
                    $invoke.PlanPath = Join-Path $Root "burst-$Name-plan.json"
                    $saved = Save-CtsGuestClockPlan -Plan $plan -Path $invoke.PlanPath
                    $invoke.ApprovedPlanSha256 = $saved.ApprovalSha256
                    $claim = New-CtsClockApplyClaim -LabRoot $fixtureDefinition.labRoot -PlanHash $saved.ApprovalSha256
                    Update-CtsClockApplyClaim -Claim $claim -Status 'Ready'
                } elseif ($LegacyClaim -eq 'Unknown') {
                    $claim = New-CtsClockApplyClaim -LabRoot $fixtureDefinition.labRoot -PlanHash ('a' * 64)
                    # Seed the completed historical record without a long atomic-replacement scratch path.
                    $claim.State.status = 'Unknown'
                    $claim.State.updatedUtc = [DateTimeOffset]::UtcNow.ToString('o')
                    $claim.State.reason = 'historical apply outcome'
                    $claim.State | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $claim.Path -Encoding UTF8
                }

                $script:ClockBurst = @{
                    Approved = $approvedByVm; HostIdentity = $hostIdentity
                    SessionDelay = $SessionDelay; SetupDelay = $SetupDelay; BurstDelay = $BurstDelay
                    CleanupDelay = $CleanupDelay; BurstFault = $BurstFault; SetupFault = $SetupFault
                    BurstOffset = $BurstOffset
                    CleanupFailVm = $CleanupFailVm; HostChange = $HostChange; HostHealthFault = $HostHealthFault; FixedSample = $FixedSample
                    WriteDelay = $WriteDelay; WriteDelayOn = $WriteDelayOn
                    GuestCalls = @{}; CallLog = [System.Collections.Generic.List[string]]::new()
                    OpenedSessions = [System.Collections.Generic.List[string]]::new()
                    SessionVmIds = [System.Collections.Generic.List[string]]::new()
                    RemovedSessions = [System.Collections.Generic.List[string]]::new()
                    Writes = [System.Collections.Generic.List[object]]::new()
                    HostIdentityCalls = 0; HostHealthCalls = 0; WriteDelays = 0
                    EvidencePath = $evidencePath; Invoke = $invoke
                }

                Mock Get-CtsClockHostIdentity {
                    $f = $script:ClockBurst
                    $f.HostIdentityCalls++
                    $current = [pscustomobject]$f.HostIdentity
                    # Open-CtsApprovedClockTargets reads host identity twice; the third read is the post-burst bracket.
                    if ($f.HostChange -eq 'identity' -and $f.HostIdentityCalls -ge 3) { $current.machineUuid = 'OTHER-HOST-UUID' }
                    $current
                }
                Mock w32tm.exe {
                    $f = $script:ClockBurst
                    $global:LASTEXITCODE = 0
                    if ($args -contains '/source') {
                        $f.HostHealthCalls++
                        if ($f.HostChange -eq 'source' -and $f.HostHealthCalls -ge 3) { return 'other.example' }
                        return $script:ClockTestHostSource
                    }
                    if ($f.HostHealthFault -eq 'status-exit') {
                        $global:LASTEXITCODE = 5
                        return 'simulated status query failure'
                    }
                    $source = if ($f.HostChange -eq 'source' -and $f.HostHealthCalls -ge 3) {
                        'other.example'
                    } else {
                        $script:ClockTestHostSource
                    }
                    $fault = $f.HostHealthFault
                    if ($f.HostChange -eq 'health' -and $f.HostHealthCalls -ge 3) { $fault = 'hold' }
                    & $script:ClockTestHostStatus -Source $source -Fault $fault -VerboseStatus:($args -contains '/verbose')
                }
                Mock Get-CtsStoredCredential {
                    [pscredential]::new('ctsadmin', (ConvertTo-SecureString 'not-used' -AsPlainText -Force))
                }
                Mock Get-CtsClockHyperVTarget {
                    param($Vm, $ExpectedVmName)
                    $id = $script:ClockBurst.Approved[$ExpectedVmName].vmId
                    [pscustomobject]@{
                        name = $ExpectedVmName; id = $id; state = 'Running'
                        timeSyncEnabled = $true; timeSyncStatus = 'OK'
                        vm = [pscustomobject]@{ Name = $ExpectedVmName; Id = [guid]$id; State = 'Running' }
                    }
                }
                Mock New-PSSession {
                    param($VMName, $VMId)
                    $f = $script:ClockBurst
                    $name = $VMName
                    if ($VMId) {
                        $ids = @($VMId)
                        if ($ids.Count -ne 1 -or $ids[0] -eq [guid]::Empty) { throw 'Mock expected one nonempty VM ID.' }
                        $id = [guid]$ids[0]
                        $f.SessionVmIds.Add($id.ToString())
                        $name = @($f.Approved.Keys | Where-Object { [guid]$f.Approved[$_].vmId -eq $id })[0]
                    }
                    if (-not $name) { throw 'Mock received an invalid session target.' }
                    $f.OpenedSessions.Add($name)
                    [pscustomobject]@{ VmName = $name }
                }
                if ($LegacyClaim -eq 'Ready') {
                    Mock New-CtsGuestSession {
                        param($VMName, $Channel, $Credential, $ComputerName, $LogPath)
                        $f = $script:ClockBurst
                        if ($f.SessionDelay[$VMName]) { Start-Sleep -Milliseconds $f.SessionDelay[$VMName] }
                        $f.OpenedSessions.Add($VMName)
                        [pscustomobject]@{ VmName = $VMName; Session = [pscustomobject]@{ VmName = $VMName } }
                    }
                }
                Mock Remove-PSSession {
                    param($Session)
                    $f = $script:ClockBurst
                    $f.RemovedSessions.Add([string]$Session.VmName)
                    if ($f.CleanupDelay -gt 0) { Start-Sleep -Milliseconds $f.CleanupDelay }
                    if ($f.CleanupFailVm -and $Session.VmName -ceq $f.CleanupFailVm) { throw 'simulated close failure on a broken session' }
                } -RemoveParameterType Session
                Mock Invoke-CtsClockGuestOperation {
                    param(
                        $GuestSession, $ExpectedComputerName, $ExpectedMachineGuid, $ExpectedTimeZoneId,
                        $ExpectedWindowsTimeState, $ExpectedWindowsTimeStartMode, $SetClock,
                        $TargetUtcTicks, $VerifyTimeSourceRuntime, $TimeoutSeconds
                    )
                    $f = $script:ClockBurst
                    $vmName = $GuestSession.VmName
                    $f.GuestCalls[$vmName]++
                    $count = $script:CtsClockObservationSampleCount
                    $phase = if ($f.GuestCalls[$vmName] -le $count) { 'setup' } else { 'burst' }
                    $index = ($f.GuestCalls[$vmName] - 1) % $count
                    $f.CallLog.Add("${vmName}:$phase")
                    $delays = if ($phase -eq 'setup') { $f.SetupDelay[$vmName] } else { $f.BurstDelay[$vmName] }
                    if ($delays -and $delays[$index]) { Start-Sleep -Milliseconds $delays[$index] }
                    $fault = if ($phase -eq 'burst') { $f.BurstFault[$vmName] } else { $f.SetupFault[$vmName] }
                    if ($fault -is [array]) { $fault = $fault[$index] }
                    if ($fault -eq 'broken') { throw "simulated broken PowerShell Direct session for '$vmName'" }
                    $approved = $f.Approved[$vmName]
                    $beforeTick = [Diagnostics.Stopwatch]::GetTimestamp()
                    $beforeUtc = [DateTimeOffset]::UtcNow
                    $afterTick = [Diagnostics.Stopwatch]::GetTimestamp()
                    $afterUtc = [DateTimeOffset]::UtcNow
                    if ($phase -eq 'burst' -and $f.BurstOffset[$vmName]) {
                        $offset = $f.BurstOffset[$vmName][$index]
                        $beforeUtc = $beforeUtc.AddMilliseconds($offset)
                        $afterUtc = $afterUtc.AddMilliseconds($offset)
                    }
                    $guestMonotonic = ($afterTick - $beforeTick) * 1000.0 / [Diagnostics.Stopwatch]::Frequency
                    if ($fault -eq 'restarted') { $guestMonotonic += 1000 }
                    $activation = if ($fault -like 'Pending*') { $fault } else { 'None' }
                    $timeSource = & $script:ClockTestTimeSource -Activation $activation
                    if ($fault -eq 'ntp') { $timeSource.providers[0].localEnabled = 1 }
                    $state = {
                        param($Utc)
                        [pscustomobject]@{
                            computerName = if ($fault -eq 'computerName') { 'OTHER-GUEST' } else { $approved.guestComputerName }
                            machineGuid = if ($fault -eq 'machineGuid') { ([guid]::NewGuid()).ToString() } else { $approved.guestMachineGuid }
                            timeZoneId = if ($fault -eq 'timeZone') { 'Pacific Standard Time' } else { 'UTC' }
                            windowsTimeState = 'Running'; windowsTimeStartMode = 'Auto'; utc = $Utc.ToString('o')
                            timeSource = $timeSource
                        }
                    }
                    $data = [pscustomobject]@{
                        before = (& $state $beforeUtc); after = (& $state $afterUtc)
                        monotonicGuestMilliseconds = $guestMonotonic
                    }
                    if ($fault -eq 'missingMonotonic') { $data.PSObject.Properties.Remove('monotonicGuestMilliseconds') }
                    if ($VerifyTimeSourceRuntime) {
                        $runtime = & $script:ClockTestRuntime
                        if ($fault -eq 'runtimeFailed') {
                            $runtime.source = 'time.windows.com,0x9'; $runtime.passed = $false
                            $runtime.problems = @("the running time source is 'time.windows.com,0x9', not 'VM IC Time Synchronization Provider'")
                        }
                        $data | Add-Member -NotePropertyName timeSourceRuntime -NotePropertyValue $runtime
                    }
                    [pscustomobject]@{ outcome = 'Completed'; data = $data }
                }
                if ($FixedSample) {
                    # Fixed offset and uncertainty make the drift-budget boundary deterministic; timestamps stay real.
                    Mock Get-CtsClockObservation {
                        param($GuestSession, $ExpectedComputerName, $ExpectedMachineGuid, $TimeoutSeconds, $VerifyTimeSourceRuntime)
                        $f = $script:ClockBurst
                        $vmName = $GuestSession.VmName
                        $f.GuestCalls[$vmName]++
                        # One call per observation here: the first is setup, the second the burst.
                        $f.CallLog.Add("${vmName}:$(if ($f.GuestCalls[$vmName] -eq 1) { 'setup' } else { 'burst' })")
                        $approved = $f.Approved[$vmName]
                        $sendTick = [Diagnostics.Stopwatch]::GetTimestamp()
                        $sendUtc = [DateTimeOffset]::UtcNow
                        $receiveTick = [Diagnostics.Stopwatch]::GetTimestamp()
                        $receiveUtc = [DateTimeOffset]::UtcNow
                        [pscustomobject]@{
                            hostSendUtc = $sendUtc.ToString('o'); hostReceiveUtc = $receiveUtc.ToString('o')
                            hostSendMonotonicTimestamp = $sendTick; hostReceiveMonotonicTimestamp = $receiveTick
                            guestReceiveUtc = $sendUtc.ToString('o'); guestSendUtc = $receiveUtc.ToString('o')
                            offsetMilliseconds = $f.FixedSample[$vmName].Offset
                            uncertaintyMilliseconds = $f.FixedSample[$vmName].Uncertainty
                            networkDelayMilliseconds = 0
                            monotonicHostMilliseconds = ($receiveTick - $sendTick) * 1000.0 / [Diagnostics.Stopwatch]::Frequency
                            monotonicGuestMilliseconds = ($receiveUtc - $sendUtc).TotalMilliseconds
                            guestState = [pscustomobject]@{
                                computerName = $approved.guestComputerName; machineGuid = $approved.guestMachineGuid
                                timeZoneId = 'UTC'; windowsTimeState = 'Running'; windowsTimeStartMode = 'Auto'
                                timeSource = & $script:ClockTestTimeSource
                            }
                            timeSourceRuntime = if ($VerifyTimeSourceRuntime) {
                                [pscustomobject]@{ candidateIndex = 1; result = & $script:ClockTestRuntime }
                            } else { $null }
                        }
                    }
                }
                if ($CaptureWrites) {
                    # Records each persisted status in order instead of writing the file.
                    Mock Write-CtsClockEvidence {
                        param($Path, $Evidence, $Create)
                        $f = $script:ClockBurst
                        $f.Writes.Add([pscustomobject]@{ status = [string]$Evidence.status; failure = [string]$Evidence['failure'] })
                        $postBurst = -not $Create -and @($Evidence.targets).Count -gt 0
                        if ($f.WriteDelay -gt 0 -and $postBurst -and
                            ($f.WriteDelayOn -eq 'PostBurst' -or $Evidence.status -eq 'Ready')) {
                            $f.WriteDelays++
                            Start-Sleep -Milliseconds $f.WriteDelay
                        }
                    }
                }
            }

            # Every observation takes CtsClockObservationSampleCount guest calls: all setup calls, then the burst.
            $script:ClockBurstExpectedLog = {
                param([string[]]$Vms = @('ctsRel-A', 'ctsRel-B'))
                foreach ($phase in 'setup', 'burst') {
                    foreach ($vm in $Vms) {
                        for ($i = 0; $i -lt $script:CtsClockObservationSampleCount; $i++) { "${vm}:$phase" }
                    }
                }
            }
            $script:ClockBurstTarget = {
                param($Evidence, [string]$VmName)
                @($Evidence.targets | Where-Object vmName -CEQ $VmName)[0]
            }
        }
    }

    It 'baseline accepts inclusive <Offset> ms without adding uncertainty, drift or decision age' -ForEach @(
        @{ Offset = 1000 }, @{ Offset = -1000 }
    ) {
        InModuleScope CtsReliability -Parameters @{ D = $script:Definition; Root = $TestDrive; Offset = $Offset } {
            param($D, $Root, $Offset)
            . $script:ClockBurstFixture -Definition $D -Root $Root -Name "baseline-boundary-$Offset" `
                -LegacyClaim None -Policy Baseline -ToleranceMilliseconds 1000 -HostHealthFault hold `
                -CaptureWrites -CleanupDelay 2600 -FixedSample @{
                    'ctsRel-A' = @{ Offset = $Offset; Uncertainty = 9000 }
                    'ctsRel-B' = @{ Offset = 0; Uncertainty = 9000 }
                }
            Mock Set-CtsGuestClock { throw 'Baseline must never set a clock' }
            Mock New-CtsClockApplyClaim { throw 'Baseline must never create an apply claim' }
            $invoke = $script:ClockBurst.Invoke
            $result = Test-CtsGuestClock @invoke
            $result.status | Should -BeIn @('Ready', 'ReadyWithWarnings')
            @($result.targets | Where-Object { $_.passed -eq $false }).Count | Should -Be 0
            @($result.targets | Where-Object measurementStatus -EQ Available).Count | Should -Be 2
            $result.targets[0].sample.offsetMilliseconds | Should -Be $Offset
            $result.targets[0].identity.verified | Should -BeTrue
            Should -Invoke Set-CtsGuestClock -Times 0
            Should -Invoke New-CtsClockApplyClaim -Times 0
        }
    }

    It 'baseline blocks a confirmed <Offset> ms offset even when another candidate is aligned' -ForEach @(
        @{ Offset = 1200 }, @{ Offset = -1200 }
    ) {
        InModuleScope CtsReliability -Parameters @{ D = $script:Definition; Root = $TestDrive; Offset = $Offset } {
            param($D, $Root, $Offset)
            . $script:ClockBurstFixture -Definition $D -Root $Root -Name "baseline-exceeded-$Offset" `
                -LegacyClaim None -Policy Baseline -ToleranceMilliseconds 1000 -CaptureWrites `
                -BurstDelay @{ 'ctsRel-A' = @(150, 0, 0) } `
                -BurstOffset @{ 'ctsRel-A' = @($Offset, 0, 0) }
            $invoke = $script:ClockBurst.Invoke
            $result = Test-CtsGuestClock @invoke
            $result.status | Should -Be 'Blocked'
            $target = & $script:ClockBurstTarget $result 'ctsRel-A'
            $target.passed | Should -BeFalse
            @($target.sample.candidates | Where-Object {
                [math]::Abs($_.offsetMilliseconds) -gt 1000
            }).Count | Should -BeGreaterThan 0
        }
    }

    It 'baseline rejects the first fractional value outside the boundary: <Offset> ms' -ForEach @(
        @{ Offset = 1000.001 }, @{ Offset = -1000.001 }
    ) {
        InModuleScope CtsReliability -Parameters @{ D = $script:Definition; Root = $TestDrive; Offset = $Offset } {
            param($D, $Root, $Offset)
            . $script:ClockBurstFixture -Definition $D -Root $Root -Name "baseline-fraction-$Offset" `
                -LegacyClaim None -Policy Baseline -ToleranceMilliseconds 1000 -CaptureWrites -FixedSample @{
                    'ctsRel-A' = @{ Offset = $Offset; Uncertainty = 0 }
                    'ctsRel-B' = @{ Offset = 0; Uncertainty = 0 }
                }
            $invoke = $script:ClockBurst.Invoke
            $result = Test-CtsGuestClock @invoke
            $result.status | Should -Be 'Blocked'
            $result.targets[0].passed | Should -BeFalse
        }
    }

    It 'baseline does not require successful external host NTP diagnostics' {
        InModuleScope CtsReliability -Parameters @{ D = $script:Definition; Root = $TestDrive } {
            param($D, $Root)
            . $script:ClockBurstFixture -Definition $D -Root $Root -Name baseline-host-query-unavailable `
                -LegacyClaim None -Policy Baseline -ToleranceMilliseconds 1000 -CaptureWrites -HostHealthFault status-exit
            $invoke = $script:ClockBurst.Invoke
            $result = Test-CtsGuestClock @invoke
            $result.status | Should -BeIn @('Ready', 'ReadyWithWarnings')
            $result.hostTimeHealth.synchronizationState | Should -Be 'Unavailable'
            @($result.targets | Where-Object measurementStatus -EQ Available).Count | Should -Be 2
        }
    }

    It 'baseline keeps slow but usable observations instead of enforcing the legacy 510 ms span' {
        InModuleScope CtsReliability -Parameters @{ D = $script:Definition; Root = $TestDrive } {
            param($D, $Root)
            . $script:ClockBurstFixture -Definition $D -Root $Root -Name baseline-slow `
                -LegacyClaim None -Policy Baseline -ToleranceMilliseconds 1000 -CaptureWrites `
                -BurstDelay @{ 'ctsRel-A' = @(220, 220, 220); 'ctsRel-B' = @(220, 220, 220) }
            $invoke = $script:ClockBurst.Invoke
            $result = Test-CtsGuestClock @invoke
            $result.status | Should -BeIn @('Ready', 'ReadyWithWarnings')
            @($result.targets | Where-Object measurementStatus -EQ Available).Count | Should -Be 2
            @($result.targets | Where-Object { $_.passed -eq $false }).Count | Should -Be 0
        }
    }

    It 'baseline treats <Case> timing inconsistency as warning without inventing alignment' -ForEach @(
        @{ Case = 'one inconsistent candidate'; Faults = @('restarted', '', ''); Available = $true }
        @{ Case = 'all unavailable candidates'; Faults = @('restarted', 'restarted', 'restarted'); Available = $false }
        @{ Case = 'missing monotonic evidence'; Faults = @('missingMonotonic', 'missingMonotonic', 'missingMonotonic'); Available = $false }
    ) {
        InModuleScope CtsReliability -Parameters @{
            D = $script:Definition; Root = $TestDrive; Case = $Case; Faults = $Faults; Available = $Available
        } {
            param($D, $Root, $Case, $Faults, $Available)
            . $script:ClockBurstFixture -Definition $D -Root $Root -Name ($Case -replace ' ', '-') `
                -LegacyClaim None -Policy Baseline -ToleranceMilliseconds 1000 -CaptureWrites `
                -BurstFault @{ 'ctsRel-A' = $Faults; 'ctsRel-B' = $Faults }
            $invoke = $script:ClockBurst.Invoke
            $result = Test-CtsGuestClock @invoke
            $result.status | Should -Be 'ReadyWithWarnings'
            foreach ($target in $result.targets) {
                $target.identity.verified | Should -BeTrue
                $target.identity.vmId | Should -Be $script:ClockBurst.Approved[$target.vmName].vmId
                if ($Available) {
                    $target.measurementStatus | Should -Be 'Available'
                } else {
                    $target.measurementStatus | Should -Be 'Unavailable'
                    $target.passed | Should -Not -BeTrue
                    $target.sample.offsetMilliseconds | Should -BeNullOrEmpty
                }
            }
        }
    }

    It 'baseline retains all raw candidates and warnings through real evidence replacement: <Case>' -ForEach @(
        @{ Case = 'only first available'; Faults = @('', 'restarted', 'missingMonotonic'); AvailableIndex = 0 }
        @{ Case = 'only middle available'; Faults = @('restarted', '', 'missingMonotonic'); AvailableIndex = 1 }
        @{ Case = 'only last available'; Faults = @('restarted', 'missingMonotonic', ''); AvailableIndex = 2 }
        @{ Case = 'none available'; Faults = @('restarted', 'missingMonotonic', 'restarted'); AvailableIndex = -1 }
    ) {
        InModuleScope CtsReliability -Parameters @{
            D = $script:Definition; Root = $TestDrive; Case = $Case; Faults = $Faults; AvailableIndex = $AvailableIndex
        } {
            param($D, $Root, $Case, $Faults, $AvailableIndex)
            . $script:ClockBurstFixture -Definition $D -Root $Root -Name ($Case -replace ' ', '-') `
                -LegacyClaim None -Policy Baseline -ToleranceMilliseconds 1000 `
                -BurstFault @{ 'ctsRel-A' = $Faults; 'ctsRel-B' = $Faults }
            $invoke = $script:ClockBurst.Invoke
            $result = Test-CtsGuestClock @invoke
            $persisted = Get-Content -LiteralPath $script:ClockBurst.EvidencePath -Raw | ConvertFrom-Json

            foreach ($evidence in @($result, $persisted)) {
                $evidence.status | Should -Be 'ReadyWithWarnings'
                @($evidence.warnings).Count | Should -BeGreaterThan 0
                @($evidence.targets).Count | Should -Be 2
                foreach ($target in $evidence.targets) {
                    $target.identity.verified | Should -BeTrue
                    $raw = @(Get-CtsTsProp $target.sample 'candidates')
                    $raw.Count | Should -Be 3 -Because 'selection must retain every raw timing candidate'
                    @($target.warnings).Count | Should -BeGreaterThan 0
                    for ($index = 0; $index -lt 3; $index++) {
                        $candidate = $raw[$index]
                        $candidate.guestReceiveUtc | Should -Not -BeNullOrEmpty
                        $candidate.guestSendUtc | Should -Not -BeNullOrEmpty
                        $candidate.guestState.computerName | Should -Be $target.guestComputerName
                        if ($index -eq $AvailableIndex) {
                            $candidate.measurementStatus | Should -Be 'Available'
                            $candidate.offsetMilliseconds | Should -Not -BeNullOrEmpty
                        } else {
                            $candidate.measurementStatus | Should -Be 'Unavailable'
                            $candidate.offsetMilliseconds | Should -BeNullOrEmpty
                            $candidate.reason | Should -Not -BeNullOrEmpty
                            if ($Faults[$index] -eq 'missingMonotonic') {
                                $candidate.monotonicGuestMilliseconds | Should -BeNullOrEmpty
                            } else {
                                $candidate.monotonicGuestMilliseconds | Should -BeGreaterThan 999
                            }
                        }
                    }
                    if ($AvailableIndex -lt 0) {
                        $target.measurementStatus | Should -Be 'Unavailable'
                        $target.passed | Should -BeNullOrEmpty
                        $target.sample.offsetMilliseconds | Should -BeNullOrEmpty
                    } else {
                        $target.measurementStatus | Should -Be 'Available'
                        $target.passed | Should -BeTrue
                        $target.sample.guestReceiveUtc | Should -Be $raw[$AvailableIndex].guestReceiveUtc
                    }
                }
            }
            $result.policy | Should -Be 'Baseline'
            $persisted.policy | Should -Be 'Baseline'
            ([DateTimeOffset]$persisted.createdUtc).UtcDateTime.Ticks | Should -Be ([DateTimeOffset]$result.createdUtc).UtcDateTime.Ticks
            $persisted.targets[0].identity.vmId | Should -Be $result.targets[0].identity.vmId
            @(Get-ChildItem -LiteralPath $Root -Filter '*.writing' -File).Count | Should -Be 0
        }
    }

    It 'baseline does not downgrade <Fault> to a timing warning' -ForEach @(
        @{ Fault = 'computerName' }, @{ Fault = 'machineGuid' }, @{ Fault = 'timeZone' },
        @{ Fault = 'ntp' }, @{ Fault = 'runtimeFailed' }, @{ Fault = 'broken' }
    ) {
        InModuleScope CtsReliability -Parameters @{ D = $script:Definition; Root = $TestDrive; Fault = $Fault } {
            param($D, $Root, $Fault)
            $setupFault = @{}
            if ($Fault -eq 'runtimeFailed') { $setupFault['ctsRel-A'] = $Fault }
            . $script:ClockBurstFixture -Definition $D -Root $Root -Name "baseline-failure-$Fault" `
                -LegacyClaim None -Policy Baseline -ToleranceMilliseconds 1000 -CaptureWrites `
                -BurstFault @{ 'ctsRel-A' = $Fault } -SetupFault $setupFault
            $invoke = $script:ClockBurst.Invoke
            $result = Test-CtsGuestClock @invoke
            $result.status | Should -BeIn @('Blocked', 'Unknown')
            $result.failure | Should -Not -BeNullOrEmpty
        }
    }

    It 'baseline preserves Unknown when evidence persistence fails' {
        InModuleScope CtsReliability -Parameters @{ D = $script:Definition; Root = $TestDrive } {
            param($D, $Root)
            . $script:ClockBurstFixture -Definition $D -Root $Root -Name baseline-evidence-write `
                -LegacyClaim None -Policy Baseline -ToleranceMilliseconds 1000 -CaptureWrites
            Mock Write-CtsClockEvidence {
                param($Path, $Evidence, $Create)
                if (-not $Create) { throw 'simulated evidence persistence failure' }
            }
            $invoke = $script:ClockBurst.Invoke
            $result = Test-CtsGuestClock @invoke
            $result.status | Should -Be 'Unknown'
            $result.failure | Should -Match 'evidence persistence failure'
        }
    }

    It 'baseline round-three retains the completed A burst when the B burst fails' {
        InModuleScope CtsReliability -Parameters @{ D = $script:Definition; Root = $TestDrive } {
            param($D, $Root)
            . $script:ClockBurstFixture -Definition $D -Root $Root -Name partial-burst `
                -LegacyClaim None -Policy Baseline -ToleranceMilliseconds 1000 `
                -BurstFault @{ 'ctsRel-A' = @('', 'restarted', ''); 'ctsRel-B' = 'broken' }
            $invoke = $script:ClockBurst.Invoke
            $result = Test-CtsGuestClock @invoke
            $persisted = Get-Content -LiteralPath $invoke.EvidencePath -Raw | ConvertFrom-Json

            @($script:ClockBurst.CallLog) | Should -Be (@(& $script:ClockBurstExpectedLog)[0..9])
            @($script:ClockBurst.RemovedSessions | Sort-Object) | Should -Be @('ctsRel-A', 'ctsRel-B')
            foreach ($evidence in @($result, $persisted)) {
                $evidence.status | Should -Be 'Blocked'
                $evidence.failure | Should -Match "simulated broken PowerShell Direct session for 'ctsRel-B'"
                $a = & $script:ClockBurstTarget $evidence 'ctsRel-A'
                $a.identity.verified | Should -BeTrue
                $a.identity.vmId | Should -Be $script:ClockBurst.Approved['ctsRel-A'].vmId
                $a.measurementStatus | Should -Be 'Available'
                $candidates = @(Get-CtsTsProp $a.sample 'candidates')
                $candidates.Count | Should -Be 3
                $candidates[1].measurementStatus | Should -Be 'Unavailable'
                $candidates[1].monotonicGuestMilliseconds | Should -BeGreaterOrEqual 1000
                $candidates[1].guestReceiveUtc | Should -Not -BeNullOrEmpty
                $candidates[1].guestSendUtc | Should -Not -BeNullOrEmpty
                $candidates[1].offsetMilliseconds | Should -BeNullOrEmpty
                $candidates[1].reason | Should -Match 'inconsistent'
                @($a.warnings).Count | Should -BeGreaterThan 0
                @($evidence.warnings) | Should -Contain $a.warnings[0]
                foreach ($b in @($evidence.targets | Where-Object vmName -CEQ 'ctsRel-B')) {
                    $b.sample | Should -BeNullOrEmpty
                    $b.identity.verified | Should -Not -BeTrue
                }
            }
        }
    }

    It 'baseline retains the blocked target burst when its final Hyper-V recheck fails' {
        InModuleScope CtsReliability -Parameters @{ D = $script:Definition; Root = $TestDrive } {
            param($D, $Root)
            . $script:ClockBurstFixture -Definition $D -Root $Root -Name final-hyperv-recheck `
                -LegacyClaim None -Policy Baseline -ToleranceMilliseconds 1000 -VmCount 3 `
                -BurstFault @{ 'ctsRel-B' = @('', 'restarted', '') }
            # Leave ownership preflight and both neighboring VM lookups healthy.
            Mock Get-CtsClockHyperVTarget {
                $script:ClockBurst.CallLog.Add('ctsRel-B:recheck')
                throw "simulated final Hyper-V recheck failure for 'ctsRel-B'"
            } -ParameterFilter {
                $ExpectedVmName -ceq 'ctsRel-B' -and
                    @($script:ClockBurst.CallLog -ceq 'ctsRel-C:burst').Count -eq 3
            }

            $invoke = $script:ClockBurst.Invoke
            $result = Test-CtsGuestClock @invoke
            $persisted = Get-Content -LiteralPath $invoke.EvidencePath -Raw | ConvertFrom-Json

            $vms = @('ctsRel-A', 'ctsRel-B', 'ctsRel-C')
            @($script:ClockBurst.CallLog) | Should -Be (@(& $script:ClockBurstExpectedLog -Vms $vms) + 'ctsRel-B:recheck')
            @($script:ClockBurst.RemovedSessions | Sort-Object) | Should -Be $vms
            $expected = $script:ClockBurst.Approved['ctsRel-B']
            foreach ($evidence in @($result, $persisted)) {
                $evidence.status | Should -Be 'Blocked'
                $evidence.failure | Should -Match "simulated final Hyper-V recheck failure for 'ctsRel-B'"
                $matchesForVm = @($evidence.targets | Where-Object vmName -CEQ 'ctsRel-B')
                $matchesForVm.Count | Should -Be 1 -Because 'a failed recheck must not discard a completed burst'
                $target = $matchesForVm[0]
                $target.vmId | Should -Be $expected.vmId
                $target.guestComputerName | Should -Be $expected.guestComputerName
                $target.identity.vmName | Should -Be 'ctsRel-B'
                $target.identity.vmId | Should -Be $expected.vmId
                $target.identity.guestComputerName | Should -Be $expected.guestComputerName
                $target.identity.guestMachineGuid | Should -Be $expected.guestMachineGuid
                $target.identity.verified | Should -BeOfType ([bool])
                $target.identity.verified | Should -BeFalse
                $target.passed | Should -BeOfType ([bool])
                $target.passed | Should -BeFalse
                $target.reason | Should -Match "simulated final Hyper-V recheck failure for 'ctsRel-B'"

                $raw = @($target.sample.candidates)
                $raw.Count | Should -Be 3
                @($raw.measurementStatus) | Should -Be @('Available', 'Unavailable', 'Available')
                foreach ($candidate in $raw) {
                    $candidate.guestReceiveUtc | Should -Not -BeNullOrEmpty
                    $candidate.guestSendUtc | Should -Not -BeNullOrEmpty
                    $candidate.guestState.computerName | Should -Be $expected.guestComputerName
                    $candidate.guestState.machineGuid | Should -Be $expected.guestMachineGuid
                }
                $raw[1].monotonicGuestMilliseconds | Should -BeGreaterOrEqual 1000
                $raw[1].offsetMilliseconds | Should -BeNullOrEmpty
                $raw[1].reason | Should -Match 'inconsistent'
                $timingWarnings = @($target.warnings | Where-Object { $_ -match 'timing candidate.*unavailable' })
                $timingWarnings.Count | Should -BeGreaterThan 0
                foreach ($warning in $timingWarnings) { @($evidence.warnings) | Should -Contain $warning }
            }
        }
    }

    It 'baseline round-three classifies session cleanup: <Case>' -ForEach @(
        @{ Case = 'teardown terminating'; Phase = 'none'; Close = 'throw'; Expected = 'Unknown' }
        @{ Case = 'teardown nonterminating after a failed burst'; Phase = 'burst'; Close = 'writeError'; Expected = 'Unknown' }
        @{ Case = 'setup rollback terminating'; Phase = 'setup'; Close = 'throw'; Expected = 'Unknown' }
        @{ Case = 'setup rollback nonterminating'; Phase = 'setup'; Close = 'writeError'; Expected = 'Unknown' }
        @{ Case = 'setup rollback succeeds after a definite failure'; Phase = 'setup'; Close = 'ok'; Expected = 'Blocked' }
    ) {
        InModuleScope CtsReliability -Parameters @{
            D = $script:Definition; Root = $TestDrive; Phase = $Phase; Close = $Close; Expected = $Expected
        } {
            param($D, $Root, $Phase, $Close, $Expected)
            $setupFault = @{}
            $burstFault = @{}
            if ($Phase -eq 'setup') { $setupFault['ctsRel-B'] = 'broken' }
            if ($Phase -eq 'burst') { $burstFault['ctsRel-B'] = 'broken' }
            . $script:ClockBurstFixture -Definition $D -Root $Root -Name "close-$Phase-$Close" `
                -LegacyClaim None -Policy Baseline -ToleranceMilliseconds 1000 -SetupFault $setupFault -BurstFault $burstFault
            $script:ClockBurst.CloseMode = $Close
            Mock Remove-PSSession {
                param($Session)
                $f = $script:ClockBurst
                $f.RemovedSessions.Add([string]$Session.VmName)
                if ($Session.VmName -cne 'ctsRel-A') { return }
                if ($f.CloseMode -eq 'throw') { throw 'injected close error for ctsRel-A' }
                if ($f.CloseMode -eq 'writeError') {
                    $action = $PesterBoundParameters['ErrorAction']
                    if ($null -eq $action) { $action = $ErrorActionPreference }
                    Write-Error 'injected close error for ctsRel-A' -ErrorAction $action
                }
            } -RemoveParameterType Session
            $invoke = $script:ClockBurst.Invoke
            $result = Test-CtsGuestClock @invoke
            $persisted = Get-Content -LiteralPath $invoke.EvidencePath -Raw | ConvertFrom-Json

            @($script:ClockBurst.OpenedSessions | Sort-Object) | Should -Be @('ctsRel-A', 'ctsRel-B')
            @($script:ClockBurst.RemovedSessions | Sort-Object) | Should -Be @('ctsRel-A', 'ctsRel-B')
            if ($Phase -eq 'setup') { @($script:ClockBurst.CallLog -like '*:burst').Count | Should -Be 0 }
            foreach ($evidence in @($result, $persisted)) {
                $evidence.status | Should -Be $Expected
                if ($Phase -ne 'none') {
                    $evidence.failure | Should -Match "simulated broken PowerShell Direct session for 'ctsRel-B'"
                }
                if ($Close -ne 'ok') { $evidence.failure | Should -Match 'injected close error for ctsRel-A' }
            }
        }
    }

    It 'baseline round-three persists only new decision warnings: <Case>' -ForEach @(
        @{ Case = 'slow cleanup'; DelayOn = 'cleanup'; InitialWarning = $false; RejectReplacement = $false }
        @{ Case = 'slow first Ready write'; DelayOn = 'write'; InitialWarning = $false; RejectReplacement = $false }
        @{ Case = 'slow first ReadyWithWarnings write'; DelayOn = 'write'; InitialWarning = $true; RejectReplacement = $false }
        @{ Case = 'unchanged warnings as time advances'; DelayOn = 'none'; InitialWarning = $true; RejectReplacement = $false }
        @{ Case = 'failed warning replacement'; DelayOn = 'write'; InitialWarning = $false; RejectReplacement = $true }
    ) {
        InModuleScope CtsReliability -Parameters @{
            D = $script:Definition; Root = $TestDrive; DelayOn = $DelayOn
            InitialWarning = $InitialWarning; RejectReplacement = $RejectReplacement
        } {
            param($D, $Root, $DelayOn, $InitialWarning, $RejectReplacement)
            $sample = @{ Offset = 935.5; Uncertainty = 64 }
            . $script:ClockBurstFixture -Definition $D -Root $Root -Name "decision-$DelayOn-$InitialWarning-$RejectReplacement" `
                -LegacyClaim None -Policy Baseline -ToleranceMilliseconds 1000 `
                -FixedSample @{ 'ctsRel-A' = $sample; 'ctsRel-B' = $sample }
            $script:ClockBurst.DecisionTest = @{
                Elapsed = 0; WallStep = 0; DelayOn = $DelayOn; InitialWarning = $InitialWarning
                RejectReplacement = $RejectReplacement; ReadyWrites = 0; Persisted = $null
            }
            Mock Remove-PSSession {
                param($Session)
                $f = $script:ClockBurst
                $f.RemovedSessions.Add([string]$Session.VmName)
                if ($f.DecisionTest.DelayOn -eq 'cleanup' -and $f.RemovedSessions.Count -eq 1) {
                    $f.DecisionTest.Elapsed = 6500
                    $f.DecisionTest.WallStep = 80
                }
            } -RemoveParameterType Session
            # Substitute virtual times at the freshness seam; the caller still makes decisions and computes drift.
            Mock Test-CtsClockSampleFreshness {
                param($Targets, $MaxSampleAgeMilliseconds = $script:CtsClockPreTrafficMaxSampleAgeMilliseconds)
                $clock = $script:ClockBurst.DecisionTest
                $span = if ($clock.InitialWarning) { 600 } else { 0 }
                $continuity = $clock.WallStep -le $script:CtsClockMaxWallMonotonicDiscrepancyMilliseconds
                $details = @(foreach ($target in $Targets) {
                    $age = 10 + $clock.Elapsed
                    if ($target.Vm.Name -ceq 'ctsRel-A') { $age += $span }
                    $reasons = @(if ($age -gt $MaxSampleAgeMilliseconds) { 'Sample age exceeds the freshness bound.' }
                        if (-not $continuity) { 'Host UTC progression differs from monotonic progression.' })
                    [pscustomobject]@{
                        vmName = $target.Vm.Name; sampleAgeMilliseconds = $age
                        passed = $reasons.Count -eq 0; reason = $reasons -join ' '
                    }
                })
                $spanPassed = $span -le $script:CtsClockPreTrafficMaxSampleSpanMilliseconds
                $failed = @($details | Where-Object { -not $_.passed })
                [pscustomobject]@{
                    checkedUtc = ([DateTimeOffset]'2026-01-01T00:00:00Z').AddMilliseconds($clock.Elapsed + $clock.WallStep).ToString('o')
                    maxSampleAgeMilliseconds = $MaxSampleAgeMilliseconds
                    maxSampleSpanMilliseconds = $script:CtsClockPreTrafficMaxSampleSpanMilliseconds
                    maxHostUtcMonotonicDeviationMilliseconds = $script:CtsClockMaxWallMonotonicDiscrepancyMilliseconds
                    measuredMaxSampleAgeMilliseconds = 10 + $clock.Elapsed + $span
                    sampleCount = $details.Count; measuredSampleSpanMilliseconds = $span; sampleSpanPassed = $spanPassed
                    hostClockContinuityPassed = $continuity; measuredMaxHostUtcMonotonicDeviationMilliseconds = $clock.WallStep
                    targets = $details; passed = $spanPassed -and $failed.Count -eq 0
                    reason = if (-not $spanPassed) { 'Sample span exceeds the freshness bound.' }
                    elseif (-not $continuity) { 'Host UTC progression differs from monotonic progression.' }
                    elseif ($failed.Count -gt 0) { 'Sample age exceeds the freshness bound.' }
                }
            }
            Mock Write-CtsClockEvidence {
                param($Path, $Evidence, $Create)
                $f = $script:ClockBurst
                $clock = $f.DecisionTest
                $snapshot = $Evidence | ConvertTo-Json -Depth 14 | ConvertFrom-Json
                $f.Writes.Add($snapshot)
                if ($f.Writes.Count -gt 4) { throw 'unexpected evidence rewrite loop' }
                if ($Evidence.status -in 'Ready', 'ReadyWithWarnings') {
                    $clock.ReadyWrites++
                    if ($clock.ReadyWrites -eq 2 -and $clock.RejectReplacement) {
                        throw 'injected warning replacement failure'
                    }
                    if ($clock.ReadyWrites -eq 1 -and $clock.DelayOn -eq 'write') {
                        $clock.Elapsed = 6500
                        $clock.WallStep = 80
                    } else { $clock.Elapsed += 25 }
                }
                $clock.Persisted = $snapshot
            }

            $invoke = $script:ClockBurst.Invoke
            $result = Test-CtsGuestClock @invoke
            $writes = @($script:ClockBurst.Writes.ToArray())
            $readyWrites = @($writes | Where-Object status -In @('Ready', 'ReadyWithWarnings'))
            $readyWrites.Count | Should -Be $(if ($DelayOn -eq 'write') { 2 } else { 1 })
            $firstStatus = if ($DelayOn -eq 'cleanup' -or $InitialWarning) { 'ReadyWithWarnings' } else { 'Ready' }
            $readyWrites[0].status | Should -Be $firstStatus
            $finalReady = $readyWrites[-1]
            $finalReady.status | Should -Be 'ReadyWithWarnings'
            foreach ($warning in $readyWrites[0].warnings) { @($finalReady.warnings) | Should -Contain $warning }

            if ($DelayOn -ne 'none') {
                $newWarnings = if ($DelayOn -eq 'write') {
                    $finalReady.warnings | Where-Object { $_ -notin $readyWrites[0].warnings }
                } else { $finalReady.warnings }
                $newWarnings -join ' ' | Should -Match 'decision|sample age'
                $newWarnings -join ' ' | Should -Match 'drift'
                $newWarnings -join ' ' | Should -Match 'monotonic|continuity'
            }
            if ($RejectReplacement) {
                $result.status | Should -Be 'Unknown'
                $result.failure | Should -Match 'injected warning replacement failure'
            } else {
                $writes.Count | Should -Be ($readyWrites.Count + 1) -Because 'unchanged warnings do not require another write'
                $persisted = $script:ClockBurst.DecisionTest.Persisted
                foreach ($evidence in @($result, $persisted)) {
                    $evidence.status | Should -Be 'ReadyWithWarnings'
                    $evidence.toleranceMilliseconds | Should -Be 1000
                    @($evidence.warnings) | Should -Be @($finalReady.warnings)
                    @($evidence.targets | Where-Object { $_.passed -and $_.sample.offsetMilliseconds -eq 935.5 }).Count | Should -Be 2
                }
            }
        }
    }

    It 'reaches Ready when guests answer the burst at nearly the same instant' {
        InModuleScope CtsReliability -Parameters @{ D = $script:Definition; Root = $TestDrive } {
            param($D, $Root)
            . $script:ClockBurstFixture -Definition $D -Root $Root -Name 'same-instant'
            $invoke = $script:ClockBurst.Invoke

            $result = Test-CtsGuestClock @invoke

            $result.status | Should -Be 'Ready' -Because "failure: $($result['failure'])"
            (Get-Content -LiteralPath $script:ClockBurst.EvidencePath -Raw | ConvertFrom-Json).status | Should -Be 'Ready'
            @($script:ClockBurst.CallLog) | Should -Be (& $script:ClockBurstExpectedLog)
            @($script:ClockBurst.RemovedSessions) | Should -Be @('ctsRel-A', 'ctsRel-B')
        }
    }

    It 'blocks <Case> host health before guest authentication or readiness' -ForEach @(
        @{ Case = 'observed Hold and stale data'; Fault = 'hold'; LegacyClaim = 'None' }
        @{ Case = 'Sync and no error but stale for the reported poll'; Fault = 'poll-age'; LegacyClaim = 'None' }
        @{ Case = 'Sync and no error but older than the absolute cap'; Fault = 'capped-age'; LegacyClaim = 'None' }
        @{ Case = 'conflicting good-sync ages'; Fault = 'ambiguous-age'; LegacyClaim = 'None' }
        @{ Case = 'disagreeing source and verbose source'; Fault = 'mismatch'; LegacyClaim = 'None' }
        @{ Case = 'unreadable native status'; Fault = 'status-exit'; LegacyClaim = 'None' }
        @{ Case = 'Hold despite a legacy approved Ready claim'; Fault = 'hold'; LegacyClaim = 'Ready' }
    ) {
        InModuleScope CtsReliability -Parameters @{
            D = $script:Definition; Root = $TestDrive; Fault = $Fault; LegacyClaim = $LegacyClaim
        } {
            param($D, $Root, $Fault, $LegacyClaim)
            . $script:ClockBurstFixture -Definition $D -Root $Root -Name "early-$Fault-$LegacyClaim" `
                -LegacyClaim $LegacyClaim -ToleranceMilliseconds 100 -HostHealthFault $Fault
            $invoke = $script:ClockBurst.Invoke

            $result = Test-CtsGuestClock @invoke

            $persisted = Get-Content -LiteralPath $script:ClockBurst.EvidencePath -Raw | ConvertFrom-Json
            $actual = @($result.status, $persisted.status, $script:ClockBurst.OpenedSessions.Count)
            $result.status | Should -Be 'Blocked' -Because "result/evidence/opened guest sessions: $($actual -join '/')"
            $result.failure | Should -Match 'host|w32time'
            $persisted.status | Should -Be 'Blocked'
            Should -Invoke Get-CtsStoredCredential -Times 0 -Exactly
            Should -Invoke New-PSSession -Times 0 -Exactly
            if ($LegacyClaim -eq 'Ready') { Should -Invoke New-CtsGuestSession -Times 0 -Exactly }
            Should -Invoke Invoke-CtsClockGuestOperation -Times 0 -Exactly
        }
    }

    It 'persists fresh Ready evidence without approval with <Case> and does not write clocks or claims' -ForEach @(
        @{ Case = 'no prior claim'; LegacyClaim = 'None' }
        @{ Case = 'a historical Unknown claim'; LegacyClaim = 'Unknown' }
    ) {
        InModuleScope CtsReliability -Parameters @{ D = $script:Definition; Root = $TestDrive; LegacyClaim = $LegacyClaim } {
            param($D, $Root, $LegacyClaim)
            . $script:ClockBurstFixture -Definition $D -Root $Root -Name $LegacyClaim `
                -LegacyClaim $LegacyClaim -ToleranceMilliseconds 100
            $invoke = $script:ClockBurst.Invoke
            $claimDirectory = Join-Path $invoke.Definition.labRoot 'clock-alignment\claims'
            if ($LegacyClaim -eq 'Unknown') {
                $claimFiles = @(Get-ChildItem -LiteralPath $claimDirectory -File)
                $claimFiles.Count | Should -Be 1
                $claimPath = $claimFiles[0].FullName
                (Get-Content -LiteralPath $claimPath -Raw | ConvertFrom-Json).status | Should -BeExactly 'Unknown'
                $originalBytes = [IO.File]::ReadAllBytes($claimPath)
            } else {
                Test-Path -LiteralPath $claimDirectory | Should -BeFalse
            }

            Push-Location -LiteralPath $Root
            try {
                if ($LegacyClaim -eq 'None') { $invoke.EvidencePath = Split-Path -Leaf $invoke.EvidencePath }
                $result = Test-CtsGuestClock @invoke
            } finally { Pop-Location }

            $result.status | Should -Be 'Ready' -Because "failure: $($result['failure'])"
            $persisted = Get-Content -LiteralPath $script:ClockBurst.EvidencePath -Raw | ConvertFrom-Json
            $persisted.status | Should -BeExactly 'Ready'
            $persisted.freshness.passed | Should -BeTrue
            @($persisted.targets | ForEach-Object vmName | Sort-Object) | Should -Be @('ctsRel-A', 'ctsRel-B')
            $expectedIds = @($script:ClockBurst.Approved.Values | ForEach-Object vmId | Sort-Object)
            @($script:ClockBurst.SessionVmIds | Sort-Object) | Should -Be $expectedIds
            Should -Invoke Get-CtsStoredCredential -Times 1 -Exactly -ParameterFilter {
                $Target -ceq $script:ClockBurst.Invoke.Definition.guest.credentialTarget
            }
            Should -Invoke New-PSSession -Times 2 -Exactly
            Should -Invoke New-PSSession -Times 0 -Exactly -ParameterFilter { $VMName }
            Should -Invoke Invoke-CtsClockGuestOperation -Times 0 -Exactly -ParameterFilter { $SetClock }
            if ($LegacyClaim -eq 'Unknown') {
                @(Get-ChildItem -LiteralPath $claimDirectory -File).Count | Should -Be 1
                [Collections.StructuralComparisons]::StructuralEqualityComparer.Equals(
                    $originalBytes, [IO.File]::ReadAllBytes($claimPath)) | Should -BeTrue
            } else {
                Test-Path -LiteralPath $claimDirectory | Should -BeFalse
            }
        }
    }

    It 'uses only the supplied credential for planless readiness when authentication is <Case>' -ForEach @(
        @{ Case = 'accepted'; Status = 'Ready'; SessionCount = 2 }
        @{ Case = 'rejected'; Status = 'Blocked'; SessionCount = 1 }
    ) {
        InModuleScope CtsReliability -Parameters @{ D = $script:Definition; Root = $TestDrive; Case = $Case; Status = $Status; SessionCount = $SessionCount } {
            param($D, $Root, $Case, $Status, $SessionCount)
            . $script:ClockBurstFixture -Definition $D -Root $Root -Name "credential-$Case" -LegacyClaim None
            $secretMarker = 'cts-test-clock-secret-marker'
            $script:ClockBurst.SuppliedCredential = [pscredential]::new('cts-test-clock-user-marker',
                (ConvertTo-SecureString $secretMarker -AsPlainText -Force))
            $invoke = $script:ClockBurst.Invoke
            $invoke.Credential = $script:ClockBurst.SuppliedCredential
            if ($Status -eq 'Blocked') {
                Mock New-PSSession { throw [UnauthorizedAccessException]::new('Mocked authentication rejection.') } -ParameterFilter {
                    [object]::ReferenceEquals($Credential, $script:ClockBurst.SuppliedCredential)
                }
            }

            $result = Test-CtsGuestClock @invoke

            $result.status | Should -BeExactly $Status
            Should -Invoke Get-CtsStoredCredential -Times 0 -Exactly
            Should -Invoke New-PSSession -Times $SessionCount -Exactly
            Should -Invoke New-PSSession -Times $SessionCount -Exactly -ParameterFilter {
                $VMId -and -not $VMName -and [object]::ReferenceEquals($Credential, $script:ClockBurst.SuppliedCredential)
            }
            if ($Status -eq 'Ready') {
                $expectedIds = @($script:ClockBurst.Approved.Values | ForEach-Object vmId | Sort-Object)
                @($script:ClockBurst.SessionVmIds | Sort-Object) | Should -Be $expectedIds
            } else {
                Should -Invoke Invoke-CtsClockGuestOperation -Times 0 -Exactly
            }
            $persistedJson = Get-Content -LiteralPath $script:ClockBurst.EvidencePath -Raw
            ($persistedJson | ConvertFrom-Json).status | Should -BeExactly $Status
            foreach ($evidenceJson in $persistedJson, (ConvertTo-Json -InputObject $result -Depth 14)) {
                $evidenceJson | Should -Not -Match ([regex]::Escape($invoke.Credential.UserName))
                $evidenceJson | Should -Not -Match ([regex]::Escape($secretMarker))
            }
        }
    }

    It 'blocks planless readiness before authenticating to either guest with <Case> ownership' -ForEach @(
        @{ Case = 'missing journal'; Ownership = 'Missing' }
        @{ Case = 'malformed second VM ID'; Ownership = 'Malformed' }
        @{ Case = 'mismatched second VM ID'; Ownership = 'Mismatch' }
    ) {
        InModuleScope CtsReliability -Parameters @{ D = $script:Definition; Root = $TestDrive; Ownership = $Ownership } {
            param($D, $Root, $Ownership)
            . $script:ClockBurstFixture -Definition $D -Root $Root -Name "owner-$Ownership" `
                -LegacyClaim None -Ownership $Ownership
            $invoke = $script:ClockBurst.Invoke

            $result = Test-CtsGuestClock @invoke

            Should -Invoke New-PSSession -Times 0 -Exactly
            $result.status | Should -BeExactly 'Blocked'
        }
    }

    It 'rejects planless evidence before writing when its parent is <Case>' -ForEach @(
        @{ Case = 'reported redirected'; InspectionFails = $false }
        @{ Case = 'not inspectable'; InspectionFails = $true }
    ) {
        InModuleScope CtsReliability -Parameters @{ D = $script:Definition; Root = $TestDrive; InspectionFails = $InspectionFails } {
            param($D, $Root, $InspectionFails)
            . $script:ClockBurstFixture -Definition $D -Root $Root -Name "evidence-$InspectionFails" `
                -LegacyClaim None -CaptureWrites
            $invoke = $script:ClockBurst.Invoke
            $script:ClockBurst.EvidenceParent = Join-Path $Root "parent-$InspectionFails"
            $script:ClockBurst.InspectionFails = $InspectionFails
            $null = New-Item -ItemType Directory -Path $script:ClockBurst.EvidenceParent
            $invoke.EvidencePath = Join-Path $script:ClockBurst.EvidenceParent 'evidence.json'
            Mock Get-Item {
                if ($script:ClockBurst.InspectionFails) { throw [UnauthorizedAccessException]::new('Mocked inspection failure.') }
                [pscustomobject]@{ PSIsContainer = $true; FullName = $script:ClockBurst.EvidenceParent
                    Attributes = [IO.FileAttributes]'Directory, ReparsePoint' }
            } -ParameterFilter { $LiteralPath -eq $script:ClockBurst.EvidenceParent -or $Path -eq $script:ClockBurst.EvidenceParent }

            { Test-CtsGuestClock @invoke } | Should -Throw

            Should -Invoke Write-CtsClockEvidence -Times 0 -Exactly
            Should -Invoke New-PSSession -Times 0 -Exactly
        }
    }

    It 'reserves the provisioning journal destination before it exists' {
        InModuleScope CtsReliability -Parameters @{ D = $script:Definition; Root = $TestDrive } {
            param($D, $Root)
            . $script:ClockBurstFixture -Definition $D -Root $Root -Name 'journal-destination' `
                -LegacyClaim None -Ownership Missing -CaptureWrites
            $invoke = $script:ClockBurst.Invoke
            $invoke.EvidencePath = (Get-CtsLabPaths -Definition $invoke.Definition).Journal
            Test-Path -LiteralPath $invoke.EvidencePath | Should -BeFalse
            Mock Enter-CtsClockOperation { throw 'Stopped before opening a lab operation lock.' }

            $rejection = $null
            try { Test-CtsGuestClock @invoke | Out-Null }
            catch { $rejection = $_ }

            Should -Invoke Write-CtsClockEvidence -Times 0 -Exactly
            Should -Invoke Enter-CtsClockOperation -Times 0 -Exactly
            $rejection | Should -Not -BeNullOrEmpty
            Test-Path -LiteralPath $invoke.EvidencePath | Should -BeFalse
        }
    }

    It 'rejects a logically separate evidence path whose resolved identity is in provisioning state' {
        InModuleScope CtsReliability -Parameters @{ D = $script:Definition; Root = $TestDrive } {
            param($D, $Root)
            . $script:ClockBurstFixture -Definition $D -Root $Root -Name 'identity-reservation' `
                -LegacyClaim None -Ownership Missing -CaptureWrites
            $invoke = $script:ClockBurst.Invoke
            $script:ClockBurst.ProvisioningDirectory = (Get-CtsLabPaths -Definition $invoke.Definition).LabDir
            $script:ClockBurst.ClockDirectory = Join-Path $invoke.Definition.labRoot 'clock-alignment'
            Mock Get-CtsClockValidationPathIdentity {
                $rootIdentity = '\\?\Volume{11111111-1111-1111-1111-111111111111}\fixture'
                if (-not $Directory -and $Path -eq $script:ClockBurst.EvidencePath) {
                    return "$rootIdentity\provisioning-state\evidence.json"
                }
                if ($Directory -and $Path -eq $script:ClockBurst.ProvisioningDirectory) {
                    return "$rootIdentity\provisioning-state"
                }
                if ($Directory -and $Path -eq $script:ClockBurst.ClockDirectory) {
                    return "$rootIdentity\clock-state"
                }
                throw 'Unexpected mocked identity lookup.'
            }
            Mock Enter-CtsClockOperation { throw 'Stopped before opening a lab operation lock.' }

            { Test-CtsGuestClock @invoke } | Should -Throw '*outside reserved clock and provisioning state*'

            Should -Invoke Write-CtsClockEvidence -Times 0 -Exactly
            Should -Invoke Enter-CtsClockOperation -Times 0 -Exactly
        }
    }

    It 'blocks planless pre-traffic readiness while another clock operation holds the lab lock' {
        InModuleScope CtsReliability -Parameters @{ D = $script:Definition; Root = $TestDrive } {
            param($D, $Root)
            . $script:ClockBurstFixture -Definition $D -Root $Root -Name 'lock' `
                -LegacyClaim None -ToleranceMilliseconds 100
            $invoke = $script:ClockBurst.Invoke
            $lock = Enter-CtsClockOperation -LabRoot $invoke.Definition.labRoot
            try { $result = Test-CtsGuestClock @invoke }
            finally { $lock.Dispose() }

            $result.status | Should -BeExactly 'Blocked'
            $result.failure | Should -Match 'operation lock'
            Should -Invoke New-PSSession -Times 0 -Exactly
        }
    }

    It 'reaches Ready with realistic session setup and teardown delays outside the burst' {
        InModuleScope CtsReliability -Parameters @{ D = $script:Definition; Root = $TestDrive } {
            param($D, $Root)
            . $script:ClockBurstFixture -Definition $D -Root $Root -Name 'realistic' `
                -SessionDelay @{ 'ctsRel-A' = 1500; 'ctsRel-B' = 1500 } -CleanupDelay 700
            $invoke = $script:ClockBurst.Invoke

            $result = Test-CtsGuestClock @invoke

            $result.status | Should -Be 'Ready' -Because "failure: $($result['failure'])"
            $persisted = Get-Content -LiteralPath $script:ClockBurst.EvidencePath -Raw | ConvertFrom-Json
            $persisted.status | Should -Be 'Ready'
            @($script:ClockBurst.CallLog) | Should -Be (& $script:ClockBurstExpectedLog)
            @($script:ClockBurst.RemovedSessions) | Should -Be @('ctsRel-A', 'ctsRel-B')

            $result.measurementFreshness.passed | Should -BeTrue
            $result.measurementFreshness.maxSampleAgeMilliseconds | Should -Be $script:CtsClockPreTrafficMaxSampleAgeMilliseconds
            $result.measurementFreshness.measuredSampleSpanMilliseconds |
                Should -BeLessThan $script:CtsClockPreTrafficMaxSampleSpanMilliseconds
            $result.measurementFreshness.measuredMaxSampleAgeMilliseconds |
                Should -BeLessThan $script:CtsClockPreTrafficMaxSampleAgeMilliseconds
            $result.freshness.passed | Should -BeTrue
            $result.freshness.maxSampleAgeMilliseconds | Should -Be $script:CtsClockPreTrafficMaxDecisionAgeMilliseconds
            # Both teardowns run between the burst and the final decision.
            $result.freshness.measuredMaxSampleAgeMilliseconds | Should -BeGreaterOrEqual 1400
            $result.freshness.measuredMaxSampleAgeMilliseconds |
                Should -BeLessThan $script:CtsClockPreTrafficMaxDecisionAgeMilliseconds
            $result.freshnessPolicy.maxDriftRatePpm | Should -Be $script:CtsClockMaxDriftRatePpm
            $result.freshnessPolicy.operationalMaxDecisionAgeMilliseconds |
                Should -Be $script:CtsClockPreTrafficMaxDecisionAgeMilliseconds

            foreach ($vmName in 'ctsRel-A', 'ctsRel-B') {
                $target = & $script:ClockBurstTarget $result $vmName
                $decision = @($result.freshness.targets | Where-Object vmName -CEQ $vmName)[0]
                $target.passed | Should -BeTrue -Because "$vmName reason: $($target.reason)"
                $target.setupSample | Should -Not -BeNullOrEmpty
                [DateTimeOffset]::Parse($target.setupSample.hostSendUtc) |
                    Should -BeLessThan ([DateTimeOffset]::Parse($target.sample.hostSendUtc))
                $target.measurementFreshness.passed | Should -BeTrue
                $target.freshness.passed | Should -BeTrue
                $budget = $target.driftBudget
                $budget.passed | Should -BeTrue
                $budget.maxDriftRatePpm | Should -Be 500
                $budget.decisionAgeMilliseconds | Should -Be $decision.sampleAgeMilliseconds
                $budget.offsetMilliseconds | Should -Be $target.sample.offsetMilliseconds
                $budget.uncertaintyMilliseconds | Should -Be $target.sample.uncertaintyMilliseconds
                $budget.driftAllowanceMilliseconds |
                    Should -BeGreaterOrEqual ([Math]::Round(500 / 1000000.0 * $budget.decisionAgeMilliseconds, 3) - 0.001)
                $budget.driftAllowanceMilliseconds |
                    Should -BeLessOrEqual ([Math]::Round(500 / 1000000.0 * $budget.decisionAgeMilliseconds, 3) + 0.001)
                [Math]::Abs($budget.totalMilliseconds - ([Math]::Abs($budget.offsetMilliseconds) +
                    $budget.uncertaintyMilliseconds + $budget.driftAllowanceMilliseconds)) | Should -BeLessOrEqual 0.002
                $budget.toleranceMilliseconds | Should -Be 250
                $persistedTarget = @($persisted.targets | Where-Object vmName -CEQ $vmName)[0]
                $persistedTarget.driftBudget.passed | Should -BeTrue
                $persistedTarget.setupSample | Should -Not -BeNullOrEmpty
            }
            $persisted.measurementFreshness.passed | Should -BeTrue
            $persisted.freshness.passed | Should -BeTrue
        }
    }

    It 'reaches Ready when the first guest answers its cold setup call slowly' {
        InModuleScope CtsReliability -Parameters @{ D = $script:Definition; Root = $TestDrive } {
            param($D, $Root)
            . $script:ClockBurstFixture -Definition $D -Root $Root -Name 'slow-first-setup' `
                -SetupDelay @{ 'ctsRel-A' = @(1500, 0, 0) }
            $invoke = $script:ClockBurst.Invoke

            $result = Test-CtsGuestClock @invoke

            $result.status | Should -Be 'Ready' -Because "failure: $($result['failure'])"
            (Get-Content -LiteralPath $script:ClockBurst.EvidencePath -Raw | ConvertFrom-Json).status | Should -Be 'Ready'
            $target = & $script:ClockBurstTarget $result 'ctsRel-A'
            # The slow cold call stays in the setup candidates for diagnosis; a warm candidate is selected.
            $target.setupSample.sampleCount | Should -Be 3
            $target.setupSample.candidateNetworkDelaysMilliseconds[0] | Should -BeGreaterOrEqual 1400
            $target.setupSample.networkDelayMilliseconds | Should -BeLessThan 500
            $target.sample.networkDelayMilliseconds | Should -BeLessThan 500
            $result.measurementFreshness.passed | Should -BeTrue
        }
    }

    It 'reaches Ready when a 700 ms <DelayPhase> delay follows the burst' -ForEach @(
        @{ DelayPhase = 'evidence-write' }
        @{ DelayPhase = 'cleanup' }
    ) {
        InModuleScope CtsReliability -Parameters @{ D = $script:Definition; Root = $TestDrive; DelayPhase = $DelayPhase } {
            param($D, $Root, $DelayPhase)
            if ($DelayPhase -eq 'cleanup') {
                . $script:ClockBurstFixture -Definition $D -Root $Root -Name 'cleanup-700' -CleanupDelay 700
            } else {
                . $script:ClockBurstFixture -Definition $D -Root $Root -Name 'write-700' `
                    -CaptureWrites -WriteDelay 700 -WriteDelayOn PostBurst
            }
            $invoke = $script:ClockBurst.Invoke

            $result = Test-CtsGuestClock @invoke

            $result.status | Should -Be 'Ready' -Because "failure: $($result['failure'])"
            $result.freshness.measuredMaxSampleAgeMilliseconds | Should -BeGreaterOrEqual 700
            if ($DelayPhase -eq 'cleanup') {
                @($script:ClockBurst.RemovedSessions) | Should -Be @('ctsRel-A', 'ctsRel-B')
                (Get-Content -LiteralPath $script:ClockBurst.EvidencePath -Raw | ConvertFrom-Json).status | Should -Be 'Ready'
            } else {
                # The tolerance write before cleanup and the Ready write before the recheck were both delayed.
                $script:ClockBurst.WriteDelays | Should -Be 2
                @($script:ClockBurst.Writes)[-1].status | Should -Be 'Ready'
            }
        }
    }

    It 'blocks on measurement freshness when a slow final guest response ages the earliest sample' {
        InModuleScope CtsReliability -Parameters @{ D = $script:Definition; Root = $TestDrive } {
            param($D, $Root)
            . $script:ClockBurstFixture -Definition $D -Root $Root -Name 'slow-final' `
                -BurstDelay @{ 'ctsRel-B' = @(0, 0, 600) }
            $invoke = $script:ClockBurst.Invoke

            $result = Test-CtsGuestClock @invoke

            $result.status | Should -Be 'Blocked'
            (Get-Content -LiteralPath $script:ClockBurst.EvidencePath -Raw | ConvertFrom-Json).status | Should -Be 'Blocked'
            $result.measurementFreshness.passed | Should -BeFalse
            $result.measurementFreshness.sampleSpanPassed | Should -BeTrue
            $result.measurementFreshness.measuredSampleSpanMilliseconds |
                Should -BeLessThan $script:CtsClockPreTrafficMaxSampleSpanMilliseconds
            $result.measurementFreshness.measuredMaxSampleAgeMilliseconds |
                Should -BeGreaterThan $script:CtsClockPreTrafficMaxSampleAgeMilliseconds
            $result.measurementFreshness.hostClockContinuityPassed | Should -BeTrue
            $earliest = @($result.measurementFreshness.targets | Where-Object vmName -CEQ 'ctsRel-A')[0]
            $earliest.reason | Should -Match 'Sample age exceeds the 510 ms bound'
            $result.freshness.passed | Should -BeTrue
            foreach ($vmName in 'ctsRel-A', 'ctsRel-B') {
                $target = & $script:ClockBurstTarget $result $vmName
                $target.driftBudget.passed | Should -BeTrue
            }
            (& $script:ClockBurstTarget $result 'ctsRel-A').reason | Should -Match '^Measurement freshness: '
        }
    }

    It 'uses the earliest selected candidate for span, age and drift when it has the smallest delay' {
        InModuleScope CtsReliability -Parameters @{ D = $script:Definition; Root = $TestDrive } {
            param($D, $Root)
            # Burst candidate 1 is fast; 2 and 3 carry 300 ms send legs, so candidate 1 is selected even though
            # 600 ms of later calls follow it. The last candidate's timestamps would pass both bounds.
            . $script:ClockBurstFixture -Definition $D -Root $Root -Name 'earliest-selected' `
                -BurstDelay @{ 'ctsRel-A' = @(0, 300, 300) }
            $invoke = $script:ClockBurst.Invoke

            $result = Test-CtsGuestClock @invoke

            $result.status | Should -Be 'Blocked'
            (Get-Content -LiteralPath $script:ClockBurst.EvidencePath -Raw | ConvertFrom-Json).status | Should -Be 'Blocked'
            $sampleA = (& $script:ClockBurstTarget $result 'ctsRel-A').sample
            $delays = @($sampleA.candidateNetworkDelaysMilliseconds)
            $delays.Count | Should -Be 3
            $delays[1] | Should -BeGreaterOrEqual 290
            $delays[2] | Should -BeGreaterOrEqual 290
            $sampleA.networkDelayMilliseconds | Should -Be $delays[0]
            $result.measurementFreshness.sampleSpanPassed | Should -BeFalse
            $result.measurementFreshness.measuredSampleSpanMilliseconds | Should -BeGreaterOrEqual 600
            $result.measurementFreshness.reason | Should -Match 'Sample span .* exceeds the 510 ms bound'
            $ageA = @($result.measurementFreshness.targets | Where-Object vmName -CEQ 'ctsRel-A')[0]
            $ageA.sampleAgeMilliseconds | Should -BeGreaterOrEqual 600
            $ageA.reason | Should -Match 'Sample age exceeds the 510 ms bound'
            $decisionA = @($result.freshness.targets | Where-Object vmName -CEQ 'ctsRel-A')[0]
            $budgetA = (& $script:ClockBurstTarget $result 'ctsRel-A').driftBudget
            $budgetA.decisionAgeMilliseconds | Should -Be $decisionA.sampleAgeMilliseconds
            $budgetA.decisionAgeMilliseconds | Should -BeGreaterOrEqual 600
            # The decision-age limit is not what blocks.
            $result.freshness.measuredMaxSampleAgeMilliseconds |
                Should -BeLessThan $script:CtsClockPreTrafficMaxDecisionAgeMilliseconds
        }
    }

    It 'blocks an accumulated burst of 5 guests that 2 guests complete in time (<VmCount> guests)' -ForEach @(
        @{ VmCount = 5; ExpectedStatus = 'Blocked' }
        @{ VmCount = 2; ExpectedStatus = 'Ready' }
    ) {
        InModuleScope CtsReliability -Parameters @{
            D = $script:Definition; Root = $TestDrive; VmCount = $VmCount; ExpectedStatus = $ExpectedStatus
        } {
            param($D, $Root, $VmCount, $ExpectedStatus)
            $letters = @('A', 'B', 'C', 'D', 'E')[0..($VmCount - 1)]
            $cost = @{}
            # Candidate 3 (0 ms) is selected deterministically on every guest so 2 guests stay ~160 ms
            # (well inside 510 ms) while 5 guests span ~640 ms (deterministically exceeding 510 ms).
            foreach ($letter in $letters) { $cost["ctsRel-$letter"] = @(80, 80, 0) }
            . $script:ClockBurstFixture -Definition $D -Root $Root -Name "guests-$VmCount" -VmCount $VmCount -BurstDelay $cost
            $invoke = $script:ClockBurst.Invoke

            $result = Test-CtsGuestClock @invoke

            $result.status | Should -Be $ExpectedStatus -Because "failure: $($result['failure'])"
            @($script:ClockBurst.CallLog) | Should -Be (& $script:ClockBurstExpectedLog -Vms @($letters | ForEach-Object { "ctsRel-$_" }))
            @($result.targets).Count | Should -Be $VmCount
            if ($ExpectedStatus -eq 'Blocked') {
                $result.measurementFreshness.sampleSpanPassed | Should -BeFalse
                $result.measurementFreshness.reason | Should -Match 'Sample span .* exceeds the 510 ms bound'
            } else {
                $result.measurementFreshness.passed | Should -BeTrue
            }
        }
    }
    It 'returns and persists Blocked when only the Ready evidence write outlasts the decision-age limit' {
        InModuleScope CtsReliability -Parameters @{ D = $script:Definition; Root = $TestDrive } {
            param($D, $Root)
            $savedLimit = $script:CtsClockPreTrafficMaxDecisionAgeMilliseconds
            try {
                # Lowered so the test needs a 1.2 s stall rather than one longer than 5 s.
                $script:CtsClockPreTrafficMaxDecisionAgeMilliseconds = 1000
                . $script:ClockBurstFixture -Definition $D -Root $Root -Name 'ready-write-stall' `
                    -CaptureWrites -WriteDelay 1200 -WriteDelayOn Ready
                $invoke = $script:ClockBurst.Invoke

                $result = Test-CtsGuestClock @invoke
            } finally {
                $script:CtsClockPreTrafficMaxDecisionAgeMilliseconds = $savedLimit
            }

            $result.status | Should -Be 'Blocked'
            $result.failure | Should -Match '^Final readiness check failed after evidence persistence: Decision freshness failed'
            $script:ClockBurst.WriteDelays | Should -Be 1
            $statuses = @($script:ClockBurst.Writes | ForEach-Object status)
            $statuses[-2] | Should -Be 'Ready'
            $statuses[-1] | Should -Be 'Blocked'
            @($script:ClockBurst.Writes)[-1].failure | Should -Match 'Decision freshness failed'
            $result.measurementFreshness.passed | Should -BeTrue
            $result.freshness.passed | Should -BeFalse
            $result.freshness.measuredMaxSampleAgeMilliseconds | Should -BeGreaterThan 1000
            foreach ($vmName in 'ctsRel-A', 'ctsRel-B') {
                (& $script:ClockBurstTarget $result $vmName).driftBudget.passed | Should -BeTrue
            }
        }
    }

    It 'returns and persists Blocked when only the drift budget expires during the Ready evidence write' {
        InModuleScope CtsReliability -Parameters @{ D = $script:Definition; Root = $TestDrive } {
            param($D, $Root)
            # 185.5 + 64 = 249.5 ms leaves 0.5 ms, which 500 ppm uses up after 1000 ms of decision age.
            $nearTolerance = @{
                'ctsRel-A' = @{ Offset = 185.5; Uncertainty = 64 }
                'ctsRel-B' = @{ Offset = 185.5; Uncertainty = 64 }
            }
            . $script:ClockBurstFixture -Definition $D -Root $Root -Name 'ready-write-drift' `
                -FixedSample $nearTolerance -CaptureWrites -WriteDelay 1200 -WriteDelayOn Ready
            $invoke = $script:ClockBurst.Invoke

            $result = Test-CtsGuestClock @invoke

            $result.status | Should -Be 'Blocked'
            $result.failure | Should -Match '^Final readiness check failed after evidence persistence: Drift budget exceeded for: '
            $statuses = @($script:ClockBurst.Writes | ForEach-Object status)
            $statuses[-2] | Should -Be 'Ready'
            $statuses[-1] | Should -Be 'Blocked'
            @($script:ClockBurst.Writes)[-1].failure | Should -Match 'Drift budget exceeded'
            $result.measurementFreshness.passed | Should -BeTrue
            $result.freshness.passed | Should -BeTrue
            $result.freshness.measuredMaxSampleAgeMilliseconds |
                Should -BeLessThan $script:CtsClockPreTrafficMaxDecisionAgeMilliseconds
            $budget = (& $script:ClockBurstTarget $result 'ctsRel-A').driftBudget
            $budget.passed | Should -BeFalse
            $budget.decisionAgeMilliseconds | Should -BeGreaterOrEqual 1200
            $budget.totalMilliseconds | Should -BeGreaterThan 250
        }
    }

    It 'blocks a guest near tolerance only when <Case> decision age adds enough drift allowance' -ForEach @(
        @{ Case = 'a long'; CleanupDelay = 700; ExpectedStatus = 'Blocked' }
        @{ Case = 'a short'; CleanupDelay = 0; ExpectedStatus = 'Ready' }
    ) {
        InModuleScope CtsReliability -Parameters @{
            D = $script:Definition; Root = $TestDrive; CleanupDelay = $CleanupDelay; ExpectedStatus = $ExpectedStatus
        } {
            param($D, $Root, $CleanupDelay, $ExpectedStatus)
            $nearTolerance = @{
                'ctsRel-A' = @{ Offset = -185.5; Uncertainty = 64 }
                'ctsRel-B' = @{ Offset = 185.5; Uncertainty = 64 }
            }
            . $script:ClockBurstFixture -Definition $D -Root $Root -Name "drift-$CleanupDelay" `
                -FixedSample $nearTolerance -CleanupDelay $CleanupDelay
            $invoke = $script:ClockBurst.Invoke

            $result = Test-CtsGuestClock @invoke

            $result.status | Should -Be $ExpectedStatus -Because "failure: $($result['failure'])"
            $persisted = Get-Content -LiteralPath $script:ClockBurst.EvidencePath -Raw | ConvertFrom-Json
            $persisted.status | Should -Be $ExpectedStatus
            $result.measurementFreshness.passed | Should -BeTrue
            $result.freshness.passed | Should -BeTrue
            foreach ($vmName in 'ctsRel-A', 'ctsRel-B') {
                $target = & $script:ClockBurstTarget $result $vmName
                $decision = @($result.freshness.targets | Where-Object vmName -CEQ $vmName)[0]
                $budget = $target.driftBudget
                # Without the drift term the guest is inside tolerance.
                (Test-CtsClockWithinTolerance -OffsetMilliseconds $target.sample.offsetMilliseconds `
                    -UncertaintyMilliseconds $target.sample.uncertaintyMilliseconds -ToleranceMilliseconds 250) |
                    Should -BeTrue
                $budget.maxDriftRatePpm | Should -Be 500
                $budget.decisionAgeMilliseconds | Should -Be $decision.sampleAgeMilliseconds
                $budget.offsetMilliseconds | Should -Be $target.sample.offsetMilliseconds
                $budget.uncertaintyMilliseconds | Should -Be 64
                [Math]::Abs($budget.driftAllowanceMilliseconds - 0.0005 * $budget.decisionAgeMilliseconds) |
                    Should -BeLessOrEqual 0.001
                [Math]::Abs($budget.totalMilliseconds - (249.5 + $budget.driftAllowanceMilliseconds)) |
                    Should -BeLessOrEqual 0.001
                $budget.toleranceMilliseconds | Should -Be 250
                if ($ExpectedStatus -eq 'Blocked') {
                    $budget.decisionAgeMilliseconds | Should -BeGreaterOrEqual 1400
                    $budget.passed | Should -BeFalse
                    $target.reason | Should -Match 'drift allowance over the decision age exceeds approved tolerance'
                    @($persisted.targets | Where-Object vmName -CEQ $vmName)[0].driftBudget.passed | Should -BeFalse
                } else {
                    $budget.decisionAgeMilliseconds | Should -BeLessThan 1000
                    $budget.passed | Should -BeTrue
                }
            }
        }
    }

    It 'blocks when the decision age exceeds the operational limit' {
        InModuleScope CtsReliability -Parameters @{ D = $script:Definition; Root = $TestDrive } {
            param($D, $Root)
            $savedLimit = $script:CtsClockPreTrafficMaxDecisionAgeMilliseconds
            try {
                # Lowered so the test needs a 1.2 s stall rather than one longer than 5 s.
                $script:CtsClockPreTrafficMaxDecisionAgeMilliseconds = 1000
                . $script:ClockBurstFixture -Definition $D -Root $Root -Name 'decision-age' -CleanupDelay 600
                $invoke = $script:ClockBurst.Invoke

                $result = Test-CtsGuestClock @invoke
            } finally {
                $script:CtsClockPreTrafficMaxDecisionAgeMilliseconds = $savedLimit
            }

            $result.status | Should -Be 'Blocked'
            (Get-Content -LiteralPath $script:ClockBurst.EvidencePath -Raw | ConvertFrom-Json).status | Should -Be 'Blocked'
            $result.measurementFreshness.passed | Should -BeTrue
            $result.freshness.passed | Should -BeFalse
            $result.freshness.maxSampleAgeMilliseconds | Should -Be 1000
            $result.freshness.sampleSpanPassed | Should -BeTrue
            $result.freshness.hostClockContinuityPassed | Should -BeTrue
            @($result.freshness.targets | Where-Object vmName -CEQ 'ctsRel-A')[0].reason |
                Should -Match 'Sample age exceeds the 1000 ms bound'
            foreach ($vmName in 'ctsRel-A', 'ctsRel-B') {
                (& $script:ClockBurstTarget $result $vmName).driftBudget.passed | Should -BeTrue
            }
            (& $script:ClockBurstTarget $result 'ctsRel-A').reason | Should -Match '^Decision freshness: '
        }
    }

    It 'blocks a burst <Case> change and closes every opened session' -ForEach @(
        @{ Case = 'computer name'; Fault = 'computerName'; BCalls = 1; ExpectedFailure = "Guest identity mismatch for 'CTSREL-B'." }
        @{ Case = 'MachineGuid'; Fault = 'machineGuid'; BCalls = 1; ExpectedFailure = "Guest machine identity mismatch for 'CTSREL-B'." }
        @{ Case = 'time zone'; Fault = 'timeZone'; BCalls = 3; ExpectedFailure = "Guest identity, time zone, or Windows Time policy changed for 'ctsRel-B'." }
        @{ Case = 'time source'; Fault = 'ntp'; BCalls = 3; ExpectedFailure = "Guest 'ctsRel-B' time source is not Hyper-V only: *external time source configured: 'NtpClient'*" }
        @{ Case = 'PendingSameBoot activation'; Fault = 'PendingSameBoot'; BCalls = 3; ExpectedFailure = "Guest 'ctsRel-B' time source is not Hyper-V only: *('PendingSameBoot')*" }
        @{ Case = 'PendingRebooted activation'; Fault = 'PendingRebooted'; BCalls = 3; ExpectedFailure = "Guest 'ctsRel-B' time source is not Hyper-V only: *('PendingRebooted')*" }
    ) {
        InModuleScope CtsReliability -Parameters @{
            D = $script:Definition; Root = $TestDrive; Fault = $Fault; BCalls = $BCalls; ExpectedFailure = $ExpectedFailure
        } {
            param($D, $Root, $Fault, $BCalls, $ExpectedFailure)
            . $script:ClockBurstFixture -Definition $D -Root $Root -Name "identity-$Fault" `
                -BurstFault @{ 'ctsRel-B' = $Fault }
            $invoke = $script:ClockBurst.Invoke

            $result = Test-CtsGuestClock @invoke

            $result.status | Should -Be 'Blocked'
            $result.failure | Should -BeLike $ExpectedFailure
            (Get-Content -LiteralPath $script:ClockBurst.EvidencePath -Raw | ConvertFrom-Json).failure |
                Should -BeLike $ExpectedFailure
            # Identity faults throw on the first burst candidate; policy and time-source faults after the observation.
            $expectedLog = @(& $script:ClockBurstExpectedLog)
            @($script:ClockBurst.CallLog) | Should -Be @($expectedLog[0..(8 + $BCalls)])
            $result.measurementFreshness | Should -BeNullOrEmpty
            @($script:ClockBurst.RemovedSessions) | Should -Be @($script:ClockBurst.OpenedSessions)
            @($script:ClockBurst.RemovedSessions).Count | Should -Be 2
        }
    }

    It 'blocks setup when the first candidate''s runtime time source disagrees and closes every opened session' {
        InModuleScope CtsReliability -Parameters @{ D = $script:Definition; Root = $TestDrive } {
            param($D, $Root)
            . $script:ClockBurstFixture -Definition $D -Root $Root -Name 'setup-runtime' `
                -SetupFault @{ 'ctsRel-B' = 'runtimeFailed' }
            $invoke = $script:ClockBurst.Invoke

            $result = Test-CtsGuestClock @invoke

            $result.status | Should -Be 'Blocked'
            $result.failure | Should -BeLike "Guest 'CTSREL-B' time source is not Hyper-V only: *runtime: the running time source is 'time.windows.com,0x9'*"
            # Runtime evidence is checked on candidate 1, before any further candidate or the burst.
            @($script:ClockBurst.CallLog) | Should -Be @('ctsRel-A:setup', 'ctsRel-A:setup', 'ctsRel-A:setup', 'ctsRel-B:setup')
            @($script:ClockBurst.RemovedSessions) | Should -Be @('ctsRel-A', 'ctsRel-B')
        }
    }
    It 'blocks a <Case> during the burst without retrying and attempts every cleanup' -ForEach @(
        @{ Case = 'broken session'; Fault = 'broken'; CleanupFailVm = $null; ExpectedFailure = "^simulated broken PowerShell Direct session for 'ctsRel-B'$" }
        @{
            Case = 'broken session whose close fails'; Fault = 'broken'; CleanupFailVm = 'ctsRel-B'
            ExpectedFailure = "^simulated broken PowerShell Direct session for 'ctsRel-B' Could not close the guest session for 'ctsRel-B': simulated close failure on a broken session$"
        }
        @{ Case = 'restarted guest'; Fault = 'restarted'; CleanupFailVm = $null; ExpectedFailure = '^Clock sample timestamps are inconsistent; offset is unknown\.$' }
    ) {
        InModuleScope CtsReliability -Parameters @{
            D = $script:Definition; Root = $TestDrive; Fault = $Fault; CleanupFailVm = $CleanupFailVm
            ExpectedFailure = $ExpectedFailure
        } {
            param($D, $Root, $Fault, $CleanupFailVm, $ExpectedFailure)
            . $script:ClockBurstFixture -Definition $D -Root $Root -Name "session-$Fault-$([bool]$CleanupFailVm)" `
                -BurstFault @{ 'ctsRel-B' = $Fault } -CleanupFailVm $CleanupFailVm
            $invoke = $script:ClockBurst.Invoke

            $result = Test-CtsGuestClock @invoke

            $result.status | Should -Be 'Blocked'
            $result.failure | Should -Match $ExpectedFailure
            (Get-Content -LiteralPath $script:ClockBurst.EvidencePath -Raw | ConvertFrom-Json).status | Should -Be 'Blocked'
            $script:ClockBurst.GuestCalls['ctsRel-B'] | Should -Be 4 -Because 'the burst must not retry a failed guest or take more candidates'
            @($script:ClockBurst.RemovedSessions) | Should -Be @('ctsRel-A', 'ctsRel-B')
        }
    }

    It 'blocks when the host <Case> changes after the burst' -ForEach @(
        @{ Case = 'time source'; HostChange = 'source'; ExpectedFailure = '(?i)host.*source' }
        @{ Case = 'identity'; HostChange = 'identity'; ExpectedFailure = 'Host identity, time zone, or Windows Time policy changed (machineUuid).' }
        @{ Case = 'health without a source change'; HostChange = 'health'; ExpectedFailure = 'host|w32time' }
    ) {
        InModuleScope CtsReliability -Parameters @{
            D = $script:Definition; Root = $TestDrive; HostChange = $HostChange; ExpectedFailure = $ExpectedFailure
        } {
            param($D, $Root, $HostChange, $ExpectedFailure)
            . $script:ClockBurstFixture -Definition $D -Root $Root -Name "host-$HostChange" -HostChange $HostChange
            $invoke = $script:ClockBurst.Invoke

            $result = Test-CtsGuestClock @invoke

            $result.status | Should -Be 'Blocked' -Because "failure: $($result['failure'])"
            if ($HostChange -in 'health', 'source') { $result.failure | Should -Match $ExpectedFailure }
            else { $result.failure | Should -BeExactly $ExpectedFailure }
            (Get-Content -LiteralPath $script:ClockBurst.EvidencePath -Raw | ConvertFrom-Json).status | Should -Be 'Blocked'
            @($script:ClockBurst.CallLog) | Should -Be (& $script:ClockBurstExpectedLog)
            # The burst itself was fresh; only the post-burst bracket blocks.
            $result.measurementFreshness.passed | Should -BeTrue
            if ($HostChange -in 'source', 'health') { $script:ClockBurst.HostHealthCalls | Should -Be 3 }
            else { $script:ClockBurst.HostIdentityCalls | Should -Be 3 }
            @($script:ClockBurst.RemovedSessions) | Should -Be @('ctsRel-A', 'ctsRel-B')
        }
    }
}
