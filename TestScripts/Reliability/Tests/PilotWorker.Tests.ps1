#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force
    $script:Guest = [pscustomobject]@{ Target = 'A' }
    $script:Launch = [pscustomobject]@{ Token = ('a' * 32); ProcessId = 123 }
}

Describe 'independent endpoint monitor' {
    BeforeEach {
        $script:Count = 0
        $script:TestSignal = $null
        Mock -ModuleName CtsReliability Start-Sleep { }
        Mock -ModuleName CtsReliability Write-CtsPilotHeartbeat { }
        Mock -ModuleName CtsReliability Invoke-CtsPilotProcessAction {
            if ($Action -eq 'Status') {
                $script:Count++
                return [pscustomobject]@{ Exited = ($script:Count -gt 1) }
            }
            if ($Action -eq 'Complete') { return [pscustomobject]@{ ExitCode = 0 } }
            throw "Unexpected process action: $Action"
        }
        Mock -ModuleName CtsReliability Get-CtsPilotGuardianResult {
            [pscustomobject]@{ Reason = 'Exited'; ChildExitCode = 7 }
        }
    }
    AfterEach { if ($null -ne $script:TestSignal) { $script:TestSignal.Dispose() } }

    It 'keeps pulsing until completion and retains a nonzero child exit' {
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Launch = $script:Launch } {
            param($Guest, $Launch)
            $result = Invoke-CtsPilotEndpointMonitor -GuestSession $Guest -Directory 'C:\runs\pilot' -Role Client `
                -Launch $Launch -PollSeconds 1 -TimeoutSeconds 2
            $result.Outcome | Should -Be 'Completed'
            $result.Evidence.ChildExitCode | Should -Be 7
        }
        Should -Invoke -ModuleName CtsReliability Write-CtsPilotHeartbeat -Times 1 -Exactly -ParameterFilter { $Action -eq 'Pulse' }
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotProcessAction -Times 0 -ParameterFilter { $Action -eq 'Stop' }
    }

    It 'reports monitoring loss without directly stopping the child' {
        Mock -ModuleName CtsReliability Write-CtsPilotHeartbeat { throw 'heartbeat failed' }
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Launch = $script:Launch } {
            param($Guest, $Launch)
            $result = Invoke-CtsPilotEndpointMonitor -GuestSession $Guest -Directory 'C:\runs\pilot' -Role Client `
                -Launch $Launch -PollSeconds 1 -TimeoutSeconds 2
            $result.Outcome | Should -Be 'Unknown'
            $result.Error | Should -Match 'heartbeat failed'
        }
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotProcessAction -Times 0 -ParameterFilter { $Action -eq 'Stop' }
    }

    It 'reports an unknown status without directly stopping the child' {
        Mock -ModuleName CtsReliability Invoke-CtsPilotProcessAction { throw 'status failed' }
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Launch = $script:Launch } {
            param($Guest, $Launch)
            $result = Invoke-CtsPilotEndpointMonitor -GuestSession $Guest -Directory 'C:\runs\pilot' -Role Client `
                -Launch $Launch -PollSeconds 1 -TimeoutSeconds 2
            $result.Outcome | Should -Be 'Unknown'
            $result.Error | Should -Match 'status failed'
        }
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotProcessAction -Times 0 -ParameterFilter { $Action -eq 'Stop' }
    }

    It 'does not classify a guardian monitoring failure as a normal completion' {
        Mock -ModuleName CtsReliability Get-CtsPilotGuardianResult { [pscustomobject]@{ Reason = 'MonitorLost'; ChildExitCode = 1 } }
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Launch = $script:Launch } {
            param($Guest, $Launch)
            $result = Invoke-CtsPilotEndpointMonitor -GuestSession $Guest -Directory 'C:\runs\pilot' -Role Server `
                -Launch $Launch -PollSeconds 1 -TimeoutSeconds 2
            $result.Outcome | Should -Be 'Incomplete'
            $result.Evidence.Reason | Should -Be 'MonitorLost'
        }
    }

    It 'reports a guardian stop request as incomplete evidence' {
        Mock -ModuleName CtsReliability Get-CtsPilotGuardianResult { [pscustomobject]@{ Reason = 'StopRequested'; ChildExitCode = 1 } }
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Launch = $script:Launch } {
            param($Guest, $Launch)
            $result = Invoke-CtsPilotEndpointMonitor -GuestSession $Guest -Directory 'C:\runs\pilot' -Role Server `
                -Launch $Launch -PollSeconds 1 -TimeoutSeconds 2
            $result.Outcome | Should -Be 'Incomplete'
            $result.Evidence.Reason | Should -Be 'StopRequested'
        }
    }

    It 'delivers a peer signal once through the owning guest session' {
        $signalToken = [guid]::NewGuid().ToString('N')
        $control = @{
            SignalName = "Local\cts-pilot-$signalToken"
            SourceRole = 'Server'; SignalToken = $signalToken; StopToken = ('e' * 32)
        }
        $script:TestSignal = [Threading.EventWaitHandle]::new($true, [Threading.EventResetMode]::ManualReset, $control.SignalName)
        Mock -ModuleName CtsReliability Write-CtsPilotGuardianStopRequest {
            [pscustomobject]@{ Path = 'requested' }
        }
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Launch = $script:Launch; Control = $control } {
            param($Guest, $Launch, $Control)
            $result = Invoke-CtsPilotEndpointMonitor -GuestSession $Guest -Directory 'C:\runs\pilot' -Role Client `
                -Launch $Launch -PollSeconds 1 -TimeoutSeconds 2 -PeerStopControl $Control
            $result.Outcome | Should -Be 'Incomplete'
            $result.PeerStop.Outcome | Should -Be 'Requested'
            $result.PeerStop.Receipt.Path | Should -Be 'requested'
        }
        Should -Invoke -ModuleName CtsReliability Write-CtsPilotGuardianStopRequest -Times 1 -Exactly -ParameterFilter {
            $Role -eq 'Client' -and $StopToken -eq ('e' * 32)
        }
    }

    It 'preserves an uncertain request without retrying it' {
        $signalToken = [guid]::NewGuid().ToString('N')
        $control = @{
            SignalName = "Local\cts-pilot-$signalToken"
            SourceRole = 'Server'; SignalToken = $signalToken; StopToken = ('e' * 32)
        }
        $script:TestSignal = [Threading.EventWaitHandle]::new($true, [Threading.EventResetMode]::ManualReset, $control.SignalName)
        Mock -ModuleName CtsReliability Invoke-CtsPilotProcessAction {
            if ($Action -eq 'Status') { $script:Count++; return [pscustomobject]@{ Exited = ($script:Count -gt 3) } }
            if ($Action -eq 'Complete') { return [pscustomobject]@{ ExitCode = 0 } }
        }
        Mock -ModuleName CtsReliability Write-CtsPilotGuardianStopRequest { throw 'request outcome unknown' }
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Launch = $script:Launch; Control = $control } {
            param($Guest, $Launch, $Control)
            $result = Invoke-CtsPilotEndpointMonitor -GuestSession $Guest -Directory 'C:\runs\pilot' -Role Client `
                -Launch $Launch -PollSeconds 1 -TimeoutSeconds 2 -PeerStopControl $Control
            $result.Outcome | Should -Be 'Incomplete'
            $result.PeerStop.Outcome | Should -Be 'Unknown'
            $result.PeerStop.Error | Should -Match 'outcome unknown'
        }
        Should -Invoke -ModuleName CtsReliability Write-CtsPilotGuardianStopRequest -Times 1 -Exactly
    }

    It 'does not deliver an unavailable peer signal' {
        $control = @{
            SignalName = "Local\cts-pilot-$([guid]::NewGuid().ToString('N'))"
            SourceRole = 'Server'; SignalToken = ('c' * 32); StopToken = ('e' * 32)
        }
        Mock -ModuleName CtsReliability Write-CtsPilotGuardianStopRequest { throw 'must not run' }
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Launch = $script:Launch; Control = $control } {
            param($Guest, $Launch, $Control)
            $result = Invoke-CtsPilotEndpointMonitor -GuestSession $Guest -Directory 'C:\runs\pilot' -Role Client `
                -Launch $Launch -PollSeconds 1 -TimeoutSeconds 2 -PeerStopControl $Control
            $result.Outcome | Should -Be 'Incomplete'
            $result.PeerStop.Outcome | Should -Be 'Unknown'
        }
        Should -Invoke -ModuleName CtsReliability Write-CtsPilotGuardianStopRequest -Times 0
    }

    It 'does not request a stop when the guardian has already exited' {
        $signalToken = [guid]::NewGuid().ToString('N')
        $control = @{
            SignalName = "Local\cts-pilot-$signalToken"
            SourceRole = 'Server'; SignalToken = $signalToken; StopToken = ('e' * 32)
        }
        $script:TestSignal = [Threading.EventWaitHandle]::new($true, [Threading.EventResetMode]::ManualReset, $control.SignalName)
        Mock -ModuleName CtsReliability Invoke-CtsPilotProcessAction {
            if ($Action -eq 'Status') { return [pscustomobject]@{ Exited = $true } }
            if ($Action -eq 'Complete') { return [pscustomobject]@{ ExitCode = 0 } }
        }
        Mock -ModuleName CtsReliability Write-CtsPilotGuardianStopRequest { throw 'must not run' }
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Launch = $script:Launch; Control = $control } {
            param($Guest, $Launch, $Control)
            $result = Invoke-CtsPilotEndpointMonitor -GuestSession $Guest -Directory 'C:\runs\pilot' -Role Client `
                -Launch $Launch -PollSeconds 1 -TimeoutSeconds 2 -PeerStopControl $Control
            $result.PeerStop | Should -BeNullOrEmpty
        }
        Should -Invoke -ModuleName CtsReliability Write-CtsPilotGuardianStopRequest -Times 0
    }

    It 'records a correlated crash without directly stopping the peer' {
        Mock -ModuleName CtsReliability Get-CtsPilotCrashObservation {
            [pscustomobject]@{ Outcome = 'CrashObserved'; Events = @([pscustomobject]@{ RecordId = 42 }) }
        }
        $context = @{
            ExpectedGuest = 'GUEST-A'; ExpectedBootUtc = '2024-01-01T00:00:00.0000000Z'
            Executable = 'C:\ctsTraffic\ctsTraffic.exe'; ObservationSeconds = 0
        }
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Launch = $script:Launch; Context = $context } {
            param($Guest, $Launch, $Context)
            $result = Invoke-CtsPilotEndpointMonitor -GuestSession $Guest -Directory 'C:\runs\pilot' -Role Server `
                -Launch $Launch -PollSeconds 1 -TimeoutSeconds 2 -CrashContext $Context
            $result.Outcome | Should -Be 'Incomplete'
            $result.CrashObservation.Outcome | Should -Be 'CrashObserved'
            $result.CrashObservation.Events[0].RecordId | Should -Be 42
        }
        Should -Invoke -ModuleName CtsReliability Get-CtsPilotCrashObservation -Times 1 -Exactly
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotProcessAction -Times 0 -ParameterFilter { $Action -eq 'Stop' }
    }

    It 'retains a nonzero exit without claiming a crash when no event is observed' {
        Mock -ModuleName CtsReliability Get-CtsPilotCrashObservation { [pscustomobject]@{ Outcome = 'NotObserved' } }
        $context = @{
            ExpectedGuest = 'GUEST-A'; ExpectedBootUtc = '2024-01-01T00:00:00.0000000Z'
            Executable = 'C:\ctsTraffic\ctsTraffic.exe'; ObservationSeconds = 0
        }
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Launch = $script:Launch; Context = $context } {
            param($Guest, $Launch, $Context)
            $result = Invoke-CtsPilotEndpointMonitor -GuestSession $Guest -Directory 'C:\runs\pilot' -Role Client `
                -Launch $Launch -PollSeconds 1 -TimeoutSeconds 2 -CrashContext $Context
            $result.Outcome | Should -Be 'Completed'
            $result.CrashObservation.Outcome | Should -Be 'NotObserved'
            $result.Evidence.ChildExitCode | Should -Be 7
        }
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotProcessAction -Times 0 -ParameterFilter { $Action -eq 'Stop' }
    }

    It 'does not query crash events for a zero exit' {
        Mock -ModuleName CtsReliability Get-CtsPilotGuardianResult { [pscustomobject]@{ Reason = 'Exited'; ChildExitCode = 0 } }
        Mock -ModuleName CtsReliability Get-CtsPilotCrashObservation { throw 'Unexpected query' }
        $context = @{
            ExpectedGuest = 'GUEST-A'; ExpectedBootUtc = '2024-01-01T00:00:00.0000000Z'
            Executable = 'C:\ctsTraffic\ctsTraffic.exe'; ObservationSeconds = 0
        }
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Launch = $script:Launch; Context = $context } {
            param($Guest, $Launch, $Context)
            $result = Invoke-CtsPilotEndpointMonitor -GuestSession $Guest -Directory 'C:\runs\pilot' -Role Client `
                -Launch $Launch -PollSeconds 1 -TimeoutSeconds 2 -CrashContext $Context
            $result.Outcome | Should -Be 'Completed'
            $result.CrashObservation | Should -BeNullOrEmpty
        }
        Should -Invoke -ModuleName CtsReliability Get-CtsPilotCrashObservation -Times 0
    }

    It 'retains completion evidence when crash observation fails' {
        Mock -ModuleName CtsReliability Get-CtsPilotCrashObservation { throw 'identity unavailable' }
        $context = @{
            ExpectedGuest = 'GUEST-A'; ExpectedBootUtc = '2024-01-01T00:00:00.0000000Z'
            Executable = 'C:\ctsTraffic\ctsTraffic.exe'; ObservationSeconds = 0
        }
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Launch = $script:Launch; Context = $context } {
            param($Guest, $Launch, $Context)
            $result = Invoke-CtsPilotEndpointMonitor -GuestSession $Guest -Directory 'C:\runs\pilot' -Role Client `
                -Launch $Launch -PollSeconds 1 -TimeoutSeconds 2 -CrashContext $Context
            $result.Outcome | Should -Be 'Incomplete'
            $result.CrashObservation.Outcome | Should -Be 'Unknown'
            $result.CrashObservation.Error | Should -Match 'identity unavailable'
            $result.Evidence.ChildExitCode | Should -Be 7
        }
    }

    It 'rechecks an initially missing crash event during the observation window' {
        $script:CrashChecks = 0
        Mock -ModuleName CtsReliability Get-CtsPilotCrashObservation {
            $script:CrashChecks++
            [pscustomobject]@{ Outcome = if ($script:CrashChecks -eq 1) { 'NotObserved' } else { 'CrashObserved' } }
        }
        $context = @{
            ExpectedGuest = 'GUEST-A'; ExpectedBootUtc = '2024-01-01T00:00:00.0000000Z'
            Executable = 'C:\ctsTraffic\ctsTraffic.exe'; ObservationSeconds = 10
        }
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Context = $context } {
            param($Guest, $Context)
            $result = Wait-CtsPilotEndpointCrashObservation -GuestSession $Guest -Evidence @{} `
                -Context $Context -PollSeconds 1 -TimeoutSeconds 2
            $result.Outcome | Should -Be 'CrashObserved'
        }
        Should -Invoke -ModuleName CtsReliability Get-CtsPilotCrashObservation -Times 2 -Exactly
    }
}

Describe 'endpoint worker validation' {
    BeforeEach {
        Mock -ModuleName CtsReliability Start-Job { throw 'Job must not start' }
    }

    It 'refuses a valid direct worker request before creating a job even with a valid token' {
        InModuleScope CtsReliability {
            $workerArgs = @{
                VMName = 'A'; Credential = [pscredential]::new('fixture', [Security.SecureString]::new())
                Role = 'Client'; Directory = 'C:\runs\pilot'; Token = ('a' * 32)
                Executable = 'C:\not-installed\fixture.exe'; Arguments = @('-fixture')
                PowerShellPath = 'C:\Windows\powershell.exe'; MinimumFreeMemoryBytes = 1; MinimumFreeDiskBytes = 1
                HeartbeatTimeoutSeconds = 60; GuardianPollMilliseconds = 200; PollSeconds = 1
                TimeoutSeconds = 2; StartupTimeoutSeconds = 10
            }
            { Start-CtsPilotEndpointWorker @workerArgs } | Should -Throw -ErrorId 'PilotSupervisorUnavailable*'
        }
        Should -Invoke -ModuleName CtsReliability Start-Job -Times 0 -Exactly
    }

    It 'rejects a heartbeat timeout too short for the configured waits' {
        InModuleScope CtsReliability {
            $credential = [pscredential]::new('user', (ConvertTo-SecureString 'fixture' -AsPlainText -Force))
            { Start-CtsPilotEndpointWorker -VMName 'A' -Credential $credential -Role Client -Directory 'C:\runs\pilot' `
                -Token ('a' * 32) -Executable 'C:\Windows\powershell.exe' -Arguments @('-NoProfile') `
                -PowerShellPath 'C:\Windows\powershell.exe' -MinimumFreeMemoryBytes 1 -MinimumFreeDiskBytes 1 `
                -HeartbeatTimeoutSeconds 10 -GuardianPollMilliseconds 200 -PollSeconds 1 -TimeoutSeconds 2 `
                -StartupTimeoutSeconds 10 } | Should -Throw '*too short*'
        }
    }

    It 'rejects invalid tokens and server listener addresses before starting a job' {
        InModuleScope CtsReliability {
            $credential = [pscredential]::new('user', (ConvertTo-SecureString 'fixture' -AsPlainText -Force))
            $workerArgs = @{
                VMName = 'A'; Credential = $credential; Role = 'Server'; Directory = 'C:\runs\pilot'
                Token = 'invalid'; Executable = 'C:\Windows\powershell.exe'; Arguments = @('-NoProfile')
                PowerShellPath = 'C:\Windows\powershell.exe'; MinimumFreeMemoryBytes = 1; MinimumFreeDiskBytes = 1
                HeartbeatTimeoutSeconds = 60; GuardianPollMilliseconds = 200; PollSeconds = 1
                TimeoutSeconds = 2; StartupTimeoutSeconds = 10; ServerAddress = '127.0.0.1'; ServerPort = 4444
            }
            { Start-CtsPilotEndpointWorker @workerArgs } | Should -Throw '*token*'
            $workerArgs.Token = 'a' * 32
            $workerArgs.ServerAddress = '0.0.0.0'
            { Start-CtsPilotEndpointWorker @workerArgs } | Should -Throw '*address*'
        }
        Should -Invoke -ModuleName CtsReliability Start-Job -Times 0
    }

    It 'rejects an invalid crash observation context before starting a job' {
        InModuleScope CtsReliability {
            $credential = [pscredential]::new('user', (ConvertTo-SecureString 'fixture' -AsPlainText -Force))
            $workerArgs = @{
                VMName = 'A'; Credential = $credential; Role = 'Client'; Directory = 'C:\runs\pilot'
                Token = ('a' * 32); Executable = 'C:\Windows\powershell.exe'; Arguments = @('-NoProfile')
                PowerShellPath = 'C:\Windows\powershell.exe'; MinimumFreeMemoryBytes = 1; MinimumFreeDiskBytes = 1
                HeartbeatTimeoutSeconds = 60; GuardianPollMilliseconds = 200; PollSeconds = 1
                TimeoutSeconds = 2; StartupTimeoutSeconds = 10
                CrashContext = @{
                    ExpectedGuest = 'guest'; ExpectedBootUtc = '2024-01-01T00:00:00Z'
                    Executable = 'C:\other\powershell.exe'; ObservationSeconds = 1
                }
            }
            { Start-CtsPilotEndpointWorker @workerArgs } | Should -Throw '*crash observation context*'
        }
        Should -Invoke -ModuleName CtsReliability Start-Job -Times 0
    }

    It 'requires a matching VM-bound reboot baseline when pinning a binary' {
        InModuleScope CtsReliability {
            $workerArgs = @{
                VMName = 'A'; Credential = [pscredential]::new('user', [Security.SecureString]::new())
                Role = 'Client'; Directory = 'C:\runs\pilot'; Token = ('a' * 32)
                Executable = 'C:\Windows\powershell.exe'; Arguments = @('-NoProfile')
                PowerShellPath = 'C:\Windows\powershell.exe'; MinimumFreeMemoryBytes = 1; MinimumFreeDiskBytes = 1
                HeartbeatTimeoutSeconds = 60; GuardianPollMilliseconds = 200; PollSeconds = 1
                TimeoutSeconds = 2; StartupTimeoutSeconds = 10; ExpectedSha256 = ('A' * 64)
                CrashContext = @{
                    ExpectedGuest = 'GUEST'; ExpectedBootUtc = '2024-01-01T00:00:00Z'
                    Executable = 'C:\Windows\powershell.exe'; ObservationSeconds = 1
                }
            }
            { Start-CtsPilotEndpointWorker @workerArgs } | Should -Throw '*requires a VM-bound reboot baseline*'
            $workerArgs.RebootBaseline = [pscustomobject]@{ Target = 'B'; Guest = 'GUEST' }
            { Start-CtsPilotEndpointWorker @workerArgs } | Should -Throw '*does not match*'
        }
        Should -Invoke -ModuleName CtsReliability Start-Job -Times 0
    }
}
