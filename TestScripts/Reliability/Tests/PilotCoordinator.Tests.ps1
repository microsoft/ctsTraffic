#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

<#
Purpose:
    Pester 5 offline regression suite for `CtsReliability` pilot worker
    coordination, split-layout reservation, capture baselines, and bound
    closeout with mocked guest operations.

Preconditions:
    - Windows PowerShell 5.1 or PowerShell 7+ on Windows with Pester 5+.
    - Sibling module `..\CtsReliability.psm1` is present; no live Hyper-V VMs,
      network, or elevation required.

Post-conditions:
    - Executes strictly offline with mocked guest boundaries and leaves no
      persistent files outside Pester `$TestDrive`.
    - Verifies the split-layout flow does not load `Hyper-V` or call `Get-VM`
      (spawning a clean child PowerShell process when an earlier suite already
      loaded `Hyper-V` in the shared Pester process).
#>

BeforeAll {
    $script:CoordinatorTestPath = $PSCommandPath
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force

    function New-TestWorker([string]$VMName, [string]$Directory, [string]$Token, [string]$Role) {
        $worker = @{
            VMName = $VMName
            Credential = [PSCredential]::new('test', [Security.SecureString]::new())
            Directory = $Directory
            Token = $Token
            Executable = 'C:\ctsTraffic\synthetic.exe'
            Arguments = @('-TimeLimit:300000')
            PowerShellPath = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
            MinimumFreeMemoryBytes = 104857600L
            MinimumFreeDiskBytes = 10737418240L
            HeartbeatTimeoutSeconds = 30
            GuardianPollMilliseconds = 1000
            PollSeconds = 1
            TimeoutSeconds = 1
            StartupTimeoutSeconds = 60
        }
        if ($Role -eq 'Server') {
            $worker.Arguments = @('-TimeLimit:420000')
            $worker.ServerAddress = '192.168.1.1'
            $worker.ServerPort = 4444
        }
        return $worker
    }

    function New-TestLaunch([string]$Role, [string]$Directory, [string]$Token) {
        $prefix = 'g1b-pilot-' + $Role.ToLowerInvariant() + '-guardian-process'
        [pscustomobject]@{
            Token = $Token
            ProcessId = if ($Role -eq 'Server') { 100 } else { 200 }
            HeartbeatPath = [IO.Path]::Combine($Directory, 'heartbeat.txt')
            StdoutPath = [IO.Path]::Combine($Directory, "$prefix-stdout.txt")
            StderrPath = [IO.Path]::Combine($Directory, "$prefix-stderr.txt")
        }
    }

    function New-TestCrashResult([string]$Outcome) {
        $fileTime = '0x01db000000000001'
        $start = [DateTime]::FromFileTimeUtc([Convert]::ToInt64($fileTime.Substring(2), 16))
        $boot = $start.AddHours(-1).ToString('o')
        $time = $start.AddSeconds(1).ToString('o')
        $xml = @"
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>
<Provider Name="Application Error"/><EventID>1000</EventID><Level>2</Level>
<TimeCreated SystemTime="$time"/><EventRecordID>42</EventRecordID><Channel>Application</Channel><Computer>CTSREL-A</Computer>
</System><EventData><Data Name="ProcessId">0x7b</Data><Data Name="ProcessCreationTime">$fileTime</Data>
<Data Name="AppPath">C:\ctsTraffic\synthetic.exe</Data><Data Name="ExceptionCode">c0000005</Data></EventData></Event>
"@
        [pscustomobject]@{
            Outcome = 'Incomplete'
            Evidence = [pscustomobject]@{ Reason = 'Exited'; ChildProcessId = 123; ChildExitCode = 7; ChildStartFileTime = $fileTime; ChildStartTimeError = $null }
            CrashObservation = [pscustomobject]@{
                Outcome = $Outcome; Target = 'ctsRel-A'; Guest = 'CTSREL-A'; Executable = 'C:\ctsTraffic\synthetic.exe'
                ChildProcessId = 123; ChildExitCode = 7; ChildStartFileTime = $fileTime; BootUtc = $boot
                ObservedUtc = $start.AddMinutes(1).ToString('o'); Events = @([pscustomobject]@{ Xml = $xml })
            }
        }
    }
}

Describe 'coordinator server dispatch barrier' {
    It 'refuses production admission before reboot work, signal creation, event file or dispatch callback' {
        $server = New-TestWorker 'ctsRel-A' 'C:\runs\server' ('a' * 32) Server
        $client = New-TestWorker 'ctsRel-B' 'C:\runs\client' ('b' * 32) Client
        foreach ($worker in @($server, $client)) {
            $worker.CrashContext = @{
                ExpectedGuest = $worker.VMName.ToUpperInvariant(); ExpectedBootUtc = '2026-01-01T00:00:00Z'
                Executable = $worker.Executable; ObservationSeconds = 10
            }
        }
        Mock -ModuleName CtsReliability Assert-CtsPilotRebootBeforeStart { throw 'Unexpected guest observation' }
        Mock -ModuleName CtsReliability New-CtsPilotPeerSignal { throw 'Unexpected peer signal' }
        $path = Join-Path $TestDrive 'denied-admission.jsonl'
        InModuleScope CtsReliability -Parameters @{ Server = $server; Client = $client; Path = $path } {
            param($Server, $Client, $Path)
            {
                Invoke-CtsPilotCoordinatedWorkers -ServerWorker $Server -ClientWorker $Client -EventLogPath $Path `
                    -PollSeconds 1 -EnableCrashPeerStop -EnableRebootPeerStop -RunToken ('e' * 32) -RebootBaselines @{
                        Server = @{ Target = $Server.VMName; Guest = $Server.CrashContext.ExpectedGuest }
                        Client = @{ Target = $Client.VMName; Guest = $Client.CrashContext.ExpectedGuest }
                    } -BeforeServerDispatch { throw 'Unexpected dispatch callback' } -ServerDispatchContext @{}
            } | Should -Throw -ErrorId 'PilotSupervisorUnavailable*'
        }
        $path | Should -Not -Exist
        Should -Invoke -ModuleName CtsReliability Assert-CtsPilotRebootBeforeStart -Times 0 -Exactly
        Should -Invoke -ModuleName CtsReliability New-CtsPilotPeerSignal -Times 0 -Exactly
    }

    It 'checks the barrier after reboot and signal preparation and does not dispatch on rejection' {
        $server = New-TestWorker 'ctsRel-A' 'C:\runs\server' ('a' * 32) Server
        $client = New-TestWorker 'ctsRel-B' 'C:\runs\client' ('b' * 32) Client
        foreach ($worker in @($server, $client)) {
            $worker.CrashContext = @{
                ExpectedGuest = $worker.VMName.ToUpperInvariant(); ExpectedBootUtc = '2026-01-01T00:00:00Z'
                Executable = $worker.Executable; ObservationSeconds = 10
            }
        }
        $script:DispatchSteps = [Collections.Generic.List[string]]::new()
        Mock -ModuleName CtsReliability Assert-CtsPilotRebootBeforeStart { $script:DispatchSteps.Add("reboot $($Worker.VMName)") }
        Mock -ModuleName CtsReliability New-CtsPilotPeerSignal {
            $script:DispatchSteps.Add('peer signal')
            [IO.MemoryStream]::new()
        }
        Mock -ModuleName CtsReliability Request-CtsPilotFiniteHostOperation {
            $script:DispatchSteps.Add("provider $Operation")
        } -ParameterFilter { $Operation -eq 'Admit' }
        $path = Join-Path $TestDrive 'dispatch-barrier.jsonl'
        InModuleScope CtsReliability -Parameters @{ Server = $server; Client = $client; Path = $path; Steps = $script:DispatchSteps } {
            param($Server, $Client, $Path, $Steps)
            $dispatchContext = @{ DispatchState = 'Unknown' }
            $beforeDispatch = {
                param($Context)
                $Steps.Add("event log created: $([IO.File]::Exists($Path))")
                $Steps.Add("state at barrier: $($Context.DispatchState)")
                throw 'Clock gate fixture rejected dispatch'
            }
            {
                Invoke-CtsPilotCoordinatedWorkers -ServerWorker $Server -ClientWorker $Client -EventLogPath $Path `
                    -PollSeconds 1 -EnableCrashPeerStop -EnableRebootPeerStop -RebootBaselines @{
                        Server = @{ Target = $Server.VMName; Guest = $Server.CrashContext.ExpectedGuest }
                        Client = @{ Target = $Client.VMName; Guest = $Client.CrashContext.ExpectedGuest }
                    } `
                    -BeforeServerDispatch $beforeDispatch -ServerDispatchContext $dispatchContext
            } | Should -Throw '*Clock gate fixture rejected dispatch*'
            $dispatchContext.DispatchState | Should -BeExactly 'KnownNotDispatched'
        }
        @($script:DispatchSteps.ToArray()) | Should -Be @(
            'provider Admit', 'reboot ctsRel-A', 'reboot ctsRel-B', 'peer signal', 'peer signal',
            'event log created: True', 'state at barrier: KnownNotDispatched'
        )
        Should -Invoke -ModuleName CtsReliability Request-CtsPilotFiniteHostOperation -Times 0 -Exactly -ParameterFilter { $Operation -ne 'Admit' }
    }
}

Describe 'crash-triggered peer control' {
    BeforeEach {
        $script:CrashOutcome = 'CrashObserved'
        $script:Updates = @{ Server = 0; Client = 0 }
        $script:LockOnCrash = $false
        $script:EventLock = $null
        $script:CrashResult = New-TestCrashResult 'CrashObserved'
        Mock -ModuleName CtsReliability Request-CtsPilotFiniteHostOperation {
            if ($Operation -eq 'Admit') { return }
            if ($Operation -notin 'ServerDispatch', 'ClientDispatch') { throw "Unexpected provider operation: $Operation" }
            [pscustomobject]@{ State = 'Running' }
        }
        Mock -ModuleName CtsReliability Remove-Job { }
        Mock -ModuleName CtsReliability Update-CtsPilotWorkerObservation {
            $role = $Observation.Role
            $script:Updates[$role]++
            if ($Observation.State -eq 'Starting') {
                $launch = New-TestLaunch $role $Observation.Directory $Observation.Token
                $Observation.Events.Add([pscustomobject]@{ Event = 'Launched'; Role = $role; Launch = $launch })
                $startup = [pscustomobject]@{ Outcome = if ($role -eq 'Server') { 'Listening' } else { 'ChildStarted' } }
                $now = [DateTime]::UtcNow.ToString('o')
                $Observation.Events.Add([pscustomobject]@{ Event = 'Startup'; Role = $role; Result = $startup; ObservedUtc = $now })
                $Observation.Launch = $launch; $Observation.Startup = $startup
                $Observation.StartupObservedUtc = $now; $Observation.State = 'Monitoring'
            }
            elseif ($role -eq 'Server' -and $Observation.State -eq 'Monitoring' -and $script:Updates.Server -ge 3) {
                if ($script:LockOnCrash) {
                    $script:EventLock = [IO.File]::Open($script:EventLogPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
                }
                $script:CrashResult.CrashObservation.Outcome = $script:CrashOutcome
                $Observation.Result = $script:CrashResult
                $Observation.Events.Add([pscustomobject]@{ Event = 'Finished'; Role = $role; Result = $script:CrashResult })
                $Observation.State = 'Finished'; $Observation.Job.State = 'Completed'
            }
            elseif ($role -eq 'Client' -and $Observation.State -eq 'Monitoring' -and $script:Updates.Client -ge 4) {
                $Observation.Result = [pscustomobject]@{ Outcome = 'Completed' }
                $Observation.Events.Add([pscustomobject]@{ Event = 'Finished'; Role = $role; Result = $Observation.Result })
                $Observation.State = 'Finished'; $Observation.Job.State = 'Completed'
            }
        }
    }
    AfterEach { if ($null -ne $script:EventLock) { $script:EventLock.Dispose() } }

    It 'shares a restricted signal with an independent job' {
        InModuleScope CtsReliability {
            if ($env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK) { throw 'Earlier integrated actor custody is unconfirmed; no further fixture started.' }
            $name = "Local\cts-pilot-$([guid]::NewGuid().ToString('N'))"
            $signal = New-CtsPilotPeerSignal -Name $name
            $job = $null
            try {
                $job = Start-Job -ScriptBlock {
                    param($Name)
                    $handle = [Threading.EventWaitHandle]::OpenExisting($Name)
                    try { $handle.WaitOne(15000) } finally { $handle.Dispose() }
                } -ArgumentList $name
                Set-CtsPilotPeerSignal -Handle $signal
                $null = Wait-Job -Job $job -Timeout 30
                $job.State | Should -Be 'Completed'
                @(Receive-Job -Job $job)[0] | Should -BeTrue
            }
            finally {
                if ($null -ne $job) { Microsoft.PowerShell.Core\Remove-Job -Job $job -Force -ErrorAction SilentlyContinue }
                $signal.Dispose()
            }
        }
    }

    It 'persists a correlated crash before signaling the peer once' {
        $script:EventsAtPeerSignal = @()
        Mock -ModuleName CtsReliability Set-CtsPilotPeerSignal {
            $script:EventsAtPeerSignal = @(Get-Content -LiteralPath $script:EventLogPath | ForEach-Object { ConvertFrom-Json $_ })
        }
        $server = New-TestWorker 'ctsRel-A' 'C:\runs\server' ('a' * 32) Server
        $client = New-TestWorker 'ctsRel-B' 'C:\runs\client' ('b' * 32) Client
        $server.CrashContext = @{ ExpectedGuest = 'CTSREL-A'; ExpectedBootUtc = $script:CrashResult.CrashObservation.BootUtc; Executable = $server.Executable; ObservationSeconds = 10 }
        $client.CrashContext = @{ ExpectedGuest = 'CTSREL-B'; ExpectedBootUtc = $script:CrashResult.CrashObservation.BootUtc; Executable = $client.Executable; ObservationSeconds = 10 }
        $path = Join-Path $TestDrive 'crash-events.jsonl'
        $script:EventLogPath = $path
        InModuleScope CtsReliability -Parameters @{ Server = $server; Client = $client; Path = $path } {
            param($Server, $Client, $Path)
            $result = Invoke-CtsPilotCoordinatedWorkers -ServerWorker $Server -ClientWorker $Client `
                -EventLogPath $Path -PollSeconds 1 -EnableCrashPeerStop
            $result.Outcome | Should -Be 'Incomplete'
            $result.PeerStopSignals.Count | Should -Be 1
            $result.PeerStopSignals[0].Outcome | Should -Be 'Signaled'
            $result.PeerStopSignals[0].TargetRole | Should -Be 'Client'
        }
        $events = @(Get-Content -LiteralPath $path | ForEach-Object { ConvertFrom-Json $_ })
        $names = @($events | ForEach-Object { "$($_.role):$($_.event)" })
        [array]::IndexOf($names, 'Server:Finished') | Should -BeLessThan ([array]::IndexOf($names, 'Client:PeerStopSignal'))
        @($events | Where-Object { $_.event -eq 'PeerStopSignal' }).Count | Should -Be 2
        Should -Invoke -ModuleName CtsReliability Set-CtsPilotPeerSignal -Times 1 -Exactly
        $durableCrashes = @($script:EventsAtPeerSignal | Where-Object {
            $_.role -eq 'Server' -and $_.event -eq 'Finished' -and $_.result.CrashObservation.Outcome -eq 'CrashObserved'
        })
        $durableCrashes.Count | Should -Be 1
    }

    It 'does not publish for unconfirmed or malformed crash evidence' {
        foreach ($outcome in @('NotObserved', 'Unknown', 'CrashObserved', 'ZeroExit')) {
            $script:CrashOutcome = $outcome
            $script:Updates = @{ Server = 0; Client = 0 }
            $script:CrashResult = New-TestCrashResult $outcome
            if ($outcome -eq 'CrashObserved') { $script:CrashResult.CrashObservation.Events[0].Xml = '<bad/>' }
            if ($outcome -eq 'ZeroExit') {
                $script:CrashOutcome = 'CrashObserved'
                $script:CrashResult.Evidence.ChildExitCode = 0
                $script:CrashResult.CrashObservation.ChildExitCode = 0
            }
            $server = New-TestWorker 'ctsRel-A' 'C:\runs\server' ('a' * 32) Server
            $client = New-TestWorker 'ctsRel-B' 'C:\runs\client' ('b' * 32) Client
            $server.CrashContext = @{ ExpectedGuest = 'CTSREL-A'; ExpectedBootUtc = $script:CrashResult.CrashObservation.BootUtc; Executable = $server.Executable; ObservationSeconds = 10 }
            $client.CrashContext = @{ ExpectedGuest = 'CTSREL-B'; ExpectedBootUtc = $script:CrashResult.CrashObservation.BootUtc; Executable = $client.Executable; ObservationSeconds = 10 }
            $path = Join-Path $TestDrive "not-confirmed-$outcome.jsonl"
            InModuleScope CtsReliability -Parameters @{ Server = $server; Client = $client; Path = $path } {
                param($Server, $Client, $Path)
                $result = Invoke-CtsPilotCoordinatedWorkers -ServerWorker $Server -ClientWorker $Client `
                    -EventLogPath $Path -PollSeconds 1 -EnableCrashPeerStop
                $result.PeerStopSignals.Count | Should -Be 0
                $result.Outcome | Should -Be 'Incomplete'
            }
        }
    }

    It 'signals the server when the client has a correlated crash' {
        $script:CrashResult.CrashObservation.Target = 'ctsRel-B'
        $script:CrashResult.CrashObservation.Guest = 'CTSREL-B'
        $script:CrashResult.CrashObservation.Events[0].Xml = $script:CrashResult.CrashObservation.Events[0].Xml.Replace('CTSREL-A', 'CTSREL-B')
        Mock -ModuleName CtsReliability Update-CtsPilotWorkerObservation {
            $role = $Observation.Role
            $script:Updates[$role]++
            if ($Observation.State -eq 'Starting') {
                $launch = New-TestLaunch $role $Observation.Directory $Observation.Token
                $Observation.Events.Add([pscustomobject]@{ Event = 'Launched'; Role = $role; Launch = $launch })
                $startup = [pscustomobject]@{ Outcome = if ($role -eq 'Server') { 'Listening' } else { 'ChildStarted' } }
                $now = [DateTime]::UtcNow.ToString('o')
                $Observation.Events.Add([pscustomobject]@{ Event = 'Startup'; Role = $role; Result = $startup; ObservedUtc = $now })
                $Observation.Launch = $launch; $Observation.Startup = $startup
                $Observation.StartupObservedUtc = $now; $Observation.State = 'Monitoring'
            }
            elseif ($role -eq 'Client' -and $Observation.State -eq 'Monitoring' -and $script:Updates.Client -ge 2) {
                $Observation.Result = $script:CrashResult
                $Observation.Events.Add([pscustomobject]@{ Event = 'Finished'; Role = $role; Result = $script:CrashResult })
                $Observation.State = 'Finished'; $Observation.Job.State = 'Completed'
            }
            elseif ($role -eq 'Server' -and $Observation.State -eq 'Monitoring' -and $script:Updates.Server -ge 5) {
                $Observation.Result = [pscustomobject]@{ Outcome = 'Completed' }
                $Observation.Events.Add([pscustomobject]@{ Event = 'Finished'; Role = $role; Result = $Observation.Result })
                $Observation.State = 'Finished'; $Observation.Job.State = 'Completed'
            }
        }
        $server = New-TestWorker 'ctsRel-A' 'C:\runs\server' ('a' * 32) Server
        $client = New-TestWorker 'ctsRel-B' 'C:\runs\client' ('b' * 32) Client
        $server.CrashContext = @{ ExpectedGuest = 'CTSREL-A'; ExpectedBootUtc = $script:CrashResult.CrashObservation.BootUtc; Executable = $server.Executable; ObservationSeconds = 10 }
        $client.CrashContext = @{ ExpectedGuest = 'CTSREL-B'; ExpectedBootUtc = $script:CrashResult.CrashObservation.BootUtc; Executable = $client.Executable; ObservationSeconds = 10 }
        $path = Join-Path $TestDrive 'client-crash.jsonl'
        InModuleScope CtsReliability -Parameters @{ Server = $server; Client = $client; Path = $path } {
            param($Server, $Client, $Path)
            $result = Invoke-CtsPilotCoordinatedWorkers -ServerWorker $Server -ClientWorker $Client `
                -EventLogPath $Path -PollSeconds 1 -EnableCrashPeerStop
            $result.Outcome | Should -Be 'Incomplete'
            $result.PeerStopSignals.Count | Should -Be 1
            $result.PeerStopSignals[0].TargetRole | Should -Be 'Server'
            $result.PeerStopSignals[0].Outcome | Should -Be 'Signaled'
        }
    }

    It 'does not retry an uncertain signal' {
        Mock -ModuleName CtsReliability Set-CtsPilotPeerSignal { throw 'signal outcome unknown' }
        $server = New-TestWorker 'ctsRel-A' 'C:\runs\server' ('a' * 32) Server
        $client = New-TestWorker 'ctsRel-B' 'C:\runs\client' ('b' * 32) Client
        $server.CrashContext = @{ ExpectedGuest = 'CTSREL-A'; ExpectedBootUtc = $script:CrashResult.CrashObservation.BootUtc; Executable = $server.Executable; ObservationSeconds = 10 }
        $client.CrashContext = @{ ExpectedGuest = 'CTSREL-B'; ExpectedBootUtc = $script:CrashResult.CrashObservation.BootUtc; Executable = $client.Executable; ObservationSeconds = 10 }
        $path = Join-Path $TestDrive 'collision-events.jsonl'
        InModuleScope CtsReliability -Parameters @{ Server = $server; Client = $client; Path = $path } {
            param($Server, $Client, $Path)
            $result = Invoke-CtsPilotCoordinatedWorkers -ServerWorker $Server -ClientWorker $Client `
                -EventLogPath $Path -PollSeconds 1 -EnableCrashPeerStop
            $result.PeerStopSignals.Count | Should -Be 1
            $result.PeerStopSignals[0].Outcome | Should -Be 'Unknown'
            $result.PeerStopSignals[0].Error | Should -Not -BeNullOrEmpty
        }
        Should -Invoke -ModuleName CtsReliability Set-CtsPilotPeerSignal -Times 1 -Exactly
    }

    It 'does not signal if the crash event cannot be persisted' {
        $script:LockOnCrash = $true
        $server = New-TestWorker 'ctsRel-A' 'C:\runs\server' ('a' * 32) Server
        $client = New-TestWorker 'ctsRel-B' 'C:\runs\client' ('b' * 32) Client
        $server.CrashContext = @{ ExpectedGuest = 'CTSREL-A'; ExpectedBootUtc = $script:CrashResult.CrashObservation.BootUtc; Executable = $server.Executable; ObservationSeconds = 10 }
        $client.CrashContext = @{ ExpectedGuest = 'CTSREL-B'; ExpectedBootUtc = $script:CrashResult.CrashObservation.BootUtc; Executable = $client.Executable; ObservationSeconds = 10 }
        $script:EventLogPath = Join-Path $TestDrive 'locked-events.jsonl'
        Mock -ModuleName CtsReliability Set-CtsPilotPeerSignal { throw 'must not signal' }
        InModuleScope CtsReliability -Parameters @{ Server = $server; Client = $client; Path = $script:EventLogPath } {
            param($Server, $Client, $Path)
            $result = Invoke-CtsPilotCoordinatedWorkers -ServerWorker $Server -ClientWorker $Client `
                -EventLogPath $Path -PollSeconds 1 -EnableCrashPeerStop
            $result.Outcome | Should -Be 'Incomplete'
            $result.PersistenceError | Should -Not -BeNullOrEmpty
            $result.PeerStopSignals.Count | Should -Be 0
        }
        Should -Invoke -ModuleName CtsReliability Set-CtsPilotPeerSignal -Times 0
    }
}

Describe 'reboot-triggered peer control' {
    BeforeEach {
        $script:WatchJob = $null
        if ($env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK) { throw 'Earlier integrated actor custody is unconfirmed; no further fixture started.' }
        $script:Updates = @{ Server = 0; Client = 0 }
        $script:WatchJob = Start-Job -ScriptBlock { }
        $null = Wait-Job -Job $script:WatchJob
        $script:Anchor = '<Event><System><Provider Name="Microsoft-Windows-Kernel-General"/><EventID>12</EventID><EventRecordID>100</EventRecordID><Channel>System</Channel><Computer>CTSREL-A</Computer></System></Event>'
        $script:NewEvent = $script:Anchor.Replace('>100<', '>101<')
        $script:RebootSample = [pscustomobject]@{
            Guest = 'CTSREL-A'; ObservedUtc = '2026-01-01T01:00:00Z'; AnchorXml = $script:Anchor; LatestXml = $script:NewEvent
        }
        $script:Baselines = @{
            Server = [pscustomobject]@{ Target = 'ctsRel-A'; Guest = 'CTSREL-A'; VMId = [guid]::NewGuid(); ObservedUtc = '2026-01-01T00:00:00Z'; RecordId = 100L; EventXml = $script:Anchor }
            Client = [pscustomobject]@{ Target = 'ctsRel-B'; Guest = 'CTSREL-B'; VMId = [guid]::NewGuid(); ObservedUtc = '2026-01-01T00:00:00Z'; RecordId = 100L; EventXml = $script:Anchor.Replace('CTSREL-A', 'CTSREL-B') }
        }
        Mock -ModuleName CtsReliability Assert-CtsPilotRebootBeforeStart { }
        Mock -ModuleName CtsReliability Start-CtsPilotRebootWatch { $script:WatchJob }
        Mock -ModuleName CtsReliability Receive-Job {
            [pscustomobject]@{ Outcome = 'RebootConfirmed'; Sample = $script:RebootSample }
        }
        Mock -ModuleName CtsReliability Request-CtsPilotFiniteHostOperation {
            if ($Operation -eq 'Admit') { return }
            if ($Operation -notin 'ServerDispatch', 'ClientDispatch') { throw "Unexpected provider operation: $Operation" }
            [pscustomobject]@{ State = 'Running' }
        }
        Mock -ModuleName CtsReliability Update-CtsPilotWorkerObservation {
            $role = $Observation.Role
            $script:Updates[$role]++
            if ($Observation.State -eq 'Starting') {
                $launch = New-TestLaunch $role $Observation.Directory $Observation.Token
                $startup = [pscustomobject]@{ Outcome = if ($role -eq 'Server') { 'Listening' } else { 'ChildStarted' } }
                $now = [DateTime]::UtcNow.ToString('o')
                $Observation.Events.Add([pscustomobject]@{ Event = 'Launched'; Role = $role; Launch = $launch })
                $Observation.Events.Add([pscustomobject]@{ Event = 'Startup'; Role = $role; Result = $startup; ObservedUtc = $now })
                $Observation.Launch = $launch; $Observation.Startup = $startup
                $Observation.StartupObservedUtc = $now; $Observation.State = 'Monitoring'
            }
            elseif ($role -eq 'Server' -and $script:Updates.Server -ge 3 -and $Observation.State -eq 'Monitoring') {
                $Observation.Events.Add([pscustomobject]@{ Event = 'Unknown'; Role = $role; Error = 'session lost' })
                $Observation.State = 'Unknown'; $Observation.Job.State = 'Completed'
            }
            elseif ($role -eq 'Client' -and $script:Updates.Client -ge 3 -and $Observation.State -eq 'Monitoring') {
                $Observation.Result = [pscustomobject]@{ Outcome = 'Completed' }
                $Observation.Events.Add([pscustomobject]@{ Event = 'Finished'; Role = $role; Result = $Observation.Result })
                $Observation.State = 'Finished'; $Observation.Job.State = 'Completed'
            }
        }
    }
    AfterEach {
        if ($null -ne $script:WatchJob -and $null -ne (Get-Job -Id $script:WatchJob.Id -ErrorAction SilentlyContinue)) {
            Microsoft.PowerShell.Core\Remove-Job -Job $script:WatchJob -Force -ErrorAction SilentlyContinue
        }
    }

    It 'persists a confirmed reboot before signaling the live peer' {
        $server = New-TestWorker 'ctsRel-A' 'C:\runs\server' ('a' * 32) Server
        $client = New-TestWorker 'ctsRel-B' 'C:\runs\client' ('b' * 32) Client
        $server.CrashContext = @{ ExpectedGuest = 'CTSREL-A'; ExpectedBootUtc = '2026-01-01T00:00:00Z'; Executable = $server.Executable; ObservationSeconds = 10 }
        $client.CrashContext = @{ ExpectedGuest = 'CTSREL-B'; ExpectedBootUtc = '2026-01-01T00:00:00Z'; Executable = $client.Executable; ObservationSeconds = 10 }
        $path = Join-Path $TestDrive 'reboot-confirmed.jsonl'
        InModuleScope CtsReliability -Parameters @{ Server = $server; Client = $client; Baselines = $script:Baselines; Path = $path } {
            param($Server, $Client, $Baselines, $Path)
            $result = Invoke-CtsPilotCoordinatedWorkers -ServerWorker $Server -ClientWorker $Client -EventLogPath $Path `
                -PollSeconds 1 -EnableCrashPeerStop -EnableRebootPeerStop -RebootBaselines $Baselines
            $result.Outcome | Should -Be 'Incomplete'
            @($result.RebootObservations | Where-Object Role -eq 'Server')[0].Outcome | Should -Be 'RebootConfirmed'
            $result.PeerStopSignals.Count | Should -Be 1
            $result.PeerStopSignals[0].Outcome | Should -Be 'Signaled'
        }
        $names = @(Get-Content -LiteralPath $path | ForEach-Object { (ConvertFrom-Json $_).event })
        [array]::IndexOf($names, 'RebootObservation') | Should -BeLessThan ([array]::IndexOf($names, 'PeerStopSignal'))
        Should -Invoke -ModuleName CtsReliability Assert-CtsPilotRebootBeforeStart -Times 2 -Exactly
    }

    It 'does not signal on session loss and uncorroborated reboot evidence' {
        $script:RebootSample.AnchorXml = $null
        $server = New-TestWorker 'ctsRel-A' 'C:\runs\server' ('a' * 32) Server
        $client = New-TestWorker 'ctsRel-B' 'C:\runs\client' ('b' * 32) Client
        $server.CrashContext = @{ ExpectedGuest = 'CTSREL-A'; ExpectedBootUtc = '2026-01-01T00:00:00Z'; Executable = $server.Executable; ObservationSeconds = 10 }
        $client.CrashContext = @{ ExpectedGuest = 'CTSREL-B'; ExpectedBootUtc = '2026-01-01T00:00:00Z'; Executable = $client.Executable; ObservationSeconds = 10 }
        $path = Join-Path $TestDrive 'reboot-unknown.jsonl'
        InModuleScope CtsReliability -Parameters @{ Server = $server; Client = $client; Baselines = $script:Baselines; Path = $path } {
            param($Server, $Client, $Baselines, $Path)
            $result = Invoke-CtsPilotCoordinatedWorkers -ServerWorker $Server -ClientWorker $Client -EventLogPath $Path `
                -PollSeconds 1 -EnableCrashPeerStop -EnableRebootPeerStop -RebootBaselines $Baselines
            @($result.RebootObservations | Where-Object Role -eq 'Server')[0].Outcome | Should -Be 'Unknown'
            $result.PeerStopSignals.Count | Should -Be 0
        }
    }

    It 'still detects reboot after the source worker finished while its peer runs' {
        Mock -ModuleName CtsReliability Update-CtsPilotWorkerObservation {
            $role = $Observation.Role
            $script:Updates[$role]++
            if ($Observation.State -eq 'Starting') {
                $launch = New-TestLaunch $role $Observation.Directory $Observation.Token
                $startup = [pscustomobject]@{ Outcome = if ($role -eq 'Server') { 'Listening' } else { 'ChildStarted' } }
                $now = [DateTime]::UtcNow.ToString('o')
                $Observation.Events.Add([pscustomobject]@{ Event = 'Launched'; Role = $role; Launch = $launch })
                $Observation.Events.Add([pscustomobject]@{ Event = 'Startup'; Role = $role; Result = $startup; ObservedUtc = $now })
                $Observation.Launch = $launch; $Observation.Startup = $startup
                $Observation.StartupObservedUtc = $now; $Observation.State = 'Monitoring'
            }
            elseif ($Observation.State -eq 'Monitoring' -and
                (($role -eq 'Server' -and $script:Updates.Server -ge 2) -or
                    ($role -eq 'Client' -and $script:Updates.Client -ge 3))) {
                $Observation.Result = [pscustomobject]@{ Outcome = 'Completed' }
                $Observation.Events.Add([pscustomobject]@{ Event = 'Finished'; Role = $role; Result = $Observation.Result })
                $Observation.State = 'Finished'; $Observation.Job.State = 'Completed'
            }
        }
        $server = New-TestWorker 'ctsRel-A' 'C:\runs\server' ('a' * 32) Server
        $client = New-TestWorker 'ctsRel-B' 'C:\runs\client' ('b' * 32) Client
        $server.CrashContext = @{ ExpectedGuest = 'CTSREL-A'; ExpectedBootUtc = '2026-01-01T00:00:00Z'; Executable = $server.Executable; ObservationSeconds = 10 }
        $client.CrashContext = @{ ExpectedGuest = 'CTSREL-B'; ExpectedBootUtc = '2026-01-01T00:00:00Z'; Executable = $client.Executable; ObservationSeconds = 10 }
        $path = Join-Path $TestDrive 'reboot-after-finish.jsonl'
        InModuleScope CtsReliability -Parameters @{ Server = $server; Client = $client; Baselines = $script:Baselines; Path = $path } {
            param($Server, $Client, $Baselines, $Path)
            $result = Invoke-CtsPilotCoordinatedWorkers -ServerWorker $Server -ClientWorker $Client -EventLogPath $Path `
                -PollSeconds 1 -EnableCrashPeerStop -EnableRebootPeerStop -RebootBaselines $Baselines
            $result.Server.State | Should -Be 'Finished'
            $result.PeerStopSignals.Count | Should -Be 1
            $result.Outcome | Should -Be 'Incomplete'
        }
    }

    It 'persists a queued reboot report after the peer finishes without signaling it' {
        if ($env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK) { throw 'Earlier integrated actor custody is unconfirmed; no further fixture started.' }
        Microsoft.PowerShell.Core\Remove-Job -Job $script:WatchJob -Force -ErrorAction Stop
        $script:WatchJob = $null
        $script:WatchJob = Start-Job -ScriptBlock { Start-Sleep -Seconds 30 }
        Mock -ModuleName CtsReliability Receive-Job {
            if ($script:Updates.Client -ge 2) {
                [pscustomobject]@{ Outcome = 'RebootConfirmed'; Sample = $script:RebootSample }
            }
        }
        Mock -ModuleName CtsReliability Update-CtsPilotWorkerObservation {
            $role = $Observation.Role
            $script:Updates[$role]++
            if ($Observation.State -eq 'Starting') {
                $launch = New-TestLaunch $role $Observation.Directory $Observation.Token
                $startup = [pscustomobject]@{ Outcome = if ($role -eq 'Server') { 'Listening' } else { 'ChildStarted' } }
                $now = [DateTime]::UtcNow.ToString('o')
                $Observation.Events.Add([pscustomobject]@{ Event = 'Launched'; Role = $role; Launch = $launch })
                $Observation.Events.Add([pscustomobject]@{ Event = 'Startup'; Role = $role; Result = $startup; ObservedUtc = $now })
                $Observation.Launch = $launch; $Observation.Startup = $startup
                $Observation.StartupObservedUtc = $now; $Observation.State = 'Monitoring'
            }
            elseif ($Observation.State -eq 'Monitoring' -and
                (($role -eq 'Client' -and $script:Updates.Client -ge 2) -or
                    ($role -eq 'Server' -and $script:Updates.Server -ge 4))) {
                $Observation.Result = [pscustomobject]@{ Outcome = 'Completed' }
                $Observation.Events.Add([pscustomobject]@{ Event = 'Finished'; Role = $role; Result = $Observation.Result })
                $Observation.State = 'Finished'; $Observation.Job.State = 'Completed'
            }
        }
        $server = New-TestWorker 'ctsRel-A' 'C:\runs\server' ('a' * 32) Server
        $client = New-TestWorker 'ctsRel-B' 'C:\runs\client' ('b' * 32) Client
        $server.CrashContext = @{ ExpectedGuest = 'CTSREL-A'; ExpectedBootUtc = '2026-01-01T00:00:00Z'; Executable = $server.Executable; ObservationSeconds = 10 }
        $client.CrashContext = @{ ExpectedGuest = 'CTSREL-B'; ExpectedBootUtc = '2026-01-01T00:00:00Z'; Executable = $client.Executable; ObservationSeconds = 10 }
        $path = Join-Path $TestDrive 'reboot-after-peer-finished.jsonl'
        InModuleScope CtsReliability -Parameters @{ Server = $server; Client = $client; Baselines = $script:Baselines; Path = $path } {
            param($Server, $Client, $Baselines, $Path)
            $result = Invoke-CtsPilotCoordinatedWorkers -ServerWorker $Server -ClientWorker $Client -EventLogPath $Path `
                -PollSeconds 1 -EnableCrashPeerStop -EnableRebootPeerStop -RebootBaselines $Baselines
            $result.Client.State | Should -Be 'Finished'
            @($result.RebootObservations | Where-Object { $_.Role -eq 'Server' -and $_.Outcome -eq 'RebootConfirmed' }).Count | Should -Be 1
            @($result.PeerStopSignals | Where-Object TargetRole -eq 'Client').Count | Should -Be 0
            $result.Outcome | Should -Be 'Incomplete'
        }
        @(Get-Content -LiteralPath $path | ForEach-Object { ConvertFrom-Json $_ } | Where-Object {
                $_.role -eq 'Server' -and $_.event -eq 'RebootObservation'
            }).Count | Should -Be 1
    }

    It 'does not start workers when the reboot baseline is stale' {
        Mock -ModuleName CtsReliability Assert-CtsPilotRebootBeforeStart { throw 'baseline stale' }
        $server = New-TestWorker 'ctsRel-A' 'C:\runs\server' ('a' * 32) Server
        $client = New-TestWorker 'ctsRel-B' 'C:\runs\client' ('b' * 32) Client
        $server.CrashContext = @{ ExpectedGuest = 'CTSREL-A'; ExpectedBootUtc = '2026-01-01T00:00:00Z'; Executable = $server.Executable; ObservationSeconds = 10 }
        $client.CrashContext = @{ ExpectedGuest = 'CTSREL-B'; ExpectedBootUtc = '2026-01-01T00:00:00Z'; Executable = $client.Executable; ObservationSeconds = 10 }
        $path = Join-Path $TestDrive 'stale-reboot.jsonl'
        InModuleScope CtsReliability -Parameters @{ Server = $server; Client = $client; Baselines = $script:Baselines; Path = $path } {
            param($Server, $Client, $Baselines, $Path)
            { Invoke-CtsPilotCoordinatedWorkers -ServerWorker $Server -ClientWorker $Client -EventLogPath $Path `
                -PollSeconds 1 -EnableCrashPeerStop -EnableRebootPeerStop -RebootBaselines $Baselines } | Should -Throw '*baseline stale*'
            Test-Path -LiteralPath $Path | Should -BeFalse
        }
        Should -Invoke -ModuleName CtsReliability Request-CtsPilotFiniteHostOperation -Times 0 -Exactly -ParameterFilter { $Operation -ne 'Admit' }
    }

    It 'does not report completion when reboot monitoring ended without evidence' {
        Mock -ModuleName CtsReliability Receive-Job { }
        Mock -ModuleName CtsReliability Update-CtsPilotWorkerObservation {
            $role = $Observation.Role
            if ($Observation.State -eq 'Starting') {
                $launch = New-TestLaunch $role $Observation.Directory $Observation.Token
                $startup = [pscustomobject]@{ Outcome = if ($role -eq 'Server') { 'Listening' } else { 'ChildStarted' } }
                $now = [DateTime]::UtcNow.ToString('o')
                $Observation.Events.Add([pscustomobject]@{ Event = 'Launched'; Role = $role; Launch = $launch })
                $Observation.Events.Add([pscustomobject]@{ Event = 'Startup'; Role = $role; Result = $startup; ObservedUtc = $now })
                $Observation.Launch = $launch; $Observation.Startup = $startup
                $Observation.StartupObservedUtc = $now; $Observation.State = 'Monitoring'
            }
            elseif ($Observation.State -eq 'Monitoring') {
                $Observation.Result = [pscustomobject]@{ Outcome = 'Completed' }
                $Observation.Events.Add([pscustomobject]@{ Event = 'Finished'; Role = $role; Result = $Observation.Result })
                $Observation.State = 'Finished'; $Observation.Job.State = 'Completed'
            }
        }
        $server = New-TestWorker 'ctsRel-A' 'C:\runs\server' ('a' * 32) Server
        $client = New-TestWorker 'ctsRel-B' 'C:\runs\client' ('b' * 32) Client
        $server.CrashContext = @{ ExpectedGuest = 'CTSREL-A'; ExpectedBootUtc = '2026-01-01T00:00:00Z'; Executable = $server.Executable; ObservationSeconds = 10 }
        $client.CrashContext = @{ ExpectedGuest = 'CTSREL-B'; ExpectedBootUtc = '2026-01-01T00:00:00Z'; Executable = $client.Executable; ObservationSeconds = 10 }
        $path = Join-Path $TestDrive 'reboot-monitor-lost.jsonl'
        InModuleScope CtsReliability -Parameters @{ Server = $server; Client = $client; Baselines = $script:Baselines; Path = $path } {
            param($Server, $Client, $Baselines, $Path)
            $result = Invoke-CtsPilotCoordinatedWorkers -ServerWorker $Server -ClientWorker $Client -EventLogPath $Path `
                -PollSeconds 1 -EnableCrashPeerStop -EnableRebootPeerStop -RebootBaselines $Baselines
            $result.Server.State | Should -Be 'Finished'
            $result.Client.State | Should -Be 'Finished'
            $result.Outcome | Should -Be 'Incomplete'
            $result.RebootMonitorHealth.Server | Should -Be 'Unknown'
        }
    }
}

Describe 'coordinated pilot workers' {
    BeforeEach {
        $script:WorkerStarts = [Collections.Generic.List[string]]::new()
        $script:ServerUpdates = 0
        $script:ClientUpdates = 0
        $script:StartupAgeSeconds = 0
        $script:IncompleteRole = ''

        Mock -ModuleName CtsReliability Request-CtsPilotFiniteHostOperation {
            if ($Operation -eq 'Admit') { return }
            if ($Operation -notin 'ServerDispatch', 'ClientDispatch') { throw "Unexpected provider operation: $Operation" }
            $script:WorkerStarts.Add(($Operation -replace 'Dispatch$', ''))
            [pscustomobject]@{ State = 'Running' }
        }
        Mock -ModuleName CtsReliability Remove-Job { }

        Mock -ModuleName CtsReliability Update-CtsPilotWorkerObservation {
            if ($Observation.Role -eq 'Server') {
                $script:ServerUpdates++
                if ($Observation.State -eq 'Starting') {
                    $launch = New-TestLaunch 'Server' $Observation.Directory $Observation.Token
                    $Observation.Events.Add([pscustomobject]@{
                        Event = 'Launched'; Role = 'Server'
                        Launch = $launch
                    })
                    $Observation.Events.Add([pscustomobject]@{
                        Event = 'Startup'; Role = 'Server'; ObservedUtc = [DateTime]::UtcNow.AddSeconds(-$script:StartupAgeSeconds).ToString('o')
                        Result = [pscustomobject]@{ Outcome = 'Listening' }
                    })
                    $Observation.Launch = $launch
                    $Observation.Startup = [pscustomobject]@{ Outcome = 'Listening' }
                    $Observation.StartupObservedUtc = [DateTime]::UtcNow.AddSeconds(-$script:StartupAgeSeconds).ToString('o')
                    $Observation.State = 'Monitoring'
                }
                elseif ($Observation.State -eq 'Monitoring' -and $script:ServerUpdates -ge 3) {
                    $result = [pscustomobject]@{ Outcome = if ($script:IncompleteRole -eq 'Server') { 'Incomplete' } else { 'Completed' } }
                    $Observation.Events.Add([pscustomobject]@{
                        Event = 'Finished'; Role = 'Server'; Result = $result
                    })
                    $Observation.Result = $result
                    $Observation.State = 'Finished'
                    $Observation.Job.State = 'Completed'
                }
            }
            else {
                $script:ClientUpdates++
                if ($Observation.State -eq 'Starting') {
                    $launch = New-TestLaunch 'Client' $Observation.Directory $Observation.Token
                    $Observation.Events.Add([pscustomobject]@{
                        Event = 'Launched'; Role = 'Client'
                        Launch = $launch
                    })
                    $Observation.Events.Add([pscustomobject]@{
                        Event = 'Startup'; Role = 'Client'; ObservedUtc = [DateTime]::UtcNow.ToString('o')
                        Result = [pscustomobject]@{ Outcome = 'ChildStarted' }
                    })
                    $Observation.Launch = $launch
                    $Observation.Startup = [pscustomobject]@{ Outcome = 'ChildStarted' }
                    $Observation.StartupObservedUtc = [DateTime]::UtcNow.ToString('o')
                    $Observation.State = 'Monitoring'
                }
                elseif ($Observation.State -eq 'Monitoring') {
                    $result = [pscustomobject]@{ Outcome = if ($script:IncompleteRole -eq 'Client') { 'Incomplete' } else { 'Completed' } }
                    $Observation.Events.Add([pscustomobject]@{
                        Event = 'Finished'; Role = 'Client'; Result = $result
                    })
                    $Observation.Result = $result
                    $Observation.State = 'Finished'
                    $Observation.Job.State = 'Completed'
                }
            }
        }
    }

    It 'does not report completion when either finished worker has incomplete evidence' {
        foreach ($role in @('Server', 'Client')) {
            $script:IncompleteRole = $role
            $script:WorkerStarts.Clear()
            $script:ServerUpdates = 0
            $script:ClientUpdates = 0
            $server = New-TestWorker 'ctsRel-A' 'C:\runs\server' ('a' * 32) Server
            $client = New-TestWorker 'ctsRel-B' 'C:\runs\client' ('b' * 32) Client
            $path = Join-Path $TestDrive "incomplete-$role.jsonl"
            InModuleScope CtsReliability -Parameters @{ Server = $server; Client = $client; Path = $path } {
                param($Server, $Client, $Path)
                $result = Invoke-CtsPilotCoordinatedWorkers -ServerWorker $Server -ClientWorker $Client `
                    -EventLogPath $Path -PollSeconds 1
                $result.Outcome | Should -Be 'Incomplete'
            }
        }
    }

    It 'starts the client only after server listener readiness and persists ordered events' {
        $server = New-TestWorker 'ctsRel-A' 'C:\runs\server' ('a' * 32) Server
        $client = New-TestWorker 'ctsRel-B' 'C:\runs\client' ('b' * 32) Client
        $client.Arguments = @('-TimeLimit:300000')
        $path = Join-Path $TestDrive 'events.jsonl'

        InModuleScope CtsReliability -Parameters @{ Server = $server; Client = $client; Path = $path } {
            param($Server, $Client, $Path)
            $result = Invoke-CtsPilotCoordinatedWorkers -ServerWorker $Server -ClientWorker $Client `
                -EventLogPath $Path -PollSeconds 1
            $result.Server.State | Should -Be 'Finished'
            $result.Client.State | Should -Be 'Finished'
            $result.PersistenceError | Should -BeNullOrEmpty
            $result.ClientStartError | Should -BeNullOrEmpty
            $result.ClientWorkerStartInvoked | Should -BeTrue
            $result.Outcome | Should -Be 'Completed'
            $result.RunToken | Should -Match '^[0-9a-f]{32}$'
            $result.ServerVMName | Should -Be $Server.VMName
            $result.ClientVMName | Should -Be $Client.VMName
            $result.ServerDirectory | Should -Be $Server.Directory
            $result.ClientDirectory | Should -Be $Client.Directory
            $result.Server.Startup.Outcome | Should -Be 'Listening'
            $result.Client.Startup.Outcome | Should -Be 'ChildStarted'
        }
        @($script:WorkerStarts) | Should -Be @('Server', 'Client')
        $events = @(Get-Content -LiteralPath $path | ForEach-Object { ConvertFrom-Json -InputObject $_ })
        @($events | ForEach-Object { "$($_.role):$($_.event)" }) |
            Should -Be @('Server:Launched', 'Server:Startup', 'Client:Launched', 'Client:Startup', 'Server:Finished', 'Client:Finished')
        @($events | Where-Object { $_.event -eq 'Startup' } | ForEach-Object { $_.result.Outcome }) |
            Should -Be @('Listening', 'ChildStarted')
    }

    It 'uses the caller-provided run token in the receipt and event log' {
        $server = New-TestWorker 'ctsRel-A' 'C:\runs\server' ('a' * 32) Server
        $client = New-TestWorker 'ctsRel-B' 'C:\runs\client' ('b' * 32) Client
        $path = Join-Path $TestDrive 'caller-token.jsonl'
        $token = 'd' * 32
        InModuleScope CtsReliability -Parameters @{ Server = $server; Client = $client; Path = $path; Token = $token } {
            param($Server, $Client, $Path, $Token)
            $result = Invoke-CtsPilotCoordinatedWorkers -ServerWorker $Server -ClientWorker $Client `
                -EventLogPath $Path -PollSeconds 1 -RunToken $Token
            $result.RunToken | Should -BeExactly $Token
        }
        @((Get-Content -LiteralPath $path | ConvertFrom-Json) | Where-Object { $_.runToken -cne $token }).Count | Should -Be 0
    }

    It 'rejects an invalid caller token before starting workers' {
        $server = New-TestWorker 'ctsRel-A' 'C:\runs\server' ('a' * 32) Server
        $client = New-TestWorker 'ctsRel-B' 'C:\runs\client' ('b' * 32) Client
        $path = Join-Path $TestDrive 'invalid-caller-token.jsonl'
        InModuleScope CtsReliability -Parameters @{ Server = $server; Client = $client; Path = $path } {
            param($Server, $Client, $Path)
            { Invoke-CtsPilotCoordinatedWorkers -ServerWorker $Server -ClientWorker $Client `
                -EventLogPath $Path -PollSeconds 1 -RunToken 'invalid' } | Should -Throw '*run token*'
        }
        $path | Should -Not -Exist
        Should -Invoke -ModuleName CtsReliability Request-CtsPilotFiniteHostOperation -Times 0 -Exactly
    }

    It 'requests worker-job shutdown if coordination throws after launch' {
        if ($env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK) { throw 'Earlier integrated actor custody is unconfirmed; no further fixture started.' }
        $script:FailureJob = $null
        Mock -ModuleName CtsReliability Request-CtsPilotFiniteHostOperation {
            if ($Operation -eq 'ServerDispatch') { $script:FailureJob }
        }
        Mock -ModuleName CtsReliability Stop-Job { }
        Mock -ModuleName CtsReliability Update-CtsPilotWorkerObservation {
            throw 'unexpected coordinator failure'
        }
        $server = New-TestWorker 'ctsRel-A' 'C:\runs\server' ('a' * 32) Server
        $client = New-TestWorker 'ctsRel-B' 'C:\runs\client' ('b' * 32) Client
        $path = Join-Path $TestDrive 'coordinator-failure.jsonl'
        try {
            $script:FailureJob = Start-Job -ScriptBlock { Start-Sleep -Seconds 60 }
            InModuleScope CtsReliability -Parameters @{ Server = $server; Client = $client; Path = $path } {
                param($Server, $Client, $Path)
                { Invoke-CtsPilotCoordinatedWorkers -ServerWorker $Server -ClientWorker $Client `
                    -EventLogPath $Path -PollSeconds 1 -RunToken ('e' * 32) } | Should -Throw '*unexpected coordinator failure*'
            }
            Should -Invoke -ModuleName CtsReliability Stop-Job -Times 1 -Exactly
        }
        finally {
            if ($null -ne $script:FailureJob) {
                Stop-Job -Job $script:FailureJob -ErrorAction SilentlyContinue
                Remove-Job -Job $script:FailureJob -Force -ErrorAction SilentlyContinue
            }
        }
    }

    It 'does not launch the client when server readiness is not established' {
        Mock -ModuleName CtsReliability Update-CtsPilotWorkerObservation {
            $script:ServerUpdates++
            if ($Observation.State -eq 'Starting') {
                $launch = New-TestLaunch 'Server' $Observation.Directory $Observation.Token
                $Observation.Events.Add([pscustomobject]@{
                    Event = 'Launched'; Role = 'Server'
                    Launch = $launch
                })
                $Observation.Events.Add([pscustomobject]@{
                    Event = 'Startup'; Role = 'Server'; Result = [pscustomobject]@{ Outcome = 'ListenerTimeout' }
                })
                $Observation.Launch = $launch
                $Observation.Startup = [pscustomobject]@{ Outcome = 'ListenerTimeout' }
                $Observation.State = 'Monitoring'
            }
            else {
                $result = [pscustomobject]@{ Outcome = 'Completed' }
                $Observation.Events.Add([pscustomobject]@{
                    Event = 'Finished'; Role = 'Server'; Result = [pscustomobject]@{ Outcome = 'Completed' }
                })
                $Observation.Result = $result
                $Observation.State = 'Finished'
                $Observation.Job.State = 'Completed'
            }
        }
        $server = New-TestWorker 'ctsRel-A' 'C:\runs\server' ('a' * 32) Server
        $client = New-TestWorker 'ctsRel-B' 'C:\runs\client' ('b' * 32) Client
        $client.Arguments = @('-TimeLimit:300000')
        $path = Join-Path $TestDrive 'not-ready.jsonl'

        InModuleScope CtsReliability -Parameters @{ Server = $server; Client = $client; Path = $path } {
            param($Server, $Client, $Path)
            $result = Invoke-CtsPilotCoordinatedWorkers -ServerWorker $Server -ClientWorker $Client `
                -EventLogPath $Path -PollSeconds 1
            $result.Outcome | Should -Be 'Incomplete'
            $result.Client | Should -BeNullOrEmpty
            $result.ClientVMName | Should -Be $Client.VMName
            $result.ClientDirectory | Should -Be $Client.Directory
            $result.ClientWorkerStartInvoked | Should -BeFalse
        }
        @($script:WorkerStarts) | Should -Be @('Server')
        (Get-Content -LiteralPath $path -Raw) | Should -Match 'ListenerTimeout'
    }

    It 'does not launch the client from stale server listener evidence' {
        $script:StartupAgeSeconds = 10
        $server = New-TestWorker 'ctsRel-A' 'C:\runs\server' ('a' * 32) Server
        $client = New-TestWorker 'ctsRel-B' 'C:\runs\client' ('b' * 32) Client
        $client.Arguments = @('-TimeLimit:300000')
        $path = Join-Path $TestDrive 'stale-listener.jsonl'

        InModuleScope CtsReliability -Parameters @{ Server = $server; Client = $client; Path = $path } {
            param($Server, $Client, $Path)
            $result = Invoke-CtsPilotCoordinatedWorkers -ServerWorker $Server -ClientWorker $Client `
                -EventLogPath $Path -PollSeconds 1
            $result.Outcome | Should -Be 'Incomplete'
            $result.Client | Should -BeNullOrEmpty
            $result.ClientStartError | Should -Match 'stale'
            $result.ClientWorkerStartInvoked | Should -BeFalse
        }
        @($script:WorkerStarts) | Should -Be @('Server')
        (Get-Content -LiteralPath $path -Raw) | Should -Match 'workerObservedUtc'
        (Get-Content -LiteralPath $path -Raw) | Should -Match 'ClientNotLaunched'
    }

    It 'records an uncertain client worker start as invoked' {
        Mock -ModuleName CtsReliability Request-CtsPilotFiniteHostOperation {
            if ($Operation -eq 'ClientDispatch') { throw 'start outcome unknown' }
            if ($Operation -eq 'ServerDispatch') { [pscustomobject]@{ State = 'Running' } }
        }
        $server = New-TestWorker 'ctsRel-A' 'C:\runs\server' ('a' * 32) Server
        $client = New-TestWorker 'ctsRel-B' 'C:\runs\client' ('b' * 32) Client
        $path = Join-Path $TestDrive 'unknown-client-start.jsonl'
        InModuleScope CtsReliability -Parameters @{ Server = $server; Client = $client; Path = $path } {
            param($Server, $Client, $Path)
            $result = Invoke-CtsPilotCoordinatedWorkers -ServerWorker $Server -ClientWorker $Client `
                -EventLogPath $Path -PollSeconds 1
            $result.Outcome | Should -Be 'Incomplete'
            $result.Client | Should -BeNullOrEmpty
            $result.ClientWorkerStartInvoked | Should -BeTrue
            $result.ClientStartError | Should -Match 'start outcome unknown'
        }
        (Get-Content -LiteralPath $path -Raw) | Should -Match 'ClientStartUnknown'
        (Get-Content -LiteralPath $path -Raw) | Should -Not -Match 'ClientNotLaunched'
        Should -Invoke -ModuleName CtsReliability Request-CtsPilotFiniteHostOperation -Times 1 -Exactly -ParameterFilter { $Operation -eq 'ClientDispatch' }
    }

    It 'requires enough server lifetime before starting either worker' {
        $server = New-TestWorker 'ctsRel-A' 'C:\runs\server' ('a' * 32) Server
        $client = New-TestWorker 'ctsRel-B' 'C:\runs\client' ('b' * 32) Client
        $server.Arguments = @('-TimeLimit:390000')
        $client.Arguments = @('-TimeLimit:300000')
        $path = Join-Path $TestDrive 'short-server.jsonl'

        InModuleScope CtsReliability -Parameters @{ Server = $server; Client = $client; Path = $path } {
            param($Server, $Client, $Path)
            {
                Invoke-CtsPilotCoordinatedWorkers -ServerWorker $Server -ClientWorker $Client `
                    -EventLogPath $Path -PollSeconds 1
            } | Should -Throw '*server time limit*'
        }

        @($script:WorkerStarts).Count | Should -Be 0
        Test-Path -LiteralPath $path | Should -BeFalse
    }

    It 'accepts the production process pair with the production startup allowance' {
        $server = New-TestWorker 'ctsRel-A' 'C:\runs\server' ('a' * 32) Server
        $client = New-TestWorker 'ctsRel-B' 'C:\runs\client' ('b' * 32) Client
        $path = Join-Path $TestDrive 'production-limits.jsonl'

        InModuleScope CtsReliability -Parameters @{ Server = $server; Client = $client; Path = $path } {
            param($Server, $Client, $Path)
            $serverSpec = New-CtsPilotProcessSpec -Role Server -Executable $Server.Executable -RunDirectory $Server.Directory -ServerAddress '192.168.1.1'
            $clientSpec = New-CtsPilotProcessSpec -Role Client -Executable $Client.Executable -RunDirectory $Client.Directory -ServerAddress '192.168.1.1'
            $Server.Arguments = $serverSpec.Arguments
            $Client.Arguments = $clientSpec.Arguments
            # PilotRunner passes 30 seconds; the server must outlive client + startup allowance + 30 s margin.
            $Server.StartupTimeoutSeconds = 30
            $result = Invoke-CtsPilotCoordinatedWorkers -ServerWorker $Server -ClientWorker $Client `
                -EventLogPath $Path -PollSeconds 1
            $result.Outcome | Should -Be 'Completed'
        }

        @($script:WorkerStarts) | Should -Be @('Server', 'Client')
    }

    It 'rejects reboot peer stopping without crash peer control before starting workers' {
        $server = New-TestWorker 'ctsRel-A' 'C:\runs\server' ('a' * 32) Server
        $client = New-TestWorker 'ctsRel-B' 'C:\runs\client' ('b' * 32) Client
        $path = Join-Path $TestDrive 'reboot-without-crash-control.jsonl'

        InModuleScope CtsReliability -Parameters @{ Server = $server; Client = $client; Path = $path } {
            param($Server, $Client, $Path)
            {
                Invoke-CtsPilotCoordinatedWorkers -ServerWorker $Server -ClientWorker $Client `
                    -EventLogPath $Path -PollSeconds 1 -EnableRebootPeerStop -RebootBaselines @{}
            } | Should -Throw '*requires crash peer control*'
        }

        @($script:WorkerStarts).Count | Should -Be 0
        Test-Path -LiteralPath $path | Should -BeFalse
    }

    It 'accepts the same guest-local run path on distinct VMs' {
        $server = New-TestWorker 'ctsRel-A' 'C:\runs\shared' ('a' * 32) Server
        $client = New-TestWorker 'ctsRel-B' 'C:\runs\shared\' ('b' * 32) Client
        $client.Arguments = @('-TimeLimit:300000')
        $path = Join-Path $TestDrive 'aliased-directories.jsonl'

        InModuleScope CtsReliability -Parameters @{ Server = $server; Client = $client; Path = $path } {
            param($Server, $Client, $Path)
            $result = Invoke-CtsPilotCoordinatedWorkers -ServerWorker $Server -ClientWorker $Client `
                -EventLogPath $Path -PollSeconds 1
            $result.Outcome | Should -Be 'Completed'
        }

        @($script:WorkerStarts) | Should -Be @('Server', 'Client')
        Test-Path -LiteralPath $path | Should -BeTrue
    }

    It 'passes a split layout through coordination and bound closeout with mocked guest operations' {
        if (Get-Module Hyper-V) {
            if ($env:CTS_COORDINATOR_ISOLATED_HYPERV_CHECK -eq '1') {
                throw 'Isolated offline coordinator case started with Hyper-V already loaded.'
            }
            $exe = Join-Path $PSHOME $(if ($PSVersionTable.PSEdition -eq 'Core') { 'pwsh.exe' } else { 'powershell.exe' })
            $pesterInfo = Get-Module Pester | Sort-Object Version -Descending | Select-Object -First 1
            $pesterManifest = if ($pesterInfo) { Join-Path $pesterInfo.ModuleBase 'Pester.psd1' } else { $null }
            if (-not $pesterManifest -or -not (Test-Path -LiteralPath $pesterManifest)) {
                throw 'Cannot locate loaded Pester manifest path for isolated Hyper-V check.'
            }
            $childScript = @"
`$ErrorActionPreference = 'Stop'
Import-Module -Name '$($pesterManifest.Replace("'", "''"))' -Force
`$cfg = New-PesterConfiguration
`$cfg.Run.Path = '$($script:CoordinatorTestPath.Replace("'", "''"))'
`$cfg.Run.PassThru = `$true
`$cfg.Filter.FullName = '*passes a split layout through coordination and bound closeout with mocked guest operations*'
`$cfg.Output.Verbosity = 'None'
`$r = Invoke-Pester -Configuration `$cfg
@{ Result = `$r.Result; Passed = `$r.PassedCount; Failed = `$r.FailedCount; Skipped = `$r.SkippedCount } | ConvertTo-Json -Compress
if (`$r.Result -ne 'Passed' -or `$r.PassedCount -ne 1 -or `$r.FailedCount -ne 0 -or `$r.SkippedCount -ne 0) { exit 1 }
"@
            $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($childScript))
            $psi = [Diagnostics.ProcessStartInfo]::new($exe, "-NoLogo -NoProfile -NonInteractive -EncodedCommand $encoded")
            $psi.UseShellExecute = $false
            $psi.CreateNoWindow = $true
            $psi.RedirectStandardOutput = $true
            $psi.RedirectStandardError = $true
            $psi.EnvironmentVariables['CTS_COORDINATOR_ISOLATED_HYPERV_CHECK'] = '1'
            $child = [Diagnostics.Process]::new()
            $child.StartInfo = $psi
            $started = $false
            try {
                $started = $child.Start()
                $started | Should -BeTrue
                $stdoutTask = $child.StandardOutput.ReadToEndAsync()
                $stderrTask = $child.StandardError.ReadToEndAsync()
                $child.WaitForExit(60000) | Should -BeTrue -Because 'isolated Hyper-V check must complete within 60 seconds'
                $stdoutTask.Wait(5000) | Should -BeTrue
                $stderrTask.Wait(5000) | Should -BeTrue
                $stdout = $stdoutTask.Result.Trim()
                $stderr = $stderrTask.Result.Trim()
                $child.ExitCode | Should -Be 0 -Because "isolated child failed; stdout='$stdout'; stderr='$stderr'"
                $summary = $stdout | ConvertFrom-Json
                $summary.Result | Should -BeExactly 'Passed'
                $summary.Passed | Should -Be 1
                $summary.Failed | Should -Be 0
                $summary.Skipped | Should -Be 0
            }
            finally {
                if ($started) {
                    try { if (-not $child.HasExited) { $child.Kill() } } catch {}
                }
                $child.Dispose()
            }
            return
        }
        $fixtureModule = Get-Module CtsReliability
        & $fixtureModule {
            if (Test-Path Function:script:Get-VM) { throw 'Existing module-local Get-VM fixture.' }
            function script:Get-VM { throw 'Offline split layout reached Get-VM.' }
        }
        try {
            Invoke-SplitLayoutFixture
        }
        finally {
            & $fixtureModule { Remove-Item Function:script:Get-VM }
            if (Get-Module Hyper-V) { throw 'Offline coordinator case loaded Hyper-V.' }
        }
    }

    BeforeAll { ${function:Invoke-SplitLayoutFixture} = {
        Mock -ModuleName CtsReliability New-CtsPilotRunDirectory {
            [IO.Path]::Combine($RootPath, "pilot-$Token")
        }
        Mock -ModuleName CtsReliability Copy-CtsPilotGuestArtifactToHost {
            [pscustomobject]@{
                Outcome = 'Transferred'; GuestPath = $Path
                HostPath = (Join-Path $HostRunDirectory ("artifact-$([guid]::NewGuid().ToString('N'))"))
                Bytes = 12L; Sha256 = 'B' * 64; Error = $null
        } }
        Mock -ModuleName CtsReliability Invoke-CtsPilotWerCleanup {
            [pscustomobject]@{ Outcome = 'Completed'; Copies = @() }
        }
        Mock -ModuleName CtsReliability Invoke-CtsPilotSystemDumpCleanup {
            [pscustomobject]@{ Outcome = 'Completed'; Copies = @() }
        }
        Mock -ModuleName CtsReliability Get-CtsPilotWerInventory {
            [pscustomobject]@{ Target = $GuestSession.Target; Guest = $GuestSession.Target.ToUpperInvariant(); BootUtc = '2026-01-01T00:00:00Z' }
        }
        Mock -ModuleName CtsReliability Get-CtsPilotSystemDumpInventory {
            [pscustomobject]@{ Target = $GuestSession.Target; Guest = $GuestSession.Target.ToUpperInvariant(); BootUtc = '2026-01-01T00:00:00Z' }
        }
        Mock -ModuleName CtsReliability Get-CtsPilotRebootSample {
            $guest = $GuestSession.Target.ToUpperInvariant()
            [pscustomobject]@{
                Guest = $guest; ObservedUtc = '2026-01-01T00:00:00Z'
                LatestXml = "<Event><System><Provider Name='Microsoft-Windows-Kernel-General'/><EventID>12</EventID><EventRecordID>100</EventRecordID><Channel>System</Channel><Computer>$guest</Computer></System></Event>"
        }
        $guestA = [pscustomobject]@{ VMName = 'ctsRel-A'; Target = 'ctsRel-A'; Channel = 'Direct'; Session = [pscustomobject]@{}; LogPath = '' }
        $guestB = [pscustomobject]@{ VMName = 'ctsRel-B'; Target = 'ctsRel-B'; Channel = 'Direct'; Session = [pscustomobject]@{}; LogPath = '' }
        $token = [guid]::NewGuid().ToString('N')
        $directory = [IO.Path]::Combine($TestDrive, "pilot-$token")
        $guestDirectory = "C:\ctsReliability\runs\pilot-$token"
        $server = New-TestWorker 'ctsRel-A' $guestDirectory ('a' * 32) Server
        $client = New-TestWorker 'ctsRel-B' $guestDirectory ('b' * 32) Client

        InModuleScope CtsReliability -Parameters @{
            GuestA = $guestA; GuestB = $guestB; Root = $TestDrive; Token = $token
            Server = $server; Client = $client; Directory = $directory; GuestDirectory = $guestDirectory
        } {
            param($GuestA, $GuestB, $Root, $Token, $Server, $Client, $Directory, $GuestDirectory)
            $layout = New-CtsPilotRunLayout -Server $GuestA -Client $GuestB -RootPath $Root `
                -GuestRootPath 'C:\ctsReliability\runs' -Token $Token
            $reservationErrors = @($layout.Reservations | Where-Object Error | ForEach-Object { "$($_.Endpoint): $($_.Error)" })
            $layout.Outcome | Should -Be 'Reserved' -Because "reservation errors: $($reservationErrors -join '; ')"
            @($layout.Reservations.Path) | Should -Be @($Directory, $GuestDirectory, $GuestDirectory)
            @($layout.Reservations[1..2].Target) | Should -Be @('ctsRel-A', 'ctsRel-B')

            $serverSpec = New-CtsPilotProcessSpec -Role Server -Executable $Server.Executable -RunDirectory $GuestDirectory -ServerAddress '192.168.1.1'
            $clientSpec = New-CtsPilotProcessSpec -Role Client -Executable $Client.Executable -RunDirectory $GuestDirectory -ServerAddress '192.168.1.1'
            # Production workers (PilotRunner) use a 30-second server startup allowance.
            $Server.StartupTimeoutSeconds = 30
            $Server.Arguments = $serverSpec.Arguments
            $Client.Arguments = $clientSpec.Arguments
            $baselineInputs = @(
                @{
                    Role = 'Server'; GuestSession = $GuestA; Executable = $Server.Executable
                    WerDirectory = 'C:\ctsReliability\dumps'; SystemDumpPaths = @('C:\Windows\MEMORY.DMP')
                    CrashContext = @{ ExpectedGuest = 'CTSREL-A'; ExpectedBootUtc = '2026-01-01T00:00:00Z'; Executable = $Server.Executable; ObservationSeconds = 10 }
                },
                @{
                    Role = 'Client'; GuestSession = $GuestB; Executable = $Client.Executable
                    WerDirectory = 'C:\ctsReliability\dumps'; SystemDumpPaths = @('C:\Windows\MEMORY.DMP')
                    CrashContext = @{ ExpectedGuest = 'CTSREL-B'; ExpectedBootUtc = '2026-01-01T00:00:00Z'; Executable = $Client.Executable; ObservationSeconds = 10 }
                }
            )
            $baselines = Get-CtsPilotCaptureBaselines -Endpoints $baselineInputs -TimeoutSeconds 10
            $baselines.Outcome | Should -Be 'Ready'
            $Server.CrashContext = $baselines.Endpoints[0].CrashContext
            $Client.CrashContext = $baselines.Endpoints[1].CrashContext
            $eventPath = Join-Path $Directory 'worker-events.jsonl'
            $coordinator = Invoke-CtsPilotCoordinatedWorkers -ServerWorker $Server -ClientWorker $Client `
                -EventLogPath $eventPath -PollSeconds 1 -RunToken $Token
            $coordinator.Outcome | Should -Be 'Completed'
            $endpoints = @(
                @{
                    Role = 'Server'; GuestSession = $GuestA; GuestRunDirectory = $GuestDirectory
                    ProcessSpec = $serverSpec
                    WerBefore = $baselines.Endpoints[0].WerBefore
                    SystemDumpBefore = $baselines.Endpoints[0].SystemDumpBefore
                },
                @{
                    Role = 'Client'; GuestSession = $GuestB; GuestRunDirectory = $GuestDirectory
                    ProcessSpec = $clientSpec
                    WerBefore = $baselines.Endpoints[1].WerBefore
                    SystemDumpBefore = $baselines.Endpoints[1].SystemDumpBefore
                }
            )
            $result = Invoke-CtsPilotRunCloseout -Coordinator $coordinator -HostRunDirectory $Directory `
                -Endpoints $endpoints -TimeoutSeconds 10 -ExpectedRunToken $Token
            $result.Outcome | Should -Be 'Completed'
            $result.Artifacts.Count | Should -Be 27
            $manifest = Get-Content -LiteralPath $result.ManifestPath -Raw | ConvertFrom-Json
            $manifest.runToken | Should -Be $coordinator.RunToken
            foreach ($artifact in $manifest.artifacts | Where-Object Role -in @('Server', 'Client')) {
                [IO.Path]::GetDirectoryName($artifact.SourcePath) | Should -BeExactly $GuestDirectory
                [IO.Path]::GetDirectoryName($artifact.HostPath) | Should -BeExactly $Directory
            }
            @($manifest.artifacts | Where-Object Role -eq 'Server').Count | Should -Be 13
            @($manifest.artifacts | Where-Object Role -eq 'Client').Count | Should -Be 13
            $eventCopy = @($result.Artifacts | Where-Object Category -eq 'WorkerEvents')[0]
            (Get-FileHash -LiteralPath $eventPath -Algorithm SHA256).Hash | Should -Be $eventCopy.Sha256
            @((Get-Content -LiteralPath $eventCopy.HostPath) | ForEach-Object { ConvertFrom-Json -InputObject $_ }).Count | Should -Be 6
        }
        @($script:WorkerStarts) | Should -Be @('Server', 'Client')
        Should -Invoke -ModuleName CtsReliability New-CtsPilotRunDirectory -Times 2 -Exactly
        Should -Invoke -ModuleName CtsReliability New-CtsPilotRunDirectory -Times 1 -Exactly -ParameterFilter {
            $RootPath -eq 'C:\ctsReliability\runs' -and $GuestSession.Target -eq 'ctsRel-A'
        }
        Should -Invoke -ModuleName CtsReliability New-CtsPilotRunDirectory -Times 1 -Exactly -ParameterFilter {
            $RootPath -eq 'C:\ctsReliability\runs' -and $GuestSession.Target -eq 'ctsRel-B'
        }
        Should -Invoke -ModuleName CtsReliability Copy-CtsPilotGuestArtifactToHost -Times 26 -Exactly
        Should -Invoke -ModuleName CtsReliability Get-CtsPilotWerInventory -Times 2 -Exactly
        Should -Invoke -ModuleName CtsReliability Get-CtsPilotSystemDumpInventory -Times 2 -Exactly
            }
        }
    }

    It 'rejects identical VMs or tokens before either worker starts' {
        $server = New-TestWorker 'ctsRel-A' 'C:\runs\shared' ('a' * 32) Server
        $client = New-TestWorker 'ctsRel-A' 'C:\runs\shared' ('b' * 32) Client
        $path = Join-Path $TestDrive 'same-vm.jsonl'
        InModuleScope CtsReliability -Parameters @{ Server = $server; Client = $client; Path = $path } {
            param($Server, $Client, $Path)
            { Invoke-CtsPilotCoordinatedWorkers -ServerWorker $Server -ClientWorker $Client -EventLogPath $Path -PollSeconds 1 } |
                Should -Throw '*distinct tokens and VMs*'
            $Client.VMName = 'ctsRel-B'
            $Client.Token = $Server.Token
            { Invoke-CtsPilotCoordinatedWorkers -ServerWorker $Server -ClientWorker $Client -EventLogPath $Path -PollSeconds 1 } |
                Should -Throw '*distinct tokens and VMs*'
            $Client.Token = 'b' * 32
            $Client.VMName = ' '
            { Invoke-CtsPilotCoordinatedWorkers -ServerWorker $Server -ClientWorker $Client -EventLogPath $Path -PollSeconds 1 } |
                Should -Throw '*nonempty VM names*'
        }
        @($script:WorkerStarts).Count | Should -Be 0
        Test-Path -LiteralPath $path | Should -BeFalse
    }
}
