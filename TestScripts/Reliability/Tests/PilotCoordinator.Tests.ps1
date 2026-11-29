#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

BeforeAll {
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
}

Describe 'coordinated pilot workers' {
    BeforeEach {
        $script:WorkerStarts = [Collections.Generic.List[string]]::new()
        $script:ServerUpdates = 0
        $script:ClientUpdates = 0
        $script:StartupAgeSeconds = 0

        Mock -ModuleName CtsReliability Start-CtsPilotEndpointWorker {
            $script:WorkerStarts.Add($Role)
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
                    $result = [pscustomobject]@{ Outcome = 'Completed' }
                    $Observation.Events.Add([pscustomobject]@{
                        Event = 'Finished'; Role = 'Server'; Result = [pscustomobject]@{ Outcome = 'Completed' }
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
                    $result = [pscustomobject]@{ Outcome = 'Completed' }
                    $Observation.Events.Add([pscustomobject]@{
                        Event = 'Finished'; Role = 'Client'; Result = [pscustomobject]@{ Outcome = 'Completed' }
                    })
                    $Observation.Result = $result
                    $Observation.State = 'Finished'
                    $Observation.Job.State = 'Completed'
                }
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
            $result.Outcome | Should -Be 'Completed'
            $result.RunToken | Should -Match '^[0-9a-f]{32}$'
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
        }
        @($script:WorkerStarts) | Should -Be @('Server')
        (Get-Content -LiteralPath $path -Raw) | Should -Match 'workerObservedUtc'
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
