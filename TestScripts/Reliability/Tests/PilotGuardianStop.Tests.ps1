#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force
    $script:PowerShellPath = (Get-Command powershell.exe).Source
}

Describe 'session-owned guardian stop request' {
    BeforeEach {
        Mock -ModuleName CtsReliability Invoke-CtsGuestCommand { & $ScriptBlock @ArgumentList }
        $script:Directory = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $script:Directory
    }

    It 'signals only the matching tracked guardian once and retains its completion evidence' {
        InModuleScope CtsReliability -Parameters @{ Directory = $script:Directory; Exe = $script:PowerShellPath } {
            param($Directory, $Exe)
            $guardianToken = [guid]::NewGuid().ToString('N')
            $stopToken = [guid]::NewGuid().ToString('N')
            $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('Start-Sleep -Seconds 30'))
            $null = New-CtsPilotGuardianStage -GuestSession ([pscustomobject]@{}) -Directory $Directory -Role Client `
                -Executable $Exe -Arguments @('-NoProfile', '-NonInteractive', '-EncodedCommand', $encoded) `
                -MinimumFreeMemoryBytes 1 -MinimumFreeDiskBytes 1 -HeartbeatTimeoutSeconds 120 `
                -PollMilliseconds 200 -StopToken $stopToken
            $null = & $script:CtsPilotHeartbeatScript $Directory 'Create'
            $scriptPath = Join-Path $Directory 'PilotGuardian.ps1'
            $specPath = Join-Path $Directory 'spec.json'
            $prefix = 'g1b-pilot-client-guardian-process'
            $out = Join-Path $Directory "$prefix-stdout.txt"
            $err = Join-Path $Directory "$prefix-stderr.txt"
            $started = & $script:CtsPilotProcessScript 'Start' $guardianToken $Exe `
                @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned', '-File', $scriptPath, '-SpecPath', $specPath) `
                $out $err 5000 0
            try {
                $eventsPath = Join-Path $Directory 'g1b-pilot-client-guardian.jsonl'
                $deadline = [Diagnostics.Stopwatch]::StartNew()
                $childStarted = $false
                while ($deadline.Elapsed.TotalSeconds -lt 40 -and -not $global:CtsReliabilityPilotProcesses[$guardianToken].Process.HasExited) {
                    if ([IO.File]::Exists($eventsPath) -and
                        (Get-Content -LiteralPath $eventsPath -Raw) -match '"type"\s*:\s*"started"') {
                        $childStarted = $true
                        break
                    }
                    Start-Sleep -Milliseconds 100
                }
                $childStarted | Should -BeTrue
                $requestPath = Join-Path $Directory "stop-$stopToken.request"
                { & $script:CtsPilotGuardianStopScript $Directory Client $guardianToken ($started.ProcessId + 1) $stopToken } |
                    Should -Throw '*identity or pinned handle*'
                { & $script:CtsPilotGuardianStopScript $Directory Server $guardianToken $started.ProcessId $stopToken } |
                    Should -Throw '*staged specification*'
                { & $script:CtsPilotGuardianStopScript $Directory Client $guardianToken $started.ProcessId ('c' * 32) } |
                    Should -Throw '*staged specification*'
                { & $script:CtsPilotGuardianStopScript $Directory Client ('c' * 32) $started.ProcessId $stopToken } |
                    Should -Throw '*not tracked by this session*'
                $originalSpec = [IO.File]::ReadAllText($specPath)
                $malformedSpec = $originalSpec | ConvertFrom-Json
                $malformedSpec.stopToken = @($stopToken, $stopToken)
                try {
                    [IO.File]::WriteAllText($specPath, ($malformedSpec | ConvertTo-Json), [Text.UTF8Encoding]::new($false))
                    { & $script:CtsPilotGuardianStopScript $Directory Client $guardianToken $started.ProcessId $stopToken } |
                        Should -Throw '*staged specification*'
                }
                finally { [IO.File]::WriteAllText($specPath, $originalSpec, [Text.UTF8Encoding]::new($false)) }
                $record = $global:CtsReliabilityPilotProcesses[$guardianToken]
                $arguments = $record.Process.StartInfo.Arguments
                $record.Process.StartInfo.Arguments = '-NoProfile'
                try {
                    { & $script:CtsPilotGuardianStopScript $Directory Client $guardianToken $started.ProcessId $stopToken } |
                        Should -Throw '*not the expected guardian*'
                }
                finally { $record.Process.StartInfo.Arguments = $arguments }
                $record.HandlePinned = $false
                try {
                    { & $script:CtsPilotGuardianStopScript $Directory Client $guardianToken $started.ProcessId $stopToken } |
                        Should -Throw '*identity or pinned handle*'
                }
                finally { $record.HandlePinned = $true }
                Test-Path -LiteralPath $requestPath | Should -BeFalse

                $receipt = & $script:CtsPilotGuardianStopScript $Directory Client $guardianToken $started.ProcessId $stopToken
                $receipt.Path | Should -Be $requestPath
                $receipt.GuardianProcessId | Should -Be $started.ProcessId
                (Get-Item -LiteralPath $requestPath).Length | Should -Be 0
                { & $script:CtsPilotGuardianStopScript $Directory Client $guardianToken $started.ProcessId $stopToken } |
                    Should -Throw '*already exists*do not retry*'
                $record.Process.WaitForExit(30000) | Should -BeTrue
                $nextToken = [guid]::NewGuid().ToString('N')
                $spec = Get-Content -LiteralPath $specPath -Raw | ConvertFrom-Json
                $spec.stopToken = $nextToken
                [IO.File]::WriteAllText($specPath, ($spec | ConvertTo-Json), [Text.UTF8Encoding]::new($false))
                { & $script:CtsPilotGuardianStopScript $Directory Client $guardianToken $started.ProcessId $nextToken } |
                    Should -Throw '*already exited*'
                Test-Path -LiteralPath (Join-Path $Directory "stop-$nextToken.request") | Should -BeFalse
                $completion = & $script:CtsPilotProcessScript 'Complete' $guardianToken '' @() '' '' 30000 $started.ProcessId
                $completion.ExitCode | Should -Not -Be 0
                $result = Get-Content -LiteralPath (Join-Path $Directory 'g1b-pilot-client-guardian-result.json') -Raw | ConvertFrom-Json
                $result.reason | Should -Be 'StopRequested'
                $result.processId | Should -BeGreaterThan 0
            }
            finally {
                if ($global:CtsReliabilityPilotProcesses.ContainsKey($guardianToken)) {
                    & $script:CtsPilotProcessScript 'Stop' $guardianToken '' @() '' '' 10000 $started.ProcessId | Out-Null
                    & $script:CtsPilotProcessScript 'Complete' $guardianToken '' @() '' '' 10000 $started.ProcessId | Out-Null
                }
            }
        }
    }
}

Describe 'timed guardian stop request delivery' {
    BeforeAll {
        $script:Guest = [pscustomobject]@{
            VMName = 'vm'; Target = 'vm'; Channel = 'Direct'
            Session = (New-MockObject -Type ([System.Management.Automation.Runspaces.PSSession])); LogPath = ''
        }
        $script:Launch = [pscustomobject]@{
            Token = ('a' * 32); ProcessId = 123
            HeartbeatPath = 'C:\runs\pilot\heartbeat.txt'
            StdoutPath = 'C:\runs\pilot\g1b-pilot-client-guardian-process-stdout.txt'
            StderrPath = 'C:\runs\pilot\g1b-pilot-client-guardian-process-stderr.txt'
        }
        $script:CompletedJob = Start-Job -ScriptBlock { }
        $null = Wait-Job -Job $script:CompletedJob
    }

    AfterAll { Remove-Job -Job $script:CompletedJob -Force -ErrorAction SilentlyContinue }

    BeforeEach {
        Mock -ModuleName CtsReliability Invoke-Command { $script:CompletedJob }
        Mock -ModuleName CtsReliability Wait-Job { $script:CompletedJob }
        Mock -ModuleName CtsReliability Remove-Job { }
        Mock -ModuleName CtsReliability Receive-Job {
            [pscustomobject]@{
                Path = ('C:\runs\pilot\stop-' + ('b' * 32) + '.request')
                GuardianToken = ('a' * 32); GuardianProcessId = 123; StopToken = ('b' * 32)
                RequestedUtc = [DateTime]::UtcNow.ToString('o')
            }
        }
    }

    It 'returns a request receipt, not a claim that the guardian stopped' {
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Launch = $script:Launch } {
            param($Guest, $Launch)
            $result = Write-CtsPilotGuardianStopRequest -GuestSession $Guest -Directory 'C:\runs\pilot' -Role Client `
                -Launch $Launch -StopToken ('b' * 32) -TimeoutSeconds 10
            $result.GuardianProcessId | Should -Be 123
            $result.Path | Should -Be ('C:\runs\pilot\stop-' + ('b' * 32) + '.request')
        }
        Should -Invoke -ModuleName CtsReliability Invoke-Command -Times 1 -Exactly -ParameterFilter {
            $AsJob -and $ArgumentList[2] -eq ('a' * 32) -and $ArgumentList[3] -eq 123
        }
        Should -Invoke -ModuleName CtsReliability Remove-Job -Times 1 -Exactly
    }

    It 'fails before submitting for mismatched launch paths, sessions, and tokens' {
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Launch = $script:Launch } {
            param($Guest, $Launch)
            { Write-CtsPilotGuardianStopRequest -GuestSession $Guest -Directory 'C:\runs\pilot' -Role Server `
                    -Launch $Launch -StopToken ('b' * 32) -TimeoutSeconds 10 } | Should -Throw '*invalid session or guardian launch*'
            { Write-CtsPilotGuardianStopRequest -GuestSession $Guest -Directory 'C:\runs\pilot' -Role Client `
                    -Launch $Launch -StopToken ('a' * 32) -TimeoutSeconds 10 } | Should -Throw '*invalid session or guardian launch*'
            $Guest.VMName = 'other'
            try {
                { Write-CtsPilotGuardianStopRequest -GuestSession $Guest -Directory 'C:\runs\pilot' -Role Client `
                        -Launch $Launch -StopToken ('b' * 32) -TimeoutSeconds 10 } | Should -Throw '*invalid session or guardian launch*'
            }
            finally { $Guest.VMName = 'vm' }
        }
        Should -Invoke -ModuleName CtsReliability Invoke-Command -Times 0
    }

    It 'marks timeouts, malformed receipts, and logging failures unknown without retrying' {
        Mock -ModuleName CtsReliability Wait-Job { }
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Launch = $script:Launch } {
            param($Guest, $Launch)
            { Write-CtsPilotGuardianStopRequest -GuestSession $Guest -Directory 'C:\runs\pilot' -Role Client `
                    -Launch $Launch -StopToken ('b' * 32) -TimeoutSeconds 1 } | Should -Throw '*outcome is unknown*do not retry*'
        }
        Mock -ModuleName CtsReliability Wait-Job { $script:CompletedJob }
        Mock -ModuleName CtsReliability Receive-Job { [pscustomobject]@{ Path = 'C:\wrong' } }
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Launch = $script:Launch } {
            param($Guest, $Launch)
            { Write-CtsPilotGuardianStopRequest -GuestSession $Guest -Directory 'C:\runs\pilot' -Role Client `
                    -Launch $Launch -StopToken ('b' * 32) -TimeoutSeconds 1 } | Should -Throw '*outcome is unknown*'
        }
        Mock -ModuleName CtsReliability Receive-Job {
            [pscustomobject]@{
                Path = ('C:\runs\pilot\stop-' + ('b' * 32) + '.request')
                GuardianToken = ('a' * 32); GuardianProcessId = 123; StopToken = ('b' * 32)
                RequestedUtc = [DateTime]::UtcNow.ToString('o')
            }
        }
        Mock -ModuleName CtsReliability Write-CtsLogEntry { throw 'logging failure' }
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Launch = $script:Launch } {
            param($Guest, $Launch)
            { Write-CtsPilotGuardianStopRequest -GuestSession $Guest -Directory 'C:\runs\pilot' -Role Client `
                    -Launch $Launch -StopToken ('b' * 32) -TimeoutSeconds 1 } | Should -Throw '*outcome is unknown*logging failure*'
        }
        Should -Invoke -ModuleName CtsReliability Invoke-Command -Times 3 -Exactly
        Should -Invoke -ModuleName CtsReliability Remove-Job -Times 3 -Exactly
    }
}
