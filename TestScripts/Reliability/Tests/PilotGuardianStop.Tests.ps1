#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

BeforeDiscovery {
    . (Join-Path $PSScriptRoot 'PilotHarnessFixture.ps1')
    $script:PilotHarnessScratchOptIn = Test-PilotHarnessScratchOptIn
}

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force
    . (Join-Path $PSScriptRoot 'PilotTrackedProcessFixture.ps1')
    Initialize-PilotHarnessProcessInterop
}

Describe 'session-owned guardian stop request' -Skip:(-not $script:PilotHarnessScratchOptIn) {
    BeforeEach {
        $script:Directory = $null
        $script:PreviousRegistry = $null
        $script:PreviousRegistryValue = $null
        $script:CaseRegistry = $null
        $script:RegistryInstalled = $false
        Assert-PilotHarnessCustody
        $script:Directory = New-PilotHarnessCaseDirectory
        $script:PreviousRegistry = Get-Variable -Name CtsReliabilityPilotProcesses -Scope Global -ErrorAction SilentlyContinue
        $script:PreviousRegistryValue = if ($null -ne $script:PreviousRegistry) { $script:PreviousRegistry.Value }
        $script:CaseRegistry = @{}
        $global:CtsReliabilityPilotProcesses = $script:CaseRegistry
        $script:RegistryInstalled = $true
    }

    AfterEach {
        if (-not $script:RegistryInstalled) { return }
        try { Clear-TestTrackedProcesses $script:Directory $script:CaseRegistry }
        finally {
            if ($null -eq $script:PreviousRegistry) {
                Remove-Variable -Name CtsReliabilityPilotProcesses -Scope Global -ErrorAction SilentlyContinue
            }
            else { $global:CtsReliabilityPilotProcesses = $script:PreviousRegistryValue }
            $script:RegistryInstalled = $false
            $script:CaseRegistry = $null
        }
    }

    It 'signals only the matching tracked guardian once and retains its completion evidence' {
        $guardianToken = [guid]::NewGuid().ToString('N')
        $stopToken = [guid]::NewGuid().ToString('N')
        $specPath = Join-Path $script:Directory 'spec.json'
        $scriptPath = Join-Path $script:Directory 'PilotGuardian.ps1'
        $requestPath = Join-Path $script:Directory "stop-$stopToken.request"
        $stdout = Join-Path $script:Directory 'stand-in-stdout.txt'
        $stderr = Join-Path $script:Directory 'stand-in-stderr.txt'
        $original = & (Get-Module CtsReliability) { $script:CtsPilotGuardianStopScript }
        $offlineStop = [scriptblock]::Create((Convert-PilotHarnessGuestDrive $original.ToString() 'Directory' $script:Directory))
        { & $original 'Z:\pilot-non-c-refusal' Client $guardianToken 1 $stopToken } | Should -Throw '*Invalid guardian stop request*'
        if ($script:Directory -notmatch '^[Cc]:\\') {
            { & $original $script:Directory Client $guardianToken 1 $stopToken } | Should -Throw '*Invalid guardian stop request*'
        }
        else {
            { & $original $script:Directory Client $guardianToken 1 $stopToken } | Should -Throw '*not tracked by this session*'
        }
        if ([IO.File]::Exists($requestPath)) { throw 'Original guest guard wrote a request unexpectedly.' }
        [IO.File]::WriteAllText($specPath, (@{ role = 'client'; stopToken = $stopToken } | ConvertTo-Json))
        $command = '$limit=[Diagnostics.Stopwatch]::StartNew(); while (-not [IO.File]::Exists(''{0}'')) {{ if ($limit.Elapsed.TotalSeconds -ge 60) {{ exit 2 }}; Start-Sleep -Milliseconds 50 }}; [Console]::Out.Write("stand-in saw request"); exit 7' -f $requestPath.Replace("'", "''")
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
        $processId = New-TestTrackedProcess $guardianToken "-NoProfile -NonInteractive -EncodedCommand $encoded" $stdout $stderr
        # Model only the legacy registry metadata; the stand-in never runs the guardian or a child.
        $global:CtsReliabilityPilotProcesses[$guardianToken].Process.StartInfo.Arguments =
            "-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File $scriptPath -SpecPath $specPath"
        InModuleScope CtsReliability -Parameters @{
            Directory = $script:Directory; GuardianToken = $guardianToken; StopToken = $stopToken
            ProcessId = $processId; SpecPath = $specPath; Stdout = $stdout; OfflineStop = $offlineStop
        } {
            param($Directory, $GuardianToken, $StopToken, $ProcessId, $SpecPath, $Stdout, $OfflineStop)
            (& $script:CtsPilotProcessScript 'Status' $guardianToken '' @() '' '' 5000 $processId).Exited | Should -BeFalse
            $requestPath = Join-Path $Directory "stop-$stopToken.request"
            { & $OfflineStop $Directory Client $guardianToken ($processId + 1) $stopToken } |
                Should -Throw '*identity or pinned handle*'
            { & $OfflineStop $Directory Server $guardianToken $processId $stopToken } |
                Should -Throw '*staged specification*'
            { & $OfflineStop $Directory Client $guardianToken $processId ('c' * 32) } |
                Should -Throw '*staged specification*'
            { & $OfflineStop $Directory Client ('c' * 32) $processId $stopToken } |
                Should -Throw '*not tracked by this session*'
            $originalSpec = [IO.File]::ReadAllText($specPath)
            $malformedSpec = $originalSpec | ConvertFrom-Json
            $malformedSpec.stopToken = @($stopToken, $stopToken)
            try {
                [IO.File]::WriteAllText($specPath, ($malformedSpec | ConvertTo-Json), [Text.UTF8Encoding]::new($false))
                { & $OfflineStop $Directory Client $guardianToken $processId $stopToken } |
                    Should -Throw '*staged specification*'
            }
            finally { [IO.File]::WriteAllText($specPath, $originalSpec, [Text.UTF8Encoding]::new($false)) }
            $record = $global:CtsReliabilityPilotProcesses[$guardianToken]
            $arguments = $record.Process.StartInfo.Arguments
            $record.Process.StartInfo.Arguments = '-NoProfile'
            try {
                { & $OfflineStop $Directory Client $guardianToken $processId $stopToken } |
                    Should -Throw '*not the expected guardian*'
            }
            finally { $record.Process.StartInfo.Arguments = $arguments }
            $record.HandlePinned = $false
            try {
                { & $OfflineStop $Directory Client $guardianToken $processId $stopToken } |
                    Should -Throw '*identity or pinned handle*'
            }
            finally { $record.HandlePinned = $true }
            Test-Path -LiteralPath $requestPath | Should -BeFalse

            $receipt = & $OfflineStop $Directory Client $guardianToken $processId $stopToken
            $receipt.Path | Should -Be $requestPath
            $receipt.GuardianProcessId | Should -Be $processId
            (Get-Item -LiteralPath $requestPath).Length | Should -Be 0
            { & $OfflineStop $Directory Client $guardianToken $processId $stopToken } |
                Should -Throw '*already exists*do not retry*'
            $record.Process.WaitForExit(30000) | Should -BeTrue
            $nextToken = [guid]::NewGuid().ToString('N')
            $spec = Get-Content -LiteralPath $specPath -Raw | ConvertFrom-Json
            $spec.stopToken = $nextToken
            [IO.File]::WriteAllText($specPath, ($spec | ConvertTo-Json), [Text.UTF8Encoding]::new($false))
            { & $OfflineStop $Directory Client $guardianToken $processId $nextToken } |
                Should -Throw '*already exited*'
            Test-Path -LiteralPath (Join-Path $Directory "stop-$nextToken.request") | Should -BeFalse
            $handle = $record.PinnedHandle
            $completion = & $script:CtsPilotProcessScript 'Complete' $guardianToken '' @() '' '' 30000 $processId
            $completion.ProcessId | Should -Be $processId
            $completion.ExitCode | Should -Be 7
            [IO.File]::ReadAllText($Stdout) | Should -BeExactly 'stand-in saw request'
            $handle.IsClosed | Should -BeTrue
            $global:CtsReliabilityPilotProcesses.ContainsKey($guardianToken) | Should -BeFalse
        }
    }
}

Describe 'timed guardian stop request delivery' {
    BeforeAll {
        $script:CompletedJob = $null
        if ($env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK) { throw 'Earlier integrated actor custody is unconfirmed; no further fixture started.' }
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

    AfterAll {
        if ($null -ne $script:CompletedJob) { Remove-Job -Job $script:CompletedJob -Force -ErrorAction SilentlyContinue }
    }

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
