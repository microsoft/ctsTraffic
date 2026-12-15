#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force

    function New-CloseoutSpec([string]$Role, [string]$Directory) {
        $prefix = "g1b-pilot-$($Role.ToLowerInvariant())"
        [pscustomobject]@{
            FilePath = 'C:\ctsReliability\tools\ctsTraffic.exe'
            Arguments = @('-TimeLimit:300000')
            StdoutPath = [IO.Path]::Combine($Directory, "$prefix-stdout.txt")
            StderrPath = [IO.Path]::Combine($Directory, "$prefix-stderr.txt")
            ConnectionPath = [IO.Path]::Combine($Directory, "$prefix-connection.csv")
            ErrorPath = [IO.Path]::Combine($Directory, "$prefix-error.log")
            StatusPath = [IO.Path]::Combine($Directory, "$prefix-status.csv")
        }
    }

    function New-CloseoutLaunch([string]$Role, [string]$Directory) {
        $prefix = "g1b-pilot-$($Role.ToLowerInvariant())-guardian-process"
        [pscustomobject]@{
            Token = ('a' * 32); ProcessId = 123
            HeartbeatPath = [IO.Path]::Combine($Directory, 'heartbeat.txt')
            StdoutPath = [IO.Path]::Combine($Directory, "$prefix-stdout.txt")
            StderrPath = [IO.Path]::Combine($Directory, "$prefix-stderr.txt")
        }
    }

    function New-CloseoutFixture([string]$HostDirectory, [string]$ServerDirectory = 'C:\runs\server', [string]$ClientDirectory = 'C:\runs\client') {
        $serverObservation = [pscustomobject]@{
            State = 'Finished'; Launch = New-CloseoutLaunch Server $serverDirectory
            Startup = [pscustomobject]@{ Outcome = 'Listening' }
            Result = [pscustomobject]@{ Outcome = 'Completed' }
        }
        $clientObservation = [pscustomobject]@{
            State = 'Finished'; Launch = New-CloseoutLaunch Client $clientDirectory
            Startup = [pscustomobject]@{ Outcome = 'ChildStarted' }
            Result = [pscustomobject]@{ Outcome = 'Completed' }
        }
        $coordinator = [pscustomobject]@{
            Outcome = 'Completed'; RunToken = ('c' * 32)
            EventLogPath = [IO.Path]::Combine($HostDirectory, 'worker-events.jsonl')
            ServerVMName = 'ctsRel-A'; ServerDirectory = $serverDirectory
            ClientVMName = 'ctsRel-B'; ClientDirectory = $clientDirectory
            Server = $serverObservation; Client = $clientObservation
            ClientStartAttempted = $true; ClientStartError = $null
        }
        $sessionA = [pscustomobject]@{ VMName = 'ctsRel-A'; Target = 'ctsRel-A'; Channel = 'Direct'; Session = [pscustomobject]@{}; LogPath = '' }
        $sessionB = [pscustomobject]@{ VMName = 'ctsRel-B'; Target = 'ctsRel-B'; Channel = 'Direct'; Session = [pscustomobject]@{}; LogPath = '' }
        $endpoints = @(
            @{
                Role = 'Server'; GuestSession = $sessionA; GuestRunDirectory = $serverDirectory
                ProcessSpec = New-CloseoutSpec Server $serverDirectory
                WerBefore = [pscustomobject]@{ Target = 'ctsRel-A' }
                SystemDumpBefore = [pscustomobject]@{ Target = 'ctsRel-A' }
            },
            @{
                Role = 'Client'; GuestSession = $sessionB; GuestRunDirectory = $clientDirectory
                ProcessSpec = New-CloseoutSpec Client $clientDirectory
                WerBefore = [pscustomobject]@{ Target = 'ctsRel-B' }
                SystemDumpBefore = [pscustomobject]@{ Target = 'ctsRel-B' }
            }
        )
        [pscustomobject]@{ Coordinator = $coordinator; Endpoints = $endpoints }
    }
}

Describe 'pilot run artifact closeout' {
    BeforeEach {
        $script:HostDirectory = Join-Path $TestDrive ("run-$([guid]::NewGuid().ToString('N'))")
        New-Item -ItemType Directory -Path $script:HostDirectory | Out-Null
        $script:Fixture = New-CloseoutFixture $script:HostDirectory
        Mock -ModuleName CtsReliability Copy-CtsPilotHostArtifactToRun {
            [pscustomobject]@{ Outcome = 'Transferred'; HostPath = (Join-Path $HostRunDirectory 'pilot-events\events.jsonl'); Bytes = 12L; Sha256 = 'A' * 64; Error = $null }
        }
        Mock -ModuleName CtsReliability Copy-CtsPilotGuestArtifactToHost {
            [pscustomobject]@{
                Outcome = 'Transferred'; GuestPath = $Path
                HostPath = (Join-Path $HostRunDirectory ("pilot-$([guid]::NewGuid().ToString('N'))\$([IO.Path]::GetFileName($Path))"))
                Bytes = 12L; Sha256 = 'B' * 64; Error = $null
            }
        }
        Mock -ModuleName CtsReliability Invoke-CtsPilotWerCleanup {
            [pscustomobject]@{ Outcome = 'Completed'; Copies = @(); Comparison = [pscustomobject]@{ Candidates = @(); Ambiguous = @() } }
        }
        Mock -ModuleName CtsReliability Invoke-CtsPilotSystemDumpCleanup {
            [pscustomobject]@{ Outcome = 'Completed'; Copies = @(); Comparison = [pscustomobject]@{ Candidates = @(); Ambiguous = @() } }
        }
        $script:ProbeSession = New-MockObject -Type ([Management.Automation.Runspaces.PSSession])
        Mock -ModuleName CtsReliability New-CtsPilotRebootSession {
            [pscustomobject]@{ Target = $Baseline.Target; VMName = $Baseline.Target; Channel = 'Direct'; Session = $script:ProbeSession }
        }
        Mock -ModuleName CtsReliability Get-CtsPilotRebootSample { [pscustomobject]@{} }
        Mock -ModuleName CtsReliability Test-CtsPilotRebootSample { [pscustomobject]@{ Outcome = 'NotObserved' } }
        Mock -ModuleName CtsReliability Remove-PSSession { }
    }

    It 'transfers endpoint outputs, dump evidence, and worker events into a new manifest' {
        InModuleScope CtsReliability -Parameters @{ Fixture = $script:Fixture; Root = $script:HostDirectory } {
            param($Fixture, $Root)
            $result = Invoke-CtsPilotRunCloseout -Coordinator $Fixture.Coordinator -HostRunDirectory $Root `
                -Endpoints $Fixture.Endpoints -TimeoutSeconds 10
            $result.Outcome | Should -Be 'Completed'
            $result.Artifacts.Count | Should -Be 27
            $manifest = Get-Content -LiteralPath $result.ManifestPath -Raw | ConvertFrom-Json
            $manifest.outcome | Should -Be 'Completed'
            $manifest.summary | Should -Match 'not a traffic pass/fail decision'
            @($manifest.artifacts | Where-Object Outcome -ne 'Transferred').Count | Should -Be 0
            @($manifest.endpoints | Where-Object { $_.Wer.Outcome -ne 'Completed' -or $_.SystemDumps.Outcome -ne 'Completed' }).Count | Should -Be 0
        }
        Should -Invoke -ModuleName CtsReliability Copy-CtsPilotGuestArtifactToHost -Times 26 -Exactly
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotWerCleanup -Times 2 -Exactly
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotSystemDumpCleanup -Times 2 -Exactly
    }

    It 'closes out matching guest-local paths on distinct VMs without mixing their artifacts' {
        $shared = 'C:\ctsReliability\runs\pilot-test'
        $fixture = New-CloseoutFixture $script:HostDirectory $shared $shared
        $fixture.Coordinator.ClientDirectory = "$shared\"
        InModuleScope CtsReliability -Parameters @{ Fixture = $fixture; Root = $script:HostDirectory } {
            param($Fixture, $Root)
            $result = Invoke-CtsPilotRunCloseout -Coordinator $Fixture.Coordinator -HostRunDirectory $Root `
                -Endpoints $Fixture.Endpoints -TimeoutSeconds 10
            $result.Outcome | Should -Be 'Completed'
            @($result.Artifacts | Where-Object Role -eq 'Server').Count | Should -Be 13
            @($result.Artifacts | Where-Object Role -eq 'Client').Count | Should -Be 13
            @($result.Artifacts.HostPath | Select-Object -Unique).Count | Should -Be $result.Artifacts.Count
            $result.Endpoints[0].Target | Should -Be 'ctsRel-A'
            $result.Endpoints[1].Target | Should -Be 'ctsRel-B'
        }
        Should -Invoke -ModuleName CtsReliability Copy-CtsPilotGuestArtifactToHost -Times 26 -Exactly
    }

    It 'records a missing required file and marks the closeout incomplete' {
        Mock -ModuleName CtsReliability Copy-CtsPilotGuestArtifactToHost {
            if ($Path -like '*client-status.csv') {
                [pscustomobject]@{ Outcome = 'Missing'; GuestPath = $Path; HostPath = $null; Bytes = $null; Sha256 = $null; Error = 'Expected guest artifact is missing.' }
            }
            else {
                [pscustomobject]@{ Outcome = 'Transferred'; GuestPath = $Path; HostPath = 'C:\runs\host\file'; Bytes = 12L; Sha256 = 'B' * 64; Error = $null }
            }
        }
        InModuleScope CtsReliability -Parameters @{ Fixture = $script:Fixture; Root = $script:HostDirectory } {
            param($Fixture, $Root)
            $result = Invoke-CtsPilotRunCloseout -Coordinator $Fixture.Coordinator -HostRunDirectory $Root `
                -Endpoints $Fixture.Endpoints -TimeoutSeconds 10
            $result.Outcome | Should -Be 'Incomplete'
            $missing = @($result.Artifacts | Where-Object { $_.Outcome -eq 'Missing' })
            $missing.Count | Should -Be 1
            $missing[0].Name | Should -Be 'StatusPath'
            (Get-Content -LiteralPath $result.ManifestPath -Raw | ConvertFrom-Json).outcome | Should -Be 'Incomplete'
        }
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotWerCleanup -Times 2 -Exactly
    }

    It 'withholds all guest collection until both endpoint workers are finished' {
        $script:Fixture.Coordinator.Server.State = 'Unknown'
        InModuleScope CtsReliability -Parameters @{ Fixture = $script:Fixture; Root = $script:HostDirectory } {
            param($Fixture, $Root)
            $result = Invoke-CtsPilotRunCloseout -Coordinator $Fixture.Coordinator -HostRunDirectory $Root `
                -Endpoints $Fixture.Endpoints -TimeoutSeconds 10
            $result.Outcome | Should -Be 'Incomplete'
            $result.ManifestPath | Should -Exist
            @($result.Artifacts | Where-Object Outcome -eq 'NotAttempted').Count | Should -Be 26
            $result.Endpoints[0].Wer.Outcome | Should -Be 'NotAttempted'
            $result.Endpoints[0].SystemDumps.Outcome | Should -Be 'NotAttempted'
        }
        Should -Invoke -ModuleName CtsReliability Copy-CtsPilotGuestArtifactToHost -Times 0
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotWerCleanup -Times 0
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotSystemDumpCleanup -Times 0
    }

    It 'withholds guest collection for an uncertain client worker start' {
        $script:Fixture.Coordinator.Client = $null
        $script:Fixture.Coordinator.ClientStartError = 'start outcome unknown'
        $script:Fixture.Coordinator | Add-Member -NotePropertyName ClientWorkerStartInvoked -NotePropertyValue $true
        InModuleScope CtsReliability -Parameters @{ Fixture = $script:Fixture; Root = $script:HostDirectory } {
            param($Fixture, $Root)
            $result = Invoke-CtsPilotRunCloseout -Coordinator $Fixture.Coordinator -HostRunDirectory $Root `
                -Endpoints $Fixture.Endpoints -TimeoutSeconds 10
            $result.Outcome | Should -Be 'Incomplete'
            @($result.Artifacts | Where-Object Outcome -eq 'NotAttempted').Count | Should -BeGreaterThan 0
        }
        Should -Invoke -ModuleName CtsReliability Copy-CtsPilotGuestArtifactToHost -Times 0
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotWerCleanup -Times 0
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotSystemDumpCleanup -Times 0
    }

    It 'keeps host diagnostics but does not collect guest artifacts when a stop request has no confirmed exit' {
        $client = $script:Fixture.Coordinator.Client
        $client.State = 'Unknown'
        $stopToken = 'b' * 32
        $client.Result = [pscustomobject]@{
            Outcome = 'Unknown'
            PeerStop = [pscustomobject]@{
                Outcome = 'Requested'
                Receipt = [pscustomobject]@{
                    StopToken = $stopToken; GuardianToken = $client.Launch.Token; GuardianProcessId = $client.Launch.ProcessId
                    Path = "C:\runs\client\stop-$stopToken.request"
                }
            }
        }
        InModuleScope CtsReliability -Parameters @{ Fixture = $script:Fixture; Root = $script:HostDirectory } {
            param($Fixture, $Root)
            $result = Invoke-CtsPilotRunCloseout -Coordinator $Fixture.Coordinator -HostRunDirectory $Root `
                -Endpoints $Fixture.Endpoints -TimeoutSeconds 10
            $result.Outcome | Should -Be 'Incomplete'
            $manifest = Get-Content -LiteralPath $result.ManifestPath -Raw | ConvertFrom-Json
            $manifest.workersCompleted | Should -BeFalse
            $stopArtifact = @($result.Artifacts | Where-Object Name -eq "stop-$($Fixture.Coordinator.Client.Result.PeerStop.Receipt.StopToken).request")
            $stopArtifact.Count | Should -Be 1
            $stopArtifact[0].Outcome | Should -Be 'NotAttempted'
        }
        Should -Invoke -ModuleName CtsReliability Copy-CtsPilotHostArtifactToRun -Times 1 -Exactly
        Should -Invoke -ModuleName CtsReliability Copy-CtsPilotGuestArtifactToHost -Times 0 -Exactly
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotWerCleanup -Times 0 -Exactly
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotSystemDumpCleanup -Times 0 -Exactly
    }

    It 'refuses a bound closeout with <Tampering> before it creates any reservation or copies evidence' -ForEach @(
        @{ Tampering = 'a different coordinator run token'; ErrorPattern = '*token does not match the dispatched run*' }
        @{ Tampering = 'an event log redirected to the guest'; ErrorPattern = '*not the bound host run event log*' }
    ) {
        $token = $script:Fixture.Coordinator.RunToken
        $script:Fixture.Coordinator.EventLogPath = Join-Path $script:HostDirectory 'worker-events.jsonl'
        if ($Tampering -eq 'a different coordinator run token') { $script:Fixture.Coordinator.RunToken = 'd' * 32 }
        else { $script:Fixture.Coordinator.EventLogPath = 'C:\runs\server\worker-events.jsonl' }
        InModuleScope CtsReliability -Parameters @{
            Fixture = $script:Fixture; Root = $script:HostDirectory; Token = $token; ErrorPattern = $ErrorPattern
        } {
            param($Fixture, $Root, $Token, $ErrorPattern)
            { Invoke-CtsPilotRunCloseout -Coordinator $Fixture.Coordinator -HostRunDirectory $Root `
                    -Endpoints $Fixture.Endpoints -TimeoutSeconds 10 -ExpectedRunToken $Token } | Should -Throw $ErrorPattern
            Test-Path -LiteralPath (Join-Path $Root 'closeout.started') | Should -BeFalse
        }
        Should -Invoke -ModuleName CtsReliability Copy-CtsPilotHostArtifactToRun -Times 0 -Exactly
        Should -Invoke -ModuleName CtsReliability Copy-CtsPilotGuestArtifactToHost -Times 0 -Exactly
    }

    It 'allows collection when the coordinator confirms no client worker was invoked' {
        $script:Fixture.Coordinator.Client = $null
        $script:Fixture.Coordinator.ClientStartError = 'server was not ready'
        $script:Fixture.Coordinator | Add-Member -NotePropertyName ClientWorkerStartInvoked -NotePropertyValue $false
        InModuleScope CtsReliability -Parameters @{ Fixture = $script:Fixture; Root = $script:HostDirectory } {
            param($Fixture, $Root)
            $result = Invoke-CtsPilotRunCloseout -Coordinator $Fixture.Coordinator -HostRunDirectory $Root `
                -Endpoints $Fixture.Endpoints -TimeoutSeconds 10
            $result.Outcome | Should -Be 'Incomplete'
            @($result.Artifacts | Where-Object Outcome -eq 'NotAttempted').Count | Should -Be 0
        }
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotWerCleanup -Times 2 -Exactly
    }

    It 'withholds collection when an older receipt does not establish whether client start was invoked' {
        $script:Fixture.Coordinator.Client = $null
        $script:Fixture.Coordinator.ClientStartError = 'start outcome unknown'
        InModuleScope CtsReliability -Parameters @{ Fixture = $script:Fixture; Root = $script:HostDirectory } {
            param($Fixture, $Root)
            $result = Invoke-CtsPilotRunCloseout -Coordinator $Fixture.Coordinator -HostRunDirectory $Root `
                -Endpoints $Fixture.Endpoints -TimeoutSeconds 10
            $result.Outcome | Should -Be 'Incomplete'
            @($result.Artifacts | Where-Object Outcome -eq 'NotAttempted').Count | Should -BeGreaterThan 0
        }
        Should -Invoke -ModuleName CtsReliability Copy-CtsPilotGuestArtifactToHost -Times 0
    }

    It 'recovers a confirmed reboot independently of unknown worker closeout' {
        $script:Fixture.Coordinator.Server.State = 'Unknown'
        foreach ($endpoint in $script:Fixture.Endpoints) {
            $endpoint.RebootBaseline = [pscustomobject]@{ Target = $endpoint.GuestSession.Target }
            $endpoint.RecoveryCredential = [PSCredential]::new('test', [Security.SecureString]::new())
        }
        $recovered = [pscustomobject]@{
            Target = 'ctsRel-A'; VMName = 'ctsRel-A'; Channel = 'Direct'
            Session = (New-MockObject -Type ([Management.Automation.Runspaces.PSSession]))
        }
        Mock -ModuleName CtsReliability Wait-CtsPilotRebootRecoverySession {
            [pscustomobject]@{ Outcome = 'RebootConfirmed'; GuestSession = $recovered }
        }
        Mock -ModuleName CtsReliability Invoke-CtsPilotRebootRecovery {
            [pscustomobject]@{
                Outcome = 'EvidencePreserved'; DumpVerified = $true
                HostCopy = [pscustomobject]@{ Outcome = 'Transferred'; HostPath = 'C:\runs\copy\MEMORY.DMP'; Bytes = 12L; Sha256 = 'B' * 64 }
            }
        }
        Mock -ModuleName CtsReliability Remove-PSSession { }
        InModuleScope CtsReliability -Parameters @{ Fixture = $script:Fixture; Root = $script:HostDirectory } {
            param($Fixture, $Root)
            $result = Invoke-CtsPilotRunCloseout -Coordinator $Fixture.Coordinator -HostRunDirectory $Root `
                -Endpoints $Fixture.Endpoints -TimeoutSeconds 10 -EnableRebootRecovery -RecoveryWaitSeconds 1
            $result.Outcome | Should -Be 'Incomplete'
            $result.Endpoints[0].RebootRecovery.Outcome | Should -Be 'EvidencePreserved'
            @($result.Artifacts | Where-Object Category -eq 'SystemDumpRecovery').Count | Should -Be 1
            $result.Endpoints[0].SystemDumps.Outcome | Should -Be 'NotAttempted'
        }
        Should -Invoke -ModuleName CtsReliability Wait-CtsPilotRebootRecoverySession -Times 1 -Exactly
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotRebootRecovery -Times 1 -Exactly
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotSystemDumpCleanup -Times 0
    }

    It 'checks finished workers and preserves a reboot missed by the coordinator' {
        foreach ($endpoint in $script:Fixture.Endpoints) {
            $endpoint.RebootBaseline = [pscustomobject]@{ Target = $endpoint.GuestSession.Target; RecordId = 1 }
            $endpoint.RecoveryCredential = [PSCredential]::new('test', [Security.SecureString]::new())
        }
        Mock -ModuleName CtsReliability Test-CtsPilotRebootSample {
            [pscustomobject]@{ Outcome = if ($Target -eq 'ctsRel-A') { 'RebootConfirmed' } else { 'NotObserved' } }
        }
        Mock -ModuleName CtsReliability Invoke-CtsPilotRebootRecovery {
            [pscustomobject]@{
                Outcome = 'EvidencePreserved'; DumpVerified = $true
                HostCopy = [pscustomobject]@{ Outcome = 'Transferred'; HostPath = 'C:\runs\copy\MEMORY.DMP'; Bytes = 12L; Sha256 = 'B' * 64 }
            }
        }
        InModuleScope CtsReliability -Parameters @{ Fixture = $script:Fixture; Root = $script:HostDirectory } {
            param($Fixture, $Root)
            $result = Invoke-CtsPilotRunCloseout -Coordinator $Fixture.Coordinator -HostRunDirectory $Root `
                -Endpoints $Fixture.Endpoints -TimeoutSeconds 10 -EnableRebootRecovery
            $result.Outcome | Should -Be 'Incomplete'
            $result.Endpoints[0].RebootObservation.Outcome | Should -Be 'RebootConfirmed'
            $result.Endpoints[0].RebootRecovery.Outcome | Should -Be 'EvidencePreserved'
            $result.Endpoints[1].RebootObservation.Outcome | Should -Be 'NotObserved'
            @($result.Artifacts | Where-Object Category -eq 'SystemDumpRecovery').Count | Should -Be 1
        }
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotRebootRecovery -Times 1 -Exactly
    }

    It 'keeps a completed closeout when both finished workers have no observed reboot' {
        foreach ($endpoint in $script:Fixture.Endpoints) {
            $endpoint.RebootBaseline = [pscustomobject]@{ Target = $endpoint.GuestSession.Target; RecordId = 1 }
            $endpoint.RecoveryCredential = [PSCredential]::new('test', [Security.SecureString]::new())
        }
        Mock -ModuleName CtsReliability Invoke-CtsPilotRebootRecovery { throw 'must not recover' }
        InModuleScope CtsReliability -Parameters @{ Fixture = $script:Fixture; Root = $script:HostDirectory } {
            param($Fixture, $Root)
            $result = Invoke-CtsPilotRunCloseout -Coordinator $Fixture.Coordinator -HostRunDirectory $Root `
                -Endpoints $Fixture.Endpoints -TimeoutSeconds 10 -EnableRebootRecovery
            $result.Outcome | Should -Be 'Completed'
            @($result.Endpoints | Where-Object { $_.RebootObservation.Outcome -eq 'NotObserved' }).Count | Should -Be 2
        }
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotRebootRecovery -Times 0
    }

    It 'attempts late reboot recovery despite unrelated closeout failures' {
        foreach ($endpoint in $script:Fixture.Endpoints) {
            $endpoint.RebootBaseline = [pscustomobject]@{ Target = $endpoint.GuestSession.Target; RecordId = 1 }
            $endpoint.RecoveryCredential = [PSCredential]::new('test', [Security.SecureString]::new())
        }
        $script:Fixture.Endpoints[0].ProcessSpec = [pscustomobject]@{}
        Mock -ModuleName CtsReliability Copy-CtsPilotHostArtifactToRun { throw 'event transfer failed' }
        Mock -ModuleName CtsReliability Test-CtsPilotRebootSample {
            [pscustomobject]@{ Outcome = if ($Target -eq 'ctsRel-A') { 'RebootConfirmed' } else { 'NotObserved' } }
        }
        Mock -ModuleName CtsReliability Invoke-CtsPilotRebootRecovery {
            [pscustomobject]@{ Outcome = 'EvidencePreserved'; DumpVerified = $true; HostCopy = $null }
        }
        InModuleScope CtsReliability -Parameters @{ Fixture = $script:Fixture; Root = $script:HostDirectory } {
            param($Fixture, $Root)
            $result = Invoke-CtsPilotRunCloseout -Coordinator $Fixture.Coordinator -HostRunDirectory $Root `
                -Endpoints $Fixture.Endpoints -TimeoutSeconds 10 -EnableRebootRecovery
            $result.Outcome | Should -Be 'Incomplete'
            $result.Endpoints[0].RebootRecovery.Outcome | Should -Be 'EvidencePreserved'
            $result.Errors | Should -Not -BeNullOrEmpty
        }
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotRebootRecovery -Times 1 -Exactly
    }

    It 'marks closeout incomplete if a finished worker cannot be checked for reboot' {
        foreach ($endpoint in $script:Fixture.Endpoints) {
            $endpoint.RebootBaseline = [pscustomobject]@{ Target = $endpoint.GuestSession.Target; RecordId = 1 }
            $endpoint.RecoveryCredential = [PSCredential]::new('test', [Security.SecureString]::new())
        }
        Mock -ModuleName CtsReliability Test-CtsPilotRebootSample {
            [pscustomobject]@{ Outcome = 'Unknown'; Error = 'anchor unavailable' }
        }
        Mock -ModuleName CtsReliability Invoke-CtsPilotRebootRecovery { throw 'must not recover' }
        InModuleScope CtsReliability -Parameters @{ Fixture = $script:Fixture; Root = $script:HostDirectory } {
            param($Fixture, $Root)
            $result = Invoke-CtsPilotRunCloseout -Coordinator $Fixture.Coordinator -HostRunDirectory $Root `
                -Endpoints $Fixture.Endpoints -TimeoutSeconds 10 -EnableRebootRecovery
            $result.Outcome | Should -Be 'Incomplete'
            $result.Endpoints[0].RebootRecovery.Outcome | Should -Be 'Unknown'
            $result.Endpoints[0].RebootRecovery.Error | Should -Match 'anchor unavailable'
        }
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotRebootRecovery -Times 0
    }

    It 'does not recover a dump when reconnection cannot confirm reboot' {
        $script:Fixture.Coordinator.Server.State = 'Unknown'
        foreach ($endpoint in $script:Fixture.Endpoints) {
            $endpoint.RebootBaseline = [pscustomobject]@{ Target = $endpoint.GuestSession.Target }
            $endpoint.RecoveryCredential = [PSCredential]::new('test', [Security.SecureString]::new())
        }
        Mock -ModuleName CtsReliability Wait-CtsPilotRebootRecoverySession {
            [pscustomobject]@{ Outcome = 'Unknown'; Error = 'session unavailable' }
        }
        Mock -ModuleName CtsReliability Invoke-CtsPilotRebootRecovery { throw 'must not recover' }
        InModuleScope CtsReliability -Parameters @{ Fixture = $script:Fixture; Root = $script:HostDirectory } {
            param($Fixture, $Root)
            $result = Invoke-CtsPilotRunCloseout -Coordinator $Fixture.Coordinator -HostRunDirectory $Root `
                -Endpoints $Fixture.Endpoints -TimeoutSeconds 10 -EnableRebootRecovery -RecoveryWaitSeconds 1
            $result.Endpoints[0].RebootRecovery.Outcome | Should -Be 'Unknown'
            $result.Outcome | Should -Be 'Incomplete'
        }
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotRebootRecovery -Times 0
    }

    It 'does not report a mismatched recovery copy as transferred' {
        $script:Fixture.Coordinator.Server.State = 'Unknown'
        foreach ($endpoint in $script:Fixture.Endpoints) {
            $endpoint.RebootBaseline = [pscustomobject]@{ Target = $endpoint.GuestSession.Target }
            $endpoint.RecoveryCredential = [PSCredential]::new('test', [Security.SecureString]::new())
        }
        $recovered = [pscustomobject]@{
            Target = 'ctsRel-A'; VMName = 'ctsRel-A'; Channel = 'Direct'
            Session = (New-MockObject -Type ([Management.Automation.Runspaces.PSSession]))
        }
        Mock -ModuleName CtsReliability Wait-CtsPilotRebootRecoverySession {
            [pscustomobject]@{ Outcome = 'RebootConfirmed'; GuestSession = $recovered }
        }
        Mock -ModuleName CtsReliability Invoke-CtsPilotRebootRecovery {
            [pscustomobject]@{
                Outcome = 'Incomplete'; DumpVerified = $false; Error = 'hash mismatch'
                HostCopy = [pscustomobject]@{ Outcome = 'Transferred'; HostPath = 'C:\runs\copy\MEMORY.DMP'; Bytes = 12L; Sha256 = 'B' * 64 }
            }
        }
        Mock -ModuleName CtsReliability Remove-PSSession { }
        InModuleScope CtsReliability -Parameters @{ Fixture = $script:Fixture; Root = $script:HostDirectory } {
            param($Fixture, $Root)
            $result = Invoke-CtsPilotRunCloseout -Coordinator $Fixture.Coordinator -HostRunDirectory $Root `
                -Endpoints $Fixture.Endpoints -TimeoutSeconds 10 -EnableRebootRecovery -RecoveryWaitSeconds 1
            $artifact = @($result.Artifacts | Where-Object Category -eq 'SystemDumpRecovery')[0]
            $artifact.Outcome | Should -Be 'Unknown'
            $artifact.Error | Should -Be 'hash mismatch'
        }
    }

    It 'does not report completed closeout when a finished worker reports incomplete evidence' {
        $script:Fixture.Coordinator.Server.Result.Outcome = 'Incomplete'
        InModuleScope CtsReliability -Parameters @{ Fixture = $script:Fixture; Root = $script:HostDirectory } {
            param($Fixture, $Root)
            $result = Invoke-CtsPilotRunCloseout -Coordinator $Fixture.Coordinator -HostRunDirectory $Root `
                -Endpoints $Fixture.Endpoints -TimeoutSeconds 10
            $result.Outcome | Should -Be 'Incomplete'
            (Get-Content -LiteralPath $result.ManifestPath -Raw | ConvertFrom-Json).workersCompleted | Should -BeFalse
        }
        Should -Invoke -ModuleName CtsReliability Copy-CtsPilotGuestArtifactToHost -Times 26 -Exactly
    }

    It 'collects a matching guest stop marker and rejects a mismatched receipt' {
        $observation = $script:Fixture.Coordinator.Client
        $token = 'b' * 32
        $receipt = [pscustomobject]@{
            StopToken = $token; GuardianToken = $observation.Launch.Token
            GuardianProcessId = $observation.Launch.ProcessId
            Path = [IO.Path]::Combine('C:\runs\client', "stop-$token.request")
        }
        $observation.Result = [pscustomobject]@{
            Outcome = 'Incomplete'; PeerStop = [pscustomobject]@{ Outcome = 'Requested'; Receipt = $receipt }
        }
        InModuleScope CtsReliability -Parameters @{ Fixture = $script:Fixture; Root = $script:HostDirectory } {
            param($Fixture, $Root)
            $result = Invoke-CtsPilotRunCloseout -Coordinator $Fixture.Coordinator -HostRunDirectory $Root `
                -Endpoints $Fixture.Endpoints -TimeoutSeconds 10
            $result.Outcome | Should -Be 'Incomplete'
            @($result.Artifacts | Where-Object { $_.Name -like 'stop-*.request' -and $_.Outcome -eq 'Transferred' }).Count | Should -Be 1
        }
        $receipt.Path = 'C:\other\stop.request'
        InModuleScope CtsReliability -Parameters @{ Fixture = $script:Fixture } {
            param($Fixture)
            { Get-CtsPilotRunEndpointArtifactSpecs -Role Client -Directory 'C:\runs\client' `
                    -ProcessSpec $Fixture.Endpoints[1].ProcessSpec -Launch $Fixture.Coordinator.Client.Launch `
                    -PeerStop $Fixture.Coordinator.Client.Result.PeerStop } | Should -Throw '*invalid guardian stop request receipt*'
        }
    }

    It 'refuses a second closeout attempt in the same run directory' {
        InModuleScope CtsReliability -Parameters @{ Fixture = $script:Fixture; Root = $script:HostDirectory } {
            param($Fixture, $Root)
            Invoke-CtsPilotRunCloseout -Coordinator $Fixture.Coordinator -HostRunDirectory $Root `
                -Endpoints $Fixture.Endpoints -TimeoutSeconds 10 | Out-Null
            { Invoke-CtsPilotRunCloseout -Coordinator $Fixture.Coordinator -HostRunDirectory $Root `
                -Endpoints $Fixture.Endpoints -TimeoutSeconds 10 } | Should -Throw '*already been attempted*'
        }
        Should -Invoke -ModuleName CtsReliability Copy-CtsPilotGuestArtifactToHost -Times 26 -Exactly
    }

    It 'rejects aliased endpoint targets before reserving closeout' {
        $script:Fixture.Endpoints[1].GuestSession.Target = 'ctsRel-A'
        $script:Fixture.Endpoints[1].GuestSession.VMName = 'ctsRel-A'
        InModuleScope CtsReliability -Parameters @{ Fixture = $script:Fixture; Root = $script:HostDirectory } {
            param($Fixture, $Root)
            {
                Invoke-CtsPilotRunCloseout -Coordinator $Fixture.Coordinator -HostRunDirectory $Root `
                    -Endpoints $Fixture.Endpoints -TimeoutSeconds 10
            } | Should -Throw '*distinct guest targets*'
            Test-Path -LiteralPath (Join-Path $Root 'closeout.started') | Should -BeFalse
        }
        Should -Invoke -ModuleName CtsReliability Copy-CtsPilotHostArtifactToRun -Times 0
    }

    It 'rejects swapped VM sessions and wrong or missing coordinator directory bindings before closeout' {
        $shared = 'C:\ctsReliability\runs\pilot-test'
        $fixture = New-CloseoutFixture $script:HostDirectory $shared $shared
        InModuleScope CtsReliability -Parameters @{ Fixture = $fixture; Root = $script:HostDirectory } {
            param($Fixture, $Root)
            $server = $Fixture.Endpoints[0].GuestSession
            $Fixture.Endpoints[0].GuestSession = $Fixture.Endpoints[1].GuestSession
            $Fixture.Endpoints[1].GuestSession = $server
            { Invoke-CtsPilotRunCloseout -Coordinator $Fixture.Coordinator -HostRunDirectory $Root `
                    -Endpoints $Fixture.Endpoints -TimeoutSeconds 10 } | Should -Throw '*does not match the coordinator VM and directory*'
            $Fixture.Endpoints[1].GuestSession = $Fixture.Endpoints[0].GuestSession
            $Fixture.Endpoints[0].GuestSession = $server
            $Fixture.Endpoints[1].GuestRunDirectory = 'C:\runs\other'
            { Invoke-CtsPilotRunCloseout -Coordinator $Fixture.Coordinator -HostRunDirectory $Root `
                    -Endpoints $Fixture.Endpoints -TimeoutSeconds 10 } | Should -Throw '*does not match the coordinator VM and directory*'
            $Fixture.Endpoints[1].GuestRunDirectory = $Fixture.Coordinator.ClientDirectory
            $Fixture.Coordinator.ClientVMName = $null
            { Invoke-CtsPilotRunCloseout -Coordinator $Fixture.Coordinator -HostRunDirectory $Root `
                    -Endpoints $Fixture.Endpoints -TimeoutSeconds 10 } | Should -Throw '*requires coordinator VM and directory bindings*'
            Test-Path -LiteralPath (Join-Path $Root 'closeout.started') | Should -BeFalse
        }
        Should -Invoke -ModuleName CtsReliability Copy-CtsPilotHostArtifactToRun -Times 0
        Should -Invoke -ModuleName CtsReliability Copy-CtsPilotGuestArtifactToHost -Times 0
    }

    It 'rejects shared remote sessions and mismatched VM identities before reserving closeout' {
        $script:Fixture.Endpoints[1].GuestSession.Session = $script:Fixture.Endpoints[0].GuestSession.Session
        InModuleScope CtsReliability -Parameters @{ Fixture = $script:Fixture; Root = $script:HostDirectory } {
            param($Fixture, $Root)
            { Invoke-CtsPilotRunCloseout -Coordinator $Fixture.Coordinator -HostRunDirectory $Root `
                    -Endpoints $Fixture.Endpoints -TimeoutSeconds 10 } | Should -Throw '*distinct guest targets and sessions*'
            $id = [guid]::NewGuid()
            $Fixture.Endpoints[0].GuestSession.Session = [pscustomobject]@{ InstanceId = $id }
            $Fixture.Endpoints[1].GuestSession.Session = [pscustomobject]@{ InstanceId = $id }
            { Invoke-CtsPilotRunCloseout -Coordinator $Fixture.Coordinator -HostRunDirectory $Root `
                    -Endpoints $Fixture.Endpoints -TimeoutSeconds 10 } | Should -Throw '*distinct guest targets and sessions*'
            $Fixture.Endpoints[1].GuestSession.Session = [pscustomobject]@{}
            $Fixture.Endpoints[1].GuestSession.VMName = 'ctsRel-A'
            { Invoke-CtsPilotRunCloseout -Coordinator $Fixture.Coordinator -HostRunDirectory $Root `
                    -Endpoints $Fixture.Endpoints -TimeoutSeconds 10 } | Should -Throw '*PowerShell Direct guest sessions*'
            Test-Path -LiteralPath (Join-Path $Root 'closeout.started') | Should -BeFalse
        }
        Should -Invoke -ModuleName CtsReliability Copy-CtsPilotHostArtifactToRun -Times 0
    }

    It 'rejects malformed endpoint commands before starting collection' {
        $script:Fixture.Endpoints[0].ProcessSpec.ConnectionPath = 'C:\other\connection.csv'
        InModuleScope CtsReliability -Parameters @{ Fixture = $script:Fixture; Root = $script:HostDirectory } {
            param($Fixture, $Root)
            $result = Invoke-CtsPilotRunCloseout -Coordinator $Fixture.Coordinator -HostRunDirectory $Root `
                -Endpoints $Fixture.Endpoints -TimeoutSeconds 10
            $result.Outcome | Should -Be 'Incomplete'
            $result.Endpoints[0].Errors.Count | Should -BeGreaterThan 0
        }
        Should -Invoke -ModuleName CtsReliability Copy-CtsPilotGuestArtifactToHost -Times 13 -Exactly
    }
}

Describe 'pilot guest artifact transfer' {
    BeforeEach {
        $script:Guest = [pscustomobject]@{ Target = 'ctsRel-A'; Channel = 'Direct'; Session = [pscustomobject]@{}; LogPath = '' }
        $script:Root = Join-Path $TestDrive ("artifact-root-$([guid]::NewGuid().ToString('N'))")
        New-Item -ItemType Directory -Path $script:Root | Out-Null
        $script:Path = 'C:\runs\server\stdout.txt'
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $hash = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes('content'))).Replace('-', '') }
        finally { $sha.Dispose() }
        $script:Hash = $hash
        Mock -ModuleName CtsReliability Get-CtsPilotGuestArtifactReceipt {
            [pscustomobject]@{ Path = $Path; Exists = $true; Bytes = 7L; Sha256 = $script:Hash }
        }
        Mock -ModuleName CtsReliability Copy-CtsPilotGuestFile {
            [IO.File]::WriteAllText((Join-Path $DestinationDirectory 'stdout.txt'), 'content')
        }
    }

    It 'verifies and retains a guest artifact on the host' {
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Root = $script:Root; Path = $script:Path; Hash = $script:Hash } {
            param($Guest, $Root, $Path, $Hash)
            $result = Copy-CtsPilotGuestArtifactToHost -GuestSession $Guest -GuestRunDirectory 'C:\runs\server' `
                -HostRunDirectory $Root -Path $Path -TimeoutSeconds 10
            $result.Outcome | Should -Be 'Transferred'
            $result.Sha256 | Should -Be $Hash
            [IO.File]::ReadAllText($result.HostPath) | Should -Be 'content'
        }
        Should -Invoke -ModuleName CtsReliability Copy-CtsPilotGuestFile -Times 1 -Exactly
    }

    It 'records a missing guest artifact without reserving a host directory' {
        Mock -ModuleName CtsReliability Get-CtsPilotGuestArtifactReceipt {
            [pscustomobject]@{ Path = $Path; Exists = $false }
        }
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Root = $script:Root; Path = $script:Path } {
            param($Guest, $Root, $Path)
            $result = Copy-CtsPilotGuestArtifactToHost -GuestSession $Guest -GuestRunDirectory 'C:\runs\server' `
                -HostRunDirectory $Root -Path $Path -TimeoutSeconds 10
            $result.Outcome | Should -Be 'Missing'
            $result.HostPath | Should -BeNullOrEmpty
        }
        Should -Invoke -ModuleName CtsReliability Copy-CtsPilotGuestFile -Times 0
    }
}

Describe 'pilot host artifact transfer' {
    It 'copies and verifies the worker event log in a unique run subdirectory' {
        $root = Join-Path $TestDrive 'host-artifact-root'
        New-Item -ItemType Directory -Path $root | Out-Null
        $source = Join-Path $root 'events.jsonl'
        [IO.File]::WriteAllText($source, '{"event":"Finished"}')
        InModuleScope CtsReliability -Parameters @{ Root = $root; Source = $source } {
            param($Root, $Source)
            $result = Copy-CtsPilotHostArtifactToRun -SourcePath $Source -HostRunDirectory $Root
            $result.Outcome | Should -Be 'Transferred'
            [IO.File]::ReadAllText($result.HostPath) | Should -Be '{"event":"Finished"}'
            $result.Sha256 | Should -Match '^[0-9A-F]{64}$'
        }
    }
}
