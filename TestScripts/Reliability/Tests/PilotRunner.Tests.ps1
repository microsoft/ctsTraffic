#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force

    function New-RunnerApproval([string]$ServerAddress = '192.168.1.1', [string]$ClientAddress = '192.168.1.2', [string]$AddressFamily = 'IPv4') {
        $directory = 'C:\ctsReliability\runs\pilot-' + ('a' * 32)
        $exe = 'C:\ctsReliability\tools\ctsTraffic.exe'
        $specs = & (Get-Module CtsReliability) {
            param($Directory, $Executable, $Server, $Client)
            @(New-CtsPilotProcessSpec -Role Server -Executable $Executable -RunDirectory $Directory -ServerAddress $Server)
            @(New-CtsPilotProcessSpec -Role Client -Executable $Executable -RunDirectory $Directory -ServerAddress $Server -ClientAddress $Client)
        } $directory $exe $ServerAddress $ClientAddress
        [pscustomobject]@{
            ServerVMName = 'ctsRel-A'; ClientVMName = 'ctsRel-B'
            ServerAddress = $ServerAddress; ClientAddress = $ClientAddress
            AddressFamily = $AddressFamily; Link = 'AB'
            RunDirectory = $directory; Sha256 = 'A' * 64
            ServerCommand = "$exe $($specs[0].Arguments -join ' ')"
            ClientCommand = "$exe $($specs[1].Arguments -join ' ')"
        }
    }
}

Describe 'pilot snapshot freshness' {
    It 'accepts a recent UTC capture and rejects stale or future captures' {
        $now = [DateTimeOffset]::UtcNow
        $path = Join-Path $TestDrive 'snapshot.json'
        InModuleScope CtsReliability -Parameters @{ Directory = $TestDrive; Path = $path; Now = $now } {
            param($Directory, $Path, $Now)
            @{ captureStartUtc = $Now.AddMinutes(-1).UtcDateTime.ToString('o'); captureEndUtc = $Now.UtcDateTime.ToString('o') } |
                ConvertTo-Json | Set-Content -LiteralPath $Path
            { Assert-CtsPilotFreshSnapshot -Path $Directory -Now $Now } | Should -Not -Throw
            @{ captureStartUtc = $Now.AddMinutes(-11).UtcDateTime.ToString('o'); captureEndUtc = $Now.UtcDateTime.ToString('o') } |
                ConvertTo-Json | Set-Content -LiteralPath $Path
            { Assert-CtsPilotFreshSnapshot -Path $Directory -Now $Now } | Should -Throw '*stale*'
            @{ captureStartUtc = $Now.AddSeconds(3).UtcDateTime.ToString('o'); captureEndUtc = $Now.AddSeconds(4).UtcDateTime.ToString('o') } |
                ConvertTo-Json | Set-Content -LiteralPath $Path
            { Assert-CtsPilotFreshSnapshot -Path $Directory -Now $Now } | Should -Throw '*invalid*'
        }
    }

    It 'rejects a timestamp without an explicit UTC timezone' {
        $path = Join-Path $TestDrive 'snapshot.json'
        @{ captureStartUtc = '2026-01-01T12:00:00'; captureEndUtc = '2026-01-01T12:01:00' } |
            ConvertTo-Json | Set-Content -LiteralPath $path
        InModuleScope CtsReliability -Parameters @{ Directory = $TestDrive } {
            param($Directory)
            { Assert-CtsPilotFreshSnapshot -Path $Directory -Now ([DateTimeOffset]::UtcNow) } | Should -Throw '*invalid*'
        }
    }
}

Describe 'pilot server port precheck' {
    BeforeEach {
        $script:PortJob = Start-Job -ScriptBlock { 1 }
        $null = Wait-Job -Job $script:PortJob
        $script:PortSample = [pscustomobject]@{ Guest = 'CTSREL-A'; Port = 4444; Count = 0 }
        $script:PortSession = [pscustomobject]@{ Session = (New-MockObject -Type ([Management.Automation.Runspaces.PSSession])) }
        Mock -ModuleName CtsReliability Invoke-Command { $script:PortJob }
        Mock -ModuleName CtsReliability Receive-Job { $script:PortSample }
        Mock -ModuleName CtsReliability Remove-Job { }
    }
    AfterEach { Remove-Job -Job $script:PortJob -Force -ErrorAction SilentlyContinue }

    It 'allows only an unoccupied port on the expected guest' {
        InModuleScope CtsReliability -Parameters @{ Session = $script:PortSession } {
            param($Session)
            { Assert-CtsPilotServerPortFree -GuestSession $Session -ExpectedGuest 'CTSREL-A' -Port 4444 -TimeoutSeconds 10 } |
                Should -Not -Throw
        }
        $script:PortSample.Count = 1
        InModuleScope CtsReliability -Parameters @{ Session = $script:PortSession } {
            param($Session)
            { Assert-CtsPilotServerPortFree -GuestSession $Session -ExpectedGuest 'CTSREL-A' -Port 4444 -TimeoutSeconds 10 } |
                Should -Throw '*occupied*'
        }
        $script:PortSample.Count = 0
        $script:PortSample.Guest = 'CTSREL-B'
        InModuleScope CtsReliability -Parameters @{ Session = $script:PortSession } {
            param($Session)
            { Assert-CtsPilotServerPortFree -GuestSession $Session -ExpectedGuest 'CTSREL-A' -Port 4444 -TimeoutSeconds 10 } |
                Should -Throw '*invalid*'
        }
    }

    It 'blocks when the observation times out' {
        Mock -ModuleName CtsReliability Wait-Job { $null }
        InModuleScope CtsReliability -Parameters @{ Session = $script:PortSession } {
            param($Session)
            { Assert-CtsPilotServerPortFree -GuestSession $Session -ExpectedGuest 'CTSREL-A' -Port 4444 -TimeoutSeconds 1 } |
                Should -Throw '*timed out*'
        }
    }
}

Describe 'finite pilot runner' {
    BeforeEach {
        $script:Approval = New-RunnerApproval
        $script:Credential = [PSCredential]::new('test', [Security.SecureString]::new())
        $script:Ids = @{ 'ctsRel-A' = [guid]::NewGuid(); 'ctsRel-B' = [guid]::NewGuid() }
        $script:ReviewOutcome = 'ReviewInputsValid'
        $script:LayoutOutcome = 'Reserved'
        $script:PoolFailure = $false
        $script:CoordinatorFailure = $false
        $script:ReceivedCoordinator = $null
        $script:ReceivedWorkers = $null
        Mock -ModuleName CtsReliability Assert-CtsPilotFreshSnapshot { }
        Mock -ModuleName CtsReliability Get-VM {
            $vmName = [string]@($Name)[0]
            [pscustomobject]@{ Name = $vmName; Id = $script:Ids[$vmName] }
        }
        Mock -ModuleName CtsReliability New-CtsPilotRebootSession {
            [pscustomobject]@{
                VMName = $Baseline.Target; Target = $Baseline.Target; Channel = 'Direct'
                Session = (New-MockObject -Type ([Management.Automation.Runspaces.PSSession])); LogPath = ''
            }
        }
        Mock -ModuleName CtsReliability Remove-PSSession { }
        Mock -ModuleName CtsReliability Test-CtsPilotRunReview {
            $records = @(foreach ($entry in @(
                @{ Role = 'Server'; Target = 'ctsRel-A' },
                @{ Role = 'Client'; Target = 'ctsRel-B' }
            )) {
                [pscustomobject]@{
                    Role = $entry.Role; Target = $entry.Target; Outcome = 'Ready'
                    CrashContext = @{ ExpectedGuest = $entry.Target; ExpectedBootUtc = '2026-01-01T00:00:00Z'; Executable = $Executable; ObservationSeconds = 30 }
                    WerBefore = [pscustomobject]@{}; SystemDumpBefore = [pscustomobject]@{}
                    RebootBaseline = [pscustomobject]@{ Target = $entry.Target; VMId = $script:Ids[$entry.Target] }
                }
            })
            [pscustomobject]@{
                Outcome = $script:ReviewOutcome; WorkloadAuthorized = $false; StartUtc = [DateTime]::UtcNow.ToString('o')
                CaptureBaselines = [pscustomobject]@{ Outcome = 'Ready'; Endpoints = $records }
            }
        }
        Mock -ModuleName CtsReliability Assert-CtsPilotServerPortFree { }
        Mock -ModuleName CtsReliability New-CtsPilotRunLayout {
            [pscustomobject]@{
                Outcome = $script:LayoutOutcome
                Reservations = @([pscustomobject]@{ Outcome = 'Reserved' }, [pscustomobject]@{ Outcome = $script:LayoutOutcome })
            }
        }
        $script:LaunchPlan = $null
        Mock -ModuleName CtsReliability Write-CtsPilotRunnerEvidence {
            if ($Path -like '*launch-plan.json') { $script:LaunchPlan = $Value | ConvertTo-Json -Depth 30 | ConvertFrom-Json }
        }
        # Pre-launch update recheck: compliant unless a test overrides it.
        Mock -ModuleName CtsReliability Get-CtsPilotLiveUpdate {
            [pscustomobject]@{ Guest = $GuestSession.Target.ToUpperInvariant(); StartMode = 'Manual'; State = 'Running'; NoAutoUpdate = 1; DODownloadMode = 99; UpdateRebootPending = $false }
        }
        Mock -ModuleName CtsReliability Get-CtsPoolTagSnapshot {
            if ($script:PoolFailure) { throw 'pool unavailable' }
            [pscustomobject]@{ Tag = 'Test' }
        }
        Mock -ModuleName CtsReliability Invoke-CtsPilotCoordinatedWorkers {
            $script:ReceivedWorkers = @($ServerWorker, $ClientWorker)
            if ($script:CoordinatorFailure) { throw 'coordination failed' }
            [pscustomobject]@{ Outcome = 'Completed'; RunToken = $RunToken }
        }
        Mock -ModuleName CtsReliability Invoke-CtsPilotRunCloseout {
            $script:ReceivedCoordinator = $Coordinator
            [pscustomobject]@{ Outcome = 'Completed' }
        }
    }

    It 'plans without opening sessions or reserving directories' {
        InModuleScope CtsReliability -Parameters @{ Approval = $script:Approval; Credential = $script:Credential } {
            param($Approval, $Credential)
            $result = Invoke-CtsFinitePilotRun -Approval $Approval -Credential $Credential `
                -ReferenceSnapshotPath C:\reference -ReferenceSnapshotId reference -CurrentSnapshotPath C:\current
            $result.Outcome | Should -Be 'Planned'
            $result.WorkloadStarted | Should -BeFalse
        }
        Should -Invoke -ModuleName CtsReliability Get-VM -Times 0
        Should -Invoke -ModuleName CtsReliability New-CtsPilotRunLayout -Times 0
    }

    It 'rejects a changed approved command before connecting' {
        $script:Approval.ClientCommand += ' -Unexpected'
        InModuleScope CtsReliability -Parameters @{ Approval = $script:Approval; Credential = $script:Credential } {
            param($Approval, $Credential)
            { Invoke-CtsFinitePilotRun -Approval $Approval -Credential $Credential `
                -ReferenceSnapshotPath C:\reference -ReferenceSnapshotId reference -CurrentSnapshotPath C:\current -Apply } |
                Should -Throw '*Approval ClientCommand*'
        }
        Should -Invoke -ModuleName CtsReliability Get-VM -Times 0
    }

    It 'blocks on a stale snapshot before connecting' {
        Mock -ModuleName CtsReliability Assert-CtsPilotFreshSnapshot { throw 'stale snapshot' }
        InModuleScope CtsReliability -Parameters @{ Approval = $script:Approval; Credential = $script:Credential } {
            param($Approval, $Credential)
            $result = Invoke-CtsFinitePilotRun -Approval $Approval -Credential $Credential `
                -ReferenceSnapshotPath C:\reference -ReferenceSnapshotId reference -CurrentSnapshotPath C:\current -Apply
            $result.Outcome | Should -Be 'Incomplete'
            $result.Errors | Should -Contain 'stale snapshot'
        }
        Should -Invoke -ModuleName CtsReliability Get-VM -Times 0
    }

    It 'does not reserve or start after a blocked review' {
        $script:ReviewOutcome = 'Blocked'
        InModuleScope CtsReliability -Parameters @{ Approval = $script:Approval; Credential = $script:Credential } {
            param($Approval, $Credential)
            $result = Invoke-CtsFinitePilotRun -Approval $Approval -Credential $Credential `
                -ReferenceSnapshotPath C:\reference -ReferenceSnapshotId reference -CurrentSnapshotPath C:\current -Apply
            $result.Outcome | Should -Be 'Incomplete'
            $result.WorkloadStarted | Should -Be 'No'
        }
        Should -Invoke -ModuleName CtsReliability New-CtsPilotRunLayout -Times 0
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotCoordinatedWorkers -Times 0
    }

    It 'does not reserve when the server port is occupied' {
        Mock -ModuleName CtsReliability Assert-CtsPilotServerPortFree { throw 'port occupied' }
        InModuleScope CtsReliability -Parameters @{ Approval = $script:Approval; Credential = $script:Credential } {
            param($Approval, $Credential)
            $result = Invoke-CtsFinitePilotRun -Approval $Approval -Credential $Credential `
                -ReferenceSnapshotPath C:\reference -ReferenceSnapshotId reference -CurrentSnapshotPath C:\current -Apply
            $result.Outcome | Should -Be 'Incomplete'
            $result.Errors | Should -Contain 'port occupied'
        }
        Should -Invoke -ModuleName CtsReliability New-CtsPilotRunLayout -Times 0
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotCoordinatedWorkers -Times 0
    }

    It 'preserves partial reservations and does not start workers' {
        $script:LayoutOutcome = 'Incomplete'
        InModuleScope CtsReliability -Parameters @{ Approval = $script:Approval; Credential = $script:Credential } {
            param($Approval, $Credential)
            $result = Invoke-CtsFinitePilotRun -Approval $Approval -Credential $Credential `
                -ReferenceSnapshotPath C:\reference -ReferenceSnapshotId reference -CurrentSnapshotPath C:\current -Apply
            $result.Outcome | Should -Be 'Incomplete'
            $result.Layout.Outcome | Should -Be 'Incomplete'
        }
        Should -Invoke -ModuleName CtsReliability New-CtsPilotRunLayout -Times 1 -Exactly
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotCoordinatedWorkers -Times 0
    }

    It 'does not start when pool capability is unavailable' {
        $script:PoolFailure = $true
        InModuleScope CtsReliability -Parameters @{ Approval = $script:Approval; Credential = $script:Credential } {
            param($Approval, $Credential)
            $result = Invoke-CtsFinitePilotRun -Approval $Approval -Credential $Credential `
                -ReferenceSnapshotPath C:\reference -ReferenceSnapshotId reference -CurrentSnapshotPath C:\current -Apply
            $result.Outcome | Should -Be 'Incomplete'
            $result.Errors | Should -Contain 'pool unavailable'
        }
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotCoordinatedWorkers -Times 0
    }

    It 'does not start if persisting the launch plan fails' {
        Mock -ModuleName CtsReliability Write-CtsPilotRunnerEvidence {
            if ($Path -like '*launch-plan.json') { throw 'evidence write failed' }
        }
        InModuleScope CtsReliability -Parameters @{ Approval = $script:Approval; Credential = $script:Credential } {
            param($Approval, $Credential)
            $result = Invoke-CtsFinitePilotRun -Approval $Approval -Credential $Credential `
                -ReferenceSnapshotPath C:\reference -ReferenceSnapshotId reference -CurrentSnapshotPath C:\current -Apply
            $result.Outcome | Should -Be 'Incomplete'
            $result.WorkloadStarted | Should -Be 'No'
            $result.Errors | Should -Contain 'evidence write failed'
        }
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotCoordinatedWorkers -Times 0
    }

    It 'rechecks approval immediately before preparing workers' {
        Mock -ModuleName CtsReliability Get-CtsPoolTagSnapshot {
            $script:Approval.ClientCommand += ' -Unexpected'
            [pscustomobject]@{ Tag = 'Test' }
        }
        InModuleScope CtsReliability -Parameters @{ Approval = $script:Approval; Credential = $script:Credential } {
            param($Approval, $Credential)
            $result = Invoke-CtsFinitePilotRun -Approval $Approval -Credential $Credential `
                -ReferenceSnapshotPath C:\reference -ReferenceSnapshotId reference -CurrentSnapshotPath C:\current -Apply
            $result.Outcome | Should -Be 'Incomplete'
            $result.Errors[0] | Should -Match 'approval changed'
        }
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotCoordinatedWorkers -Times 0
    }

    # R1
    It 'does not start when the pre-launch update recheck shows a pending reboot' {
        Mock -ModuleName CtsReliability Get-CtsPilotLiveUpdate {
            [pscustomobject]@{ Guest = $GuestSession.Target.ToUpperInvariant(); StartMode = 'Manual'; State = 'Running'; NoAutoUpdate = 1; DODownloadMode = 99; UpdateRebootPending = ($GuestSession.Target -eq 'ctsRel-B') }
        }
        InModuleScope CtsReliability -Parameters @{ Approval = $script:Approval; Credential = $script:Credential } {
            param($Approval, $Credential)
            $result = Invoke-CtsFinitePilotRun -Approval $Approval -Credential $Credential `
                -ReferenceSnapshotPath C:\reference -ReferenceSnapshotId reference -CurrentSnapshotPath C:\current -Apply
            $result.Outcome | Should -Be 'Incomplete'
            $result.WorkloadStarted | Should -Be 'No'
            @($result.Errors) | Should -Be @('Update state changed before launch: A Windows Update or servicing reboot is pending, or its state is unknown')
        }
        Should -Invoke -ModuleName CtsReliability Get-CtsPilotLiveUpdate -Times 2 -Exactly
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotCoordinatedWorkers -Times 0
        $script:LaunchPlan | Should -BeNullOrEmpty
    }

    # R2
    It 'does not start when the pre-launch update probe fails' {
        Mock -ModuleName CtsReliability Get-CtsPilotLiveUpdate { throw 'update probe timed out' }
        InModuleScope CtsReliability -Parameters @{ Approval = $script:Approval; Credential = $script:Credential } {
            param($Approval, $Credential)
            $result = Invoke-CtsFinitePilotRun -Approval $Approval -Credential $Credential `
                -ReferenceSnapshotPath C:\reference -ReferenceSnapshotId reference -CurrentSnapshotPath C:\current -Apply
            $result.Outcome | Should -Be 'Incomplete'
            $result.WorkloadStarted | Should -Be 'No'
            @($result.Errors) | Should -Be @('update probe timed out')
        }
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotCoordinatedWorkers -Times 0
        $script:LaunchPlan | Should -BeNullOrEmpty
    }

    # R3
    It 'records both pre-launch update samples in the launch plan' {
        InModuleScope CtsReliability -Parameters @{ Approval = $script:Approval; Credential = $script:Credential } {
            param($Approval, $Credential)
            $null = Invoke-CtsFinitePilotRun -Approval $Approval -Credential $Credential `
                -ReferenceSnapshotPath C:\reference -ReferenceSnapshotId reference -CurrentSnapshotPath C:\current -Apply
        }
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotCoordinatedWorkers -Times 1 -Exactly
        $checks = $script:LaunchPlan.LaunchUpdateChecks
        @($checks.PSObject.Properties.Name) | Should -Be @('Server', 'Client')
        $checks.Server.Guest | Should -Be 'CTSREL-A'
        $checks.Client.Guest | Should -Be 'CTSREL-B'
        foreach ($sample in @($checks.Server, $checks.Client)) {
            $sample.StartMode | Should -Be 'Manual'
            $sample.NoAutoUpdate | Should -Be 1
            $sample.DODownloadMode | Should -Be 99
            $sample.UpdateRebootPending | Should -BeExactly $false
        }
    }

    It 'attempts conservative reboot closeout if the coordinator outcome is unknown' {
        $script:CoordinatorFailure = $true
        InModuleScope CtsReliability -Parameters @{ Approval = $script:Approval; Credential = $script:Credential } {
            param($Approval, $Credential)
            $result = Invoke-CtsFinitePilotRun -Approval $Approval -Credential $Credential `
                -ReferenceSnapshotPath C:\reference -ReferenceSnapshotId reference -CurrentSnapshotPath C:\current -Apply
            $result.Outcome | Should -Be 'Incomplete'
            $result.WorkloadStarted | Should -Be 'UnknownOrStarted'
        }
        $script:ReceivedCoordinator.Server.State | Should -Be 'Unknown'
        $script:ReceivedCoordinator.Client.State | Should -Be 'Unknown'
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotRunCloseout -Times 1 -Exactly -ParameterFilter { $EnableRebootRecovery }
    }

    It 'reports an incomplete result if post-run pool capture fails' {
        Mock -ModuleName CtsReliability Get-CtsPoolTagSnapshot {
            if ($Path -like '*-after.csv') { throw 'post-run pool unavailable' }
            [pscustomobject]@{ Tag = 'Test' }
        }
        InModuleScope CtsReliability -Parameters @{ Approval = $script:Approval; Credential = $script:Credential } {
            param($Approval, $Credential)
            $result = Invoke-CtsFinitePilotRun -Approval $Approval -Credential $Credential `
                -ReferenceSnapshotPath C:\reference -ReferenceSnapshotId reference -CurrentSnapshotPath C:\current -Apply
            $result.Outcome | Should -Be 'Incomplete'
            $result.Errors[0] | Should -Match 'post-run pool unavailable'
        }
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotRunCloseout -Times 1 -Exactly
    }

    It 'passes the exact approved arguments and VM-bound baselines through to the coordinator' {
        InModuleScope CtsReliability -Parameters @{ Approval = $script:Approval; Credential = $script:Credential } {
            param($Approval, $Credential)
            $result = Invoke-CtsFinitePilotRun -Approval $Approval -Credential $Credential `
                -ReferenceSnapshotPath C:\reference -ReferenceSnapshotId reference -CurrentSnapshotPath C:\current -Apply
            $result.Outcome | Should -Be 'EvidenceCollected'
        }
        "$($script:ReceivedWorkers[0].Executable) $($script:ReceivedWorkers[0].Arguments -join ' ')" | Should -BeExactly $script:Approval.ServerCommand
        "$($script:ReceivedWorkers[1].Executable) $($script:ReceivedWorkers[1].Arguments -join ' ')" | Should -BeExactly $script:Approval.ClientCommand
        $script:ReceivedWorkers[0].ExpectedSha256 | Should -BeExactly $script:Approval.Sha256
        $script:ReceivedWorkers[1].ExpectedSha256 | Should -BeExactly $script:Approval.Sha256
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotCoordinatedWorkers -Times 1 -Exactly -ParameterFilter {
            $EnableCrashPeerStop -and $EnableRebootPeerStop -and
                $RebootBaselines.Server.VMId -eq $script:Ids['ctsRel-A'] -and
                $RebootBaselines.Client.VMId -eq $script:Ids['ctsRel-B']
        }
    }

    It 'plans an IPv6 pilot with unbracketed literals and the client bound to its test address' {
        $approval = New-RunnerApproval -ServerAddress 'fd00:1::1' -ClientAddress 'fd00:1::2' -AddressFamily 'IPv6'
        InModuleScope CtsReliability -Parameters @{ Approval = $approval; Credential = $script:Credential } {
            param($Approval, $Credential)
            $result = Invoke-CtsFinitePilotRun -Approval $Approval -Credential $Credential `
                -ReferenceSnapshotPath C:\reference -ReferenceSnapshotId reference -CurrentSnapshotPath C:\current
            $result.Outcome | Should -Be 'Planned'
            $result.ServerSpec.Arguments[0] | Should -BeExactly '-Listen:fd00:1::1'
            $result.ClientSpec.Arguments[0..1] | Should -Be @('-Target:fd00:1::1', '-Bind:fd00:1::2')
        }
    }

    It 'rejects an approval whose <Field> differs from the resolved link before connecting' -ForEach @(
        @{ Field = 'AddressFamily'; Value = 'IPv6' }, @{ Field = 'Link'; Value = 'AC' }
    ) {
        $script:Approval.$Field = $Value
        InModuleScope CtsReliability -Parameters @{ Approval = $script:Approval; Credential = $script:Credential; Field = $Field } {
            param($Approval, $Credential, $Field)
            { Invoke-CtsFinitePilotRun -Approval $Approval -Credential $Credential `
                -ReferenceSnapshotPath C:\reference -ReferenceSnapshotId reference -CurrentSnapshotPath C:\current -Apply } |
                Should -Throw "*Approval $Field does not match*"
        }
        Should -Invoke -ModuleName CtsReliability Get-VM -Times 0
    }

    It 'rejects a client command approved without -Bind' {
        $script:Approval.ClientCommand = $script:Approval.ClientCommand.Replace(' -Bind:192.168.1.2', '')
        InModuleScope CtsReliability -Parameters @{ Approval = $script:Approval; Credential = $script:Credential } {
            param($Approval, $Credential)
            { Invoke-CtsFinitePilotRun -Approval $Approval -Credential $Credential `
                -ReferenceSnapshotPath C:\reference -ReferenceSnapshotId reference -CurrentSnapshotPath C:\current } |
                Should -Throw '*Approval ClientCommand*'
        }
    }

    It 'rejects approved addresses that are not the declared ends of the link' {
        $approval = New-RunnerApproval -ClientAddress '192.168.1.3'
        InModuleScope CtsReliability -Parameters @{ Approval = $approval; Credential = $script:Credential } {
            param($Approval, $Credential)
            { Invoke-CtsFinitePilotRun -Approval $Approval -Credential $Credential `
                -ReferenceSnapshotPath C:\reference -ReferenceSnapshotId reference -CurrentSnapshotPath C:\current } |
                Should -Throw '*two ends of one declared test link*'
        }
    }

    It 'passes the lab definition and credential to the run review' {
        InModuleScope CtsReliability -Parameters @{ Approval = $script:Approval; Credential = $script:Credential } {
            param($Approval, $Credential)
            $null = Invoke-CtsFinitePilotRun -Approval $Approval -Credential $Credential `
                -ReferenceSnapshotPath C:\reference -ReferenceSnapshotId reference -CurrentSnapshotPath C:\current -Apply
        }
        Should -Invoke -ModuleName CtsReliability Test-CtsPilotRunReview -Times 1 -Exactly -ParameterFilter {
            $Definition.labId -eq 'ctsrel-v1' -and [object]::ReferenceEquals($Credential, $script:Credential)
        }
    }
}
