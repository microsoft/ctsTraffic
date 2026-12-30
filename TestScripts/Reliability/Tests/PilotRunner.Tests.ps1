#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force
    . (Join-Path $PSScriptRoot 'CtsTestLab.Fixture.ps1')
    $script:HasHostDirectoryGuard = InModuleScope CtsReliability {
        $null -ne (Get-Command Assert-CtsPilotHostDirectory -CommandType Function -ErrorAction SilentlyContinue)
    }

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

    function New-SplitRunnerApproval {
        $approval = New-RunnerApproval
        $approval | Add-Member -NotePropertyMembers @{
            SchemaVersion = 2
            HostRunDirectory = $approval.RunDirectory.Replace('C:', 'D:')
            GuestRunDirectory = $approval.RunDirectory
        }
        $approval.PSObject.Properties.Remove('RunDirectory')
        $approval
    }

    function Invoke-SplitRunnerFixture($Approval, $Credential, [switch]$Apply,
        [string]$Executable = 'C:\ctsReliability\tools\ctsTraffic.exe', [string]$GuestRoot = 'C:\ctsReliability') {
        InModuleScope CtsReliability -Parameters @{
            Approval = $Approval; Credential = $Credential; Apply = $Apply; Exe = $Executable; GuestRoot = $GuestRoot
            LabDefinition = (New-CtsTestLab -VmCount 2)
        } {
            param($Approval, $Credential, $Apply, $Exe, $GuestRoot, $LabDefinition)
            $definition = $LabDefinition
            $definition.labRoot = 'D:\ctsReliability'
            $definition.guest.rootPath = $GuestRoot
            Invoke-CtsFinitePilotRun -Approval $Approval -Credential $Credential -Definition $definition -Executable $Exe `
                -ReferenceSnapshotPath C:\reference -ReferenceSnapshotId reference -CurrentSnapshotPath C:\current -Apply:$Apply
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

Describe 'finite pilot execution refusal' {
    It 'refuses a valid <Schema> approval before any execution boundary' -ForEach @(
        @{ Schema = 'legacy'; HostRoot = 'C:\ctsReliability' }
        @{ Schema = 'v2'; HostRoot = 'D:\ctsReliability' }
    ) {
        $approval = if ($Schema -eq 'v2') { New-SplitRunnerApproval } else { New-RunnerApproval }
        $definition = New-CtsTestLab -VmCount 2
        $definition.labRoot = $HostRoot
        $definition.guest.rootPath = 'C:\ctsReliability'
        $credential = [PSCredential]::new('test', [Security.SecureString]::new())
        $boundaries = @(
            'Assert-CtsPilotHostDirectory'
            'Assert-CtsPilotFreshSnapshot'
            'Get-VM'
            'New-CtsPilotRebootSession'
            'New-PSSession'
            'Invoke-Command'
            'Remove-PSSession'
            'Test-CtsPilotRunReview'
            'Assert-CtsPilotServerPortFree'
            'New-CtsPilotRunLayout'
            'New-CtsPilotGuardianStage'
            'Get-CtsPilotLiveUpdate'
            'Test-CtsGuestClock'
            'Write-CtsPilotRunnerEvidence'
            'Get-CtsPoolTagSnapshot'
            'Invoke-CtsPilotCoordinatedWorkers'
            'Start-CtsPilotEndpointWorker'
            'Invoke-CtsPilotRunCloseout'
        )
        foreach ($boundary in $boundaries) {
            Mock -ModuleName CtsReliability $boundary { throw 'Unexpected finite pilot execution boundary.' }
        }

        InModuleScope CtsReliability -Parameters @{ Approval = $approval; Definition = $definition; Credential = $credential } {
            param($Approval, $Definition, $Credential)
            $request = @{
                Approval = $Approval; Definition = $Definition; Credential = $Credential
                ReferenceSnapshotPath = 'C:\reference'; ReferenceSnapshotId = 'reference'; CurrentSnapshotPath = 'C:\current'
            }
            $plan = Invoke-CtsFinitePilotRun @request -Apply:$false
            $plan.Outcome | Should -BeExactly 'Planned'
            $plan.WorkloadStarted | Should -BeFalse

            $refusal = { Invoke-CtsFinitePilotRun @request -Apply } | Should -Throw '*Do not retry*' -PassThru
            ($refusal.FullyQualifiedErrorId -split ',', 2)[0] | Should -BeExactly 'ExecutionUnsupported'
            $refusal.CategoryInfo.Category | Should -Be ([Management.Automation.ErrorCategory]::NotImplemented)
        }
        foreach ($boundary in $boundaries) {
            Should -Invoke -ModuleName CtsReliability $boundary -Times 0 -Exactly -Scope It
        }
    }
}

Describe 'finite pilot runner with the execution guard mocked' {
    BeforeAll {
        $script:HasExecutionGuard = InModuleScope CtsReliability {
            $null -ne (Get-Command Assert-CtsFinitePilotExecutionSupported -CommandType Function -ErrorAction SilentlyContinue)
        }
    }

    BeforeEach {
        $script:PinnedLabJson = New-CtsTestLab -VmCount 2 | ConvertTo-Json -Depth 20
        Mock -ModuleName CtsReliability Get-CtsLabDefinition { $script:PinnedLabJson | ConvertFrom-Json }
        if ($script:HasExecutionGuard) { Mock -ModuleName CtsReliability Assert-CtsFinitePilotExecutionSupported { } }
        $script:Approval = New-RunnerApproval
        $script:Credential = [PSCredential]::new('test', [Security.SecureString]::new())
        $script:Ids = @{ 'ctsRel-A' = [guid]::NewGuid(); 'ctsRel-B' = [guid]::NewGuid() }
        $script:ReviewOutcome = 'ReviewInputsValid'
        $script:LayoutOutcome = 'Reserved'
        $script:PoolFailure = $false
        $script:CoordinatorFailure = $false
        $script:ReceivedCoordinator = $null
        $script:ReceivedWorkers = $null
        $script:ClockEvidence = [ordered]@{
            status = 'Ready'; operation = 'validatePreTraffic'; planSha256 = $null; policy = 'Baseline'
            targets = @(
                [pscustomobject]@{ vmName = 'ctsRel-A'; vmId = $script:Ids['ctsRel-A'].ToString(); passed = $true }
                [pscustomobject]@{ vmName = 'ctsRel-B'; vmId = $script:Ids['ctsRel-B'].ToString(); passed = $true }
            )
        }
        foreach ($target in $script:ClockEvidence.targets) {
            $target | Add-Member -NotePropertyName identity -NotePropertyValue ([pscustomobject]@{
                vmName = $target.vmName; vmId = $target.vmId
                guestComputerName = $target.vmName.ToUpperInvariant()
                guestMachineGuid = [guid]::NewGuid().ToString(); verified = $true
            })
        }
        $script:LaunchSteps = [Collections.Generic.List[string]]::new()
        $script:HostEvidencePaths = [Collections.Generic.List[string]]::new()
        Mock -ModuleName CtsReliability Assert-CtsPilotFreshSnapshot { $script:LaunchSteps.Add('snapshot freshness') }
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
            $script:LaunchSteps.Add('input review and baselines')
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
        Mock -ModuleName CtsReliability Assert-CtsPilotServerPortFree { $script:LaunchSteps.Add('server port') }
        Mock -ModuleName CtsReliability New-CtsPilotRunLayout {
            $script:LaunchSteps.Add('run reservation')
            $guestRoot = if ($PesterBoundParameters.ContainsKey('GuestRootPath')) { $GuestRootPath } else { $RootPath }
            [pscustomobject]@{
                Outcome = $script:LayoutOutcome; RootPath = $RootPath; GuestRootPath = $guestRoot; Token = $Token
                Reservations = @(
                    [pscustomobject]@{ Endpoint = 'Host'; Target = $env:COMPUTERNAME; Path = [IO.Path]::Combine($RootPath, "pilot-$Token"); Outcome = 'Reserved'; Error = $null }
                    [pscustomobject]@{ Endpoint = 'Server'; Target = $Server.Target; Path = [IO.Path]::Combine($guestRoot, "pilot-$Token"); Outcome = $script:LayoutOutcome; Error = $null }
                    [pscustomobject]@{ Endpoint = 'Client'; Target = $Client.Target; Path = [IO.Path]::Combine($guestRoot, "pilot-$Token"); Outcome = 'Reserved'; Error = $null }
                )
            }
        }
        $script:LaunchPlan = $null
        Mock -ModuleName CtsReliability Write-CtsPilotRunnerEvidence {
            $script:HostEvidencePaths.Add($Path)
            if ($Path -like '*launch-plan.json') {
                $script:LaunchSteps.Add('launch plan persisted')
                $script:LaunchPlan = $Value | ConvertTo-Json -Depth 30 | ConvertFrom-Json
            }
        }
        # Pre-launch update recheck: compliant unless a test overrides it.
        Mock -ModuleName CtsReliability Get-CtsPilotLiveUpdate {
            $script:LaunchSteps.Add("update $($GuestSession.Target)")
            [pscustomobject]@{ Guest = $GuestSession.Target.ToUpperInvariant(); StartMode = 'Manual'; State = 'Running'; NoAutoUpdate = 1; DODownloadMode = 99; UpdateRebootPending = $false }
        }
        Mock -ModuleName CtsReliability Get-CtsPoolTagSnapshot {
            if ($script:PoolFailure) { throw 'pool unavailable' }
            if ($Path -like '*-before.csv') { $script:LaunchSteps.Add([IO.Path]::GetFileName($Path)) }
            $script:HostEvidencePaths.Add($Path)
            [pscustomobject]@{ Tag = 'Test' }
        }
        Mock -ModuleName CtsReliability Test-CtsGuestClock {
            $script:LaunchSteps.Add('clock validation')
            $script:ClockEvidence
        }
        Mock -ModuleName CtsReliability Start-CtsPilotEndpointWorker { throw 'Unexpected direct endpoint worker start' }
        Mock -ModuleName CtsReliability Invoke-CtsPilotCoordinatedWorkers {
            if ($PesterBoundParameters.ContainsKey('BeforeServerDispatch')) {
                $ServerDispatchContext.DispatchState = 'KnownNotDispatched'
                & $BeforeServerDispatch $ServerDispatchContext
                $ServerDispatchContext.DispatchState = 'DispatchAttempted'
            }
            $script:LaunchSteps.Add('mocked worker dispatch')
            $script:ReceivedWorkers = @($ServerWorker, $ClientWorker)
            if ($script:CoordinatorFailure) { throw 'coordination failed' }
            [pscustomobject]@{
                Outcome = 'Completed'; RunToken = $RunToken; EventLogPath = $EventLogPath
                ServerVMName = $ServerWorker.VMName; ClientVMName = $ClientWorker.VMName
                ServerDirectory = $ServerWorker.Directory; ClientDirectory = $ClientWorker.Directory
            }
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
        Should -Invoke -ModuleName CtsReliability Test-CtsGuestClock -Times 0
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotCoordinatedWorkers -Times 0
        Should -Invoke -ModuleName CtsReliability Start-CtsPilotEndpointWorker -Times 0
    }

    It 'plans a legacy C: approval with case-only variation in <Roots> without changing its approved paths or argv' -ForEach @(
        @{ Roots = 'the host root'; HostRoot = 'c:\CTSRELIABILITY'; GuestRoot = 'C:\ctsReliability' }
        @{ Roots = 'the guest root'; HostRoot = 'C:\ctsReliability'; GuestRoot = 'c:\CTSRELIABILITY' }
        @{ Roots = 'both roots'; HostRoot = 'c:\ctsreliability'; GuestRoot = 'C:\CTSRELIABILITY' }
    ) {
        InModuleScope CtsReliability -Parameters @{
            Approval = $script:Approval; Credential = $script:Credential; HostRoot = $HostRoot; GuestRoot = $GuestRoot
            LabDefinition = (New-CtsTestLab -VmCount 2)
        } {
            param($Approval, $Credential, $HostRoot, $GuestRoot, $LabDefinition)
            $definition = $LabDefinition
            $definition.labRoot = $HostRoot
            $definition.guest.rootPath = $GuestRoot
            $result = Invoke-CtsFinitePilotRun -Approval $Approval -Credential $Credential -Definition $definition `
                -ReferenceSnapshotPath C:\reference -ReferenceSnapshotId reference -CurrentSnapshotPath C:\current
            $result.Outcome | Should -Be 'Planned'
            $result.WorkloadStarted | Should -BeFalse
            $result.HostRunDirectory | Should -BeExactly $Approval.RunDirectory
            $result.GuestRunDirectory | Should -BeExactly $Approval.RunDirectory
            "$($result.ServerSpec.FilePath) $($result.ServerSpec.Arguments -join ' ')" | Should -BeExactly $Approval.ServerCommand
            "$($result.ClientSpec.FilePath) $($result.ClientSpec.Arguments -join ' ')" | Should -BeExactly $Approval.ClientCommand
        }
        Should -Invoke -ModuleName CtsReliability Get-VM -Times 0 -Exactly
        Should -Invoke -ModuleName CtsReliability New-CtsPilotRunLayout -Times 0 -Exactly
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotCoordinatedWorkers -Times 0 -Exactly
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

    It 'rejects <Tampering> before contacting either VM or reserving any path' -ForEach @(
        @{ Tampering = 'legacy approval on a D: lab' }
        @{ Tampering = 'mixed legacy and split directory fields' }
        @{ Tampering = 'missing host path' }
        @{ Tampering = 'missing guest path' }
        @{ Tampering = 'unversioned split approval' }
        @{ Tampering = 'unsupported approval version' }
        @{ Tampering = 'host path outside the defined runs parent' }
        @{ Tampering = 'guest path on the host drive' }
        @{ Tampering = 'host path inserted into the approved client argv' }
        @{ Tampering = 'matching commands for an alternate binary' }
        @{ Tampering = 'wrong approved link identity' }
        @{ Tampering = 'malformed approved binary hash' }
    ) {
        $approval = New-SplitRunnerApproval
        $exe = 'C:\ctsReliability\tools\ctsTraffic.exe'
        switch ($Tampering) {
            'legacy approval on a D: lab' { $approval = New-RunnerApproval }
            'mixed legacy and split directory fields' { $approval | Add-Member -NotePropertyName RunDirectory -NotePropertyValue $approval.GuestRunDirectory }
            'missing host path' { $approval.PSObject.Properties.Remove('HostRunDirectory') }
            'missing guest path' { $approval.PSObject.Properties.Remove('GuestRunDirectory') }
            'unversioned split approval' { $approval.PSObject.Properties.Remove('SchemaVersion') }
            'unsupported approval version' { $approval.SchemaVersion = 3 }
            'host path outside the defined runs parent' { $approval.HostRunDirectory = $approval.HostRunDirectory.Replace('\runs\', '\other\runs\') }
            'guest path on the host drive' { $approval.GuestRunDirectory = $approval.HostRunDirectory }
            'host path inserted into the approved client argv' { $approval.ClientCommand = $approval.ClientCommand.Replace($approval.GuestRunDirectory, $approval.HostRunDirectory) }
            'matching commands for an alternate binary' {
                $alternate = 'C:\ctsReliability\tools\alternate.exe'
                $approval.ServerCommand = $approval.ServerCommand.Replace($exe, $alternate)
                $approval.ClientCommand = $approval.ClientCommand.Replace($exe, $alternate)
                $exe = $alternate
            }
            'wrong approved link identity' { $approval.Link = 'AC' }
            'malformed approved binary hash' { $approval.Sha256 = 'Z' * 64 }
        }
        { Invoke-SplitRunnerFixture $approval $script:Credential -Executable $exe -Apply } | Should -Throw
        Should -Invoke -ModuleName CtsReliability Get-VM -Times 0 -Exactly
        Should -Invoke -ModuleName CtsReliability New-CtsPilotRunLayout -Times 0 -Exactly
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotCoordinatedWorkers -Times 0 -Exactly
    }

    It 'rejects different v2 host and guest pilot tokens even when both approved commands match the guest path' {
        $approval = New-SplitRunnerApproval
        $originalGuestDirectory = $approval.GuestRunDirectory
        $approval.GuestRunDirectory = 'C:\ctsReliability\runs\pilot-' + ('b' * 32)
        $approval.ServerCommand = $approval.ServerCommand.Replace($originalGuestDirectory, $approval.GuestRunDirectory)
        $approval.ClientCommand = $approval.ClientCommand.Replace($originalGuestDirectory, $approval.GuestRunDirectory)

        { Invoke-SplitRunnerFixture $approval $script:Credential -Apply } |
            Should -Throw '*Approval HostRunDirectory must match the defined host runs root and approved guest path token*'
        Should -Invoke -ModuleName CtsReliability Assert-CtsPilotFreshSnapshot -Times 0 -Exactly
        Should -Invoke -ModuleName CtsReliability Get-VM -Times 0 -Exactly
        Should -Invoke -ModuleName CtsReliability New-CtsPilotRunLayout -Times 0 -Exactly
        Should -Invoke -ModuleName CtsReliability Write-CtsPilotRunnerEvidence -Times 0 -Exactly
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotCoordinatedWorkers -Times 0 -Exactly
    }

    It 'still requires the exact v2 guest lab root casing before planning' {
        { Invoke-SplitRunnerFixture (New-SplitRunnerApproval) $script:Credential -GuestRoot 'c:\CTSRELIABILITY' } |
            Should -Throw '*C:\ctsReliability in each guest*'
        Should -Invoke -ModuleName CtsReliability Get-VM -Times 0 -Exactly
        Should -Invoke -ModuleName CtsReliability New-CtsPilotRunLayout -Times 0 -Exactly
    }

    It 'uses only the D: host destination and the approved C: guest paths across runner boundaries' {
        $script:Approval = New-SplitRunnerApproval
        if ($script:HasHostDirectoryGuard) { Mock -ModuleName CtsReliability Assert-CtsPilotHostDirectory { } }
        $result = Invoke-SplitRunnerFixture $script:Approval $script:Credential -Apply
        $result.Outcome | Should -Be 'EvidenceCollected'
        $result.HostRunDirectory | Should -BeExactly $script:Approval.HostRunDirectory
        $result.GuestRunDirectory | Should -BeExactly $script:Approval.GuestRunDirectory
        $result.PathToken | Should -BeExactly ('a' * 32)
        Should -Invoke -ModuleName CtsReliability Test-CtsPilotRunReview -Times 1 -Exactly
        Should -Invoke -ModuleName CtsReliability Test-CtsPilotRunReview -Times 1 -Exactly -ParameterFilter {
            $OutputDirectory -eq 'D:\ctsReliability\runs' -and
                $ServerRunDirectory -eq $script:Approval.GuestRunDirectory -and $ClientRunDirectory -eq $script:Approval.GuestRunDirectory -and
                $Executable -eq 'C:\ctsReliability\tools\ctsTraffic.exe' -and $ExpectedSha256 -eq $script:Approval.Sha256
        }
        Should -Invoke -ModuleName CtsReliability New-CtsPilotRunLayout -Times 1 -Exactly
        Should -Invoke -ModuleName CtsReliability New-CtsPilotRunLayout -Times 1 -Exactly -ParameterFilter {
            $RootPath -eq 'D:\ctsReliability\runs' -and $GuestRootPath -eq 'C:\ctsReliability\runs' -and $Token -ceq ('a' * 32)
        }
        Should -Invoke -ModuleName CtsReliability Test-CtsGuestClock -Times 1 -Exactly -ParameterFilter {
            [IO.Path]::GetDirectoryName($EvidencePath) -eq $script:Approval.HostRunDirectory -and $Policy -eq 'Baseline'
        }
        $evidenceNames = @($script:HostEvidencePaths | ForEach-Object { [IO.Path]::GetFileName($_) })
        foreach ($name in @('layout.json', 'launch-plan.json', 'runner-result.json', 'pool-host-before.csv', 'pool-host-after.csv')) {
            $evidenceNames | Should -Contain $name
        }
        foreach ($path in $script:HostEvidencePaths) {
            [IO.Path]::GetDirectoryName($path) | Should -BeExactly $script:Approval.HostRunDirectory
        }
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotCoordinatedWorkers -Times 1 -Exactly -ParameterFilter {
            $EventLogPath -eq [IO.Path]::Combine($script:Approval.HostRunDirectory, 'worker-events.jsonl') -and
                $RebootBaselines.Server.VMId -eq $script:Ids['ctsRel-A'] -and $RebootBaselines.Client.VMId -eq $script:Ids['ctsRel-B']
        }
        @($script:ReceivedWorkers | ForEach-Object { $_.VMName }) | Should -Be @('ctsRel-A', 'ctsRel-B')
        @($script:ReceivedWorkers | ForEach-Object { $_.Directory }) | Should -Be @($script:Approval.GuestRunDirectory, $script:Approval.GuestRunDirectory)
        "$($script:ReceivedWorkers[0].Executable) $($script:ReceivedWorkers[0].Arguments -join ' ')" | Should -BeExactly $script:Approval.ServerCommand
        "$($script:ReceivedWorkers[1].Executable) $($script:ReceivedWorkers[1].Arguments -join ' ')" | Should -BeExactly $script:Approval.ClientCommand
        foreach ($worker in $script:ReceivedWorkers) { $worker.ExpectedSha256 | Should -BeExactly $script:Approval.Sha256 }
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotRunCloseout -Times 1 -Exactly -ParameterFilter {
            $HostRunDirectory -eq $script:Approval.HostRunDirectory -and
                $Endpoints[0].GuestRunDirectory -eq $script:Approval.GuestRunDirectory -and
                $Endpoints[1].GuestRunDirectory -eq $script:Approval.GuestRunDirectory -and
                $Endpoints[0].GuestSession.VMName -eq 'ctsRel-A' -and $Endpoints[1].GuestSession.VMName -eq 'ctsRel-B' -and
                $ExpectedRunToken -eq $Coordinator.RunToken
        }
    }

    It 'does not fall back or reserve when the approved D: runs parent fails its trust check' {
        if ($script:HasHostDirectoryGuard) {
            Mock -ModuleName CtsReliability Assert-CtsPilotHostDirectory {
                if ($Directory -eq 'D:\ctsReliability\runs') { throw 'Approved host parent rejected' }
            }
        }
        $result = Invoke-SplitRunnerFixture (New-SplitRunnerApproval) $script:Credential -Apply
        $result.Outcome | Should -Be 'Incomplete'
        $result.WorkloadStarted | Should -Be 'No'
        $result.Errors | Should -Contain 'Approved host parent rejected'
        Should -Invoke -ModuleName CtsReliability Assert-CtsPilotHostDirectory -Times 1 -Exactly -ParameterFilter {
            $Directory -eq 'D:\ctsReliability\runs'
        }
        Should -Invoke -ModuleName CtsReliability Get-VM -Times 0 -Exactly
        Should -Invoke -ModuleName CtsReliability Test-CtsPilotRunReview -Times 0 -Exactly
        Should -Invoke -ModuleName CtsReliability New-CtsPilotRunLayout -Times 0 -Exactly
        Should -Invoke -ModuleName CtsReliability Test-CtsGuestClock -Times 0 -Exactly
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotCoordinatedWorkers -Times 0 -Exactly
    }

    It 'binds one conservative split closeout when dispatch throws and does not retry unknown closeout' {
        $script:Approval = New-SplitRunnerApproval
        $script:CoordinatorFailure = $true
        if ($script:HasHostDirectoryGuard) { Mock -ModuleName CtsReliability Assert-CtsPilotHostDirectory { } }
        Mock -ModuleName CtsReliability Invoke-CtsPilotRunCloseout { throw 'closeout receipt lost' }
        $result = Invoke-SplitRunnerFixture $script:Approval $script:Credential -Apply
        $result.Outcome | Should -Be 'Incomplete'
        $result.WorkloadStarted | Should -Be 'UnknownOrStarted'
        $result.Errors -join ';' | Should -Match 'Closeout outcome unknown.*closeout receipt lost'
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotCoordinatedWorkers -Times 1 -Exactly
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotRunCloseout -Times 1 -Exactly
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotRunCloseout -Times 1 -Exactly -ParameterFilter {
            $HostRunDirectory -eq $script:Approval.HostRunDirectory -and
                $Coordinator.EventLogPath -eq [IO.Path]::Combine($script:Approval.HostRunDirectory, 'worker-events.jsonl') -and
                $Coordinator.ServerDirectory -eq $script:Approval.GuestRunDirectory -and
                $Coordinator.ClientDirectory -eq $script:Approval.GuestRunDirectory -and
                $Coordinator.Server.State -eq 'Unknown' -and $Coordinator.Client.State -eq 'Unknown' -and
                $Coordinator.ClientWorkerStartInvoked -and $EnableRebootRecovery
        }
        Should -Invoke -ModuleName CtsReliability Get-CtsPoolTagSnapshot -Times 0 -Exactly -ParameterFilter { $Path -like '*-after.csv' }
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
        Should -Invoke -ModuleName CtsReliability Test-CtsGuestClock -Times 0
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

    It 'runs one planless baseline 1000 ms clock validation after setup and before worker dispatch' {
        InModuleScope CtsReliability -Parameters @{ Approval = $script:Approval; Credential = $script:Credential } {
            param($Approval, $Credential)
            $result = Invoke-CtsFinitePilotRun -Approval $Approval -Credential $Credential `
                -ReferenceSnapshotPath C:\reference -ReferenceSnapshotId reference -CurrentSnapshotPath C:\current -Apply
            $result.Outcome | Should -Be 'EvidenceCollected'
        }
        @($script:LaunchSteps.ToArray()) | Should -Be @(
            'snapshot freshness', 'input review and baselines', 'server port', 'snapshot freshness', 'run reservation',
            'pool-host-before.csv', 'pool-server-before.csv', 'pool-client-before.csv', 'server port', 'snapshot freshness',
            'update ctsRel-A', 'update ctsRel-B', 'launch plan persisted', 'clock validation', 'mocked worker dispatch'
        )
        Should -Invoke -ModuleName CtsReliability Test-CtsGuestClock -Times 1 -Exactly
        Should -Invoke -ModuleName CtsReliability Test-CtsGuestClock -Times 1 -Exactly -ParameterFilter {
            $Definition.labId -eq 'ctsrel-v1' -and $ToleranceMilliseconds -eq 1000 -and $Policy -eq 'Baseline' -and
                -not $PesterBoundParameters.ContainsKey('PlanPath') -and
                -not $PesterBoundParameters.ContainsKey('ApprovedPlanSha256') -and
                [IO.Path]::GetDirectoryName($EvidencePath) -eq $script:Approval.RunDirectory -and
                $EvidencePath -notin $script:HostEvidencePaths
        }
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotCoordinatedWorkers -Times 1 -Exactly
        Should -Invoke -ModuleName CtsReliability Test-CtsGuestClock -Times 1 -Exactly -ParameterFilter {
            [object]::ReferenceEquals($PesterBoundParameters['Credential'], $script:Credential)
        }
    }

    It 'requires declared three-VM mesh clock coverage for an A/B pilot: <Coverage>' -ForEach @(
        @{ Coverage = 'all declared guests'; ThirdName = 'ctsRel-C'; Dispatch = $true }
        @{ Coverage = 'missing C'; ThirdName = $null; Dispatch = $false }
        @{ Coverage = 'unknown guest instead of C'; ThirdName = 'ctsRel-D'; Dispatch = $false }
    ) {
        $definition = New-CtsTestLab -VmCount 3
        $script:Ids['ctsRel-C'] = [guid]::NewGuid()
        if ($ThirdName) {
            $script:ClockEvidence.targets += [pscustomobject]@{
                vmName = $ThirdName; vmId = $script:Ids['ctsRel-C'].ToString(); passed = $true
                identity = [pscustomobject]@{
                    vmName = $ThirdName; vmId = $script:Ids['ctsRel-C'].ToString()
                    guestComputerName = $ThirdName.ToUpperInvariant()
                    guestMachineGuid = [guid]::NewGuid().ToString(); verified = $true
                }
            }
        }
        $result = InModuleScope CtsReliability -Parameters @{ Approval = $script:Approval; Credential = $script:Credential; Definition = $definition } {
            param($Approval, $Credential, $Definition)
            Invoke-CtsFinitePilotRun -Approval $Approval -Credential $Credential `
                -ReferenceSnapshotPath C:\reference -ReferenceSnapshotId reference -CurrentSnapshotPath C:\current -Definition $Definition -Apply
        }
        Should -Invoke -ModuleName CtsReliability Test-CtsGuestClock -Times 1 -Exactly -ParameterFilter {
            $PesterBoundParameters.Definition.vm.count -eq 3
        }
        if ($Dispatch) {
            $result.Outcome | Should -Be 'EvidenceCollected'
            $script:LaunchSteps | Should -Contain 'mocked worker dispatch'
            @($script:ReceivedWorkers | ForEach-Object { $_.VMName }) | Should -Be @('ctsRel-A', 'ctsRel-B')
        } else {
            $script:LaunchSteps | Should -Not -Contain 'mocked worker dispatch'
            $result.WorkloadStarted | Should -Be 'No'
            Should -Invoke -ModuleName CtsReliability Start-CtsPilotEndpointWorker -Times 0
            Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotRunCloseout -Times 0
        }
    }

    It 'releases warning-ready baseline with unavailable timing only for matching identities: <Identity>' -ForEach @(
        @{ Identity = 'matching'; Dispatch = $true }
        @{ Identity = 'wrong endpoint ID'; Dispatch = $false }
        @{ Identity = 'wrong declared VM'; Dispatch = $false }
        @{ Identity = 'unverified'; Dispatch = $false }
        @{ Identity = 'missing'; Dispatch = $false }
    ) {
        $script:ClockEvidence.status = 'ReadyWithWarnings'
        foreach ($target in $script:ClockEvidence.targets) {
            $target.passed = $null
            $target | Add-Member -NotePropertyName measurementStatus -NotePropertyValue 'Unavailable'
            $target | Add-Member -NotePropertyName sample -NotePropertyValue ([pscustomobject]@{
                offsetMilliseconds = $null; uncertaintyMilliseconds = $null
            })
        }
        switch ($Identity) {
            'wrong endpoint ID' { $script:ClockEvidence.targets[1].identity.vmId = [guid]::NewGuid().ToString() }
            'wrong declared VM' { $script:ClockEvidence.targets[1].identity.vmName = 'ctsRel-C' }
            'unverified' { $script:ClockEvidence.targets[1].identity.verified = $false }
            'missing' { $script:ClockEvidence.targets[1].identity = $null }
        }
        $result = InModuleScope CtsReliability -Parameters @{ Approval = $script:Approval; Credential = $script:Credential } {
            param($Approval, $Credential)
            Invoke-CtsFinitePilotRun -Approval $Approval -Credential $Credential `
                -ReferenceSnapshotPath C:\reference -ReferenceSnapshotId reference -CurrentSnapshotPath C:\current -Apply
        }
        if ($Dispatch) {
            $result.Outcome | Should -Be 'EvidenceCollected'
            $script:LaunchSteps | Should -Contain 'mocked worker dispatch'
        } else {
            $result.Outcome | Should -Be 'Incomplete'
            $result.WorkloadStarted | Should -Be 'No'
            $script:LaunchSteps | Should -Not -Contain 'mocked worker dispatch'
            Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotRunCloseout -Times 0
        }
    }

    It 'does not launch when current clock validation is <ClockResult> even with stale Ready evidence' -ForEach @(
        @{ ClockResult = 'Blocked' }, @{ ClockResult = 'Missing' }, @{ ClockResult = 'Throwing' },
        @{ ClockResult = 'Ambiguous' }, @{ ClockResult = 'Wrong VM identity' }
    ) {
        $script:ClockResult = $ClockResult
        $definition = New-CtsTestLab -VmCount 2
        Mock -ModuleName CtsReliability Test-CtsGuestClock {
            switch ($script:ClockResult) {
                'Blocked' { [ordered]@{ status = 'Blocked'; operation = 'validatePreTraffic'; failure = 'Clock uncertainty exceeded tolerance.' } }
                'Missing' { $null }
                'Throwing' { throw 'Clock validation evidence could not be created.' }
                'Ambiguous' { $script:ClockEvidence; $script:ClockEvidence }
                'Wrong VM identity' {
                    $script:ClockEvidence.targets[1].vmId = [guid]::NewGuid().ToString()
                    $script:ClockEvidence
                }
            }
        }
        Mock -ModuleName CtsReliability Get-Content {
            [ordered]@{
                status = 'Ready'; operation = 'validatePreTraffic'; createdUtc = '2000-01-01T00:00:00Z'
                targets = @(
                    [pscustomobject]@{ vmName = 'ctsRel-A'; vmId = $script:Ids['ctsRel-A'].ToString(); passed = $true }
                    [pscustomobject]@{ vmName = 'ctsRel-B'; vmId = $script:Ids['ctsRel-B'].ToString(); passed = $true }
                )
            } | ConvertTo-Json -Compress -Depth 4
        } -ParameterFilter {
            @($LiteralPath) -like "$($script:Approval.RunDirectory)\*" -or @($Path) -like "$($script:Approval.RunDirectory)\*"
        }
        $result = InModuleScope CtsReliability -Parameters @{ Approval = $script:Approval; Credential = $script:Credential; Definition = $definition } {
            param($Approval, $Credential, $Definition)
            Invoke-CtsFinitePilotRun -Approval $Approval -Credential $Credential `
                -ReferenceSnapshotPath C:\reference -ReferenceSnapshotId reference -CurrentSnapshotPath C:\current -Definition $Definition -Apply
        }
        $script:LaunchSteps | Should -Not -Contain 'mocked worker dispatch'
        $result.Outcome | Should -Be 'Incomplete'
        $result.WorkloadStarted | Should -Be 'No'
        $result.Errors | Should -Not -BeNullOrEmpty
        Should -Invoke -ModuleName CtsReliability Test-CtsGuestClock -Times 1 -Exactly
        Should -Invoke -ModuleName CtsReliability Start-CtsPilotEndpointWorker -Times 0
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotRunCloseout -Times 0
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
