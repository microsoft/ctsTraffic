#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force

    function New-G1bInventorySection($Data) {
        [ordered]@{ status = 'ok'; source = 'synthetic inventory'; capturedUtc = '2026-01-01T00:00:01Z'; data = $Data }
    }

    function New-G1bSnapshotFixture([string]$ProcessorArchitecture = 'AMD64') {
        $definition = @{
            labId = 'offline-fixture'; namePrefix = 'fixture'
            management = @{ switchName = 'fixture-management'; subnet = '192.168.250.0/24'; hostAddress = '192.168.250.254' }
            test = @{ ipv4Prefix = 24; ipv6Prefix = 64 }
        }
        $topology = Get-CtsLabTopology -Definition $definition -VmCount 2
        $abId = '10000000-0000-4000-8000-000000000001'
        $managementId = '10000000-0000-4000-8000-000000000002'
        $hostVms = @(
            foreach ($vm in $topology.Vms) {
                [ordered]@{
                    name = $vm.Name; id = '20000000-0000-4000-8000-00000000000{0}' -f $vm.Number; state = 'Running'
                    networkAdapters = @(
                        [ordered]@{ name = $vm.MgmtNic.Name; macAddress = $vm.MgmtNic.MacAddress; switchName = $vm.MgmtNic.SwitchName; switchId = $managementId; vlanMode = 'Untagged'; accessVlanId = 0 }
                        [ordered]@{ name = $vm.TestNics[0].Name; macAddress = $vm.TestNics[0].MacAddress; switchName = $vm.TestNics[0].SwitchName; switchId = $abId; vlanMode = 'Untagged'; accessVlanId = 0 }
                    )
                }
            }
        )
        $devices = @(
            [ordered]@{
                deviceId = 'FIXTURE-HOST'; role = 'host'; vmName = $null; channel = 'local'; status = 'complete'; reason = $null
                inventory = @{ sections = @{ hyperV = New-G1bInventorySection ([ordered]@{
                    switches = @(
                        [ordered]@{ name = $topology.Management.SwitchName; id = $managementId; switchType = 'Internal'; netAdapterInterfaceDescription = ''; physicalAdapterBound = $false }
                        [ordered]@{ name = $topology.Links[0].SwitchName; id = $abId; switchType = 'Private'; netAdapterInterfaceDescription = $null; physicalAdapterBound = $false }
                    )
                    hostVnics = @(@{ name = 'Management'; switchName = $topology.Management.SwitchName; macAddress = '00155DCE00FE' })
                    vms = $hostVms; missingVms = @(); otherVmNames = @()
                }) } }
            }
            foreach ($vm in $topology.Vms) {
                $nic = $vm.TestNics[0]
                [ordered]@{
                    deviceId = $vm.ComputerName; role = 'guest'; vmName = $vm.Name; channel = 'Direct'; status = 'complete'; reason = $null
                    inventory = @{ sections = [ordered]@{
                        identity = New-G1bInventorySection @{
                            computerName = $vm.ComputerName; osCaption = 'Microsoft Windows 11 Pro'; osBuild = '26300'
                            processorArchitecture = $ProcessorArchitecture; osArchitecture = '64-bit'; editionId = 'Professional'
                        }
                        adapters = New-G1bInventorySection @(
                            [ordered]@{ name = 'Ethernet'; macAddress = $vm.MgmtNic.MacAddress -replace '(..)(?!$)', '$1-'; ifIndex = 4 }
                            [ordered]@{ name = 'Ethernet 2'; macAddress = $nic.MacAddress -replace '(..)(?!$)', '$1-'; ifIndex = 5 }
                        )
                        ipAddresses = New-G1bInventorySection @(
                            [ordered]@{ interfaceAlias = 'Ethernet'; addressFamily = 'IPv4'; ipAddress = $vm.MgmtNic.IPv4Address; prefixLength = $vm.MgmtNic.IPv4Prefix; addressState = 'Preferred' }
                            [ordered]@{ interfaceAlias = 'Ethernet 2'; addressFamily = 'IPv4'; ipAddress = $nic.IPv4Address; prefixLength = $nic.IPv4Prefix; addressState = 'Preferred' }
                        )
                        verifier = New-G1bInventorySection ([ordered]@{
                            applicationVerifierScanComplete = $true
                            applicationVerifierImages = @(); driverVerifierDrivers = $null; driverVerifierLevel = $null
                            driverVerifierSettings = @('Verifier Flags: 0x00000000', '', 'No drivers are currently verified.')
                            driverVerifierActive = @('No drivers are currently verified.')
                        })
                    } }
                }
            }
        )
        [ordered]@{
            schemaVersion = 1; snapshotId = 'snap-20260101T000000Z-FIXTURE-HOST'; labId = $topology.LabId
            captureStartUtc = '2026-01-01T00:00:00Z'; captureEndUtc = '2026-01-01T00:00:02Z'
            hostOnly = $false; complete = $true; topology = $topology; devices = $devices; errors = @()
        }
    }

    function Get-G1bFixtureBytes($Snapshot) {
        ,([Text.Encoding]::UTF8.GetBytes(($Snapshot | ConvertTo-Json -Depth 30)))
    }

    function Get-G1bFixtureHash([byte[]]$Bytes) {
        $stream = [IO.MemoryStream]::new($Bytes)
        try { (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash }
        finally { $stream.Dispose() }
    }

    function Get-G1bFixtureParticipants([byte[]]$Bytes, [string]$Architecture = 'amd64') {
        InModuleScope CtsReliability -Parameters @{ Bytes = $Bytes; Architecture = $Architecture } {
            $snapshot = Read-CtsG1bSnapshot $Bytes
            $errors = @(Test-CtsSnapshot -Snapshot $snapshot)
            if ($errors.Count -gt 0) { throw "Invalid snapshot: $($errors -join '; ')" }
            Get-CtsG1bParticipants $snapshot @('192.168.1.1', '192.168.1.2') $Architecture
        }
    }
}

Describe 'G1B signed approval guest root (BS28)' {
    BeforeAll {
        # Dot-source the live adapter and its dependencies as G1bLiveSeriesAdapter.Tests.ps1 does.
        foreach ($dep in @(
            'Transport.ps1', 'Snapshot.ps1', 'CanonicalJson.ps1', 'Lab.ps1', 'G1bWatchdog.ps1', 'TestNetwork.ps1', 'ScenarioPlan.ps1',
            'PilotRunner.ps1', 'PilotCustodyNative.ps1',
            'PilotOriginalProcessHandle.ps1', 'PilotFiniteFence.ps1', 'PilotHostAdmissionStore.ps1',
            'PilotHostAdmissionWrapper.ps1', 'PilotGuestReservation.ps1', 'PilotSuspendedLaunch.ps1',
            'PilotTransportAuth.ps1', 'PilotConnectedLaunch.ps1', 'G1bLiveSeriesAdapter.ps1'
        )) {
            . (Join-Path $PSScriptRoot "..\src\$dep")
        }
        Initialize-CtsPilotCustodyNative
        Initialize-CtsPilotOriginalProcessHandleType
        Initialize-CtsPilotHostAdmissionAuthority

        function New-G1bApprovalRequest([string]$GuestRoot) {
            @{
                Definition = [pscustomobject]@{
                    schemaVersion = 1; labId = 'offline-fixture'; namePrefix = 'fixture'; labRoot = 'C:\ctsReliability'
                    management = [pscustomobject]@{ switchName = 'fixture-management'; subnet = '192.168.250.0/24'; hostAddress = '192.168.250.254' }
                    test = [pscustomobject]@{ ipv4Prefix = 24; ipv6Prefix = 64; ctsTrafficPort = 4444 }
                    guest = [pscustomobject]@{ rootPath = $GuestRoot }
                }
                SnapshotBytes = Get-G1bFixtureBytes (New-G1bSnapshotFixture)
                RunId = [guid]'30000000-0000-4000-8000-000000000001'
                AttemptId = [guid]'30000000-0000-4000-8000-000000000002'
                BinarySha256 = 'A' * 64
            }
        }
    }

    # snapshotSha256 and planSha256 are masked because the fixture's snapshot JSON key order is not stable
    # across processes.
    It 'keeps the default-root signed approval content byte-identical' {
        $request = New-G1bApprovalRequest 'C:\ctsReliability'
        $signer = New-CtsPilotAuthoritySigner
        try {
            $approval = New-CtsG1bLiveApproval -Signer $signer @request
            $approval['snapshotSha256'] = '0' * 64
            $approval['planSha256'] = '0' * 64
            $canonical = ConvertTo-CtsG1bLiveCanonicalApproval -Approval $approval
            Get-G1bFixtureHash ([Text.Encoding]::UTF8.GetBytes($canonical)) |
                Should -BeExactly '1FD5ABD5EF1EBF1C9FA60A4453E1570BE43D618B91EEB25A3331CC7D515A6BAF'
        }
        finally { $signer.Dispose() }
    }

    It 'places every guest path under a non-default Definition.guest.rootPath' {
        $request = New-G1bApprovalRequest 'C:\ctsAltRoot'
        $signer = New-CtsPilotAuthoritySigner
        try {
            $approval = New-CtsG1bLiveApproval -Signer $signer @request
            $guestRun = "C:\ctsAltRoot\runs\baseline-$($request.RunId.ToString('D'))"
            $approval['guestRunDirectory'] | Should -BeExactly $guestRun
            $approval['executable'] | Should -BeExactly 'C:\ctsAltRoot\tools\ctsTraffic.exe'
            $arguments = @($approval['serverArguments']) + @($approval['clientSlots'] | ForEach-Object { $_ })
            $fileArguments = @($arguments | Where-Object { $_ -like '-*Filename:*' })
            $fileArguments.Count | Should -Be 14
            foreach ($argument in $fileArguments) {
                $argument.Substring($argument.IndexOf(':') + 1) | Should -BeLike "$guestRun\*"
            }
            Test-CtsG1bLiveApproval -Approval $approval -ExpectedPublicKeySha256 $signer.PublicKeySha256 `
                -ExpectedRunId $request.RunId -ExpectedAttemptId $request.AttemptId -Definition $request.Definition `
                -SnapshotBytes $request.SnapshotBytes | Should -BeTrue
        }
        finally { $signer.Dispose() }
    }

    Context 'CTSG1B2 binds architecture, planSha256, run and argv' {
        BeforeAll {
            $script:Signer = New-CtsPilotAuthoritySigner
            function Get-Signed($Approval) {
                $Approval['signatureBase64'] = [string]$script:Signer.SignCanonicalAscii((ConvertTo-CtsG1bLiveCanonicalApproval -Approval $Approval))
                $Approval
            }
            function Test-Approval($Approval, [hashtable]$Extra = @{}) {
                Test-CtsG1bLiveApproval -Approval $Approval -ExpectedPublicKeySha256 $script:Signer.PublicKeySha256 @Extra
            }
        }
        AfterAll { $script:Signer.Dispose() }
        BeforeEach {
            $script:Request = New-G1bApprovalRequest 'C:\ctsReliability'
            $script:Approval = New-CtsG1bLiveApproval -Signer $script:Signer @script:Request
        }

        It 'signs the golden-vector argv of the checked-in v3 scenario plus the per-process output files' {
            $vectors = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Fixtures\SchemaV2\g1b-equivalence-vectors.json') -Raw | ConvertFrom-Json
            $guestRun = "C:\ctsReliability\runs\baseline-$($script:Request.RunId.ToString('D'))"
            $addresses = @($script:Approval['serverAddress'], $script:Approval['clientAddress'])
            function Expand-Vector($Argv, [int]$Index = 0) {
                @($Argv | ForEach-Object {
                    $_.Replace($vectors.run.serverAddress, $addresses[0]).Replace($vectors.run.clientAddress, $addresses[1]).
                        Replace('{guestRun}', $guestRun).Replace('{index}', "$Index")
                })
            }
            $files = { @($args[0] | Where-Object { $_ -clike '-*Filename:*' }) }
            $server = (Expand-Vector $vectors.translator.serverArgv) + (Expand-Vector (& $files $vectors.legacy.serverArguments))
            (@($script:Approval['serverArguments']) -join "`n") | Should -BeExactly ($server -join "`n")
            @($script:Approval['clientSlots']).Count | Should -Be 6
            for ($i = 0; $i -lt 6; $i++) {
                $client = (Expand-Vector $vectors.translator.clientArgv $i) + (Expand-Vector (& $files $vectors.legacy.clientArguments) $i)
                (@($script:Approval['clientSlots'])[$i] -join "`n") | Should -BeExactly ($client -join "`n")
            }
            $script:Approval['watchdogMs'] | Should -Be $vectors.translator.watchdogMs
        }

        It 'records CTSG1B2, amd64 by default and the planSha256 of the re-derived plan' {
            $script:Approval['canonicalFormat'] | Should -BeExactly 'CTSG1B2'
            $script:Approval['architecture'] | Should -BeExactly 'amd64'
            $plan = (Resolve-CtsG1bLivePlan -Definition $script:Request.Definition -SnapshotBytes $script:Request.SnapshotBytes `
                -RunId $script:Request.RunId -BinarySha256 $script:Request.BinarySha256 -Architecture amd64 `
                -ScenarioPath (Join-Path $PSScriptRoot '..\scenarios\g1b-clean-baseline.v3.json')).plan
            $script:Approval['planSha256'] | Should -BeExactly $plan.planSha256
        }

        It 'hashes the raw snapshot bytes, including a UTF-8 BOM, into the plan and approval' {
            $request = New-G1bApprovalRequest 'C:\ctsReliability'
            $plain = $request.SnapshotBytes
            $request.SnapshotBytes = [byte[]](@(0xEF, 0xBB, 0xBF) + @($plain))
            $approval = New-CtsG1bLiveApproval -Signer $script:Signer @request
            $approval['snapshotSha256'] | Should -BeExactly (Get-G1bFixtureHash $request.SnapshotBytes).ToUpperInvariant()
            $extra = @{ Definition = $request.Definition; SnapshotBytes = $request.SnapshotBytes }
            Test-Approval $approval $extra | Should -BeTrue
            $extra.SnapshotBytes = $plain
            { Test-Approval $approval $extra } | Should -Throw '*plan re-derived*'
        }

        It 'carries arm64 through plan, approval and verification, and refuses it as amd64' {
            $request = New-G1bApprovalRequest 'C:\ctsReliability'
            $request.SnapshotBytes = Get-G1bFixtureBytes (New-G1bSnapshotFixture ARM64)
            $arm = New-CtsG1bLiveApproval -Signer $script:Signer @request -Architecture ARM64
            $arm['architecture'] | Should -BeExactly 'arm64'
            $arm['planSha256'] | Should -Not -BeExactly $script:Approval['planSha256']
            Test-Approval $arm @{ ExpectedArchitecture = 'arm64'; Definition = $request.Definition; SnapshotBytes = $request.SnapshotBytes } |
                Should -BeTrue
            { Test-Approval $arm } | Should -Throw "*does not match the expected architecture 'amd64'*"
            { Test-Approval $script:Approval @{ ExpectedArchitecture = 'arm64' } } | Should -Throw "*expected architecture 'arm64'*"
        }

        It 'refuses an architecture that differs from the snapshot, or an unknown one' {
            $armSnapshot = Get-G1bFixtureBytes (New-G1bSnapshotFixture ARM64)
            $request = $script:Request.Clone(); $request.SnapshotBytes = $armSnapshot
            { New-CtsG1bLiveApproval -Signer $script:Signer @request } | Should -Throw
            { New-CtsG1bLiveApproval -Signer $script:Signer @script:Request -Architecture x86 } | Should -Throw '*x86*'
            { Test-Approval $script:Approval @{ ExpectedArchitecture = 'x86' } } | Should -Throw '*x86*'
        }

        It 'refuses a signed CTSG1B1 approval' {
            $script:Approval['canonicalFormat'] = 'CTSG1B1'
            { Test-Approval (Get-Signed $script:Approval) } | Should -Throw '*header fields are invalid*'
            $script:Approval.Remove('architecture'); $script:Approval.Remove('planSha256')
            { Test-Approval $script:Approval } | Should -Throw '*exact schema fields*'
        }

        It 'refuses a <Name> changed after signing' -ForEach @(
            @{ Name = 'planSha256'; Key = 'planSha256'; Value = ('0' * 64); Extra = @{} }
            @{ Name = 'architecture'; Key = 'architecture'; Value = 'arm64'; Extra = @{ ExpectedArchitecture = 'arm64' } }
        ) {
            $script:Approval[$Key] = $Value
            { Test-Approval $script:Approval $Extra } | Should -Throw '*signature verification failed*'
        }

        It 'refuses an approval for another <Name>' -ForEach @(
            @{ Name = 'plan'; Extra = @{ ExpectedPlanSha256 = ('0' * 64) }; Expect = '*expected plan*' }
            @{ Name = 'run'; Extra = @{ ExpectedRunId = [guid]'30000000-0000-4000-8000-0000000000ff' }; Expect = '*ExpectedRunId*' }
            @{ Name = 'attempt'; Extra = @{ ExpectedAttemptId = [guid]'30000000-0000-4000-8000-0000000000ff' }; Expect = '*ExpectedAttemptId*' }
        ) {
            Test-Approval $script:Approval @{ ExpectedPlanSha256 = $script:Approval['planSha256']; ExpectedRunId = $script:Request.RunId
                ExpectedAttemptId = $script:Request.AttemptId } | Should -BeTrue
            { Test-Approval $script:Approval $Extra } | Should -Throw $Expect
        }

        It 'refuses a replay of the approval under another runId, even re-signed' {
            $script:Approval['runId'] = '30000000-0000-4000-8000-0000000000ff'
            { Test-Approval (Get-Signed $script:Approval) } | Should -Throw '*guestRunDirectory*'
        }

        It 'refuses re-signed argv that is <Name>' -ForEach @(
            @{ Name = 'a changed server token'; Expect = '*serverArguments*'
                Change = { param($a) $a['serverArguments'] = [string[]]@($a['serverArguments'] -replace '\A-Verify:data\z', '-Verify:connection') } }
            @{ Name = 'an added client token'; Expect = '*clientSlots`[5`]*'
                Change = { param($a) $a['clientSlots'][5] = [string[]](@($a['clientSlots'][5]) + '-Buffer:1') } }
            @{ Name = 'a slot with another slot''s output files'; Expect = '*clientSlots`[1`]*'
                Change = { param($a) $a['clientSlots'][1] = $a['clientSlots'][0] } }
        ) {
            & $Change $script:Approval
            { Test-Approval (Get-Signed $script:Approval) } | Should -Throw $Expect
        }

        It 'refuses plan drift on re-derivation: <Name>' -ForEach @(
            @{ Name = 'the scenario file changed' }
            @{ Name = 'the snapshot bytes changed' }
        ) {
            $extra = @{ Definition = $script:Request.Definition; SnapshotBytes = $script:Request.SnapshotBytes }
            Test-Approval $script:Approval $extra | Should -BeTrue
            if ($Name -like 'the scenario*') {
                $source = Join-Path $PSScriptRoot '..\scenarios\g1b-clean-baseline.v3.json'
                $extra.ScenarioPath = Join-Path $TestDrive 'drifted.v3.json'
                [IO.File]::WriteAllText($extra.ScenarioPath, ([IO.File]::ReadAllText($source) + "`n"))
            } else {
                $extra.SnapshotBytes = [byte[]](@($script:Request.SnapshotBytes) + [byte]0x20)
            }
            { Test-Approval $script:Approval $extra } | Should -Throw '*plan re-derived*'
        }

        It 'refuses at every live entry point before building adapters: <Name>' -ForEach @(
            @{ Name = 'another plan'; Extra = @{}; Expect = '*plan re-derived*'
                Change = { param($a) $a['planSha256'] = '0' * 64 } }
            @{ Name = 'an approval made from a drifted scenario'; Extra = @{}; Expect = '*plan re-derived*'
                Change = {
                    $drifted = Join-Path $TestDrive 'approved-drifted.v3.json'
                    [IO.File]::WriteAllText($drifted, ([IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\scenarios\g1b-clean-baseline.v3.json')) + "`n"))
                    $request = $script:Request
                    $script:Approval = New-CtsG1bLiveApproval -Signer $script:Signer @request -ScenarioPath $drifted
                } }
            @{ Name = 'wrong snapshot bytes'; Extra = @{}; Expect = '*plan re-derived*'; WrongSnapshot = $true; Change = { } }
            @{ Name = 'another run'; Extra = @{ RunId = [guid]'30000000-0000-4000-8000-0000000000ff' }; Expect = '*ExpectedRunId*'
                Change = { } }
            @{ Name = 'an empty run'; Extra = @{ RunId = [guid]::Empty }; Expect = '*RunId*'; Change = { } }
            @{ Name = 'another architecture'; Extra = @{ Architecture = 'arm64' }; Expect = "*expected architecture 'arm64'*"; Change = { } }
            @{ Name = 'a CTSG1B1 approval'; Extra = @{}; Expect = '*header fields are invalid*'
                Change = { param($a) $a['canonicalFormat'] = 'CTSG1B1' } }
        ) {
            & $Change $script:Approval
            $null = Get-Signed $script:Approval
            Mock Get-CtsPilotConnectedHostState {
                [pscustomobject]@{ Disposition = 'Idle'; Reason = 'test'; AuthorityBinding = [pscustomobject]@{ AuthorityPublicKeySha256 = $script:Signer.PublicKeySha256 } }
            }
            # Safety net: nothing past the approval check may reach a guest.
            Mock New-PSSession { throw 'live guest session attempted' }
            $output = Join-Path $TestDrive "live-$([guid]::NewGuid().ToString('N'))"
            $common = @{ Approval = $script:Approval; Credential = [pscredential]::new('offline', [securestring]::new())
                Definition = $script:Request.Definition; SnapshotBytes = $script:Request.SnapshotBytes; RunId = $script:Request.RunId }
            if ($WrongSnapshot) { $common.SnapshotBytes = [byte[]](@($script:Request.SnapshotBytes) + [byte]0x20) }
            foreach ($key in $Extra.Keys) { $common[$key] = $Extra[$key] }

            { Invoke-CtsG1bLiveSeries @common -OutputDirectory $output -Apply } | Should -Throw $Expect
            { Invoke-CtsG1bLiveFailureCleanupRehearsal @common -OutputDirectory $output -ReconcileSigner $script:Signer } |
                Should -Throw $Expect
            { New-CtsG1bLiveAdapters @common -HostRunDirectory $output -Clock (New-CtsG1bLiveClock) } | Should -Throw $Expect
            Should -Invoke New-PSSession -Times 0 -Exactly
            Test-Path -LiteralPath $output | Should -BeFalse
        }

        It 'requires <Parameter> for Invoke-CtsG1bLiveSeries -Apply, and declares it mandatory on the other live entry points' -ForEach @(
            @{ Parameter = 'SnapshotBytes' }, @{ Parameter = 'RunId' }
        ) {
            foreach ($name in 'Invoke-CtsG1bLiveFailureCleanupRehearsal', 'New-CtsG1bLiveAdapters') {
                @((Get-Command $name).Parameters[$Parameter].Attributes |
                    Where-Object { $_ -is [Management.Automation.ParameterAttribute] -and $_.Mandatory }).Count |
                    Should -Be 1 -Because "$name must not run without -$Parameter"
            }
            Mock Get-CtsPilotConnectedHostState { throw 'host state reached' }
            $invoke = @{ SnapshotBytes = $script:Request.SnapshotBytes; RunId = $script:Request.RunId }
            $invoke.Remove($Parameter)
            $output = Join-Path $TestDrive "missing-$Parameter"
            { Invoke-CtsG1bLiveSeries -Approval $script:Approval -Credential ([pscredential]::new('offline', [securestring]::new())) `
                    -Definition $script:Request.Definition -OutputDirectory $output -Apply @invoke } |
                Should -Throw '*requires -SnapshotBytes and -RunId*'
            Should -Invoke Get-CtsPilotConnectedHostState -Times 0 -Exactly
            Test-Path -LiteralPath $output | Should -BeFalse
        }

        It 'refuses -AdaptersOverride without -AllowOfflineTestScope before calling any adapter' {
            $calls = [Collections.Generic.List[string]]::new()
            $bundle = [pscustomobject]@{
                Adapters         = @{ CheckRebootOrCrash = { $calls.Add('health') }.GetNewClosure() }
                State            = @{ serverAttemptStarted = $false; serverExited = $true }
                RenewServerLease = { $calls.Add('renew') }.GetNewClosure()
                Cleanup          = { $calls.Add('cleanup') }.GetNewClosure()
            }
            $output = Join-Path $TestDrive 'override'
            { Invoke-CtsG1bLiveSeries -Approval $script:Approval -Credential ([pscredential]::new('offline', [securestring]::new())) `
                    -Definition $script:Request.Definition -SnapshotBytes $script:Request.SnapshotBytes -RunId $script:Request.RunId `
                    -OutputDirectory $output -AdaptersOverride $bundle -Apply } |
                Should -Throw '*AdaptersOverride requires -AllowOfflineTestScope*'
            $calls.Count | Should -Be 0
            Test-Path -LiteralPath $output | Should -BeFalse
        }
    }
}

Describe 'Get-CtsG1bParticipants' {
    BeforeEach {
        $snapshot = New-G1bSnapshotFixture
    }

    It 'binds the server and client identities, addresses and AB switch' {
        $participants = @(Get-G1bFixtureParticipants (Get-G1bFixtureBytes $snapshot))
        ($participants.role -join ',') | Should -BeExactly 'server,client'
        (($participants | ForEach-Object { $_.address }) -join ',') | Should -BeExactly '192.168.1.1,192.168.1.2'
        ($participants.vmId -join ',') | Should -BeExactly '20000000-0000-4000-8000-000000000001,20000000-0000-4000-8000-000000000002'
        ($participants.switchId | Select-Object -Unique) | Should -BeExactly '10000000-0000-4000-8000-000000000001'
        ($participants.architecture | Select-Object -Unique) | Should -BeExactly 'amd64'
    }

    It 'rejects a guest with only the wrong-family test endpoint' {
        $endpoint = $snapshot.devices[2].inventory.sections.ipAddresses.data[1]
        $endpoint.addressFamily = 'IPv6'
        $endpoint.ipAddress = $snapshot.topology.Vms[1].TestNics[0].IPv6Address
        $endpoint.prefixLength = 64
        { Get-G1bFixtureParticipants (Get-G1bFixtureBytes $snapshot) } | Should -Throw '*VM-B IPv4 endpoint*'
    }

    It 'rejects an incompatible captured processorArchitecture on VM-<guest>' -ForEach @(
        @{ guest = 'A'; device = 1 }
        @{ guest = 'B'; device = 2 }
    ) {
        $snapshot.devices[$device].inventory.sections.identity.data.processorArchitecture = 'ARM64'
        { Get-G1bFixtureParticipants (Get-G1bFixtureBytes $snapshot) } | Should -Throw "*VM-$guest*AMD64*"
    }

    It 'rejects a test address recorded on the guest management adapter' {
        $snapshot.devices[2].inventory.sections.ipAddresses.data[1].interfaceAlias = 'Ethernet'
        { Get-G1bFixtureParticipants (Get-G1bFixtureBytes $snapshot) } | Should -Throw '*VM-B IPv4 endpoint*guest adapter*'
    }

    Context 'BH-G1B-03: AB switch port VLAN compatibility' {
        BeforeEach {
            $hostVms = $snapshot.devices[0].inventory.sections.hyperV.data.vms
            $serverPort = $hostVms[0].networkAdapters[1]
            $clientPort = $hostVms[1].networkAdapters[1]
        }

        It 'accepts two untagged AB ports' {
            @(Get-G1bFixtureParticipants (Get-G1bFixtureBytes $snapshot)).Count | Should -Be 2
        }

        It 'accepts two AB access ports on the same VLAN' {
            $serverPort.vlanMode = $clientPort.vlanMode = 'Access'
            $serverPort.accessVlanId = $clientPort.accessVlanId = 42
            @(Get-G1bFixtureParticipants (Get-G1bFixtureBytes $snapshot)).Count | Should -Be 2
        }

        It 'rejects two AB access ports on different VLANs' {
            $serverPort.vlanMode = $clientPort.vlanMode = 'Access'
            $serverPort.accessVlanId = 42
            $clientPort.accessVlanId = 43
            { Get-G1bFixtureParticipants (Get-G1bFixtureBytes $snapshot) } | Should -Throw '*VLAN*'
        }

        It 'rejects an AB access port paired with an untagged port' {
            $serverPort.vlanMode = 'Access'
            $serverPort.accessVlanId = 42
            { Get-G1bFixtureParticipants (Get-G1bFixtureBytes $snapshot) } | Should -Throw '*VLAN*'
        }

        It 'asks for recapture when the server AB port omits the VLAN mode' {
            $serverPort.Remove('vlanMode')
            { Get-G1bFixtureParticipants (Get-G1bFixtureBytes $snapshot) } | Should -Throw '*VLAN*' -PassThru |
                ForEach-Object { $_.Exception.Message | Should -Match 'recaptur' }
        }

        It 'asks for recapture when a client AB access port has no recorded VLAN ID' {
            $serverPort.vlanMode = $clientPort.vlanMode = 'Access'
            $serverPort.accessVlanId = 42
            $clientPort.accessVlanId = $null
            { Get-G1bFixtureParticipants (Get-G1bFixtureBytes $snapshot) } | Should -Throw '*VLAN*' -PassThru |
                ForEach-Object { $_.Exception.Message | Should -Match 'recaptur' }
        }
    }

    It 'G1B-V1: rejects an otherwise valid Duplicate test endpoint on VM-<guest>' -ForEach @(
        @{ guest = 'A'; device = 1 }
        @{ guest = 'B'; device = 2 }
    ) {
        $snapshot.devices[$device].inventory.sections.ipAddresses.data[1].addressState = 'Duplicate'
        { Get-G1bFixtureParticipants (Get-G1bFixtureBytes $snapshot) } | Should -Throw '*IPv4*'
    }

    It 'BH-G1B-01: rejects a second Preferred server address on the client management NIC' {
        $snapshot.devices[2].inventory.sections.ipAddresses.data += [ordered]@{
            interfaceAlias = 'Ethernet'; addressFamily = 'IPv4'; ipAddress = '192.168.1.1'; prefixLength = 24
            addressState = 'Preferred'
        }
        { Get-G1bFixtureParticipants (Get-G1bFixtureBytes $snapshot) } | Should -Throw '*192.168.1.1*'
    }

    It 'G1B-V2: rejects Application Verifier enabled for ctsTraffic on the server' {
        $snapshot.devices[1].inventory.sections.verifier.data.applicationVerifierImages = @([ordered]@{
            image = 'ctsTraffic.exe'; globalFlag = 0x100; verifierFlags = 1
            verifierDlls = 'verifier.dll'; verifierActivationFilter = $null
        })
        { Get-G1bFixtureParticipants (Get-G1bFixtureBytes $snapshot) } | Should -Throw '*verifier*'
    }

    It 'G1B-V2: rejects configured and active Driver Verifier on the client' {
        $verifier = $snapshot.devices[2].inventory.sections.verifier.data
        $verifier.driverVerifierDrivers = 'tcpip.sys'
        $verifier.driverVerifierLevel = 1
        $verifier.driverVerifierSettings = @('Verifier Flags: 0x00000001', '', 'Verified Drivers:', '  tcpip.sys')
        $verifier.driverVerifierActive = @('Verifier Flags: 0x00000001', '', 'Verified Drivers:', '  tcpip.sys')
        { Get-G1bFixtureParticipants (Get-G1bFixtureBytes $snapshot) } | Should -Throw '*verifier*'
    }

    It 'G1B-V2: rejects a complete server inventory that omits its verifier section' {
        $snapshot.devices[1].inventory.sections.Remove('verifier')
        { Get-G1bFixtureParticipants (Get-G1bFixtureBytes $snapshot) } | Should -Throw '*verifier*'
    }

    It 'G1B-V2: rejects inconclusive active Driver Verifier output on the client' {
        $snapshot.devices[2].inventory.sections.verifier.data.driverVerifierActive = @('Driver Verifier query returned no conclusive state.')
        { Get-G1bFixtureParticipants (Get-G1bFixtureBytes $snapshot) } | Should -Throw '*verifier*'
    }

    It 'BH-G1B-02: asks for recapture if VM-<guest> has a legacy verifier record without scan evidence' -ForEach @(
        @{ guest = 'A'; device = 1 }
        @{ guest = 'B'; device = 2 }
    ) {
        $snapshot.devices[$device].inventory.sections.verifier.data.Remove('applicationVerifierScanComplete')
        { Get-G1bFixtureParticipants (Get-G1bFixtureBytes $snapshot) } | Should -Throw '*recaptur*'
    }

    It 'BH-G1B-02: does not treat a string true marker as completed scan evidence' {
        $snapshot.devices[2].inventory.sections.verifier.data.applicationVerifierScanComplete = 'true'
        { Get-G1bFixtureParticipants (Get-G1bFixtureBytes $snapshot) } | Should -Throw '*verifier*'
    }

    It 'rejects a second JSON member that decodes to the same snapshot ID key' {
        $text = [Text.Encoding]::UTF8.GetString((Get-G1bFixtureBytes $snapshot))
        $bytes = [Text.Encoding]::UTF8.GetBytes(
            '{"snapshot\u0049d":"snap-20260101T000000Z-OTHER",' + $text.Substring(1))
        { Get-G1bFixtureParticipants $bytes } | Should -Throw '*duplicate member*'
    }
}

Describe 'ConvertTo-CtsG1bHostLabRoot' {
    It 'accepts a canonical drive-letter lab directory' {
        InModuleScope CtsReliability { ConvertTo-CtsG1bHostLabRoot 'D:\ctsReliability' } |
            Should -BeExactly 'D:\ctsReliability'
    }

    It 'rejects an absent, drive-relative or traversal-containing host root (<case>)' -ForEach @(
        @{ case = 'missing'; root = $null }
        @{ case = 'drive-relative'; root = 'D:ctsReliability' }
        @{ case = 'dot segment'; root = 'D:\ctsReliability\..\other' }
    ) {
        { InModuleScope CtsReliability -Parameters @{ Root = $root } { ConvertTo-CtsG1bHostLabRoot $Root } } |
            Should -Throw '*HostLabRoot*'
    }
}
