#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force
    $script:G1bScenarioJson = Get-Content (Join-Path $PSScriptRoot '..\scenarios\g1b-clean-baseline.v1.json') -Raw

    function New-G1bInventorySection($Data) {
        [ordered]@{ status = 'ok'; source = 'synthetic inventory'; capturedUtc = '2026-01-01T00:00:01Z'; data = $Data }
    }

    function New-G1bSnapshotFixture {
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
                            processorArchitecture = 'ARM64'; osArchitecture = '64-bit'; editionId = 'Professional'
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
}

Describe 'Get-CtsG1bBaselinePlan' {
    BeforeEach {
        $snapshot = New-G1bSnapshotFixture
        $request = @{
            Scenario = $script:G1bScenarioJson | ConvertFrom-Json
            SnapshotBytes = Get-G1bFixtureBytes $snapshot
            RunId = 'offline-fixture-01'; Mode = 'Characterization'
            BinarySha256 = '0123456789abcdef' * 4; BinaryArchitecture = 'arm64'
        }
    }

    It 'deterministically binds the supplied identities, digest and IPv4 participants' {
        $plan = Get-CtsG1bBaselinePlan @request
        $again = Get-CtsG1bBaselinePlan @request
        ($again | ConvertTo-Json -Depth 12 -Compress) | Should -BeExactly ($plan | ConvertTo-Json -Depth 12 -Compress)
        $plan.scenarioId | Should -BeExactly 'G1B-CLEAN-BASELINE'
        $plan.scenarioVersion | Should -Be 1
        $plan.runId | Should -BeExactly 'offline-fixture-01'
        $plan.mode | Should -BeExactly 'Characterization'
        $plan.snapshotId | Should -BeExactly 'snap-20260101T000000Z-FIXTURE-HOST'
        $plan.snapshotSha256 | Should -Be (Get-G1bFixtureHash $request.SnapshotBytes)
        $plan.binaryDeclaration.sha256 | Should -Be $request.BinarySha256
        $plan.binaryDeclaration.architecture | Should -BeExactly 'arm64'
        $plan.addressFamily | Should -BeExactly 'IPv4'
        ($plan.participants.role -join ',') | Should -BeExactly 'server,client'
        (($plan.participants | ForEach-Object { $_.address }) -join ',') | Should -BeExactly '192.168.1.1,192.168.1.2'
        ($plan.participants.vmId -join ',') | Should -BeExactly '20000000-0000-4000-8000-000000000001,20000000-0000-4000-8000-000000000002'
        ($plan.participants.switchId | Select-Object -Unique) | Should -BeExactly '10000000-0000-4000-8000-000000000001'
    }

    It 'preserves the original bytes in the digest when the same JSON has a UTF-8 BOM' {
        $plain = Get-CtsG1bBaselinePlan @request
        $request.SnapshotBytes = [byte[]](@(239, 187, 191) + $request.SnapshotBytes)
        $withBom = Get-CtsG1bBaselinePlan @request
        $withBom.snapshotSha256 | Should -Be (Get-G1bFixtureHash $request.SnapshotBytes)
        $withBom.snapshotSha256 | Should -Not -Be $plain.snapshotSha256
        $withBom.snapshotSha256 = $plain.snapshotSha256
        ($withBom | ConvertTo-Json -Depth 12 -Compress) | Should -BeExactly ($plain | ConvertTo-Json -Depth 12 -Compress)
    }

    It 'plans a persistent server and six isolated client slots with ordered arguments and S0 through S5' {
        $plan = Get-CtsG1bBaselinePlan @request
        $plan.clients.Count | Should -Be 6
        ($plan.clients.snapshotAfterQuiescence -join ',') | Should -BeExactly 'S0,S1,S2,S3,S4,S5'
        $plan.clients[0].warmup | Should -BeTrue
        @($plan.clients | Select-Object -Skip 1 | Where-Object { $_.warmup }).Count | Should -Be 0
        $runRoot = 'C:\ctsReliability\runs\baseline-offline-fixture-01'
        $plan.hostRunDirectory | Should -BeExactly $runRoot
        $plan.guestRunDirectory | Should -BeExactly $runRoot
        $server = $plan.server
        $server.vmId | Should -Be $plan.participants[0].vmId
        $server.executable | Should -BeExactly 'ctsTraffic.exe'
        $server.summary | Should -BeNullOrEmpty
        ($server.arguments -join '|') | Should -BeExactly (
            '-Listen:192.168.1.1|-Pattern:duplex|-IO:iocp|-Transfer:1073741824|-Verify:data|' +
            "-ConnectionFilename:$($server.artifacts.guestConnectionCsv)|-StatusFilename:$($server.artifacts.guestStatusCsv)|-StatusUpdate:5000"
        )
        $artifactNames = 'guestConnectionCsv', 'guestStatusCsv', 'commandRecord', 'stdout', 'stderr', 'connectionCsv', 'statusCsv', 'result'
        $paths = @(
            foreach ($name in $artifactNames) { $server.artifacts.$name }
            foreach ($slot in $plan.clients) {
                $client = $slot.process
                $client.vmId | Should -Be $plan.participants[1].vmId
                $client.executable | Should -BeExactly 'ctsTraffic.exe'
                $client.summary | Should -BeNullOrEmpty
                ($client.arguments -join '|') | Should -BeExactly (
                    '-Target:192.168.1.1|-Bind:192.168.1.2|-Pattern:duplex|-IO:iocp|-Transfer:1073741824|' +
                    '-Connections:8|-Verify:data|-TimeLimit:300000|' +
                    "-ConnectionFilename:$($client.artifacts.guestConnectionCsv)|-StatusFilename:$($client.artifacts.guestStatusCsv)|-StatusUpdate:5000"
                )
                foreach ($name in $artifactNames) { $client.artifacts.$name }
            }
        )
        $paths.Count | Should -Be 56
        @($paths | Group-Object | Where-Object Count -gt 1).Count | Should -Be 0
        foreach ($path in $paths) { $path | Should -BeLike "$runRoot\*" }
    }

    It 'adds missing-calibration blockers only for acceptance without lifting server blockers' {
        $characterization = Get-CtsG1bBaselinePlan @request
        $request.Mode = 'Acceptance'
        $acceptance = Get-CtsG1bBaselinePlan @request
        $acceptance.mode | Should -BeExactly 'Acceptance'
        foreach ($code in 'ExecutionUnsupported', 'ServerWatchdogUnresolved', 'ServerStopProcedureUnresolved') {
            $characterization.executionBlockers | Should -Contain $code
            $acceptance.executionBlockers | Should -Contain $code
        }
        foreach ($code in 'G1B-03.WorkTarget', 'G1B-03.WorkRateTolerance', 'G1B-04.LeakThresholds', 'G1B-05.LeakThresholds', 'G1B-06.LeakThresholds') {
            $characterization.executionBlockers | Should -Not -Contain $code
            $acceptance.executionBlockers | Should -Contain $code
        }
    }

    It 'rejects a guest with only the wrong-family test endpoint' {
        $endpoint = $snapshot.devices[2].inventory.sections.ipAddresses.data[1]
        $endpoint.addressFamily = 'IPv6'
        $endpoint.ipAddress = $snapshot.topology.Vms[1].TestNics[0].IPv6Address
        $endpoint.prefixLength = 64
        $request.SnapshotBytes = Get-G1bFixtureBytes $snapshot
        { Get-CtsG1bBaselinePlan @request } | Should -Throw '*VM-B IPv4 endpoint*'
    }

    It 'rejects an incompatible guest architecture despite an arm64 binary declaration' {
        $snapshot.devices[2].inventory.sections.identity.data.processorArchitecture = 'AMD64'
        $request.SnapshotBytes = Get-G1bFixtureBytes $snapshot
        { Get-CtsG1bBaselinePlan @request } | Should -Throw '*VM-B*ARM64*'
    }

    It 'rejects an incompatible binary architecture despite ARM64 guests' {
        $request.BinaryArchitecture = 'amd64'
        { Get-CtsG1bBaselinePlan @request } | Should -Throw -ErrorId 'ParameterArgumentValidationError,Get-CtsG1bBaselinePlan'
    }

    It 'rejects a test address recorded on the guest management adapter' {
        $snapshot.devices[2].inventory.sections.ipAddresses.data[1].interfaceAlias = 'Ethernet'
        $request.SnapshotBytes = Get-G1bFixtureBytes $snapshot
        { Get-CtsG1bBaselinePlan @request } | Should -Throw '*VM-B IPv4 endpoint*guest adapter*'
    }

    Context 'BH-G1B-03: AB switch port VLAN compatibility' {
        BeforeEach {
            $hostVms = $snapshot.devices[0].inventory.sections.hyperV.data.vms
            $serverPort = $hostVms[0].networkAdapters[1]
            $clientPort = $hostVms[1].networkAdapters[1]
        }

        It 'accepts two untagged AB ports' {
            $plan = Get-CtsG1bBaselinePlan @request
            $plan.participants.Count | Should -Be 2
        }

        It 'accepts two AB access ports on the same VLAN' {
            $serverPort.vlanMode = $clientPort.vlanMode = 'Access'
            $serverPort.accessVlanId = $clientPort.accessVlanId = 42
            $request.SnapshotBytes = Get-G1bFixtureBytes $snapshot
            $plan = Get-CtsG1bBaselinePlan @request
            $plan.participants.Count | Should -Be 2
        }

        It 'rejects two AB access ports on different VLANs' {
            $serverPort.vlanMode = $clientPort.vlanMode = 'Access'
            $serverPort.accessVlanId = 42
            $clientPort.accessVlanId = 43
            $request.SnapshotBytes = Get-G1bFixtureBytes $snapshot
            { Get-CtsG1bBaselinePlan @request } | Should -Throw '*VLAN*'
        }

        It 'rejects an AB access port paired with an untagged port' {
            $serverPort.vlanMode = 'Access'
            $serverPort.accessVlanId = 42
            $request.SnapshotBytes = Get-G1bFixtureBytes $snapshot
            { Get-CtsG1bBaselinePlan @request } | Should -Throw '*VLAN*'
        }

        It 'asks for recapture when the server AB port omits the VLAN mode' {
            $serverPort.Remove('vlanMode')
            $request.SnapshotBytes = Get-G1bFixtureBytes $snapshot
            { Get-CtsG1bBaselinePlan @request } | Should -Throw '*VLAN*' -PassThru |
                ForEach-Object { $_.Exception.Message | Should -Match 'recaptur' }
        }

        It 'asks for recapture when a client AB access port has no recorded VLAN ID' {
            $serverPort.vlanMode = $clientPort.vlanMode = 'Access'
            $serverPort.accessVlanId = 42
            $clientPort.accessVlanId = $null
            $request.SnapshotBytes = Get-G1bFixtureBytes $snapshot
            { Get-CtsG1bBaselinePlan @request } | Should -Throw '*VLAN*' -PassThru |
                ForEach-Object { $_.Exception.Message | Should -Match 'recaptur' }
        }
    }

    It 'G1B-V1: rejects an otherwise valid Duplicate test endpoint on VM-<guest>' -ForEach @(
        @{ guest = 'A'; device = 1 }
        @{ guest = 'B'; device = 2 }
    ) {
        $snapshot.devices[$device].inventory.sections.ipAddresses.data[1].addressState = 'Duplicate'
        $request.SnapshotBytes = Get-G1bFixtureBytes $snapshot
        { Get-CtsG1bBaselinePlan @request } | Should -Throw '*IPv4*'
    }

    It 'BH-G1B-01: rejects a second Preferred server address on the client management NIC' {
        $snapshot.devices[2].inventory.sections.ipAddresses.data += [ordered]@{
            interfaceAlias = 'Ethernet'; addressFamily = 'IPv4'; ipAddress = '192.168.1.1'; prefixLength = 24
            addressState = 'Preferred'
        }
        $request.SnapshotBytes = Get-G1bFixtureBytes $snapshot
        { Get-CtsG1bBaselinePlan @request } | Should -Throw '*192.168.1.1*'
    }

    It 'G1B-V2: rejects Application Verifier enabled for ctsTraffic on the server' {
        $snapshot.devices[1].inventory.sections.verifier.data.applicationVerifierImages = @([ordered]@{
            image = 'ctsTraffic.exe'; globalFlag = 0x100; verifierFlags = 1
            verifierDlls = 'verifier.dll'; verifierActivationFilter = $null
        })
        $request.SnapshotBytes = Get-G1bFixtureBytes $snapshot
        { Get-CtsG1bBaselinePlan @request } | Should -Throw '*verifier*'
    }

    It 'G1B-V2: rejects configured and active Driver Verifier on the client' {
        $verifier = $snapshot.devices[2].inventory.sections.verifier.data
        $verifier.driverVerifierDrivers = 'tcpip.sys'
        $verifier.driverVerifierLevel = 1
        $verifier.driverVerifierSettings = @('Verifier Flags: 0x00000001', '', 'Verified Drivers:', '  tcpip.sys')
        $verifier.driverVerifierActive = @('Verifier Flags: 0x00000001', '', 'Verified Drivers:', '  tcpip.sys')
        $request.SnapshotBytes = Get-G1bFixtureBytes $snapshot
        { Get-CtsG1bBaselinePlan @request } | Should -Throw '*verifier*'
    }

    It 'G1B-V2: rejects a complete server inventory that omits its verifier section' {
        $snapshot.devices[1].inventory.sections.Remove('verifier')
        $request.SnapshotBytes = Get-G1bFixtureBytes $snapshot
        { Get-CtsG1bBaselinePlan @request } | Should -Throw '*verifier*'
    }

    It 'G1B-V2: rejects inconclusive active Driver Verifier output on the client' {
        $snapshot.devices[2].inventory.sections.verifier.data.driverVerifierActive = @('Driver Verifier query returned no conclusive state.')
        $request.SnapshotBytes = Get-G1bFixtureBytes $snapshot
        { Get-CtsG1bBaselinePlan @request } | Should -Throw '*verifier*'
    }

    It 'BH-G1B-02: asks for recapture if VM-<guest> has a legacy verifier record without scan evidence' -ForEach @(
        @{ guest = 'A'; device = 1 }
        @{ guest = 'B'; device = 2 }
    ) {
        $snapshot.devices[$device].inventory.sections.verifier.data.Remove('applicationVerifierScanComplete')
        $request.SnapshotBytes = Get-G1bFixtureBytes $snapshot
        { Get-CtsG1bBaselinePlan @request } | Should -Throw '*recaptur*'
    }

    It 'BH-G1B-02: does not treat a string true marker as completed scan evidence' {
        $snapshot.devices[2].inventory.sections.verifier.data.applicationVerifierScanComplete = 'true'
        $request.SnapshotBytes = Get-G1bFixtureBytes $snapshot
        { Get-CtsG1bBaselinePlan @request } | Should -Throw '*verifier*'
    }

    It 'rejects a traversal-like run ID rather than using it in paths' {
        $request.RunId = '..\outside'
        { Get-CtsG1bBaselinePlan @request } | Should -Throw -ErrorId 'ParameterArgumentValidationError,Get-CtsG1bBaselinePlan'
    }

    It 'rejects a client template that replaces its per-slot status path with a fixed filename' {
        $request.Scenario.workload.clientArguments = @($request.Scenario.workload.clientArguments -replace '^\-StatusFilename:.*', '-StatusFilename:shared.csv')
        { Get-CtsG1bBaselinePlan @request } | Should -Throw '*workload.clientArguments*'
    }

    It 'rejects a second JSON member that decodes to the same snapshot ID key' {
        $text = [Text.Encoding]::UTF8.GetString($request.SnapshotBytes)
        $request.SnapshotBytes = [Text.Encoding]::UTF8.GetBytes(
            '{"snapshot\u0049d":"snap-20260101T000000Z-OTHER",' + $text.Substring(1))
        { Get-CtsG1bBaselinePlan @request } | Should -Throw '*duplicate member*'
    }
}
