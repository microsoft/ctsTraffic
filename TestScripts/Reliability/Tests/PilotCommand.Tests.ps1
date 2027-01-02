#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force
    . (Join-Path $PSScriptRoot 'CtsTestLab.Fixture.ps1')
    $script:Lab2 = New-CtsTestLab -VmCount 2
    $script:Lab3 = New-CtsTestLab -VmCount 3
}

Describe 'finite pilot process specifications' {
    It 'resolves distinct server and client artifacts and retains workload defaults' {
        InModuleScope CtsReliability {
            $common = @{ Executable = 'C:\ctsReliability\tools\ctsTraffic.exe'; RunDirectory = 'C:\ctsReliability\runs\pilot'; ServerAddress = '192.168.1.1' }
            $server = New-CtsPilotProcessSpec -Role Server @common
            $client = New-CtsPilotProcessSpec -Role Client @common
            $server.Arguments | Should -Be @('-Listen:192.168.1.1', '-Pattern:duplex', '-ServerExitLimit:1024', '-TimeLimit:810000', '-ConsoleVerbosity:0', "-ConnectionFilename:$($server.ConnectionPath)", "-ErrorFilename:$($server.ErrorPath)", "-StatusFilename:$($server.StatusPath)")
            $client.Arguments | Should -Be @('-Target:192.168.1.1', '-Pattern:duplex', '-Iterations:128', '-TimeLimit:720000', '-ConsoleVerbosity:0', "-ConnectionFilename:$($client.ConnectionPath)", "-ErrorFilename:$($client.ErrorPath)", "-StatusFilename:$($client.StatusPath)")
            $paths = @($server.StdoutPath, $server.StderrPath, $server.ConnectionPath, $server.ErrorPath, $server.StatusPath,
                $client.StdoutPath, $client.StderrPath, $client.ConnectionPath, $client.ErrorPath, $client.StatusPath)
            @($paths | Select-Object -Unique).Count | Should -Be 10
            $server.FilePath | Should -Be $common.Executable
            $client.FilePath | Should -Be $common.Executable
        }
    }

    It 'rejects unsafe paths and non-IPv4 addresses' {
        InModuleScope CtsReliability {
            $common = @{ Role = 'Server'; Executable = 'C:\tools\ctsTraffic.exe'; RunDirectory = 'C:\runs\pilot'; ServerAddress = '192.168.1.1' }
            foreach ($path in @('relative', '\\server\share', 'C:\runs\with space', 'C:\runs\..\other', 'C:\runs\*.csv')) {
                $common.RunDirectory = $path
                { New-CtsPilotProcessSpec @common } | Should -Throw '*Pilot paths*'
            }
            $common.RunDirectory = 'C:\runs\pilot'
            $common.Executable = 'C:\Program Files\ctsTraffic.exe'
            { New-CtsPilotProcessSpec @common } | Should -Throw '*Pilot paths*'
            $common.Executable = 'C:\tools\ctsTraffic.exe'
            foreach ($ip in @('::1', 'not-an-address', '256.0.0.1', '192.168.01.1', '192.168.1.1 -extra')) {
                $common.ServerAddress = $ip
                { New-CtsPilotProcessSpec @common } | Should -Throw '*IPv4*'
            }
        }
    }

    It 'keeps link-local literals out of the pilot command plan' {
        InModuleScope CtsReliability {
            $common = @{ Executable = 'C:\tools\ctsTraffic.exe'; RunDirectory = 'C:\runs\pilot' }
            { New-CtsPilotProcessSpec -Role Server @common -ServerAddress 'fe80::1%12' } | Should -Throw '*IPv4*'
            $server = New-CtsPilotProcessSpec -Role Server @common -ServerAddress '192.168.1.1'
            $client = New-CtsPilotProcessSpec -Role Client @common -ServerAddress '192.168.1.1'
            { Test-CtsPilotCommandPlan -Server $server -Client $client -Executable $common.Executable -ExpectedSha256 ('a' * 64) `
                    -ServerAddress 'fe80::1%12' -ServerRunDirectory $common.RunDirectory -ClientRunDirectory $common.RunDirectory } |
                Should -Throw '*IPv4*'
        }
    }

    It 'does not create the resolved run directory' {
        $run = Join-Path $TestDrive 'not-created'
        InModuleScope CtsReliability -Parameters @{ Run = $run } {
            param($Run)
            $spec = New-CtsPilotProcessSpec -Role Client -Executable 'C:\tools\ctsTraffic.exe' -RunDirectory $Run -ServerAddress '192.168.1.1'
            $spec.StdoutPath | Should -Be (Join-Path $Run 'g1b-pilot-client-stdout.txt')
            Test-Path -LiteralPath $Run | Should -BeFalse
        }
    }

    It 'checks the separate pilot commands without requiring acceptance thresholds or authorizing execution' {
        InModuleScope CtsReliability {
            # Unique per run, so a directory left by anything else cannot fail the "not created" check.
            $runDirectory = 'C:\ctsReliability\runs\pilot-test-' + [guid]::NewGuid().ToString('N')
            $options = @{
                Executable = 'C:\ctsReliability\tools\ctsTraffic.exe'
                ExpectedSha256 = 'a' * 64
                ServerAddress = '192.168.1.1'
                ServerRunDirectory = $runDirectory
                ClientRunDirectory = $runDirectory
            }
            $server = New-CtsPilotProcessSpec -Role Server -Executable $options.Executable `
                -RunDirectory $options.ServerRunDirectory -ServerAddress $options.ServerAddress
            $client = New-CtsPilotProcessSpec -Role Client -Executable $options.Executable `
                -RunDirectory $options.ClientRunDirectory -ServerAddress $options.ServerAddress
            $blockers = @(Test-CtsPilotCommandPlan -Server $server -Client $client @options)
            $blockers | Should -Be @('Pilot execution validation is incomplete; execution is not supported')
            Test-Path -LiteralPath $options.ServerRunDirectory | Should -BeFalse
        }
    }

    It 'rejects changed time limits, additional options, and redirected artifact paths' {
        InModuleScope CtsReliability {
            $options = @{
                Executable = 'C:\ctsReliability\tools\ctsTraffic.exe'
                ExpectedSha256 = 'a' * 64
                ServerAddress = '192.168.1.1'
                ServerRunDirectory = 'C:\ctsReliability\runs\pilot-test'
                ClientRunDirectory = 'C:\ctsReliability\runs\pilot-test'
            }
            $server = New-CtsPilotProcessSpec -Role Server -Executable $options.Executable `
                -RunDirectory $options.ServerRunDirectory -ServerAddress $options.ServerAddress
            $client = New-CtsPilotProcessSpec -Role Client -Executable $options.Executable `
                -RunDirectory $options.ClientRunDirectory -ServerAddress $options.ServerAddress
            $server.Arguments[3] = '-TimeLimit:999999'
            $client.Arguments += '-Verify:connection'
            $client.StdoutPath = 'C:\other\output.txt'
            $blockers = @(Test-CtsPilotCommandPlan -Server $server -Client $client @options)
            $blockers | Should -Contain 'Server arguments do not match the selected pilot template'
            $blockers | Should -Contain 'Client arguments do not match the selected pilot template'
            $blockers | Should -Contain 'Client StdoutPath does not match the selected pilot template'
            $blockers | Should -Contain 'Pilot execution validation is incomplete; execution is not supported'
            $options.ExpectedSha256 = 'invalid'
            { Test-CtsPilotCommandPlan -Server $server -Client $client @options } | Should -Throw '*SHA-256*'
        }
    }

    It 'binds operator approval to the exact commands, endpoints, directory, and hash' {
        InModuleScope CtsReliability -Parameters @{ Lab = $script:Lab2 } {
            param($Lab)
            $run = 'C:\ctsReliability\runs\pilot-0123456789abcdef0123456789abcdef'
            $exe = 'C:\ctsReliability\tools\ctsTraffic.exe'
            $server = New-CtsPilotProcessSpec -Role Server -Executable $exe -RunDirectory $run -ServerAddress '192.168.1.1'
            $client = New-CtsPilotProcessSpec -Role Client -Executable $exe -RunDirectory $run -ServerAddress '192.168.1.1' -ClientAddress '192.168.1.2'
            $endpoint = Resolve-CtsTestEndpoint -Topology (Get-CtsLabTopology -Definition $Lab) -ServerVmName 'ctsRel-A' -ClientVmName 'ctsRel-B' -AddressFamily IPv4
            $approval = @{
                ServerVMName = 'ctsRel-A'; ClientVMName = 'ctsRel-B'
                ServerAddress = '192.168.1.1'; ClientAddress = '192.168.1.2'; AddressFamily = 'IPv4'; Link = 'AB'
                RunDirectory = $run; Sha256 = 'A' * 64
                ServerCommand = "$exe -Listen:192.168.1.1 -Pattern:duplex -ServerExitLimit:1024 -TimeLimit:810000 -ConsoleVerbosity:0 -ConnectionFilename:$run\g1b-pilot-server-connection.csv -ErrorFilename:$run\g1b-pilot-server-error.log -StatusFilename:$run\g1b-pilot-server-status.csv"
                ClientCommand = "$exe -Target:192.168.1.1 -Bind:192.168.1.2 -Pattern:duplex -Iterations:128 -TimeLimit:720000 -ConsoleVerbosity:0 -ConnectionFilename:$run\g1b-pilot-client-connection.csv -ErrorFilename:$run\g1b-pilot-client-error.log -StatusFilename:$run\g1b-pilot-client-status.csv"
            }
            $inputs = @{
                Approval = $approval; Server = $server; Client = $client; Executable = $exe; ExpectedSha256 = 'a' * 64
                ServerVMName = 'ctsRel-A'; ClientVMName = 'ctsRel-B'
                ServerAddress = '192.168.1.1'; ClientAddress = '192.168.1.2'; RunDirectory = $run; Endpoint = $endpoint
            }
            @(Test-CtsPilotApprovedPlan @inputs).Count | Should -Be 0
            $approval.ServerCommand = $approval.ServerCommand.Replace('-TimeLimit:810000', '-TimeLimit:720000')
            $approval.ClientCommand = $approval.ClientCommand.Replace('-TimeLimit:720000', '-TimeLimit:600000')
            $oldFindings = @(Test-CtsPilotApprovedPlan @inputs)
            $oldFindings | Should -Contain 'Approval ServerCommand does not match the proposed pilot'
            $oldFindings | Should -Contain 'Approval ClientCommand does not match the proposed pilot'
            $approval.ServerCommand = "$exe $($server.Arguments -join ' ')"
            $approval.ClientCommand = "$exe $($client.Arguments -join ' ')"
            $approval.ClientCommand += ' -Verify:connection'
            @(Test-CtsPilotApprovedPlan @inputs) | Should -Contain 'Approval ClientCommand does not match the proposed pilot'
            $approval.ClientCommand = "$exe $($client.Arguments -join ' ')"
            $approval.Sha256 = 'B' * 64
            @(Test-CtsPilotApprovedPlan @inputs) | Should -Contain 'Approval Sha256 does not match the proposed pilot'
            $approval.Sha256 = 'A' * 64
            $approval.ClientVMName = 'other-vm'
            @(Test-CtsPilotApprovedPlan @inputs) | Should -Contain 'Approval ClientVMName does not match the proposed pilot'
        }
    }

    It 'rejects altered templates and non-tokenized run directories even with matching approval text' {
        InModuleScope CtsReliability {
            $run = 'C:\ctsReliability\runs\pilot-manual'
            $exe = 'C:\ctsReliability\tools\ctsTraffic.exe'
            $server = New-CtsPilotProcessSpec -Role Server -Executable $exe -RunDirectory $run -ServerAddress '192.168.1.1'
            $client = New-CtsPilotProcessSpec -Role Client -Executable $exe -RunDirectory $run -ServerAddress '192.168.1.1'
            $client.Arguments += '-Verify:connection'
            $approval = @{
                ServerVMName = 'ctsRel-A'; ClientVMName = 'ctsRel-B'
                ServerAddress = '192.168.1.1'; ClientAddress = '192.168.1.2'
                RunDirectory = $run; Sha256 = 'A' * 64
                ServerCommand = "$exe $($server.Arguments -join ' ')"; ClientCommand = "$exe $($client.Arguments -join ' ')"
            }
            $findings = @(Test-CtsPilotApprovedPlan -Approval $approval -Server $server -Client $client -Executable $exe `
                -ExpectedSha256 ('A' * 64) -ServerVMName 'ctsRel-A' -ClientVMName 'ctsRel-B' `
                -ServerAddress '192.168.1.1' -ClientAddress '192.168.1.2' -RunDirectory $run)
            $findings | Should -Contain 'Command: Client arguments do not match the selected pilot template'
            $findings | Should -Contain 'Pilot directory must be a run-token path under C:\ctsReliability\runs'
        }
    }

    It 'adds only -Bind after -Target to the IPv4 client and uses unbracketed IPv6 literals' {
        InModuleScope CtsReliability {
            $common = @{ Executable = 'C:\tools\ctsTraffic.exe'; RunDirectory = 'C:\runs\pilot' }
            $plain = New-CtsPilotProcessSpec -Role Client @common -ServerAddress '192.168.1.1'
            $bound = New-CtsPilotProcessSpec -Role Client @common -ServerAddress '192.168.1.1' -ClientAddress '192.168.1.2'
            $bound.Arguments | Should -Be (@($plain.Arguments[0], '-Bind:192.168.1.2') + @($plain.Arguments[1..($plain.Arguments.Count - 1)]))
            $server6 = New-CtsPilotProcessSpec -Role Server @common -ServerAddress 'fd00:1::1'
            $client6 = New-CtsPilotProcessSpec -Role Client @common -ServerAddress 'fd00:1::1' -ClientAddress 'fd00:1::2'
            $server6.Arguments[0] | Should -BeExactly '-Listen:fd00:1::1'
            $client6.Arguments[0..1] | Should -Be @('-Target:fd00:1::1', '-Bind:fd00:1::2')
        }
    }

    It 'rejects a client address of the other family, a duplicate, or a non-canonical IPv6 form' {
        InModuleScope CtsReliability {
            $common = @{ Role = 'Client'; Executable = 'C:\tools\ctsTraffic.exe'; RunDirectory = 'C:\runs\pilot' }
            { New-CtsPilotProcessSpec @common -ServerAddress 'fd00:1::1' -ClientAddress '192.168.1.2' } | Should -Throw '*same family*'
            { New-CtsPilotProcessSpec @common -ServerAddress '192.168.1.1' -ClientAddress 'fd00:1::2' } | Should -Throw '*same family*'
            { New-CtsPilotProcessSpec @common -ServerAddress '192.168.1.1' -ClientAddress '192.168.1.1' } | Should -Throw '*differ*'
            foreach ($ip in @('[fd00:1::1]', 'FD00:1::1', 'fd00:1:0::1', 'fe80::1', 'fd00:1::1%3')) {
                { New-CtsPilotProcessSpec @common -ServerAddress $ip } | Should -Throw '*canonical*'
            }
        }
    }

    It 'rejects an approval whose family or link differs from the resolved endpoint, or addresses off the link' {
        InModuleScope CtsReliability -Parameters @{ Lab = $script:Lab3 } {
            param($Lab)
            $run = 'C:\ctsReliability\runs\pilot-0123456789abcdef0123456789abcdef'
            $exe = 'C:\ctsReliability\tools\ctsTraffic.exe'
            $topology = Get-CtsLabTopology -Definition $Lab -VmCount 3
            $endpoint = Resolve-CtsTestEndpoint -Topology $topology -ServerVmName 'ctsRel-A' -ClientVmName 'ctsRel-B' -AddressFamily IPv6
            $server = New-CtsPilotProcessSpec -Role Server -Executable $exe -RunDirectory $run -ServerAddress 'fd00:1::1'
            $client = New-CtsPilotProcessSpec -Role Client -Executable $exe -RunDirectory $run -ServerAddress 'fd00:1::1' -ClientAddress 'fd00:1::2'
            $approval = @{
                ServerVMName = 'ctsRel-A'; ClientVMName = 'ctsRel-B'; ServerAddress = 'fd00:1::1'; ClientAddress = 'fd00:1::2'
                AddressFamily = 'IPv6'; Link = 'AB'; RunDirectory = $run; Sha256 = 'A' * 64
                ServerCommand = "$exe $($server.Arguments -join ' ')"; ClientCommand = "$exe $($client.Arguments -join ' ')"
            }
            $inputs = @{
                Approval = $approval; Server = $server; Client = $client; Executable = $exe; ExpectedSha256 = 'a' * 64
                ServerVMName = 'ctsRel-A'; ClientVMName = 'ctsRel-B'; ServerAddress = 'fd00:1::1'; ClientAddress = 'fd00:1::2'
                RunDirectory = $run; Endpoint = $endpoint
            }
            @(Test-CtsPilotApprovedPlan @inputs).Count | Should -Be 0
            $approval.AddressFamily = 'IPv4'
            @(Test-CtsPilotApprovedPlan @inputs) | Should -Be @('Approval AddressFamily does not match the proposed pilot')
            $approval.AddressFamily = 'IPv6'
            $approval.Link = 'AC'
            @(Test-CtsPilotApprovedPlan @inputs) | Should -Be @('Approval Link does not match the proposed pilot')
            $approval.Link = 'AB'
            $inputs.Endpoint = Resolve-CtsTestEndpoint -Topology $topology -ServerVmName 'ctsRel-A' -ClientVmName 'ctsRel-C' -AddressFamily IPv6
            @(Test-CtsPilotApprovedPlan @inputs) | Should -Contain 'Pilot endpoints must be the two ends of one declared test link'
            $inputs.Remove('Endpoint')
            @(Test-CtsPilotApprovedPlan @inputs) | Should -Contain 'Pilot endpoints must be the two ends of one declared test link'
        }
    }
}
