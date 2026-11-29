#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force
}

Describe 'finite pilot process specifications' {
    It 'resolves distinct server and client artifacts and retains workload defaults' {
        InModuleScope CtsReliability {
            $common = @{ Executable = 'C:\ctsReliability\tools\ctsTraffic.exe'; RunDirectory = 'C:\ctsReliability\runs\pilot'; ServerAddress = '192.168.1.1' }
            $server = New-CtsPilotProcessSpec -Role Server @common
            $client = New-CtsPilotProcessSpec -Role Client @common
            $server.Arguments | Should -Be @('-Listen:192.168.1.1', '-Pattern:duplex', '-ServerExitLimit:1024', '-TimeLimit:420000', '-ConsoleVerbosity:0', "-ConnectionFilename:$($server.ConnectionPath)", "-ErrorFilename:$($server.ErrorPath)", "-StatusFilename:$($server.StatusPath)")
            $client.Arguments | Should -Be @('-Target:192.168.1.1', '-Pattern:duplex', '-Iterations:128', '-TimeLimit:300000', '-ConsoleVerbosity:0', "-ConnectionFilename:$($client.ConnectionPath)", "-ErrorFilename:$($client.ErrorPath)", "-StatusFilename:$($client.StatusPath)")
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
}
