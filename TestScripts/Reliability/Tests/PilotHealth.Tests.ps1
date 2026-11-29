#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force
    $script:Guest = [pscustomobject]@{ Session = (New-MockObject -Type ([System.Management.Automation.Runspaces.PSSession])); Channel = 'Direct'; Target = 'vm'; LogPath = '' }
    $script:Boot = [datetime]::SpecifyKind([datetime]'2026-11-27T12:00:00', [DateTimeKind]::Utc)
    $script:Sample = [pscustomobject]@{ BootUtc = $script:Boot.ToString('o'); FreeMemoryBytes = [long]104857600; FreeDiskBytes = [long]10737418240 }
}

Describe 'Get-CtsPilotGuestSample' {
    BeforeAll {
        $script:Job = Start-Job -ScriptBlock { }
        $null = Wait-Job -Job $script:Job
        $script:FailedJob = Start-Job -ScriptBlock { throw 'job failed' }
        $null = Wait-Job -Job $script:FailedJob
    }

    AfterAll {
        Remove-Job -Job $script:Job -Force -ErrorAction SilentlyContinue
        Remove-Job -Job $script:FailedJob -Force -ErrorAction SilentlyContinue
    }

    BeforeEach {
        $script:Guest.LogPath = ''
        Mock -ModuleName CtsReliability Invoke-Command { $script:Job }
        Mock -ModuleName CtsReliability Wait-Job { $script:Job }
        Mock -ModuleName CtsReliability Receive-Job { $script:Sample }
        Mock -ModuleName CtsReliability Remove-Job { }
    }

    It 'returns the remote sample and removes its job' {
        $script:Guest.LogPath = Join-Path $TestDrive 'probe.jsonl'
        $sample = Get-CtsPilotGuestSample -GuestSession $script:Guest -TimeoutSeconds 10
        $sample.BootUtc | Should -Be $script:Sample.BootUtc
        $entry = Get-Content -LiteralPath $script:Guest.LogPath -Raw | ConvertFrom-Json
        $entry.operation | Should -Be 'PilotGuestSample'
        $entry.success | Should -BeTrue
        Should -Invoke -ModuleName CtsReliability Invoke-Command -Times 1 -Exactly -ParameterFilter { $AsJob }
        Should -Invoke -ModuleName CtsReliability Remove-Job -Times 1 -Exactly
    }

    It 'throws on timeout or missing sample and cleans up its job' {
        Mock -ModuleName CtsReliability Wait-Job { }
        { Get-CtsPilotGuestSample -GuestSession $script:Guest -TimeoutSeconds 1 } | Should -Throw '*timed out*'
        Should -Invoke -ModuleName CtsReliability Remove-Job -Times 1 -Exactly
        Mock -ModuleName CtsReliability Wait-Job { $script:Job }
        Mock -ModuleName CtsReliability Receive-Job { }
        { Get-CtsPilotGuestSample -GuestSession $script:Guest -TimeoutSeconds 1 } | Should -Throw '*exactly one sample*'
    }

    It 'propagates a remote probe error instead of returning a sample' {
        Mock -ModuleName CtsReliability Receive-Job { throw 'remote probe failed' }
        { Get-CtsPilotGuestSample -GuestSession $script:Guest -TimeoutSeconds 1 } | Should -Throw '*remote probe failed*'
        Should -Invoke -ModuleName CtsReliability Remove-Job -Times 1 -Exactly
    }

    It 'rejects a failed job even if it could return partial output' {
        Mock -ModuleName CtsReliability Invoke-Command { $script:FailedJob }
        { Get-CtsPilotGuestSample -GuestSession $script:Guest -TimeoutSeconds 1 } | Should -Throw "*state 'Failed'*"
    }
}

Describe 'Live guest update checks' {
    BeforeAll {
        $script:UpdateJob = Start-Job -ScriptBlock { }
        $null = Wait-Job -Job $script:UpdateJob
    }

    AfterAll {
        Remove-Job -Job $script:UpdateJob -Force -ErrorAction SilentlyContinue
    }

    It 'collects service state and policy in the guest script' {
        Mock -ModuleName CtsReliability Get-CimInstance { [pscustomobject]@{ StartMode = 'Disabled'; State = 'Stopped' } }
        Mock -ModuleName CtsReliability Get-ItemProperty { [pscustomobject]@{ NoAutoUpdate = 1 } }
        InModuleScope CtsReliability {
            $sample = & $script:CtsPilotLiveUpdateScript
            $sample.Guest | Should -Be $env:COMPUTERNAME
            $sample.StartMode | Should -Be 'Disabled'
            $sample.State | Should -Be 'Stopped'
            $sample.NoAutoUpdate | Should -Be 1
        }
    }

    It 'blocks wrong identity, running service, and missing policy' {
        InModuleScope CtsReliability {
            $device = [pscustomobject]@{ deviceId = 'GUEST1' }
            $sample = [pscustomobject]@{ Guest = 'OTHER'; StartMode = 'Disabled'; State = 'Running' }
            $findings = @(Test-CtsPilotLiveUpdate -Sample $sample -SnapshotDevice $device)
            $findings | Should -Contain 'Guest computer name does not match the snapshot'
            $findings | Should -Contain 'Windows Update must be disabled and stopped with NoAutoUpdate=1'
            $invalid = [pscustomobject]@{ Guest = @('GUEST1', 'GUEST1'); StartMode = 'Disabled'; State = 'Stopped'; NoAutoUpdate = '1' }
            $findings = @(Test-CtsPilotLiveUpdate -Sample $invalid -SnapshotDevice $device)
            $findings | Should -Contain 'Guest computer name does not match the snapshot'
            $findings | Should -Contain 'Windows Update must be disabled and stopped with NoAutoUpdate=1'
        }
    }

    It 'cleans up a timed-out update probe' {
        Mock -ModuleName CtsReliability Invoke-Command { $script:UpdateJob }
        Mock -ModuleName CtsReliability Wait-Job { }
        Mock -ModuleName CtsReliability Remove-Job { }
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest } {
            { Get-CtsPilotLiveUpdate -GuestSession $Guest -TimeoutSeconds 1 } | Should -Throw '*timed out*'
        }
        Should -Invoke -ModuleName CtsReliability Remove-Job -Times 1 -Exactly
    }
}

Describe 'Test-CtsPilotGuestSample' {
    It 'accepts a matching boot and values at the specified minimums' {
        $findings = @(Test-CtsPilotGuestSample -Sample $script:Sample -ExpectedBootUtc $script:Boot -MinimumFreeMemoryBytes 104857600 -MinimumFreeDiskBytes 10737418240)
        $findings | Should -BeNullOrEmpty
    }

    Describe 'Test-CtsPilotGuestContinuity' {
        It 'accepts matching UTC boot times and records zero resources without a threshold' {
            InModuleScope CtsReliability {
                $device = [pscustomobject]@{
                    deviceId = 'GUEST1'; inventory = [pscustomobject]@{
                        sections = [pscustomobject]@{
                            identity = [pscustomobject]@{ status = 'ok'; data = [pscustomobject]@{ lastBootUtc = '2026-01-01T01:00:00+01:00' } }
                        }
                    }
                }
                $sample = [pscustomobject]@{ Guest = 'guest1'; BootUtc = '2026-01-01T00:00:00Z'; FreeMemoryBytes = 0; FreeDiskBytes = 0 }
                @(Test-CtsPilotGuestContinuity -Sample $sample -SnapshotDevice $device) | Should -BeNullOrEmpty
            }
        }

        It 'rejects ambiguous timestamps and wrong guest identity' {
            InModuleScope CtsReliability {
                $device = [pscustomobject]@{
                    deviceId = 'GUEST1'; inventory = [pscustomobject]@{
                        sections = [pscustomobject]@{
                            identity = [pscustomobject]@{ status = 'ok'; data = [pscustomobject]@{ lastBootUtc = '2026-01-01T00:00:00' } }
                        }
                    }
                }
                $sample = [pscustomobject]@{ Guest = 'OTHER'; BootUtc = '2026-01-01T00:00:00Z'; FreeMemoryBytes = 1; FreeDiskBytes = 1 }
                $errors = @(Test-CtsPilotGuestContinuity -Sample $sample -SnapshotDevice $device)
                $errors | Should -Contain 'Snapshot guest boot time is missing or invalid'
                $errors | Should -Contain 'Guest computer name does not match the snapshot'
            }
        }
    }

    It 'reports a changed boot and resource values below the limits' {
        $sample = [pscustomobject]@{ BootUtc = '2026-11-27T12:01:00Z'; FreeMemoryBytes = 99; FreeDiskBytes = 999 }
        $findings = @(Test-CtsPilotGuestSample -Sample $sample -ExpectedBootUtc $script:Boot -MinimumFreeMemoryBytes 100 -MinimumFreeDiskBytes 1000)
        $findings | Should -Contain 'Guest boot time changed'
        $findings | Should -Contain 'Guest FreeMemoryBytes is below the minimum'
        $findings | Should -Contain 'Guest FreeDiskBytes is below the minimum'
    }

    It 'reports missing, invalid and timezone-less data instead of accepting it' {
        $sample = [pscustomobject]@{ BootUtc = '2026-11-27T12:00:00'; FreeMemoryBytes = '100'; FreeDiskBytes = -1 }
        $findings = @(Test-CtsPilotGuestSample -Sample $sample -ExpectedBootUtc $script:Boot -MinimumFreeMemoryBytes 100 -MinimumFreeDiskBytes 1000)
        $findings | Should -Contain 'Guest boot time is missing or invalid'
        $findings | Should -Contain 'Guest FreeMemoryBytes is missing or invalid'
        $findings | Should -Contain 'Guest FreeDiskBytes is missing or invalid'
        $missing = @(Test-CtsPilotGuestSample -Sample ([pscustomobject]@{}) -ExpectedBootUtc $script:Boot -MinimumFreeMemoryBytes 100 -MinimumFreeDiskBytes 1000)
        $missing.Count | Should -Be 3
    }

    It 'rejects an expected boot time without an explicit UTC kind' {
        $unspecified = [datetime]::SpecifyKind($script:Boot, [DateTimeKind]::Unspecified)
        { Test-CtsPilotGuestSample -Sample $script:Sample -ExpectedBootUtc $unspecified -MinimumFreeMemoryBytes 100 -MinimumFreeDiskBytes 1000 } | Should -Throw '*UTC DateTime*'
    }
}
