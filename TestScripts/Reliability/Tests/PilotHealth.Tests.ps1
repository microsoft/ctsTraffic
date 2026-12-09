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

    Context 'guest script (mocked registry and service)' {
        BeforeEach {
            # Registry keys the probe may read: key path -> value map. A key not listed does not exist.
            $script:LiveReg = @{
                'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'               = [ordered]@{ NoAutoUpdate = 1 }
                'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization'           = [ordered]@{ DODownloadMode = 99 }
                'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'                  = [ordered]@{ ConfigureDeadlineForQualityUpdates = 2 }
                'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing' = [ordered]@{}
            }
            Mock -ModuleName CtsReliability Get-CimInstance { [pscustomobject]@{ StartMode = 'Manual'; State = 'Running' } }
            Mock -ModuleName CtsReliability Test-Path { $script:LiveReg.ContainsKey([string]$LiteralPath) }
            # Like the provider: a missing key or value is a non-terminating error, so -ErrorAction decides.
            Mock -ModuleName CtsReliability Get-ItemProperty {
                # Honor the caller's -ErrorAction; the probe itself runs with Stop.
                $ea = if ($PesterBoundParameters.ContainsKey('ErrorAction')) { $PesterBoundParameters.ErrorAction } else { 'Stop' }
                $values = $script:LiveReg[[string]$LiteralPath]
                if ($null -eq $values) { Write-Error "Cannot find path '$LiteralPath' because it does not exist." -ErrorAction $ea; return }
                $names = if ($Name) { @($Name) } else { @($values.Keys) }
                $o = [ordered]@{ PSPath = "Microsoft.PowerShell.Core\Registry::$LiteralPath"; PSChildName = 'leaf' }
                foreach ($n in $names) {
                    if (-not $values.Contains($n)) { Write-Error "Property $n does not exist at path $LiteralPath." -ErrorAction $ea; return }
                    $o[$n] = $values[$n]
                }
                [pscustomobject]$o
            }
        }

        It 'collects service state, both policy values, the policy root and the pending-reboot state' {
            InModuleScope CtsReliability {
                $sample = & $script:CtsPilotLiveUpdateScript
                $sample.Guest | Should -Be $env:COMPUTERNAME
                $sample.StartMode | Should -Be 'Manual'
                $sample.State | Should -Be 'Running'
                $sample.NoAutoUpdate | Should -Be 1
                $sample.DODownloadMode | Should -Be 99
                @($sample.UpdatePolicy.Keys) | Should -Be @('ConfigureDeadlineForQualityUpdates')
                $sample.UpdatePolicy.ConfigureDeadlineForQualityUpdates | Should -Be 2
                $sample.UpdateRebootPending | Should -BeExactly $false
            }
        }

        # H4
        It 'returns a missing AU value as null instead of failing the probe' {
            $script:LiveReg.Remove('HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU')
            InModuleScope CtsReliability {
                $sample = & $script:CtsPilotLiveUpdateScript
                $null -eq $sample.NoAutoUpdate | Should -BeTrue
                $sample.PSObject.Properties.Name | Should -Contain 'NoAutoUpdate'
                $sample.DODownloadMode | Should -Be 99
                $sample.UpdateRebootPending | Should -BeExactly $false
            }
        }

        It 'reports a pending reboot when <Key> exists' -ForEach @(
            @{ Key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired' }
            @{ Key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending' }
        ) {
            $script:LiveReg[$Key] = [ordered]@{}
            InModuleScope CtsReliability {
                (& $script:CtsPilotLiveUpdateScript).UpdateRebootPending | Should -BeExactly $true
            }
        }

        It 'fails closed when the servicing key that holds the pending-reboot state is absent' {
            $script:LiveReg.Remove('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing')
            InModuleScope CtsReliability {
                { & $script:CtsPilotLiveUpdateScript } | Should -Throw -ExpectedMessage 'Pending-reboot state is unreadable.'
            }
        }
    }

    It 'blocks wrong identity and missing or mistyped policy' {
        InModuleScope CtsReliability {
            $device = [pscustomobject]@{ deviceId = 'GUEST1' }
            $sample = [pscustomobject]@{ Guest = 'OTHER'; StartMode = 'Disabled'; State = 'Running'; UpdateRebootPending = $false }
            $findings = @(Test-CtsPilotLiveUpdate -Sample $sample -SnapshotDevice $device)
            $findings | Should -Be @('Guest computer name does not match the snapshot', 'Automatic updates must be off by policy (NoAutoUpdate=1, DODownloadMode=99)')
            $invalid = [pscustomobject]@{ Guest = @('GUEST1', 'GUEST1'); StartMode = 'Manual'; State = 'Stopped'; NoAutoUpdate = '1'; DODownloadMode = 99; UpdateRebootPending = $false }
            $findings = @(Test-CtsPilotLiveUpdate -Sample $invalid -SnapshotDevice $device)
            $findings | Should -Be @('Guest computer name does not match the snapshot', 'Automatic updates must be off by policy (NoAutoUpdate=1, DODownloadMode=99)')
        }
    }

    Context 'Test-CtsPilotLiveUpdate policy and pending reboot' {
        BeforeAll {
            $script:Policy = 'Automatic updates must be off by policy (NoAutoUpdate=1, DODownloadMode=99)'
            $script:Reboot = 'A Windows Update or servicing reboot is pending, or its state is unknown'
            $script:Old = 'Windows Update must be disabled and stopped with NoAutoUpdate=1'
            # A compliant sample with the service at its default (Manual) and running: the start type is not gated here.
            function New-UpdateSample([hashtable]$Change = @{}, [string[]]$Remove = @()) {
                $s = [ordered]@{ Guest = 'GUEST1'; StartMode = 'Manual'; State = 'Running'; NoAutoUpdate = 1; DODownloadMode = 99; UpdateRebootPending = $false }
                foreach ($k in $Change.Keys) { $s[$k] = $Change[$k] }
                foreach ($k in $Remove) { $s.Remove($k) }
                [pscustomobject]$s
            }
            function Get-UpdateFindings($Sample) {
                InModuleScope CtsReliability -Parameters @{ Sample = $Sample } {
                    param($Sample)
                    @(Test-CtsPilotLiveUpdate -Sample $Sample -SnapshotDevice ([pscustomobject]@{ deviceId = 'GUEST1' }))
                }
            }
        }

        # H1
        It 'accepts a Manual, running service when both policies are set and no reboot is pending' {
            @(Get-UpdateFindings (New-UpdateSample)) | Should -BeNullOrEmpty
            @(Get-UpdateFindings (New-UpdateSample @{ NoAutoUpdate = [long]1; DODownloadMode = [long]99 })) | Should -BeNullOrEmpty
        }

        # H2
        It 'reports only the policy finding when DODownloadMode is <Case>' -ForEach @(
            @{ Case = 'missing'; Change = @{}; Remove = @('DODownloadMode') }
            @{ Case = '1'; Change = @{ DODownloadMode = 1 }; Remove = @() }
            @{ Case = 'the string 99'; Change = @{ DODownloadMode = '99' }; Remove = @() }
        ) {
            $findings = @(Get-UpdateFindings (New-UpdateSample $Change $Remove))
            $findings | Should -Be @($script:Policy)
            $findings | Should -Not -Contain $script:Old
        }

        # H3
        It 'reports only the reboot finding when UpdateRebootPending is <Case>' -ForEach @(
            @{ Case = 'true'; Change = @{ UpdateRebootPending = $true }; Remove = @() }
            @{ Case = 'missing'; Change = @{}; Remove = @('UpdateRebootPending') }
            @{ Case = "the string 'False'"; Change = @{ UpdateRebootPending = 'False' }; Remove = @() }
            @{ Case = 'true on a Disabled, stopped service'; Change = @{ UpdateRebootPending = $true; StartMode = 'Disabled'; State = 'Stopped' }; Remove = @() }
        ) {
            @(Get-UpdateFindings (New-UpdateSample $Change $Remove)) | Should -Be @($script:Reboot)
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
