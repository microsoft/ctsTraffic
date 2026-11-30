#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force
    function New-RecoveryEvent([int]$RecordId) {
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>' +
            '<Provider Name="Microsoft-Windows-Kernel-General"/><EventID>12</EventID>' +
            "<EventRecordID>$RecordId</EventRecordID><Channel>System</Channel><Computer>CTSREL-A</Computer>" +
            '</System></Event>'
    }
}

Describe 'reboot evidence recovery' {
    BeforeEach {
        $script:Anchor = New-RecoveryEvent 100
        $script:Baseline = & (Get-Module CtsReliability) {
            param($Xml)
            New-CtsPilotRebootBaseline -Target 'ctsRel-A' -ExpectedGuest 'CTSREL-A' `
                -Sample ([pscustomobject]@{ Guest = 'CTSREL-A'; ObservedUtc = '2026-01-01T00:00:00Z'; LatestXml = $Xml })
        } $script:Anchor
        $script:Sample = [pscustomobject]@{
            Guest = 'CTSREL-A'; ObservedUtc = '2026-01-01T01:00:00Z'
            AnchorXml = $script:Anchor; LatestXml = (New-RecoveryEvent 101)
        }
        $script:Guest = [pscustomobject]@{
            Target = 'ctsRel-A'; VMName = 'ctsRel-A'; Channel = 'Direct'
            Session = (New-MockObject -Type ([Management.Automation.Runspaces.PSSession])); LogPath = ''
        }
        $script:Coordinator = [pscustomobject]@{
            RunToken = 'a' * 32; ServerVMName = 'ctsRel-A'; ServerDirectory = 'C:\runs\pilot-test'
            Server = [pscustomobject]@{ State = 'Unknown' }
        }
        $script:DumpMissing = $false
        $script:EventFailure = $false
        $script:RecoveryAction = ''
        $script:Destination = ''
        $script:Root = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $script:Root
        $script:MockJob = Start-Job -ScriptBlock { }
        $null = Wait-Job -Job $script:MockJob
        Mock -ModuleName CtsReliability Get-CtsPilotRebootSample { $script:Sample }
        Mock -ModuleName CtsReliability Get-CtsPilotSystemDumpInventory {
            [pscustomobject]@{
                Guest = 'CTSREL-A'
                Files = @([pscustomobject]@{ Path = 'C:\Windows\MEMORY.DMP'; Exists = -not $script:DumpMissing; Bytes = 12L })
            }
        }
        Mock -ModuleName CtsReliability New-CtsPilotRunDirectory { [IO.Path]::Combine($RootPath, "pilot-$Token") }
        Mock -ModuleName CtsReliability Invoke-Command {
            if ($null -eq $ArgumentList) {
                if ($script:EventFailure) { throw 'event collection failed' }
                $script:RecoveryAction = 'Events'
            }
            else {
                $script:RecoveryAction = 'Copy'
                $script:Destination = $ArgumentList[1]
            }
            $script:MockJob
        }
        Mock -ModuleName CtsReliability Wait-Job { $script:MockJob }
        Mock -ModuleName CtsReliability Receive-Job {
            if ($script:RecoveryAction -eq 'Events') {
                [pscustomobject]@{ Guest = 'CTSREL-A'; ObservedUtc = '2026-01-01T01:00:00Z'; LimitReached = $false; Events = @('event-xml') }
            }
            else {
                [pscustomobject]@{
                    SourcePath = 'C:\Windows\MEMORY.DMP'; DestinationPath = $script:Destination
                    Bytes = 12L; Sha256 = 'A' * 64
                }
            }
        }
        Mock -ModuleName CtsReliability Remove-Job { }
        Mock -ModuleName CtsReliability Copy-CtsPilotGuestArtifactToHost {
            [pscustomobject]@{ Outcome = 'Transferred'; Bytes = 12L; Sha256 = 'A' * 64; HostPath = 'C:\runs\copy\MEMORY.DMP' }
        }
    }
    AfterEach { Microsoft.PowerShell.Core\Remove-Job -Job $script:MockJob -Force -ErrorAction SilentlyContinue }

    It 'preserves a dump and system events even with an unknown worker, without retrying' {
        InModuleScope CtsReliability -Parameters @{
            Coordinator = $script:Coordinator; Guest = $script:Guest; Baseline = $script:Baseline; Root = $script:Root
        } {
            param($Coordinator, $Guest, $Baseline, $Root)
            $result = Invoke-CtsPilotRebootRecovery -Coordinator $Coordinator -Role Server -GuestSession $Guest `
                -RebootBaseline $Baseline -HostRunDirectory $Root -TimeoutSeconds 10
            $result.Error | Should -BeNullOrEmpty
            $result.EventError | Should -BeNullOrEmpty
            $result.Outcome | Should -Be 'EvidencePreserved'
            $result.DumpVerified | Should -BeTrue
            $result.HostCopy.Sha256 | Should -Be ('A' * 64)
            Test-Path -LiteralPath $result.EventPath | Should -BeTrue
            Test-Path -LiteralPath $result.ManifestPath | Should -BeTrue
            { Invoke-CtsPilotRebootRecovery -Coordinator $Coordinator -Role Server -GuestSession $Guest `
                -RebootBaseline $Baseline -HostRunDirectory $Root -TimeoutSeconds 10 } | Should -Throw
        }
        Should -Invoke -ModuleName CtsReliability New-CtsPilotRunDirectory -Times 1 -Exactly
        Should -Invoke -ModuleName CtsReliability Copy-CtsPilotGuestArtifactToHost -Times 1 -Exactly
    }

    It 'withholds recovery for an unconfirmed reboot' {
        $script:Sample.LatestXml = $script:Anchor
        InModuleScope CtsReliability -Parameters @{
            Coordinator = $script:Coordinator; Guest = $script:Guest; Baseline = $script:Baseline; Root = $script:Root
        } {
            param($Coordinator, $Guest, $Baseline, $Root)
            $result = Invoke-CtsPilotRebootRecovery -Coordinator $Coordinator -Role Server -GuestSession $Guest `
                -RebootBaseline $Baseline -HostRunDirectory $Root -TimeoutSeconds 10
            $result.Outcome | Should -Be 'Incomplete'
            $result.Error | Should -Match 'not confirmed'
        }
        Should -Invoke -ModuleName CtsReliability Get-CtsPilotSystemDumpInventory -Times 0
    }

    It 'still preserves the dump if system event collection fails' {
        $script:EventFailure = $true
        InModuleScope CtsReliability -Parameters @{
            Coordinator = $script:Coordinator; Guest = $script:Guest; Baseline = $script:Baseline; Root = $script:Root
        } {
            param($Coordinator, $Guest, $Baseline, $Root)
            $result = Invoke-CtsPilotRebootRecovery -Coordinator $Coordinator -Role Server -GuestSession $Guest `
                -RebootBaseline $Baseline -HostRunDirectory $Root -TimeoutSeconds 10
            $result.Outcome | Should -Be 'Incomplete'
            $result.EventError | Should -Match 'event collection failed'
            $result.HostCopy.Sha256 | Should -Be ('A' * 64)
        }
        Should -Invoke -ModuleName CtsReliability Copy-CtsPilotGuestArtifactToHost -Times 1 -Exactly
    }

    It 'records a missing dump without attempting a copy' {
        $script:DumpMissing = $true
        InModuleScope CtsReliability -Parameters @{
            Coordinator = $script:Coordinator; Guest = $script:Guest; Baseline = $script:Baseline; Root = $script:Root
        } {
            param($Coordinator, $Guest, $Baseline, $Root)
            $result = Invoke-CtsPilotRebootRecovery -Coordinator $Coordinator -Role Server -GuestSession $Guest `
                -RebootBaseline $Baseline -HostRunDirectory $Root -TimeoutSeconds 10
            $result.Outcome | Should -Be 'Incomplete'
            $result.Error | Should -Match 'MEMORY.DMP is missing'
            Test-Path -LiteralPath $result.EventPath | Should -BeTrue
        }
        Should -Invoke -ModuleName CtsReliability New-CtsPilotRunDirectory -Times 0
        Should -Invoke -ModuleName CtsReliability Copy-CtsPilotGuestArtifactToHost -Times 0
    }

    It 'keeps a mismatched host hash incomplete' {
        Mock -ModuleName CtsReliability Copy-CtsPilotGuestArtifactToHost {
            [pscustomobject]@{ Outcome = 'Transferred'; Bytes = 12L; Sha256 = 'B' * 64 }
        }
        InModuleScope CtsReliability -Parameters @{
            Coordinator = $script:Coordinator; Guest = $script:Guest; Baseline = $script:Baseline; Root = $script:Root
        } {
            param($Coordinator, $Guest, $Baseline, $Root)
            $result = Invoke-CtsPilotRebootRecovery -Coordinator $Coordinator -Role Server -GuestSession $Guest `
                -RebootBaseline $Baseline -HostRunDirectory $Root -TimeoutSeconds 10
            $result.Outcome | Should -Be 'Incomplete'
            $result.Error | Should -Match 'does not match'
            $result.DumpVerified | Should -BeFalse
        }
    }
}
