#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force
    function New-CrashEventXml {
        param(
            [string]$ProcessId = '0x7b',
            [string]$Creation = '0x01db000000000001',
            [string]$AppPath = 'C:\ctsReliability\tools\ctsTraffic.exe',
            [string]$Computer = 'GUEST-A.example.test',
            [string]$Time = '2024-06-02T00:00:00.0000000Z',
            [string]$Exception = 'c0000005'
        )
        @"
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System><Provider Name="Application Error"/><EventID>1000</EventID><Level>2</Level>
    <TimeCreated SystemTime="$Time"/><EventRecordID>42</EventRecordID><Channel>Application</Channel><Computer>$Computer</Computer></System>
  <EventData><Data Name="ProcessId">$ProcessId</Data><Data Name="ProcessCreationTime">$Creation</Data>
    <Data Name="AppPath">$AppPath</Data><Data Name="ExceptionCode">$Exception</Data></EventData>
</Event>
"@
    }
}

Describe 'application crash event parsing' {
    It 'parses Windows event fields with hexadecimal process identity' {
        $xml = New-CrashEventXml
        InModuleScope CtsReliability -Parameters @{ Xml = $xml } {
            param($Xml)
            $event = ConvertFrom-CtsPilotCrashEvent -Xml $Xml
            $event.ProcessId | Should -Be 123
            $event.CreationFileTime | Should -Be ([Convert]::ToInt64('01db000000000001', 16))
            $event.RecordId | Should -Be 42
            $event.AppPath | Should -Be 'C:\ctsReliability\tools\ctsTraffic.exe'
            $event.Xml | Should -Be $Xml
        }
    }

    It 'rejects malformed, duplicate, non-crash, and external-entity XML' {
        $xml = New-CrashEventXml
        InModuleScope CtsReliability -Parameters @{ Xml = $xml } {
            param($Xml)
            foreach ($invalid in @(
                $Xml.Replace('<EventID>1000</EventID>', '<EventID>1001</EventID>'),
                $Xml.Replace('<Level>2</Level>', '<Level>4</Level>'),
                $Xml.Replace('Name="ProcessId">0x7b', 'Name="ProcessId">invalid'),
                $Xml.Replace('<Data Name="ProcessId">0x7b</Data>', '<Data Name="ProcessId">0x7b</Data><Data Name="ProcessId">0x7b</Data>'),
                '<!DOCTYPE Event [<!ENTITY x SYSTEM "file:///C:/unavailable">]><Event>&x;</Event>'
            )) {
                { ConvertFrom-CtsPilotCrashEvent -Xml $invalid } | Should -Throw
            }
        }
    }
}

Describe 'read-only child crash observation' {
    BeforeEach {
        $script:Guest = [pscustomobject]@{ VMName = 'vm-a'; Target = 'vm-a'; Channel = 'Direct'; Session = [pscustomobject]@{}; LogPath = '' }
        $script:Evidence = [pscustomobject]@{
            Reason = 'Exited'; ChildProcessId = [long]123; ChildExitCode = [long]-1073741819
            ChildStartFileTime = '0x01db000000000001'; ChildStartTimeError = $null
        }
        $start = [DateTime]::FromFileTimeUtc([Convert]::ToInt64('01db000000000001', 16))
        $script:Boot = $start.AddHours(-1).ToString('o')
        $script:EventTime = $start.AddSeconds(1).ToString('o')
        $script:Sample = [pscustomobject]@{
            Guest = 'GUEST-A'; BootBeforeUtc = $script:Boot; BootAfterUtc = $script:Boot
            ObservedUtc = $start.AddMinutes(1).ToString('o'); LimitReached = $false
            Events = @(New-CrashEventXml -Time $script:EventTime)
        }
        Mock -ModuleName CtsReliability Invoke-CtsLogged { $script:Sample }
    }

    It 'correlates a crash event to the exact child and retains raw evidence' {
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Evidence = $script:Evidence; Boot = $script:Boot } {
            param($Guest, $Evidence, $Boot)
            $result = Get-CtsPilotCrashObservation -GuestSession $Guest -ExpectedGuest 'GUEST-A' -ExpectedBootUtc $Boot `
                -Executable 'C:\ctsReliability\tools\ctsTraffic.exe' -Evidence $Evidence -TimeoutSeconds 10
            $result.Outcome | Should -Be 'CrashObserved'
            $result.Events.Count | Should -Be 1
            $result.Events[0].RecordId | Should -Be 42
            $result.Events[0].Xml | Should -Match 'Application Error'
            $result.ChildExitCode | Should -Be -1073741819
        }
    }

    It 'does not identify a crash from an unrelated PID, creation time, executable, or guest' {
        $script:Sample.Events = @(
            (New-CrashEventXml -Time $script:EventTime -ProcessId '0x7c')
            (New-CrashEventXml -Time $script:EventTime -Creation '0x01db000000000002')
            (New-CrashEventXml -Time $script:EventTime -AppPath 'C:\other\ctsTraffic.exe')
            (New-CrashEventXml -Time $script:EventTime -Computer 'GUEST-B')
        )
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Evidence = $script:Evidence; Boot = $script:Boot } {
            param($Guest, $Evidence, $Boot)
            $result = Get-CtsPilotCrashObservation -GuestSession $Guest -ExpectedGuest 'GUEST-A' -ExpectedBootUtc $Boot `
                -Executable 'C:\ctsReliability\tools\ctsTraffic.exe' -Evidence $Evidence -TimeoutSeconds 10
            $result.Outcome | Should -Be 'NotObserved'
            $result.Events.Count | Should -Be 0
        }
    }

    It 'reports an empty search as not observed and a truncated search as unknown' {
        $script:Sample.Events = @()
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Evidence = $script:Evidence; Boot = $script:Boot; Sample = $script:Sample } {
            param($Guest, $Evidence, $Boot, $Sample)
            $result = Get-CtsPilotCrashObservation -GuestSession $Guest -ExpectedGuest 'GUEST-A' -ExpectedBootUtc $Boot `
                -Executable 'C:\ctsReliability\tools\ctsTraffic.exe' -Evidence $Evidence -TimeoutSeconds 10
            $result.Outcome | Should -Be 'NotObserved'
            $Sample.LimitReached = $true
            $result = Get-CtsPilotCrashObservation -GuestSession $Guest -ExpectedGuest 'GUEST-A' -ExpectedBootUtc $Boot `
                -Executable 'C:\ctsReliability\tools\ctsTraffic.exe' -Evidence $Evidence -TimeoutSeconds 10
            $result.Outcome | Should -Be 'Unknown'
            $result.LimitReached | Should -BeTrue
            $result.Events.Count | Should -Be 0
        }
    }

    It 'does not equate an ordinary exit, missing identity, or monitoring loss with a crash' {
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Evidence = $script:Evidence; Boot = $script:Boot } {
            param($Guest, $Evidence, $Boot)
            $arguments = @{
                GuestSession = $Guest; ExpectedGuest = 'GUEST-A'; ExpectedBootUtc = $Boot
                Executable = 'C:\ctsReliability\tools\ctsTraffic.exe'; Evidence = $Evidence; TimeoutSeconds = 10
            }
            $Evidence.ChildExitCode = 0
            { Get-CtsPilotCrashObservation @arguments } | Should -Throw '*abnormal child-exit identity*'
            $Evidence.ChildExitCode = 7; $Evidence.ChildStartFileTime = $null
            { Get-CtsPilotCrashObservation @arguments } | Should -Throw '*abnormal child-exit identity*'
            $Evidence.ChildStartFileTime = '0x01db000000000001'; $Evidence.Reason = 'MonitorLost'
            { Get-CtsPilotCrashObservation @arguments } | Should -Throw '*abnormal child-exit identity*'
        }
        Should -Invoke -ModuleName CtsReliability Invoke-CtsLogged -Times 0
    }

    It 'reports malformed events and a changed boot as unknown' {
        $script:Sample.Events = @('<bad/>')
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Evidence = $script:Evidence; Boot = $script:Boot; Sample = $script:Sample } {
            param($Guest, $Evidence, $Boot, $Sample)
            $arguments = @{
                GuestSession = $Guest; ExpectedGuest = 'GUEST-A'; ExpectedBootUtc = $Boot
                Executable = 'C:\ctsReliability\tools\ctsTraffic.exe'; Evidence = $Evidence; TimeoutSeconds = 10
            }
            $result = Get-CtsPilotCrashObservation @arguments
            $result.Outcome | Should -Be 'Unknown'
            $result.InvalidEventCount | Should -Be 1
            $Sample.BootAfterUtc = ([DateTime]::Parse($Boot).AddMinutes(1).ToUniversalTime().ToString('o'))
            $result = Get-CtsPilotCrashObservation @arguments
            $result.Outcome | Should -Be 'Unknown'
            $result.Error | Should -Match 'boot changed'
        }
    }

    It 'does not accept an event timestamp outside the observation window' {
        $script:Sample.Events = @(New-CrashEventXml -Time ([DateTime]::Parse($script:Sample.ObservedUtc).AddSeconds(1).ToUniversalTime().ToString('o')))
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Evidence = $script:Evidence; Boot = $script:Boot } {
            param($Guest, $Evidence, $Boot)
            $result = Get-CtsPilotCrashObservation -GuestSession $Guest -ExpectedGuest 'GUEST-A' -ExpectedBootUtc $Boot `
                -Executable 'C:\ctsReliability\tools\ctsTraffic.exe' -Evidence $Evidence -TimeoutSeconds 10
            $result.Outcome | Should -Be 'Unknown'
            $result.InvalidEventCount | Should -Be 1
        }
    }

    Describe 'timed crash-event collection' {
        BeforeAll {
            $script:TimedGuest = [pscustomobject]@{
                VMName = 'vm-a'; Target = 'vm-a'; Channel = 'Direct'; LogPath = ''
                Session = (New-MockObject -Type ([Management.Automation.Runspaces.PSSession]))
            }
            $script:TimedEvidence = [pscustomobject]@{
                Reason = 'Exited'; ChildProcessId = 123; ChildExitCode = 7
                ChildStartFileTime = '0x01db000000000001'; ChildStartTimeError = $null
            }
            $script:TimedStart = [DateTime]::FromFileTimeUtc([Convert]::ToInt64('01db000000000001', 16))
            $script:TimedBoot = $script:TimedStart.AddHours(-1).ToString('o')
            $script:CompletedJob = Start-Job -ScriptBlock { }
            $null = Wait-Job -Job $script:CompletedJob
        }

        AfterAll { Remove-Job -Job $script:CompletedJob -Force -ErrorAction SilentlyContinue }

        BeforeEach {
            Mock -ModuleName CtsReliability Invoke-CtsLogged { & $Action }
            Mock -ModuleName CtsReliability Invoke-Command { $script:CompletedJob }
            Mock -ModuleName CtsReliability Wait-Job { $script:CompletedJob }
            Mock -ModuleName CtsReliability Remove-Job { }
            Mock -ModuleName CtsReliability Receive-Job {
                [pscustomobject]@{
                    Guest = 'GUEST-A'; BootBeforeUtc = $script:TimedBoot; BootAfterUtc = $script:TimedBoot
                    ObservedUtc = $script:TimedStart.AddMinutes(1).ToString('o')
                    LimitReached = $false; Events = @()
                }
            }
        }

        It 'queries the supplied session and preserves an empty event result' {
            InModuleScope CtsReliability -Parameters @{ Guest = $script:TimedGuest; Evidence = $script:TimedEvidence; Boot = $script:TimedBoot } {
                param($Guest, $Evidence, $Boot)
                $result = Get-CtsPilotCrashObservation -GuestSession $Guest -ExpectedGuest 'GUEST-A' -ExpectedBootUtc $Boot `
                    -Executable 'C:\ctsReliability\tools\ctsTraffic.exe' -Evidence $Evidence -TimeoutSeconds 10
                $result.Outcome | Should -Be 'NotObserved'
            }
            Should -Invoke -ModuleName CtsReliability Invoke-Command -Times 1 -Exactly -ParameterFilter {
                $AsJob -and $ArgumentList[0] -eq '0x01db000000000001' -and $ArgumentList[1] -eq 256
            }
            Should -Invoke -ModuleName CtsReliability Remove-Job -Times 1 -Exactly
        }

        It 'keeps a timeout and a malformed receipt unknown' {
            Mock -ModuleName CtsReliability Wait-Job { }
            InModuleScope CtsReliability -Parameters @{ Guest = $script:TimedGuest; Evidence = $script:TimedEvidence; Boot = $script:TimedBoot } {
                param($Guest, $Evidence, $Boot)
                $result = Get-CtsPilotCrashObservation -GuestSession $Guest -ExpectedGuest 'GUEST-A' -ExpectedBootUtc $Boot `
                    -Executable 'C:\ctsReliability\tools\ctsTraffic.exe' -Evidence $Evidence -TimeoutSeconds 1
                $result.Outcome | Should -Be 'Unknown'
                $result.Error | Should -Match 'timed out'
            }
            Mock -ModuleName CtsReliability Wait-Job { $script:CompletedJob }
            Mock -ModuleName CtsReliability Receive-Job { [pscustomobject]@{ Guest = 'wrong' } }
            InModuleScope CtsReliability -Parameters @{ Guest = $script:TimedGuest; Evidence = $script:TimedEvidence; Boot = $script:TimedBoot } {
                param($Guest, $Evidence, $Boot)
                $result = Get-CtsPilotCrashObservation -GuestSession $Guest -ExpectedGuest 'GUEST-A' -ExpectedBootUtc $Boot `
                    -Executable 'C:\ctsReliability\tools\ctsTraffic.exe' -Evidence $Evidence -TimeoutSeconds 1
                $result.Outcome | Should -Be 'Unknown'
            }
            Should -Invoke -ModuleName CtsReliability Remove-Job -Times 2 -Exactly
        }
    }

    It 'treats a delayed or unavailable log observation as unknown, not as a crash' {
        Mock -ModuleName CtsReliability Invoke-CtsLogged { throw 'event query timed out' }
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Evidence = $script:Evidence; Boot = $script:Boot } {
            param($Guest, $Evidence, $Boot)
            $result = Get-CtsPilotCrashObservation -GuestSession $Guest -ExpectedGuest 'GUEST-A' -ExpectedBootUtc $Boot `
                -Executable 'C:\ctsReliability\tools\ctsTraffic.exe' -Evidence $Evidence -TimeoutSeconds 1
            $result.Outcome | Should -Be 'Unknown'
            $result.Error | Should -Match 'timed out'
        }
    }
}
