#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force
    function New-CaptureSample {
        [pscustomobject]@{
            Guest = 'GUEST-A'; BootBeforeUtc = '2026-01-01T00:00:00Z'; BootAfterUtc = '2026-01-01T00:00:00Z'
            CrashDumpEnabled = 1; DumpFile = 'C:\Windows\MEMORY.DMP'; AutoReboot = 1; NMICrashDump = 1
            TotalMemoryBytes = 8GB; FreeDiskBytes = 17GB; AutomaticManagedPagefile = $false
            PageFileSettings = @([pscustomobject]@{ Name = 'C:\pagefile.sys'; InitialMB = 9216L; MaximumMB = 9216L })
            ActivePageFiles = @([pscustomobject]@{ Name = 'C:\pagefile.sys'; AllocatedMB = 9216L })
        }
    }
}

Describe 'live crash-capture readiness' {
    It 'accepts matching settings, boot, active pagefile and sufficient space' {
        $sample = New-CaptureSample
        $guest = [pscustomobject]@{ Guest = 'GUEST-A'; BootUtc = '2026-01-01T00:00:00Z' }
        InModuleScope CtsReliability -Parameters @{ Sample = $sample; Guest = $guest } {
            param($Sample, $Guest)
            @(Test-CtsPilotCrashCaptureSample -Sample $Sample -GuestSample $Guest).Count | Should -Be 0
        }
    }

    It 'rejects a boot change and missing required configuration' {
        $sample = New-CaptureSample
        $sample.Guest = 'OTHER'; $sample.BootAfterUtc = '2026-01-01T01:00:00Z'
        $sample.CrashDumpEnabled = 2; $sample.DumpFile = 'C:\other.dmp'; $sample.AutoReboot = 0
        $guest = [pscustomobject]@{ Guest = 'GUEST-A'; BootUtc = '2026-01-01T00:00:00Z' }
        InModuleScope CtsReliability -Parameters @{ Sample = $sample; Guest = $guest } {
            param($Sample, $Guest)
            $findings = @(Test-CtsPilotCrashCaptureSample -Sample $Sample -GuestSample $Guest)
            $findings | Should -Contain 'Crash-capture guest identity does not match the live guest'
            $findings | Should -Contain 'Crash-capture boot identity is missing or changed'
            $findings | Should -Contain 'Crash-capture CrashDumpEnabled must be enabled'
            $findings | Should -Contain 'Crash-capture AutoReboot must be enabled'
            $findings | Should -Contain 'Crash-capture dump path must be C:\Windows\MEMORY.DMP'
        }
    }

    It 'rejects insufficient disk or an inactive or undersized pagefile' {
        $sample = New-CaptureSample
        $sample.FreeDiskBytes = 17GB - 1
        $sample.ActivePageFiles[0].AllocatedMB = 8192L
        $guest = [pscustomobject]@{ Guest = 'GUEST-A'; BootUtc = '2026-01-01T00:00:00Z' }
        InModuleScope CtsReliability -Parameters @{ Sample = $sample; Guest = $guest } {
            param($Sample, $Guest)
            $findings = @(Test-CtsPilotCrashCaptureSample -Sample $Sample -GuestSample $Guest)
            $findings | Should -Contain 'Crash-capture guest disk lacks space for a dump, guest copy, and 1 GiB margin'
            $findings | Should -Contain 'Crash-capture configured and active C:\pagefile.sys must each cover memory plus 1 GiB'
        }
    }

    It 'treats a timed-out remote observation as unknown and releases the job' {
        $script:CaptureJob = Start-Job -ScriptBlock { }
        $null = Wait-Job -Job $script:CaptureJob
        $guest = [pscustomobject]@{ Session = (New-MockObject -Type ([Management.Automation.Runspaces.PSSession])) }
        try {
            Mock -ModuleName CtsReliability Invoke-Command { $script:CaptureJob }
            Mock -ModuleName CtsReliability Wait-Job { }
            Mock -ModuleName CtsReliability Remove-Job { }
            InModuleScope CtsReliability -Parameters @{ Guest = $guest } {
                param($Guest)
                { Get-CtsPilotCrashCaptureSample -GuestSession $Guest -TimeoutSeconds 1 } |
                    Should -Throw '*timed out*'
            }
            Should -Invoke -ModuleName CtsReliability Remove-Job -Times 1 -Exactly
        }
        finally { Microsoft.PowerShell.Core\Remove-Job -Job $script:CaptureJob -Force -ErrorAction SilentlyContinue }
    }

    It 'rejects evidence paths that traverse a junction rather than measuring the wrong volume' {
        $target = Join-Path $TestDrive 'target'
        $junction = Join-Path $TestDrive 'junction'
        $null = New-Item -ItemType Directory -Path $target
        $null = New-Item -ItemType Junction -Path $junction -Target $target
        InModuleScope CtsReliability -Parameters @{ Junction = $junction; Target = $target } {
            param($Junction, $Target)
            (Get-CtsPilotCrashCaptureHostFreeBytes -OutputDirectory $Target) | Should -BeGreaterThan 0
            { Get-CtsPilotCrashCaptureHostFreeBytes -OutputDirectory $Junction } | Should -Throw '*reparse point*'
        }
    }
}
