#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force
    . (Join-Path $PSScriptRoot 'PilotTrackedProcessFixture.ps1')
    function Get-TestProcessArguments([string]$Command) {
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Command))
        "-NoProfile -NonInteractive -EncodedCommand $encoded"
    }
}

Describe 'session-owned pilot process operations' {
    BeforeEach {
        Mock -ModuleName CtsReliability Invoke-CtsGuestCommand { & $ScriptBlock @ArgumentList }
        $script:Token = [guid]::NewGuid().ToString('N')
        $script:Stdout = Join-Path $TestDrive "$($script:Token)-stdout.txt"
        $script:Stderr = Join-Path $TestDrive "$($script:Token)-stderr.txt"
        $script:PreviousRegistry = Get-Variable -Name CtsReliabilityPilotProcesses -Scope Global -ErrorAction SilentlyContinue
        $script:PreviousRegistryValue = if ($null -ne $script:PreviousRegistry) { $script:PreviousRegistry.Value }
        $global:CtsReliabilityPilotProcesses = @{}
    }

    AfterEach {
        try { Clear-TestTrackedProcesses }
        finally {
            if ($null -eq $script:PreviousRegistry) { Remove-Variable -Name CtsReliabilityPilotProcesses -Scope Global }
            else { $global:CtsReliabilityPilotProcesses = $script:PreviousRegistryValue }
        }
    }

    It 'refuses retired Start before either transport (<Timeout>)' -ForEach @(@{ Timeout = 0 }, @{ Timeout = 1 }) {
        Mock -ModuleName CtsReliability Invoke-CtsGuestCommand { throw 'Unexpected direct transport' }
        Mock -ModuleName CtsReliability Invoke-Command { throw 'Unexpected job transport' }
        Mock -ModuleName CtsReliability Invoke-CtsLogged { throw 'Unexpected transport setup' }
        InModuleScope CtsReliability -Parameters @{ Timeout = $Timeout; Token = $script:Token } {
            param($Timeout, $Token)
            { Invoke-CtsPilotProcessAction -GuestSession ([pscustomobject]@{}) -Action Start -Token $Token -TimeoutSeconds $Timeout } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
        Should -Invoke -ModuleName CtsReliability Invoke-CtsGuestCommand -Times 0 -Exactly
        Should -Invoke -ModuleName CtsReliability Invoke-Command -Times 0 -Exactly
        Should -Invoke -ModuleName CtsReliability Invoke-CtsLogged -Times 0 -Exactly
        $global:CtsReliabilityPilotProcesses.Count | Should -Be 0
    }

    It 'refuses direct guest Start before reading the registry or touching either output' {
        [IO.File]::WriteAllText($script:Stdout, 'existing')
        Mock -ModuleName CtsReliability Get-Variable { throw 'Unexpected registry access' } -ParameterFilter {
            $Name -contains 'CtsReliabilityPilotProcesses'
        }
        InModuleScope CtsReliability -Parameters @{ Token = $script:Token; OutFile = $script:Stdout; ErrFile = $script:Stderr } {
            param($Token, $OutFile, $ErrFile)
            { & $script:CtsPilotProcessScript 'Start' $Token 'C:\not-installed\fixture.exe' @('contains spaces') $OutFile $ErrFile 1 0 } |
                Should -Throw "Unsupported process action 'Start'."
        }
        Should -Invoke -ModuleName CtsReliability Get-Variable -Times 0 -Exactly -ParameterFilter {
            $Name -contains 'CtsReliabilityPilotProcesses'
        }
        [IO.File]::ReadAllText($script:Stdout) | Should -BeExactly 'existing'
        $script:Stderr | Should -Not -Exist
        $global:CtsReliabilityPilotProcesses.Count | Should -Be 0
    }

    Describe 'timed pilot process operations' {
        BeforeAll {
            $script:CompletedJob = $null
            $script:FailedJob = $null
            if ($env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK) { throw 'Earlier integrated actor custody is unconfirmed; no further fixture started.' }
            $script:Guest = [pscustomobject]@{ Session = (New-MockObject -Type ([System.Management.Automation.Runspaces.PSSession])); Channel = 'Direct'; Target = 'vm'; LogPath = '' }
            $script:CompletedJob = Start-Job -ScriptBlock { }
            $null = Wait-Job -Job $script:CompletedJob
            if ($env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK) { throw 'Earlier integrated actor custody is unconfirmed; no further fixture started.' }
            $script:FailedJob = Start-Job -ScriptBlock { throw 'job failed' }
            $null = Wait-Job -Job $script:FailedJob
        }

        AfterAll {
            if ($null -ne $script:CompletedJob) { Remove-Job -Job $script:CompletedJob -Force -ErrorAction SilentlyContinue }
            if ($null -ne $script:FailedJob) { Remove-Job -Job $script:FailedJob -Force -ErrorAction SilentlyContinue }
        }

        BeforeEach {
            Mock -ModuleName CtsReliability Invoke-Command { $script:CompletedJob }
            Mock -ModuleName CtsReliability Wait-Job { $script:CompletedJob }
            Mock -ModuleName CtsReliability Receive-Job { [pscustomobject]@{ Token = ('a' * 32); ProcessId = 123; Exited = $false; ExitCode = $null } }
            Mock -ModuleName CtsReliability Remove-Job { }
        }

        It 'returns the remote result and removes the job' {
            InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest } {
                param($Guest)
                $result = Invoke-CtsPilotProcessAction -GuestSession $Guest -Action Status -Token ('a' * 32) -TimeoutSeconds 10
                $result.ProcessId | Should -Be 123
            }
            Should -Invoke -ModuleName CtsReliability Invoke-Command -Times 1 -Exactly -ParameterFilter { $AsJob }
            Should -Invoke -ModuleName CtsReliability Remove-Job -Times 1 -Exactly
        }

        It 'reports an unknown outcome on timeout and removes the job' {
            Mock -ModuleName CtsReliability Wait-Job { }
            InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest } {
                param($Guest)
                { Invoke-CtsPilotProcessAction -GuestSession $Guest -Action Status -Token ('a' * 32) -TimeoutSeconds 1 } | Should -Throw '*outcome is unknown*'
            }
            Should -Invoke -ModuleName CtsReliability Remove-Job -Times 1 -Exactly
        }

        It 'rejects failed jobs and missing results' {
            Mock -ModuleName CtsReliability Invoke-Command { $script:FailedJob }
            InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest } {
                param($Guest)
                { Invoke-CtsPilotProcessAction -GuestSession $Guest -Action Stop -Token ('a' * 32) -TimeoutSeconds 1 } | Should -Throw '*outcome is unknown*'
            }
            Mock -ModuleName CtsReliability Invoke-Command { $script:CompletedJob }
            Mock -ModuleName CtsReliability Receive-Job { }
            InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest } {
                param($Guest)
                { Invoke-CtsPilotProcessAction -GuestSession $Guest -Action Status -Token ('a' * 32) -TimeoutSeconds 1 } | Should -Throw '*exactly one result*'
            }
        }

        It 'treats submission errors and mismatched process identity as unknown outcomes' {
            Mock -ModuleName CtsReliability Invoke-Command { throw 'submission failed' }
            InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest } {
                param($Guest)
                { Invoke-CtsPilotProcessAction -GuestSession $Guest -Action Status -Token ('a' * 32) -TimeoutSeconds 1 } | Should -Throw '*outcome is unknown*'
            }
            Mock -ModuleName CtsReliability Invoke-Command { $script:CompletedJob }
            Mock -ModuleName CtsReliability Receive-Job { [pscustomobject]@{ Token = ('b' * 32); ProcessId = 123; Exited = $false } }
            InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest } {
                param($Guest)
                { Invoke-CtsPilotProcessAction -GuestSession $Guest -Action Status -Token ('a' * 32) -TimeoutSeconds 1 } | Should -Throw '*invalid token*'
            }
        }

        It 'rejects malformed status and reports logging failure as an unknown outcome' {
            Mock -ModuleName CtsReliability Receive-Job { [pscustomobject]@{ Token = ('a' * 32); ProcessId = 123; Exited = $true } }
            InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest } {
                param($Guest)
                { Invoke-CtsPilotProcessAction -GuestSession $Guest -Action Status -Token ('a' * 32) -TimeoutSeconds 1 } | Should -Throw '*invalid exit code*'
            }
            Mock -ModuleName CtsReliability Receive-Job { [pscustomobject]@{ Token = ('a' * 32); ProcessId = 123; Exited = $false; ExitCode = $null } }
            Mock -ModuleName CtsReliability Write-CtsLogEntry { throw 'simulated logging failure' }
            InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest } {
                param($Guest)
                { Invoke-CtsPilotProcessAction -GuestSession $Guest -Action Status -Token ('a' * 32) -TimeoutSeconds 1 } | Should -Throw '*outcome is unknown*'
            }
        }

        It 'rejects incomplete stop and completion responses' {
            Mock -ModuleName CtsReliability Receive-Job { [pscustomobject]@{ Token = ('a' * 32); ProcessId = 123; Exited = $false; ExitCode = $null } }
            InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest } {
                param($Guest)
                { Invoke-CtsPilotProcessAction -GuestSession $Guest -Action Stop -Token ('a' * 32) -TimeoutSeconds 1 } | Should -Throw '*invalid exit state*'
            }
            Mock -ModuleName CtsReliability Receive-Job { [pscustomobject]@{ Token = ('a' * 32); ProcessId = 123; ExitCode = $null } }
            InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest } {
                param($Guest)
                { Invoke-CtsPilotProcessAction -GuestSession $Guest -Action Complete -Token ('a' * 32) -TimeoutSeconds 1 } | Should -Throw '*invalid exit code*'
            }
        }
    }

    It 'retains a process handle, collects raw output, and preserves the exit code' {
        $id = New-TestTrackedProcess $script:Token (Get-TestProcessArguments '[Console]::Out.Write("out"); [Console]::Error.Write("err"); exit 7') $script:Stdout $script:Stderr
        InModuleScope CtsReliability -Parameters @{ Token = $script:Token; Id = $id; OutFile = $script:Stdout; ErrFile = $script:Stderr } {
            param($Token, $Id, $OutFile, $ErrFile)
            $guest = [pscustomobject]@{}
            try {
                $handle = $global:CtsReliabilityPilotProcesses[$Token].PinnedHandle
                $global:CtsReliabilityPilotProcesses[$Token].Process.WaitForExit(30000) | Should -BeTrue
                $stopped = Invoke-CtsPilotProcessAction -GuestSession $guest -Action Stop -Token $Token
                $stopped.ExitCode | Should -Be 7
                $finished = Invoke-CtsPilotProcessAction -GuestSession $guest -Action Complete -Token $Token -WaitMilliseconds 30000
                $finished.ProcessId | Should -Be $Id
                $finished.ExitCode | Should -Be 7
                $handle.IsClosed | Should -BeTrue
                [IO.File]::ReadAllText($OutFile) | Should -Be 'out'
                [IO.File]::ReadAllText($ErrFile) | Should -Be 'err'
                { Invoke-CtsPilotProcessAction -GuestSession $guest -Action Status -Token $Token } | Should -Throw '*Unknown process token*'
            }
            finally {
                if ($global:CtsReliabilityPilotProcesses.ContainsKey($Token)) {
                    Invoke-CtsPilotProcessAction -GuestSession $guest -Action Complete -Token $Token -WaitMilliseconds 10000 | Out-Null
                }
            }
        }
    }

    It 'refuses early completion or unknown tokens and then completes the original tracked process' {
        $release = Join-Path $TestDrive "$($script:Token)-release.txt"
        $command = '$limit=[Diagnostics.Stopwatch]::StartNew(); while (-not [IO.File]::Exists(''{0}'')) {{ if ($limit.Elapsed.TotalSeconds -ge 60) {{ exit 2 }}; Start-Sleep -Milliseconds 50 }}; exit 0' -f $release.Replace("'", "''")
        $id = New-TestTrackedProcess $script:Token (Get-TestProcessArguments $command) $script:Stdout $script:Stderr
        InModuleScope CtsReliability -Parameters @{ Token = $script:Token; Id = $id; Release = $release } {
            param($Token, $Id, $Release)
            $guest = [pscustomobject]@{}
            $status = Invoke-CtsPilotProcessAction -GuestSession $guest -Action Status -Token $Token
            $status.Exited | Should -BeFalse
            { Invoke-CtsPilotProcessAction -GuestSession $guest -Action Status -Token ([guid]::NewGuid().ToString('N')) } | Should -Throw '*Unknown process token*'
            { Invoke-CtsPilotProcessAction -GuestSession $guest -Action Stop -Token ([guid]::NewGuid().ToString('N')) } | Should -Throw '*Unknown process token*'
            { Invoke-CtsPilotProcessAction -GuestSession $guest -Action Complete -Token $Token -WaitMilliseconds 1 } | Should -Throw '*has not exited*'
            [IO.File]::WriteAllText($Release, '')
            $finished = Invoke-CtsPilotProcessAction -GuestSession $guest -Action Complete -Token $Token -WaitMilliseconds 30000
            $finished.ProcessId | Should -Be $Id
            $finished.ExitCode | Should -Be 0
        }
    }

    It 'stops the pinned process without affecting a second tracked process' {
        $arguments = Get-TestProcessArguments 'Start-Sleep -Seconds 60'
        $otherToken = [guid]::NewGuid().ToString('N')
        $otherOut = Join-Path $TestDrive "$otherToken-stdout.txt"
        $otherErr = Join-Path $TestDrive "$otherToken-stderr.txt"
        $firstId = New-TestTrackedProcess $script:Token $arguments $script:Stdout $script:Stderr
        $secondId = New-TestTrackedProcess $otherToken $arguments $otherOut $otherErr
        InModuleScope CtsReliability -Parameters @{ Token = $script:Token; Other = $otherToken; FirstId = $firstId; SecondId = $secondId } {
            param($Token, $Other, $FirstId, $SecondId)
            $guest = [pscustomobject]@{}
            try {
                { Invoke-CtsPilotProcessAction -GuestSession $guest -Action Stop -Token $Token -ExpectedProcessId $SecondId } |
                    Should -Throw '*does not match*'
                (Invoke-CtsPilotProcessAction -GuestSession $guest -Action Status -Token $Token -ExpectedProcessId $FirstId).Exited | Should -BeFalse
                $global:CtsReliabilityPilotProcesses[$Token].HandlePinned = $false
                try {
                    { Invoke-CtsPilotProcessAction -GuestSession $guest -Action Stop -Token $Token } | Should -Throw '*not pinned*'
                    (Invoke-CtsPilotProcessAction -GuestSession $guest -Action Status -Token $Token).Exited | Should -BeFalse
                }
                finally { $global:CtsReliabilityPilotProcesses[$Token].HandlePinned = $true }
                $stopped = Invoke-CtsPilotProcessAction -GuestSession $guest -Action Stop -Token $Token -WaitMilliseconds 10000 -ExpectedProcessId $FirstId
                $stopped.ProcessId | Should -Be $FirstId
                $stopped.Exited | Should -BeTrue
                $otherStatus = Invoke-CtsPilotProcessAction -GuestSession $guest -Action Status -Token $Other
                $otherStatus.ProcessId | Should -Be $SecondId
                $otherStatus.Exited | Should -BeFalse
            }
            finally {
                foreach ($id in $Token, $Other) {
                    if ($global:CtsReliabilityPilotProcesses.ContainsKey($id)) {
                        Invoke-CtsPilotProcessAction -GuestSession $guest -Action Stop -Token $id -WaitMilliseconds 10000 | Out-Null
                        Invoke-CtsPilotProcessAction -GuestSession $guest -Action Complete -Token $id -WaitMilliseconds 10000 | Out-Null
                    }
                }
            }
        }
    }

    It 'retains tracking if stopping a live process fails' {
        $null = New-TestTrackedProcess $script:Token (Get-TestProcessArguments 'Start-Sleep -Seconds 60') $script:Stdout $script:Stderr
        InModuleScope CtsReliability -Parameters @{ Token = $script:Token } {
            param($Token)
            $guest = [pscustomobject]@{}
            Mock Stop-Process { throw 'simulated stop failure' }
            { Invoke-CtsPilotProcessAction -GuestSession $guest -Action Stop -Token $Token } | Should -Throw '*simulated stop failure*'
            $global:CtsReliabilityPilotProcesses[$Token].HandlePinned | Should -BeTrue
            (Invoke-CtsPilotProcessAction -GuestSession $guest -Action Status -Token $Token).Exited | Should -BeFalse
        }
    }

    It 'releases tracking when output capture has failed after the process exits' {
        $null = New-TestTrackedProcess $script:Token (Get-TestProcessArguments 'exit 0') $script:Stdout $script:Stderr
        InModuleScope CtsReliability -Parameters @{ Token = $script:Token } {
            param($Token)
            $guest = [pscustomobject]@{}
            $record = $global:CtsReliabilityPilotProcesses[$Token]
            try {
                $record.Process.WaitForExit(30000) | Should -BeTrue
                [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($record.StdoutTask, $record.StderrTask), 30000) | Should -BeTrue
                $handle = $record.PinnedHandle
                $record.StdoutTask = [Threading.Tasks.Task]::FromException([Exception]::new('simulated capture failure'))
                { Invoke-CtsPilotProcessAction -GuestSession $guest -Action Complete -Token $Token -WaitMilliseconds 30000 } | Should -Throw
                $handle.IsClosed | Should -BeTrue
                $global:CtsReliabilityPilotProcesses.ContainsKey($Token) | Should -BeFalse
            }
            finally {
                if ($global:CtsReliabilityPilotProcesses.ContainsKey($Token)) {
                    try { Invoke-CtsPilotProcessAction -GuestSession $guest -Action Complete -Token $Token -WaitMilliseconds 30000 | Out-Null } catch {}
                }
            }
        }
    }

}
