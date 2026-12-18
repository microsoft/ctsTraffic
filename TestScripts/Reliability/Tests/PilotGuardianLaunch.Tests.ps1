#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force
    $script:Guest = [pscustomobject]@{ Channel = 'Direct'; Target = 'vm'; LogPath = '' }
    $script:Token = 'a' * 32
}

Describe 'experimental guardian launch' {
    BeforeEach {
        Mock -ModuleName CtsReliability Invoke-CtsGuestCommand { throw 'Unexpected guest transport' }
        Mock -ModuleName CtsReliability Invoke-Command { throw 'Unexpected guest job transport' }
        Mock -ModuleName CtsReliability Write-CtsPilotHeartbeat { throw 'Unexpected heartbeat write' }
        Mock -ModuleName CtsReliability Invoke-CtsPilotProcessAction { throw 'Unexpected legacy process operation' }
    }

    AfterEach {
        Should -Invoke -ModuleName CtsReliability Invoke-CtsGuestCommand -Times 0 -Exactly -Scope It
        Should -Invoke -ModuleName CtsReliability Invoke-Command -Times 0 -Exactly -Scope It
        Should -Invoke -ModuleName CtsReliability Write-CtsPilotHeartbeat -Times 0 -Exactly -Scope It
        Should -Invoke -ModuleName CtsReliability Invoke-CtsPilotProcessAction -Times 0 -Exactly -Scope It
    }

    It 'refuses a valid guardian launch before any transport, including remote hash verification' {
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Token = $script:Token } {
            param($Guest, $Token)
            { Start-CtsPilotGuardian -GuestSession $Guest -Directory 'C:\runs\pilot' -Role Server -Token $Token `
                -PowerShellPath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -TimeoutSeconds 10 } |
                Should -Throw -ErrorId 'PilotGuestReservationUnavailable*'
        }
    }

    It 'does not fall back to file-token authorization when the guest provider denies' {
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Token = $script:Token } {
            param($Guest, $Token)
            { Start-CtsPilotGuardian -GuestSession $Guest -Directory 'C:\runs\pilot' -Role Client -Token $Token `
                    -PowerShellPath 'C:\Windows\powershell.exe' -TimeoutSeconds 1 } |
                Should -Throw -ErrorId 'PilotGuestReservationUnavailable*'
        }
    }

    It 'propagates unknown launch outcomes without a second start' {
        Mock -ModuleName CtsReliability Request-CtsPilotFiniteGuestOperation { throw 'start outcome is unknown' }
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Token = $script:Token } {
            param($Guest, $Token)
            { Start-CtsPilotGuardian -GuestSession $Guest -Directory 'C:\runs\pilot' -Role Client -Token $Token `
                    -PowerShellPath 'C:\Windows\powershell.exe' -TimeoutSeconds 1 } | Should -Throw '*outcome is unknown*'
        }
        Should -Invoke -ModuleName CtsReliability Request-CtsPilotFiniteGuestOperation -Times 1 -Exactly -ParameterFilter { $Operation -eq 'LaunchGuardian' }
    }

    It 'rejects unsafe inputs before creating a heartbeat' {
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Token = $script:Token } {
            param($Guest, $Token)
            { Start-CtsPilotGuardian -GuestSession $Guest -Directory 'C:\runs\..\other' -Role Client -Token $Token -PowerShellPath 'C:\Windows\powershell.exe' -TimeoutSeconds 1 } | Should -Throw
            { Start-CtsPilotGuardian -GuestSession $Guest -Directory 'C:\' -Role Client -Token $Token -PowerShellPath 'C:\Windows\powershell.exe' -TimeoutSeconds 1 } | Should -Throw
            { Start-CtsPilotGuardian -GuestSession $Guest -Directory 'C:\runs\pilot' -Role Client -Token $Token -PowerShellPath 'C:\Windows\cmd.exe' -TimeoutSeconds 1 } | Should -Throw
            { Start-CtsPilotGuardian -GuestSession $Guest -Directory 'C:\runs\pilot' -Role Client -Token 'invalid' -PowerShellPath 'C:\Windows\powershell.exe' -TimeoutSeconds 1 } | Should -Throw
        }
    }
}
