#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force
}

Describe 'pilot run directory reservation' {
    BeforeEach {
        Mock -ModuleName CtsReliability Invoke-CtsGuestCommand { & $ScriptBlock @ArgumentList }
        $script:Token = [guid]::NewGuid().ToString('N')
    }

    It 'creates a new directory and refuses to reuse it without disturbing its contents' {
        InModuleScope CtsReliability -Parameters @{ Root = $TestDrive; Token = $script:Token } {
            param($Root, $Token)
            $guest = [pscustomobject]@{}
            $path = New-CtsPilotRunDirectory -GuestSession $guest -RootPath $Root -Token $Token
            $path | Should -Be (Join-Path $Root "pilot-$Token")
            Test-Path -LiteralPath $path -PathType Container | Should -BeTrue
            $marker = Join-Path $path 'existing.txt'
            [IO.File]::WriteAllText($marker, 'preserve')
            { New-CtsPilotRunDirectory -GuestSession $guest -RootPath $Root -Token $Token } | Should -Throw '*already exists*'
            [IO.File]::ReadAllText($marker) | Should -Be 'preserve'
        }
    }

    It 'rejects invalid tokens, unsafe roots, and missing parents' {
        InModuleScope CtsReliability -Parameters @{ Root = $TestDrive; Token = $script:Token } {
            param($Root, $Token)
            $guest = [pscustomobject]@{}
            { New-CtsPilotRunDirectory -GuestSession $guest -RootPath $Root -Token '../other' } | Should -Throw '*token*'
            { New-CtsPilotRunDirectory -GuestSession $guest -RootPath 'C:\runs\..\other' -Token $Token } | Should -Throw '*Pilot root*'
            { New-CtsPilotRunDirectory -GuestSession $guest -RootPath (Join-Path $Root 'missing-parent') -Token $Token } | Should -Throw
            Test-Path -LiteralPath (Join-Path $Root 'missing-parent') | Should -BeFalse
        }
    }
}

Describe 'pilot host parent validation' {
    It 'rejects a missing host parent without creating it' {
        InModuleScope CtsReliability -Parameters @{ Root = $TestDrive } {
            param($Root)
            $parent = Join-Path $Root 'missing-host-parent'
            { New-CtsPilotHostRunDirectory -RootPath $parent -Token ('a' * 32) } | Should -Throw
            Test-Path -LiteralPath $parent | Should -BeFalse
        }
    }

    It 'rejects a host parent whose physical identity redirects away from the approved path' {
        $script:HostParent = Join-Path $TestDrive 'host-runs'
        $null = New-Item -ItemType Directory -Path $script:HostParent
        if (InModuleScope CtsReliability { $null -ne (Get-Command Get-CtsPilotHostDosTarget -CommandType Function -ErrorAction SilentlyContinue) }) {
            Mock -ModuleName CtsReliability Get-CtsPilotHostDosTarget { '\Device\HarddiskVolume42' }
        }
        Mock -ModuleName CtsReliability Get-CtsClockValidationPathIdentity {
            $volume = '\\?\Volume{12345678-1234-1234-1234-123456789abc}'
            if ($Path -eq [IO.Path]::GetPathRoot($script:HostParent)) { return $volume }
            return "$volume\different\host-runs"
        }
        InModuleScope CtsReliability -Parameters @{ Parent = $script:HostParent } {
            param($Parent)
            $token = 'b' * 32
            { New-CtsPilotHostRunDirectory -RootPath $Parent -Token $token } | Should -Throw '*aliased path*'
            Test-Path -LiteralPath (Join-Path $Parent "pilot-$token") | Should -BeFalse
        }
        Should -Invoke -ModuleName CtsReliability Get-CtsClockValidationPathIdentity -Times 1 -Exactly -ParameterFilter {
            $Path -eq $script:HostParent
        }
    }
}
