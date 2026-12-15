#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force

    function New-SystemDumpFile([string]$Path, [long]$Bytes, [string]$Modified = '2026-01-01T00:00:00Z') {
        [pscustomobject]@{
            Path = $Path; Exists = $true; Bytes = $Bytes
            CreatedUtc = '2026-01-01T00:00:00Z'; ModifiedUtc = $Modified
        }
    }

    function New-SystemDumpMissing([string]$Path) {
        [pscustomobject]@{ Path = $Path; Exists = $false; Bytes = 0L; CreatedUtc = $null; ModifiedUtc = $null }
    }

    function New-SystemDumpInventory([object[]]$Files, [string]$Time, [string]$Boot = '2026-01-01T00:00:00Z') {
        [pscustomobject]@{
            Guest = 'CTSREL-A'; Target = 'ctsRel-A'; BootUtc = $Boot; ObservedUtc = $Time
            FileCount = $Files.Count; Files = $Files; Paths = @($Files | ForEach-Object Path)
        }
    }

    $script:Guest = [pscustomobject]@{ Channel = 'Direct'; Target = 'ctsRel-A'; LogPath = ''; Session = $null }
}

Describe 'system-dump inventory comparison' {
    It 'identifies new and changed configured dumps and retains removals as ambiguous' {
        $before = New-SystemDumpInventory @(
            (New-SystemDumpMissing 'C:\Windows\MEMORY.DMP'),
            (New-SystemDumpFile 'C:\Crash\dedicated.dmp' 10),
            (New-SystemDumpFile 'C:\Crash\removed.dmp' 12)
        ) '2026-01-01T01:00:00Z'
        $after = New-SystemDumpInventory @(
            (New-SystemDumpFile 'C:\Windows\MEMORY.DMP' 20),
            (New-SystemDumpFile 'C:\Crash\dedicated.dmp' 10 '2026-01-01T02:00:00Z'),
            (New-SystemDumpMissing 'C:\Crash\removed.dmp')
        ) '2026-01-01T02:00:00Z'

        InModuleScope CtsReliability -Parameters @{ Before = $before; After = $after } {
            param($Before, $After)
            $comparison = Compare-CtsPilotSystemDumpInventory -Before $Before -After $After
            $comparison.BootChanged | Should -BeFalse
            @($comparison.Candidates | ForEach-Object Kind) | Should -Be @('NewName', 'ChangedExisting')
            @($comparison.Ambiguous | ForEach-Object Reason) | Should -Be @('MissingAfter')
        }
    }

    It 'marks a reboot as incomplete evidence while retaining changed dump candidates' {
        $before = New-SystemDumpInventory @((New-SystemDumpFile 'C:\Windows\MEMORY.DMP' 10)) '2026-01-01T01:00:00Z'
        $after = New-SystemDumpInventory @((New-SystemDumpFile 'C:\Windows\MEMORY.DMP' 20)) `
            '2026-01-01T02:00:00Z' '2026-01-01T01:30:00Z'

        InModuleScope CtsReliability -Parameters @{ Before = $before; After = $after } {
            param($Before, $After)
            $comparison = Compare-CtsPilotSystemDumpInventory -Before $Before -After $After
            $comparison.BootChanged | Should -BeTrue
            @($comparison.Candidates).Count | Should -Be 1
        }
    }

    It 'rejects changed configured paths and malformed inventories' {
        $before = New-SystemDumpInventory @((New-SystemDumpMissing 'C:\Windows\MEMORY.DMP')) '2026-01-01T01:00:00Z'
        $after = New-SystemDumpInventory @((New-SystemDumpMissing 'C:\Crash\other.dmp')) '2026-01-01T02:00:00Z'
        InModuleScope CtsReliability -Parameters @{ Before = $before; After = $after } {
            param($Before, $After)
            { Compare-CtsPilotSystemDumpInventory -Before $Before -After $After } | Should -Throw '*paths changed*'
            $Before.Files[0].Path = 'C:\..\outside.dmp'
            { Assert-CtsPilotSystemDumpInventory -Inventory $Before } | Should -Throw '*Invalid or duplicate*'
        }
    }
}

Describe 'system-dump endpoint cleanup' {
    BeforeEach {
        if (InModuleScope CtsReliability { $null -ne (Get-Command Assert-CtsPilotHostDirectory -CommandType Function -ErrorAction SilentlyContinue) }) {
            Mock -ModuleName CtsReliability Assert-CtsPilotHostDirectory { } -ParameterFilter {
                $Directory -ceq 'C:\ctsReliability\runs\pilot-a'
            }
        }
        $script:Before = New-SystemDumpInventory @(
            (New-SystemDumpMissing 'C:\Windows\MEMORY.DMP'),
            (New-SystemDumpFile 'C:\Crash\old.dmp' 10)
        ) '2026-01-01T01:00:00Z'
        $script:After = New-SystemDumpInventory @(
            (New-SystemDumpFile 'C:\Windows\MEMORY.DMP' 20),
            (New-SystemDumpFile 'C:\Crash\old.dmp' 10)
        ) '2026-01-01T02:00:00Z'
        $script:FailGuestCopy = ''
        $script:FailHostTransfer = ''
        Mock -ModuleName CtsReliability Get-CtsPilotSystemDumpInventory { $script:After }
        Mock -ModuleName CtsReliability Copy-CtsPilotSystemDumpCandidate {
            if ($SourcePath -eq $script:FailGuestCopy) { throw 'guest dump copy unknown' }
            [pscustomobject]@{
                DestinationPath = [IO.Path]::Combine($RunDirectory, 'system-000-MEMORY.DMP')
                SourcePath = $SourcePath
            }
        }
        Mock -ModuleName CtsReliability Copy-CtsPilotSystemDumpToHost {
            if ($Receipt.SourcePath -eq $script:FailHostTransfer) { throw 'host dump transfer unknown' }
            [pscustomobject]@{ SourcePath = $Receipt.SourcePath; HostPath = [IO.Path]::Combine($HostRunDirectory, "pilot-$TransferToken") }
        }
    }

    It 'collects new dumps through guest and host copies without affecting unchanged paths' {
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Before = $script:Before } {
            param($Guest, $Before)
            $result = Invoke-CtsPilotSystemDumpCleanup -GuestSession $Guest -Before $Before `
                -GuestRunDirectory 'C:\ctsReliability\runs\pilot-a' -HostRunDirectory 'C:\ctsReliability\runs\pilot-a' -TimeoutSeconds 10
            $result.Outcome | Should -Be 'Completed'
            $result.Copies.Count | Should -Be 1
            $result.Copies[0].Kind | Should -Be 'NewName'
            $result.Copies[0].Outcome | Should -Be 'Transferred'
        }
        Should -Invoke -ModuleName CtsReliability Copy-CtsPilotSystemDumpCandidate -Times 1 -Exactly
        Should -Invoke -ModuleName CtsReliability Copy-CtsPilotSystemDumpToHost -Times 1 -Exactly
    }

    It 'retains unknown copy outcomes and does not retry the same candidate' {
        $script:FailGuestCopy = 'C:\Windows\MEMORY.DMP'
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Before = $script:Before } {
            param($Guest, $Before)
            $result = Invoke-CtsPilotSystemDumpCleanup -GuestSession $Guest -Before $Before `
                -GuestRunDirectory 'C:\ctsReliability\runs\pilot-a' -HostRunDirectory 'C:\ctsReliability\runs\pilot-a' -TimeoutSeconds 10
            $result.Outcome | Should -Be 'Incomplete'
            $result.Copies[0].Outcome | Should -Be 'GuestCopyUnknown'
            $result.Copies[0].Error | Should -Match 'guest dump copy unknown'
        }
        Should -Invoke -ModuleName CtsReliability Copy-CtsPilotSystemDumpCandidate -Times 1 -Exactly
        Should -Invoke -ModuleName CtsReliability Copy-CtsPilotSystemDumpToHost -Times 0
    }

    It 'completes an unchanged inventory with no dump candidates' {
        $script:Before = New-SystemDumpInventory @((New-SystemDumpMissing 'C:\Windows\MEMORY.DMP')) '2026-01-01T01:00:00Z'
        $script:After = New-SystemDumpInventory @((New-SystemDumpMissing 'C:\Windows\MEMORY.DMP')) '2026-01-01T02:00:00Z'
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Before = $script:Before } {
            param($Guest, $Before)
            $result = Invoke-CtsPilotSystemDumpCleanup -GuestSession $Guest -Before $Before `
                -GuestRunDirectory 'C:\ctsReliability\runs\pilot-a' -HostRunDirectory 'C:\ctsReliability\runs\pilot-a' -TimeoutSeconds 10
            $result.Outcome | Should -Be 'Completed'
            $result.Copies.Count | Should -Be 0
        }
        Should -Invoke -ModuleName CtsReliability Copy-CtsPilotSystemDumpCandidate -Times 0
    }

    It 'marks reboot and removal evidence incomplete even when candidate transfer succeeds' {
        $script:Before = New-SystemDumpInventory @(
            (New-SystemDumpFile 'C:\Windows\MEMORY.DMP' 10),
            (New-SystemDumpFile 'C:\Crash\removed.dmp' 11)
        ) '2026-01-01T01:00:00Z'
        $script:After = New-SystemDumpInventory @(
            (New-SystemDumpFile 'C:\Windows\MEMORY.DMP' 20),
            (New-SystemDumpMissing 'C:\Crash\removed.dmp')
        ) '2026-01-01T02:00:00Z' '2026-01-01T01:30:00Z'
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Before = $script:Before } {
            param($Guest, $Before)
            $result = Invoke-CtsPilotSystemDumpCleanup -GuestSession $Guest -Before $Before `
                -GuestRunDirectory 'C:\ctsReliability\runs\pilot-a' -HostRunDirectory 'C:\ctsReliability\runs\pilot-a' -TimeoutSeconds 10
            $result.Outcome | Should -Be 'Incomplete'
            $result.Comparison.BootChanged | Should -BeTrue
            $result.Comparison.Ambiguous[0].Reason | Should -Be 'MissingAfter'
        }
    }

    It 'rejects a guest mismatch and shared dump source before inventory' {
        InModuleScope CtsReliability -Parameters @{ Before = $script:Before } {
            param($Before)
            $other = [pscustomobject]@{ Target = 'ctsRel-B' }
            {
                Invoke-CtsPilotSystemDumpCleanup -GuestSession $other -Before $Before `
                    -GuestRunDirectory 'C:\ctsReliability\dumps' -HostRunDirectory 'C:\ctsReliability\runs\pilot-a' -TimeoutSeconds 10
            } | Should -Throw '*baseline does not match*'
            $guest = [pscustomobject]@{ Target = 'ctsRel-A' }
            {
                Invoke-CtsPilotSystemDumpCleanup -GuestSession $guest -Before $Before `
                    -GuestRunDirectory 'C:\Crash' -HostRunDirectory 'C:\ctsReliability\runs\pilot-a' -TimeoutSeconds 10
            } | Should -Throw '*directory*'
        }
        Should -Invoke -ModuleName CtsReliability Get-CtsPilotSystemDumpInventory -Times 0
    }
}

Describe 'system-dump host transfer' {
    BeforeEach {
        $script:Token = [guid]::NewGuid().ToString('N')
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $hash = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes('sample'))).Replace('-', '') }
        finally { $sha.Dispose() }
        $script:Receipt = [pscustomobject]@{
            Target = 'ctsRel-A'; Guest = 'CTSREL-A'; SourcePath = 'C:\Windows\MEMORY.DMP'
            DestinationPath = 'C:\runs\guest\system-000-MEMORY.DMP'; Bytes = 6
            Sha256 = $hash; CandidateKind = 'NewName'; BootChanged = $false
        }
        Mock -ModuleName CtsReliability Copy-CtsPilotGuestFile {
            [IO.File]::WriteAllText((Join-Path $DestinationDirectory 'system-000-MEMORY.DMP'), 'sample')
        }
    }

    It 'verifies and retains a host copy in a new transfer directory' {
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Receipt = $script:Receipt; Root = $TestDrive; Token = $script:Token } {
            param($Guest, $Receipt, $Root, $Token)
            $result = Copy-CtsPilotSystemDumpToHost -GuestSession $Guest -Receipt $Receipt `
                -GuestRunDirectory 'C:\runs\guest' -HostRunDirectory $Root -TransferToken $Token
            $result.HostPath | Should -Be (Join-Path (Join-Path $Root "pilot-$Token") 'system-000-MEMORY.DMP')
            $result.Sha256 | Should -Be $Receipt.Sha256
            [IO.File]::ReadAllText($result.HostPath) | Should -Be 'sample'
        }
        Should -Invoke -ModuleName CtsReliability Copy-CtsPilotGuestFile -Times 1 -Exactly
    }

    It 'preserves failed transfers and rejects mismatched receipt paths' {
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Receipt = $script:Receipt; Root = $TestDrive; Token = $script:Token } {
            param($Guest, $Receipt, $Root, $Token)
            $Receipt.DestinationPath = 'C:\runs\other\system-000-MEMORY.DMP'
            {
                Copy-CtsPilotSystemDumpToHost -GuestSession $Guest -Receipt $Receipt `
                    -GuestRunDirectory 'C:\runs\guest' -HostRunDirectory $Root -TransferToken $Token
            } | Should -Throw '*run directory*'
            Test-Path -LiteralPath (Join-Path $Root "pilot-$Token") | Should -BeFalse
        }
        Should -Invoke -ModuleName CtsReliability Copy-CtsPilotGuestFile -Times 0
    }
}
