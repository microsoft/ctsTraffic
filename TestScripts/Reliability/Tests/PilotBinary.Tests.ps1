#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force
    $global:CtsPilotPinnedBinaries = @{}
    $script:Path = 'C:\ctsReliability\tools\ctsTraffic.exe'
    $script:Hash = 'A' * 64
    function New-BinaryDevice {
        [pscustomobject]@{
            role = 'guest'; status = 'complete'; inventory = [pscustomobject]@{
                sections = [pscustomobject]@{
                    tools = [pscustomobject]@{
                        status = 'ok'
                        data = @([pscustomobject]@{ path = $script:Path; present = $true; bytes = 100; sha256 = $script:Hash })
                    }
                }
            }
        }
    }
}

Describe 'pilot binary snapshot check' {
    It 'accepts the expected binary hash and size' {
        InModuleScope CtsReliability -Parameters @{ Device = (New-BinaryDevice); Path = $script:Path; Hash = $script:Hash } {
            param($Device, $Path, $Hash)
            @(Test-CtsPilotBinarySnapshot -Device $Device -Path $Path -ExpectedSha256 $Hash.ToLowerInvariant()).Count | Should -Be 0
        }

    }
}

Describe 'pilot binary pin' {
    It 'holds the verified file against writes until released' {
        $file = Join-Path $TestDrive 'pinned.exe'
        [IO.File]::WriteAllText($file, 'verified binary')
        $hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
        InModuleScope CtsReliability -Parameters @{ File = $file; Hash = $hash } {
            param($File, $Hash)
            $token = [guid]::NewGuid().ToString('N')
            try {
                $receipt = & $script:CtsPilotBinaryPinScript 'Pin' $token $File $Hash
                $receipt.Sha256 | Should -Be $Hash
                { [IO.File]::Open($File, [IO.FileMode]::Open, [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite) } | Should -Throw
                { & $script:CtsPilotBinaryPinScript 'Pin' $token $File $Hash } | Should -Throw '*duplicate*'
            }
            finally { & $script:CtsPilotBinaryPinScript 'Release' $token $File $Hash }
            $stream = [IO.File]::Open($File, [IO.FileMode]::Open, [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite)
            $stream.Dispose()
        }
    }

    It 'releases the file immediately when the approved hash does not match' {
        $file = Join-Path $TestDrive 'mismatch.exe'
        [IO.File]::WriteAllText($file, 'different binary')
        InModuleScope CtsReliability -Parameters @{ File = $file } {
            param($File)
            $token = [guid]::NewGuid().ToString('N')
            { & $script:CtsPilotBinaryPinScript 'Pin' $token $File ('A' * 64) } | Should -Throw '*hash or size*'
            $stream = [IO.File]::Open($File, [IO.FileMode]::Open, [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite)
            $stream.Dispose()
        }
    }
}

Describe 'Get-CtsPilotLiveBinary' {
    BeforeAll {
        $script:Guest = [pscustomobject]@{
            Session = (New-MockObject -Type ([System.Management.Automation.Runspaces.PSSession]))
            Channel = 'Direct'; VMName = 'ctsRel-A'; Target = 'ctsRel-A'
        }
        $script:Job = Start-Job -ScriptBlock { }
        $null = Wait-Job -Job $script:Job
        $script:FailedJob = Start-Job -ScriptBlock { throw 'failed' }
        $null = Wait-Job -Job $script:FailedJob
    }

    AfterAll {
        Remove-Job -Job $script:Job -Force -ErrorAction SilentlyContinue
        Remove-Job -Job $script:FailedJob -Force -ErrorAction SilentlyContinue
    }

    BeforeEach {
        $script:LiveSample = [pscustomobject]@{ ComputerName = 'CTSREL-A'; Path = $script:Path; Bytes = 100; Sha256 = $script:Hash }
        Mock -ModuleName CtsReliability Invoke-Command { $script:Job }
        Mock -ModuleName CtsReliability Wait-Job { $script:Job }
        Mock -ModuleName CtsReliability Receive-Job { $script:LiveSample }
        Mock -ModuleName CtsReliability Remove-Job { }
    }

    It 'returns verified live evidence without authorizing the workload' {
        $result = Get-CtsPilotLiveBinary -GuestSession $script:Guest -ExpectedComputerName 'CTSREL-A' `
            -Path $script:Path -ExpectedSha256 $script:Hash -TimeoutSeconds 10
        $result.Sha256 | Should -Be $script:Hash
        $result.WorkloadAuthorized | Should -BeFalse
        Should -Invoke -ModuleName CtsReliability Invoke-Command -Times 1 -Exactly -ParameterFilter { $AsJob }
        Should -Invoke -ModuleName CtsReliability Remove-Job -Times 1 -Exactly
    }

    It 'rejects a wrong guest, path, empty file, or hash' {
        foreach ($case in @(
                @{ Field = 'ComputerName'; Value = 'OTHER' }
                @{ Field = 'Path'; Value = 'C:\tools\other.exe' }
                @{ Field = 'Bytes'; Value = 0 }
                @{ Field = 'Sha256'; Value = ('B' * 64) }
            )) {
            $sample = $script:LiveSample.PSObject.Copy()
            $original = $script:LiveSample
            $script:LiveSample = $sample
            $script:LiveSample.($case.Field) = $case.Value
            { Get-CtsPilotLiveBinary -GuestSession $script:Guest -ExpectedComputerName 'CTSREL-A' `
                    -Path $script:Path -ExpectedSha256 $script:Hash -TimeoutSeconds 10 } | Should -Throw '*does not match*'
            $script:LiveSample = $original
        }
        Should -Invoke -ModuleName CtsReliability Remove-Job -Times 4 -Exactly
    }

    It 'fails closed on timeout, missing output, or failed remote job' {
        Mock -ModuleName CtsReliability Wait-Job { }
        { Get-CtsPilotLiveBinary -GuestSession $script:Guest -ExpectedComputerName 'CTSREL-A' `
                -Path $script:Path -ExpectedSha256 $script:Hash -TimeoutSeconds 1 } | Should -Throw '*timed out*'
        Mock -ModuleName CtsReliability Wait-Job { $script:Job }
        Mock -ModuleName CtsReliability Receive-Job { }
        { Get-CtsPilotLiveBinary -GuestSession $script:Guest -ExpectedComputerName 'CTSREL-A' `
                -Path $script:Path -ExpectedSha256 $script:Hash -TimeoutSeconds 1 } | Should -Throw '*exactly one sample*'
        Mock -ModuleName CtsReliability Invoke-Command { $script:FailedJob }
        Mock -ModuleName CtsReliability Wait-Job { $script:FailedJob }
        { Get-CtsPilotLiveBinary -GuestSession $script:Guest -ExpectedComputerName 'CTSREL-A' `
                -Path $script:Path -ExpectedSha256 $script:Hash -TimeoutSeconds 1 } | Should -Throw "*state 'Failed'*"
    }

    It 'rejects a mismatched session target before sending a command' {
        $guest = [pscustomobject]@{ Session = $script:Guest.Session; Channel = 'Direct'; VMName = 'ctsRel-A'; Target = 'ctsRel-B' }
        { Get-CtsPilotLiveBinary -GuestSession $guest -ExpectedComputerName 'CTSREL-A' `
                -Path $script:Path -ExpectedSha256 $script:Hash -TimeoutSeconds 1 } | Should -Throw '*PowerShell Direct*'
        Should -Invoke -ModuleName CtsReliability Invoke-Command -Times 0
    }

    It 'reads and hashes an actual file without executing it' {
        $file = Join-Path $TestDrive 'sample.exe'
        [IO.File]::WriteAllText($file, 'binary evidence')
        InModuleScope CtsReliability -Parameters @{ File = $file } {
            param($File)
            $sample = & $script:CtsPilotLiveBinaryScript $File
            $sample.Bytes | Should -Be (Get-Item -LiteralPath $File).Length
            $sample.Sha256 | Should -Be (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash
        }
    }

    It 'rejects a pin receipt for another guest or invalid size' {
        $script:PinSample = [pscustomobject]@{
            Guest = 'CTSREL-A'; Path = $script:Path; Token = ('a' * 32); Bytes = 100L; Sha256 = $script:Hash
        }
        Mock -ModuleName CtsReliability Receive-Job { $script:PinSample }
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest; Path = $script:Path; Hash = $script:Hash; PinSample = $script:PinSample } {
            param($Guest, $Path, $Hash, $PinSample)
            $pinArgs = @{
                GuestSession = $Guest; Action = 'Pin'; Token = ('a' * 32); Path = $Path
                ExpectedSha256 = $Hash; ExpectedGuest = 'CTSREL-A'; TimeoutSeconds = 10
            }
            (Invoke-CtsPilotBinaryPin @pinArgs).Sha256 | Should -Be $Hash
            $PinSample.Guest = 'OTHER'
            { Invoke-CtsPilotBinaryPin @pinArgs } | Should -Throw '*receipt*'
            $PinSample.Guest = 'CTSREL-A'
            $PinSample.Bytes = '100'
            { Invoke-CtsPilotBinaryPin @pinArgs } | Should -Throw '*receipt*'
        }
    }
}

Describe 'pilot binary snapshot check' {
    It 'reports a changed executable or missing and duplicated evidence' {
        InModuleScope CtsReliability -Parameters @{ Device = (New-BinaryDevice); Path = $script:Path; Hash = $script:Hash } {
            param($Device, $Path, $Hash)
            $Device.inventory.sections.tools.data[0].sha256 = 'B' * 64
            @(Test-CtsPilotBinarySnapshot -Device $Device -Path $Path -ExpectedSha256 $Hash) |
                Should -Contain 'Executable SHA-256 does not match'
            $Device.inventory.sections.tools.data = @()
            @(Test-CtsPilotBinarySnapshot -Device $Device -Path $Path -ExpectedSha256 $Hash) |
                Should -Contain 'Expected executable was not recorded exactly once'
            $entry = [pscustomobject]@{ path = $Path }
            $Device.inventory.sections.tools.data = @($entry, $entry)
            @(Test-CtsPilotBinarySnapshot -Device $Device -Path $Path -ExpectedSha256 $Hash) |
                Should -Contain 'Expected executable was not recorded exactly once'
        }
    }

    It 'reports incomplete inventories and malformed binary records' {
        InModuleScope CtsReliability -Parameters @{ Device = (New-BinaryDevice); Path = $script:Path; Hash = $script:Hash } {
            param($Device, $Path, $Hash)
            $Device.status = 'partial'
            @(Test-CtsPilotBinarySnapshot -Device $Device -Path $Path -ExpectedSha256 $Hash) |
                Should -Contain 'Guest tool inventory is unavailable or incomplete'
            $Device.status = 'complete'
            $Device.inventory.sections.tools.data[0].bytes = 0
            @(Test-CtsPilotBinarySnapshot -Device $Device -Path $Path -ExpectedSha256 $Hash) |
                Should -Contain 'Executable inventory is missing or invalid'
        }
    }

    It 'rejects invalid expected hashes and unsafe paths' {
        InModuleScope CtsReliability -Parameters @{ Device = (New-BinaryDevice); Path = $script:Path; Hash = $script:Hash } {
            param($Device, $Path, $Hash)
            { Test-CtsPilotBinarySnapshot -Device $Device -Path $Path -ExpectedSha256 'invalid' } | Should -Throw '*SHA-256*'
            { Test-CtsPilotBinarySnapshot -Device $Device -Path 'C:\tools\..\ctsTraffic.exe' -ExpectedSha256 $Hash } | Should -Throw '*executable*'
        }
    }
}
