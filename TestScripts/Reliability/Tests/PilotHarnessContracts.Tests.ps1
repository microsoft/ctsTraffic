#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

Describe 'Independent offline harness contracts' -Tag 'OfflineHarnessContracts' {
    BeforeAll {
        . (Join-Path $PSScriptRoot 'PilotHarnessFixture.ps1')
        Initialize-PilotHarnessProcessInterop
        $fixtureHelper = Join-Path $PSScriptRoot 'PilotHarnessFixture.ps1'
        $runner = Join-Path $PSScriptRoot 'Invoke-CtsReliabilityTests.ps1'
        $case = New-PilotHarnessCaseDirectory
        $image = Join-Path $PSHOME $(if ($PSVersionTable.PSEdition -eq 'Desktop') { 'powershell.exe' } else { 'pwsh.exe' })
    }

    It 'copies exact source bytes to a writable per-case file and can remove the owned tree' {
        $source = Join-Path $case 'source.bin'
        $root = Join-Path $case 'owned'
        $destination = Join-Path $root 'copy.bin'
        [IO.File]::WriteAllBytes($source, [byte[]]@(0, 13, 10, 255))
        $inputFile = Get-Item -LiteralPath $source
        $inputFile.IsReadOnly = $true
        $null = [IO.Directory]::CreateDirectory($root)
        Copy-PilotHarnessWritableFile $source $destination $root
        (Get-FileHash -LiteralPath $destination).Hash | Should -BeExactly (Get-FileHash -LiteralPath $source).Hash
        (Get-Item -LiteralPath $destination).IsReadOnly | Should -BeFalse
        { Remove-PilotHarnessScratchTree $root $case } | Should -Not -Throw
        Test-Path -LiteralPath $root | Should -BeFalse
    }

    It 'keeps the unmodified C drive guard and accepts only the exact authorized D fixture root' {
        $root = Join-Path $case 'guest'
        $other = Join-Path $case 'other'
        $null = [IO.Directory]::CreateDirectory($root)
        $null = [IO.Directory]::CreateDirectory($other)
        $guard = 'param($directory); if ($directory -notmatch ''^[Cc]:\\[^\\]'' -or $directory -match ''\s'') { throw ''guest path refused'' }'
        $original = [scriptblock]::Create($guard)
        $narrowed = [scriptblock]::Create((Convert-PilotHarnessGuestDrive $guard 'directory' $root))
        { & $original $root } | Should -Throw '*guest path refused*'
        { & $narrowed $root } | Should -Not -Throw
        { & $narrowed $other } | Should -Throw '*guest path refused*'
        { & $narrowed ($root + '\..') } | Should -Throw '*guest path refused*'
    }

    It 'bounds evidence replacement against a same-directory file held without delete sharing' {
        $module = Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force -PassThru
        $root = Join-Path $case 'clock-share'
        $null = [IO.Directory]::CreateDirectory($root)
        $target = Join-Path $root 'evidence.json'
        & $module { param($Path) Write-CtsClockEvidence -Path $Path -Evidence @{ status = 'Checking' } -Create } $target
        $bytes = [Convert]::ToBase64String([IO.File]::ReadAllBytes($target))
        $held = [IO.File]::Open($target, 'Open', 'Read', 'ReadWrite')
        try {
            $failure = $null
            try {
                & $module { param($Path) Write-CtsClockEvidence -Path $Path -Evidence @{ status = 'Ready' } } $target
            }
            catch { $failure = $_.Exception.GetBaseException() }
            $failure | Should -Not -BeNullOrEmpty
            $files = @(Get-ChildItem -LiteralPath $root -File)
            [IO.File]::WriteAllText((Join-Path $case 'clock-share.json'), (ConvertTo-Json -Depth 3 -InputObject @{
                Type = $failure.GetType().FullName
                HResult = '0x{0:X8}' -f $failure.HResult
                Message = $failure.Message
                Files = @($files | ForEach-Object { @{ Name = $_.Name; SHA256 = (Get-FileHash -LiteralPath $_.FullName).Hash } })
            }))
            ('0x{0:X8}' -f $failure.HResult) | Should -BeExactly '0x80070020'
            [Convert]::ToBase64String([IO.File]::ReadAllBytes($target)) | Should -BeExactly $bytes
            (Get-Content -LiteralPath $target -Raw | ConvertFrom-Json).status | Should -BeExactly 'Checking'
            $residue = @($files | Where-Object Name -Like '*.writing')
            $residue | Should -HaveCount 1
            (Get-Content -LiteralPath $residue[0].FullName -Raw | ConvertFrom-Json).status | Should -BeExactly 'Ready'
        }
        finally { $held.Dispose() }
    }

    It 'preserves an injected <Stage> custody latch without opening a later selector or edition' -ForEach @(
        @{ Stage = 'setup' }
        @{ Stage = 'cleanup' }
        @{ Stage = 'no-result' }
    ) {
        $work = Join-Path $case $Stage
        $null = [IO.Directory]::CreateDirectory($work)
        $probe = Join-Path $work 'Probe.Tests.ps1'
        $later = Join-Path $work 'Later.Tests.ps1'
        $out = Join-Path $work 'results'
        $mustNotRun = Join-Path $work 'unexpected-launch.txt'
        $markerValue = "synthetic-$Stage"
        $setup = if ($Stage -eq 'setup') { 'Set-PilotHarnessCustodyBlock $env:CTS_SYNTHETIC_CUSTODY_VALUE' }
            elseif ($Stage -eq 'no-result') {
                'try { Set-PilotHarnessCustodyBlock $env:CTS_SYNTHETIC_CUSTODY_VALUE } catch { [Environment]::Exit(19) }'
            } else { '' }
        $cleanup = if ($Stage -eq 'cleanup') { 'Set-PilotHarnessCustodyBlock $env:CTS_SYNTHETIC_CUSTODY_VALUE' } else { '' }
        [IO.File]::WriteAllText($probe, @"
Describe 'Injected custody signal; no actors' {
    BeforeAll { . '$($fixtureHelper.Replace("'", "''"))'; $setup }
    AfterEach { $cleanup }
    It 'uses an inert fixture' { 1 | Should -Be 1 }
}
"@)
        [IO.File]::WriteAllText($later, @'
Describe 'Later selector guard' {
    It 'cannot start a fixture after custody is blocked' {
        . $env:CTS_SYNTHETIC_CUSTODY_HELPER
        Assert-PilotHarnessCustody
        [IO.File]::WriteAllText($env:CTS_SYNTHETIC_CUSTODY_LATER, 'unexpected')
    }
}
'@)
        $editions = if ($PSVersionTable.PSEdition -eq 'Desktop') { "'powershell','pwsh'" } else { "'pwsh','powershell'" }
        $first = if ($PSVersionTable.PSEdition -eq 'Desktop') { 'powershell' } else { 'pwsh' }
        $escaped = @(@($runner, $probe, $later, $out) | ForEach-Object { "'" + $_.Replace("'", "''") + "'" })
        $command = "& $($escaped[0]) -Edition @($editions) -ExcludeLive -Path @($($escaped[1]),$($escaped[2])) -OutputDirectory $($escaped[3]); exit `$LASTEXITCODE"
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
        $start = [Diagnostics.ProcessStartInfo]::new($image, "-NoProfile -NonInteractive -EncodedCommand $encoded")
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        $start.WorkingDirectory = $work
        $start.EnvironmentVariables['CTS_SYNTHETIC_CUSTODY_VALUE'] = $markerValue
        $start.EnvironmentVariables['CTS_SYNTHETIC_CUSTODY_HELPER'] = $fixtureHelper
        $start.EnvironmentVariables['CTS_SYNTHETIC_CUSTODY_LATER'] = $mustNotRun
        $start.EnvironmentVariables.Remove('CTS_PILOT_INTEGRATED_SCRATCH')
        $child = [Diagnostics.Process]::Start($start)
        $handle = $null
        try {
            $handle = $child.SafeHandle
            $stdout = $child.StandardOutput.ReadToEndAsync()
            $stderr = $child.StandardError.ReadToEndAsync()
            if (-not $child.WaitForExit(25000) -or -not $stdout.Wait(2000) -or -not $stderr.Wait(2000)) {
                throw 'Synthetic runner failed to settle.'
            }
            [IO.File]::WriteAllText((Join-Path $work 'stdout.log'), $stdout.Result)
            [IO.File]::WriteAllText((Join-Path $work 'stderr.log'), $stderr.Result)
            $child.ExitCode | Should -Be 4 -Because 'a labeled synthetic custody block must stop the nested runner'
            $result = @(Get-ChildItem -LiteralPath $out -Directory)
            $result | Should -HaveCount 1
            (Get-Content -LiteralPath (Join-Path $result[0].FullName "$first.custody-block") -Raw).Trim() |
                Should -BeExactly $markerValue
            @(Get-ChildItem -LiteralPath $result[0].FullName -Filter '*.custody-block') | Should -HaveCount 1
            if ($Stage -eq 'no-result') {
                Test-Path -LiteralPath (Join-Path $result[0].FullName "$first.summary.json") | Should -BeFalse
            }
            $stdout.Result | Should -Not -Match ('=== ' + $(if ($first -eq 'pwsh') { 'powershell' } else { 'pwsh' }) + ' ===')
            Test-Path -LiteralPath $mustNotRun | Should -BeFalse
        }
        finally { Complete-PilotHarnessProcess $child $handle $work }
    }
}
