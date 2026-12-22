#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

<#
Purpose:
    Pester regression tests for `Invoke-CtsReliabilityTests.ps1` (`TestRunner`).

Preconditions:
    - Windows PowerShell 5.1 or PowerShell 7+ with Pester >= 5.0 loaded.
    - Sibling `Invoke-CtsReliabilityTests.ps1` exists in `$PSScriptRoot`.

Post-conditions:
    - Verifies that `Invoke-CtsReliabilityTests.ps1` exits `1` and records the
      discovery failure in `<edition>.summary.json` when a Pester test file
      cannot be parsed.
    - Writes fixture and result files only under Pester `$TestDrive`.
#>

Describe 'reliability test runner' {
    It 'fails when Pester cannot discover a test file' {
        $fixture = Join-Path $TestDrive 'invalid.Tests.ps1'
        [IO.File]::WriteAllText($fixture, "Describe 'invalid' {")
        $runner = Join-Path $PSScriptRoot 'Invoke-CtsReliabilityTests.ps1'
        $edition = if ($PSVersionTable.PSEdition -eq 'Core') { 'pwsh' } else { 'powershell' }
        $loadedPester = Get-Module -Name Pester |
            Where-Object { $_.Version -ge [version]'5.0' } |
            Sort-Object Version -Descending |
            Select-Object -First 1
        $pesterImport = if ($null -ne $loadedPester) {
            $pesterManifest = Join-Path $loadedPester.ModuleBase 'Pester.psd1'
            $pesterModulePath = if (Test-Path -LiteralPath $pesterManifest -PathType Leaf) { $pesterManifest } else { $loadedPester.Path }
            "Import-Module '$($pesterModulePath -replace "'", "''")' -RequiredVersion '$($loadedPester.Version.ToString() -replace "'", "''")' -ErrorAction Stop"
        }
        else {
            'Import-Module Pester -MinimumVersion 5.0'
        }
        $outDir = Join-Path $TestDrive 'results'
        $command = @"
`$ErrorActionPreference = 'Continue'
$pesterImport
& '$($runner -replace "'", "''")' -Edition '$edition' -Path '$($fixture -replace "'", "''")' -OutputDirectory '$($outDir -replace "'", "''")' *> `$null
exit `$LASTEXITCODE
"@
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
        $previousPreference = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            & $edition -NoProfile -NonInteractive -EncodedCommand $encoded *> $null
            $exitCode = $LASTEXITCODE
        }
        finally { $ErrorActionPreference = $previousPreference }
        $exitCode | Should -Be 1
        $summary = Get-ChildItem -LiteralPath $outDir -Recurse -Filter "$edition.summary.json"
        $report = Get-Content -LiteralPath $summary.FullName -Raw | ConvertFrom-Json
        $report.failedTests | Should -Contain 'Pester run result: Failed; failed containers: 1; failed blocks: 0'
    }
}
