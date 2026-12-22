<#
.SYNOPSIS
Runs the CtsReliability Pester tests under PowerShell 7 and Windows PowerShell 5.1 and records the results.

.DESCRIPTION
Purpose:
    Standalone test runner that executes CtsReliability Pester suites across
    selected PowerShell editions (`pwsh` and/or `powershell`) and writes
    per-edition NUnit XML, JSON summaries, and a combined `summary.md`.

Preconditions:
    - Windows PowerShell 5.1 and/or PowerShell 7+ (`pwsh`) available on `PATH`.
    - Pester >= 5.0 available (if an eligible Pester module >= 5.0 is already
      loaded in the caller session, each edition child imports that exact
      manifest and version; otherwise falls back to `Import-Module Pester
      -MinimumVersion 5.0`).
    - `CTS_PILOT_INTEGRATED_CUSTODY_BLOCK` is unset; target test files exist.

Post-conditions:
    - Each edition runs in a fresh `-NoProfile -NonInteractive` child process.
    - Writes `<edition>.nunit.xml`, `<edition>.summary.json`, and `summary.md`
      under `-OutputDirectory\<utc>`.
    - Exits `0` if all selected editions pass; `1` if any test fails; `4` (and
      stops before any later edition) if integrated fixture custody is blocked
      or a child exits non-zero / produces an invalid or missing summary.

Tags:
  Live      reads the real local machine (CIM, Credential Manager, Hyper-V module); included by default.
  Elevated  needs an elevated session; these tests skip themselves when not elevated.
  Share     reads the real debugger MSI from the internal share set in lab.local.json; excluded unless -IncludeShare.

.EXAMPLE
.\TestScripts\Reliability\Tests\Invoke-CtsReliabilityTests.ps1
.\TestScripts\Reliability\Tests\Invoke-CtsReliabilityTests.ps1 -IncludeShare -Edition pwsh
#>
[CmdletBinding()]
param(
    [ValidateSet('pwsh', 'powershell')][string[]]$Edition = @('pwsh', 'powershell'),
    [switch]$IncludeShare,
    [switch]$ExcludeLive,
    [string[]]$Path = @(Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.Tests.ps1' | Sort-Object Name | ForEach-Object FullName),
    [string]$OutputDirectory = (Join-Path $PSScriptRoot 'results')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK) {
    Write-Warning "Unconfirmed integrated fixture custody: $env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK"
    exit 4
}
$custodyBlocked = $false

$runId = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
$runDirectory = Join-Path $OutputDirectory $runId
New-Item -ItemType Directory -Path $runDirectory -Force | Out-Null
$exclude = @()
if (-not $IncludeShare) { $exclude += 'Share' }
if ($ExcludeLive) { $exclude += 'Live' }
$isElevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

function ConvertTo-PsLiteral([string[]]$Values) { '@(' + (($Values | ForEach-Object { "'" + ($_ -replace "'", "''") + "'" }) -join ',') + ')' }

function Assert-CtsReliabilitySummarySchema($Summary, [string]$ExpectedEdition) {
    if ($Summary -isnot [pscustomobject]) { throw 'Completion summary root must be a JSON object.' }
    foreach ($name in 'edition', 'psVersion', 'pesterVersion', 'passed', 'failed', 'skipped', 'notRun', 'durationSeconds', 'failedTests', 'files') {
        if ($null -eq $Summary.PSObject.Properties[$name]) { throw "Completion summary is missing required property '$name'." }
    }
    if ($Summary.edition -isnot [string] -or $Summary.edition -cne $ExpectedEdition) {
        throw "Completion summary edition '$($Summary.edition)' does not match expected '$ExpectedEdition'."
    }
    if ($Summary.psVersion -isnot [string] -or $Summary.pesterVersion -isnot [string]) {
        throw 'Completion summary version fields must be strings.'
    }
    foreach ($countProp in 'passed', 'failed', 'skipped', 'notRun') {
        $countValue = $Summary.$countProp
        if (($countValue -isnot [int] -and $countValue -isnot [long]) -or $countValue -lt 0) {
            throw "Completion summary property '$countProp' must be a non-negative integer."
        }
    }
    $duration = $Summary.durationSeconds
    if ($duration -isnot [int] -and $duration -isnot [long] -and $duration -isnot [double] -and $duration -isnot [decimal]) {
        throw 'Completion summary durationSeconds must be numeric.'
    }
    if ($null -eq $Summary.failedTests -or $Summary.failedTests -isnot [Array]) {
        throw 'Completion summary failedTests must be an array.'
    }
    foreach ($item in $Summary.failedTests) {
        if ($item -isnot [string]) { throw 'Completion summary failedTests entries must be strings.' }
    }
    if ($null -eq $Summary.files -or $Summary.files -isnot [Array]) {
        throw 'Completion summary files must be an array.'
    }
    foreach ($entry in $Summary.files) {
        if ($entry -isnot [pscustomobject]) { throw 'Completion summary files entries must be objects.' }
        foreach ($prop in 'file', 'total', 'passed', 'failed', 'skipped', 'notRun') {
            if ($null -eq $entry.PSObject.Properties[$prop]) { throw "Completion summary file entry is missing '$prop'." }
        }
        if ($entry.file -isnot [string]) { throw 'Completion summary file entry name must be a string.' }
        foreach ($countProp in 'total', 'passed', 'failed', 'skipped', 'notRun') {
            $countValue = $entry.$countProp
            if (($countValue -isnot [int] -and $countValue -isnot [long]) -or $countValue -lt 0) {
                throw "Completion summary file entry '$countProp' must be a non-negative integer."
            }
        }
    }
}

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

$summaries = foreach ($exe in $Edition) {
    $xml = Join-Path $runDirectory "$exe.nunit.xml"
    $json = Join-Path $runDirectory "$exe.summary.json"
    $marker = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath(
        (Join-Path $runDirectory "$exe.custody-block"))
    $child = @"
`$ErrorActionPreference = 'Stop'
`$env:CTS_PILOT_HARNESS_CUSTODY_MARKER = '$($marker -replace "'", "''")'
$pesterImport
`$c = New-PesterConfiguration
`$c.Run.Path = $(ConvertTo-PsLiteral $Path)
`$c.Run.PassThru = `$true
`$c.Filter.ExcludeTag = $(if ($exclude) { ConvertTo-PsLiteral $exclude } else { '@()' })
`$c.Output.Verbosity = 'Normal'
`$c.TestResult.Enabled = `$true
`$c.TestResult.OutputFormat = 'NUnitXml'
`$c.TestResult.OutputPath = '$($xml -replace "'", "''")'
`$r = Invoke-Pester -Configuration `$c
`$custodyBlock = `$env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK
[ordered]@{
    edition = '$exe'
    psVersion = `$PSVersionTable.PSVersion.ToString()
    pesterVersion = (Get-Module Pester).Version.ToString()
    passed = `$r.PassedCount; failed = `$r.FailedCount; skipped = `$r.SkippedCount; notRun = `$r.NotRunCount
    durationSeconds = [math]::Round(`$r.Duration.TotalSeconds, 1)
    integratedCustodyBlock = `$custodyBlock
    failedTests = @(`$r.Failed | ForEach-Object { `$_.ExpandedPath }) + @(
        if (`$r.Result -ne 'Passed') {
            'Pester run result: {0}; failed containers: {1}; failed blocks: {2}' -f `$r.Result, `$r.FailedContainersCount, `$r.FailedBlocksCount
        }
    )
    files = @(`$r.Tests | Group-Object { Split-Path `$_.ScriptBlock.File -Leaf } | Sort-Object Name | ForEach-Object {
        [ordered]@{ file = `$_.Name; total = `$_.Count
            passed = @(`$_.Group | Where-Object Result -eq 'Passed').Count
            failed = @(`$_.Group | Where-Object Result -eq 'Failed').Count
            skipped = @(`$_.Group | Where-Object Result -eq 'Skipped').Count
            notRun = @(`$_.Group | Where-Object Result -eq 'NotRun').Count }
    })
} | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath '$($json -replace "'", "''")' -Encoding UTF8
if (`$custodyBlock) { exit 4 }
exit 0
"@
    Write-Host "=== $exe ===" -ForegroundColor Cyan
    if (-not (Get-Command $exe -ErrorAction SilentlyContinue)) {
        Write-Warning "$exe was not found; skipping."
        [pscustomobject]@{ edition = $exe; psVersion = 'n/a'; pesterVersion = 'n/a'; passed = 0; failed = 0; skipped = 0; notRun = 0; durationSeconds = 0; failedTests = @("$exe not found"); files = @() }
        continue
    }
    & $exe -NoProfile -NonInteractive -Command $child | Out-Host
    if ($LASTEXITCODE -eq 4 -or $LASTEXITCODE -ne 0 -or (Test-Path -LiteralPath $marker) -or -not (Test-Path -LiteralPath $json)) {
        $custodyBlocked = $true
    }
    if (Test-Path -LiteralPath $json) {
        try {
            $raw = Get-Content -LiteralPath $json -Raw -ErrorAction Stop
            if ([string]::IsNullOrWhiteSpace($raw) -or -not $raw.TrimStart().StartsWith('{', [StringComparison]::Ordinal)) {
                throw 'Completion summary must be a non-empty JSON object.'
            }
            $summary = $raw | ConvertFrom-Json -ErrorAction Stop
            Assert-CtsReliabilitySummarySchema $summary $exe
            $blockProp = $summary.PSObject.Properties['integratedCustodyBlock']
            if ($null -ne $blockProp -and $blockProp.Value) { $custodyBlocked = $true }
            $summary
        } catch {
            $custodyBlocked = $true
            Write-Warning "$exe completion summary was invalid or unreadable: $_"
            [pscustomobject]@{
                edition = $exe; psVersion = 'n/a'; pesterVersion = 'n/a'
                passed = 0; failed = 0; skipped = 0; notRun = 0; durationSeconds = 0
                failedTests = @("$exe completion summary was invalid or unreadable (exit $LASTEXITCODE): $_")
                files = @()
            }
        }
    }
    else { [pscustomobject]@{ edition = $exe; psVersion = 'n/a'; pesterVersion = 'n/a'; passed = 0; failed = 0; skipped = 0; notRun = 0; durationSeconds = 0; failedTests = @("$exe run produced no summary (exit $LASTEXITCODE)"); files = @() } }
    if ($custodyBlocked) {
        Write-Warning "$exe reported unconfirmed integrated custody or no trustworthy completion; no later edition will start."
        break
    }
}

$md = [System.Text.StringBuilder]::new()
$null = $md.AppendLine("# CtsReliability test run $runId").AppendLine()
$null = $md.AppendLine("- Host: $env:COMPUTERNAME ($env:PROCESSOR_ARCHITECTURE), elevated: $isElevated")
$null = $md.AppendLine("- Excluded tags: $(if ($exclude) { $exclude -join ', ' } else { 'none' })").AppendLine()
if ($custodyBlocked) { $null = $md.AppendLine('- Integrated fixture custody unconfirmed; later editions not started.').AppendLine() }
$null = $md.AppendLine('| Edition | PowerShell | Pester | Passed | Failed | Skipped | NotRun | Seconds |')
$null = $md.AppendLine('| --- | --- | --- | --- | --- | --- | --- | --- |')
foreach ($s in $summaries) {
    $null = $md.AppendLine("| $($s.edition) | $($s.psVersion) | $($s.pesterVersion) | $($s.passed) | $($s.failed) | $($s.skipped) | $($s.notRun) | $($s.durationSeconds) |")
}
foreach ($s in $summaries) {
    if (@($s.files).Count -eq 0) { continue }
    $null = $md.AppendLine().AppendLine("## Per file: $($s.edition)").AppendLine()
    $null = $md.AppendLine('| File | Total | Passed | Failed | Skipped | NotRun |').AppendLine('| --- | --- | --- | --- | --- | --- |')
    foreach ($f in $s.files) { $null = $md.AppendLine("| $($f.file) | $($f.total) | $($f.passed) | $($f.failed) | $($f.skipped) | $($f.notRun) |") }
}
foreach ($s in $summaries) {
    if (@($s.failedTests).Count -gt 0) {
        $null = $md.AppendLine().AppendLine("## Failures: $($s.edition)").AppendLine()
        foreach ($t in $s.failedTests) { $null = $md.AppendLine("- $t") }
    }
}
$summaryPath = Join-Path $runDirectory 'summary.md'
[System.IO.File]::WriteAllText($summaryPath, $md.ToString(), [System.Text.UTF8Encoding]::new($false))
Write-Host $md.ToString()
Write-Host "Results: $runDirectory"

$failed = @($summaries | Where-Object { $_.failed -gt 0 -or @($_.failedTests).Count -gt 0 }).Count -gt 0
exit $(if ($custodyBlocked) { 4 } elseif ($failed) { 1 } else { 0 })
