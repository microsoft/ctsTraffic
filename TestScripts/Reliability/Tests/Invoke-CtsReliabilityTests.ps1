<#
.SYNOPSIS
Runs the CtsReliability Pester tests under PowerShell 7 (Pester 6) and records the results; optionally adds a Windows PowerShell 5.1 guest parse smoke step.

.DESCRIPTION
Purpose:
    Standalone test runner. The host suite runs only under PowerShell 7.5+ (`pwsh`) with Pester 6.x and
    writes NUnit XML, a JSON summary and a combined `summary.md`. Guests keep in-box Windows PowerShell 5.1, so
    `-IncludeGuestSmoke` adds a second step that parses every guest-executed file under `powershell.exe`
    (no Pester, no host tests); see GuestScriptParse.ps1. `-Edition powershell` is rejected for the host suite.

Preconditions:
    - Started from PowerShell 7.5+ Core (Assert-CtsHostPowerShell); started from Windows PowerShell 5.1 (including
      `powershell.exe -File`) it stops immediately with a clear message. The child runs `$PSHOME\pwsh.exe`.
    - Pester 6.x available (an already loaded Pester 6.x is imported by exact manifest and version in the
      child; otherwise `Import-Module Pester -MinimumVersion 6.0 -MaximumVersion 6.99999.99999`).
    - `CTS_PILOT_INTEGRATED_CUSTODY_BLOCK` is unset; target test files exist.

Post-conditions:
    - Each step runs in a fresh `-NoProfile -NonInteractive` child process.
    - Writes `<edition>.nunit.xml` (host step only), `<edition>.summary.json` and `summary.md` under
      `-OutputDirectory\<utc>`.
    - `-PlanOnly` emits the run plan object (`steps`) and exits 0 without creating anything or running tests.
    - Exits `0` if all steps pass; `1` if any test or parse check fails, or the guest smoke child fails or prints a
      malformed report (summary.md is still written); `4` (and stops before any later step) if integrated fixture custody
      is blocked or the host test child exits non-zero / produces an invalid or missing summary.

Tags:
  Live      reads the real local machine (CIM, Credential Manager, Hyper-V module); included by default.
  Elevated  needs an elevated session; these tests skip themselves when not elevated.
  Share     reads the real debugger MSI from the internal share set in lab.local.json; excluded unless -IncludeShare.

.EXAMPLE
.\TestScripts\Reliability\Tests\Invoke-CtsReliabilityTests.ps1
.\TestScripts\Reliability\Tests\Invoke-CtsReliabilityTests.ps1 -IncludeShare -IncludeGuestSmoke
.\TestScripts\Reliability\Tests\Invoke-CtsReliabilityTests.ps1 -PlanOnly
#>
[CmdletBinding()]
param(
    [string[]]$Edition = @('pwsh'),
    [switch]$IncludeShare,
    [switch]$IncludeGuestSmoke,
    [switch]$PlanOnly,
    [switch]$ExcludeLive,
    # Defaults are resolved after the host guard: under Windows PowerShell 5.1 `-File`, $PSScriptRoot is empty in a
    # param default, which would fail with an unrelated binding error before the guard can explain the real problem.
    [string[]]$Path,
    [string]$OutputDirectory
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'src\HostRequirements.ps1')
$null = Assert-CtsHostPowerShell
if ($null -eq $Edition -or @($Edition).Count -eq 0) {
    throw "-Edition must not be empty; the host suite runs only under PowerShell 7 (-Edition pwsh)."
}
foreach ($requested in $Edition) {
    if ($requested -cne 'pwsh') {
        throw "The host suite runs only under PowerShell 7 (-Edition pwsh); '$requested' is not supported. Use -IncludeGuestSmoke for the Windows PowerShell 5.1 guest parse step."
    }
}
if ($null -eq $Path) {
    $Path = @(Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.Tests.ps1' | Sort-Object Name | ForEach-Object FullName)
}
if ([string]::IsNullOrEmpty($OutputDirectory)) { $OutputDirectory = Join-Path $PSScriptRoot 'results' }
# The child runs exactly the verified host binary, never a PATH lookup of a bare 'pwsh'.
$hostPwsh = Join-Path $PSHOME 'pwsh.exe'
. (Join-Path $PSScriptRoot 'GuestScriptParse.ps1')
$guestPaths = @(Get-CtsGuestScriptSet -Root (Split-Path -Parent $PSScriptRoot) | ForEach-Object Path)
$plan = @([pscustomobject]@{ edition = 'pwsh'; executable = $hostPwsh; pesterMinimumVersion = '6.0'; guestSmoke = $false; usesPester3 = $false; paths = @($Path) })
if ($IncludeGuestSmoke) {
    $plan += [pscustomobject]@{ edition = 'powershell'; executable = (Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'); pesterMinimumVersion = 'n/a'; guestSmoke = $true; usesPester3 = $false; paths = $guestPaths }
}
if ($PlanOnly) {
    [pscustomobject]@{ steps = $plan }
    return
}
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
    Where-Object { $_.Version -ge [version]'6.0' -and $_.Version -lt [version]'7.0' } |
    Sort-Object Version -Descending |
    Select-Object -First 1
$pesterImport = if ($null -ne $loadedPester) {
    $pesterManifest = Join-Path $loadedPester.ModuleBase 'Pester.psd1'
    $pesterModulePath = if (Test-Path -LiteralPath $pesterManifest -PathType Leaf) { $pesterManifest } else { $loadedPester.Path }
    "Import-Module '$($pesterModulePath -replace "'", "''")' -RequiredVersion '$($loadedPester.Version.ToString() -replace "'", "''")' -ErrorAction Stop"
}
else {
    'Import-Module Pester -MinimumVersion 6.0 -MaximumVersion 6.99999.99999 -ErrorAction Stop'
}

$summaries = foreach ($step in $plan) {
    $exe = $step.edition
    if ($step.guestSmoke) {
        $json = Join-Path $runDirectory "$exe.summary.json"
        Write-Host "=== $exe ===" -ForegroundColor Cyan
        $ps51 = $step.executable
        $started = [DateTime]::UtcNow
        $smoke = $null
        if (Test-Path -LiteralPath $ps51 -PathType Leaf) {
            $out = & $ps51 -NoProfile -NonInteractive -File (Join-Path $PSScriptRoot 'GuestScriptParse.ps1') `
                -Root (Split-Path -Parent $PSScriptRoot) -EmitParseReport
            if ($LASTEXITCODE -eq 0) {
                # A child that exits 0 but prints something other than the report must not stop the runner before summary.md.
                try {
                    $candidate = ($out | Out-String) | ConvertFrom-Json -ErrorAction Stop
                    $reportShapeOk = $candidate -is [pscustomobject] -and
                        $null -ne $candidate.PSObject.Properties['psVersion'] -and
                        $null -ne $candidate.PSObject.Properties['missing'] -and
                        $null -ne $candidate.PSObject.Properties['files']
                    if ($reportShapeOk) {
                        # Element types too: the values are rendered into summary.md and counted below.
                        if ($candidate.psVersion -isnot [string] -or $candidate.missing -isnot [array] -or $candidate.files -isnot [array] -or
                            @($candidate.missing | Where-Object { $_ -isnot [string] }).Count -gt 0) { $reportShapeOk = $false }
                    }
                    if ($reportShapeOk) {
                        foreach ($entry in @($candidate.files)) {
                            if ($entry -isnot [pscustomobject] -or $null -eq $entry.PSObject.Properties['path'] -or
                                $entry.path -isnot [string] -or $null -eq $entry.PSObject.Properties['errors'] -or
                                $entry.errors -isnot [array] -or @($entry.errors | Where-Object { $_ -isnot [string] }).Count -gt 0) { $reportShapeOk = $false }
                        }
                    }
                    if ($reportShapeOk) { $smoke = $candidate }
                }
                catch { $smoke = $null }
            }
        }
        if ($null -eq $smoke) {
            [pscustomobject]@{ edition = $exe; psVersion = 'n/a'; pesterVersion = 'n/a'; passed = 0; failed = 0; skipped = 0; notRun = 0; durationSeconds = 0; failedTests = @("$exe guest parse smoke produced no valid report (powershell.exe missing, failed or printed non-report output)"); files = @() }
            continue
        }
        $entries = @($smoke.files | ForEach-Object {
            $bad = @($_.errors).Count -gt 0
            [ordered]@{ file = (Split-Path $_.path -Leaf); total = 1; passed = [int](-not $bad); failed = [int]$bad; skipped = 0; notRun = 0 }
        })
        $failures = @($smoke.files | Where-Object { @($_.errors).Count -gt 0 } | ForEach-Object { "$(Split-Path $_.path -Leaf): $(@($_.errors) -join '; ')" }) +
            @($smoke.missing | ForEach-Object { "missing guest file: $_" })
        if (@($smoke.files).Count -ne @($step.paths).Count) {
            $failures += "powershell guest parse smoke covered $(@($smoke.files).Count) files, expected $(@($step.paths).Count)"
        }
        $summary = [ordered]@{
            edition = $exe; psVersion = [string]$smoke.psVersion; pesterVersion = 'n/a'
            passed = @($entries | Where-Object { $_.passed -eq 1 }).Count; failed = $failures.Count; skipped = 0; notRun = 0
            durationSeconds = [math]::Round(([DateTime]::UtcNow - $started).TotalSeconds, 1)
            failedTests = @($failures); files = $entries
        }
        $summary | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $json -Encoding UTF8
        [pscustomobject](($summary | ConvertTo-Json -Depth 4) | ConvertFrom-Json)
        continue
    }
    $xml = Join-Path $runDirectory "$exe.nunit.xml"
    $json = Join-Path $runDirectory "$exe.summary.json"
    $marker = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath(
        (Join-Path $runDirectory "$exe.custody-block"))
    $child = @"
`$ErrorActionPreference = 'Stop'
`$env:CTS_PILOT_HARNESS_CUSTODY_MARKER = '$($marker -replace "'", "''")'
$pesterImport
`$c = New-PesterConfiguration
`$c.Run.Path = $(ConvertTo-PsLiteral @($step.paths))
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
    if (-not (Test-Path -LiteralPath $step.executable -PathType Leaf)) {
        Write-Warning "$exe was not found at $($step.executable); skipping."
        [pscustomobject]@{ edition = $exe; psVersion = 'n/a'; pesterVersion = 'n/a'; passed = 0; failed = 0; skipped = 0; notRun = 0; durationSeconds = 0; failedTests = @("$exe not found"); files = @() }
        continue
    }
    & $step.executable -NoProfile -NonInteractive -Command $child | Out-Host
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
