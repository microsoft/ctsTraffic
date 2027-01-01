#Requires -Version 7.5
#Requires -Modules @{ ModuleName = 'Pester'; RequiredVersion = '6.2.0' }
<#
Purpose:
    Regression test that a test file that dot-sources src\*.ps1 does not leave the
    loaded CtsReliability module unusable for a later file in the same process.
Preconditions:
    Windows, pwsh 7.5+, Pester 6.2.0; same as the two files it runs.
Post-conditions:
    Runs one cheap case of each file in a child pwsh; those files remove their own
    scratch state. Nothing else is created.
#>

Describe 'Test-state isolation between files in one process' -Tag 'TestStateIsolation' {
    It 'keeps PilotGuestReservation usable after G1bLiveSeriesAdapter ran first in the same process' {
        $pesterManifest = Join-Path (Get-Module Pester).ModuleBase 'Pester.psd1'
        $tests = Join-Path $PSScriptRoot '..\Tests' | Resolve-Path
        $child = @"
`$ErrorActionPreference = 'Stop'
Import-Module '$($pesterManifest -replace "'", "''")' -RequiredVersion 6.2.0
function Invoke-One([string]`$File, [string]`$Name) {
    `$c = New-PesterConfiguration
    `$c.Run.Path = Join-Path '$($tests.Path -replace "'", "''")' `$File
    `$c.Run.PassThru = `$true
    `$c.Filter.FullName = `$Name
    `$c.Output.Verbosity = 'None'
    Invoke-Pester -Configuration `$c
}
`$a = Invoke-One 'G1bLiveSeriesAdapter.Tests.ps1' '*pins the exact 77-name export list*'
`$b = Invoke-One 'PilotGuestReservation.Tests.ps1' '*returns opaque enrollment and a claimed guard*'
[pscustomobject]@{ A = "`$(`$a.PassedCount)/`$(`$a.FailedCount)"; B = "`$(`$b.PassedCount)/`$(`$b.FailedCount)" } | ConvertTo-Json -Compress
"@
        $out = @(& (Join-Path $PSHOME 'pwsh.exe') -NoProfile -NonInteractive -Command $child)
        $result = $out[-1] | ConvertFrom-Json
        $result.A | Should -Be '1/0'
        $result.B | Should -Be '1/0'
    }
}
