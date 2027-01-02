#Requires -Version 7.5
#Requires -Modules @{ ModuleName = 'Pester'; RequiredVersion = '6.2.0' }
<#
Purpose:
    Regression tests that dot-sourcing src\*.ps1 does not leave the loaded
    CtsReliability module unusable for a later test file in the same process,
    from both sides: a dot-sourcing file reimports the module in AfterAll, and a
    file that needs the module's classes imports it with -Force.
Preconditions:
    Windows, pwsh 7.5+, Pester 6.2.0; same as the files it runs.
Post-conditions:
    Runs one cheap case of each file in a child pwsh; those files remove their own
    scratch state. Nothing else is created.
#>

Describe 'Test-state isolation between files in one process' -Tag 'TestStateIsolation' {
    # Polluter 'raw' dot-sources the class sources with no reimport, as a file without an AfterAll would.
    # Consumer 'module' calls the loaded module without reimporting it: a healthy guard class rejects
    # the junk enrollment by name, a stale one cannot find the module's functions. A consumer file
    # imports with -Force, so it cannot show whether the polluter cleaned up.
    It 'keeps <Consumer> usable after <Polluter> ran first in the same process <ConsumerCase>' -ForEach @(
        @{ Polluter = 'G1bLiveSeriesAdapter.Tests.ps1'; PolluterCase = '*pins the exact 76-name export list*'
           Consumer = 'module'; ConsumerCase = ''; Expected = 'PilotGuestReservationInvalidEnrollment' }
        @{ Polluter = 'PilotConnectedLaunch.Tests.ps1'; PolluterCase = '*pins the exact 76-name export list*'
           Consumer = 'module'; ConsumerCase = ''; Expected = 'PilotGuestReservationInvalidEnrollment' }
        @{ Polluter = 'raw'; PolluterCase = ''; Expected = '1/0'
           Consumer = 'PilotGuestReservation.Tests.ps1'; ConsumerCase = '*returns opaque enrollment and a claimed guard*' }
        @{ Polluter = 'raw'; PolluterCase = ''; Expected = '1/0'
           Consumer = 'PilotGuestReservation.Tests.ps1'; ConsumerCase = '*requires -ConnectedContract before creating reservation.attempt*' }
        @{ Polluter = 'raw'; PolluterCase = ''; Expected = '1/0'
           Consumer = 'PilotProductionStopBoundary.Tests.ps1'; ConsumerCase = '*permits only one host dispatch intent for the reserved role*' }
    ) {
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
if ('$Polluter' -eq 'raw') {
    `$root = Split-Path '$($tests.Path -replace "'", "''")'
    Import-Module (Join-Path `$root 'CtsReliability.psm1')
    & { . (Join-Path `$root 'src\PilotFiniteFence.ps1'); . (Join-Path `$root 'src\PilotGuestReservation.ps1') }
    `$polluted = '1/0'
} else {
    `$a = Invoke-One '$Polluter' '$PolluterCase'
    `$polluted = "`$(`$a.PassedCount)/`$(`$a.FailedCount)"
}
if ('$Consumer' -eq 'module') {
    `$consumed = & (Get-Module CtsReliability) {
        try {
            `$null = New-CtsPilotGuestReservationGuard -Enrollment ([object]::new()) -HostUseReceipt @{} ``
                -LeaseDeadlineTimestamp 0 -MaximumLeaseTicks 1 -MaximumListenerAgeTicks 1 -OfflineContract
        } catch { `$_.Exception.Message }
    }
} else {
    `$b = Invoke-One '$Consumer' '$ConsumerCase'
    `$consumed = "`$(`$b.PassedCount)/`$(`$b.FailedCount)"
}
[pscustomobject]@{ A = `$polluted; B = `$consumed } | ConvertTo-Json -Compress
"@
        $out = @(& (Join-Path $PSHOME 'pwsh.exe') -NoProfile -NonInteractive -Command $child)
        $result = $out[-1] | ConvertFrom-Json
        $result.A | Should -Be '1/0'
        $result.B | Should -BeExactly $Expected
    }
}
