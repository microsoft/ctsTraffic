#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

BeforeDiscovery {
    . (Join-Path $PSScriptRoot 'PilotHarnessFixture.ps1')
    $script:PilotHarnessScratchOptIn = Test-PilotHarnessScratchOptIn
}

Describe 'guardian job containment' -Skip:(-not $script:PilotHarnessScratchOptIn) {
    BeforeAll {
        . (Join-Path $PSScriptRoot 'PilotHarnessFixture.ps1')
        Initialize-PilotHarnessProcessInterop
        $script:Source = (Resolve-Path (Join-Path $PSScriptRoot '..\support\PilotSelfJob.cs')).Path
        $script:PowerShellPath = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $script:JobEvidence = New-PilotHarnessCaseDirectory
        $script:GuardianScript = Join-Path $script:JobEvidence 'guardian.ps1'
        [IO.File]::WriteAllText($script:GuardianScript, @'
param($Source, $Helper, $Mode)
$ErrorActionPreference = 'Stop'
. $Helper
Initialize-PilotHarnessProcessInterop
Add-Type -Path $Source
[CtsReliability.PilotSelfJob]::Enter()
$go = [CtsPilotHarnessProcess]::ReadControl()
if (-not $go.Wait(12000) -or $go.Result -cne 'LAUNCH') { exit 91 }
$program = '$ErrorActionPreference = ''Stop''; . $env:CTS_PILOT_JOB_CHILD_HELPER; Initialize-PilotHarnessProcessInterop; $clock = [Diagnostics.Stopwatch]::StartNew(); $release = [CtsPilotHarnessProcess]::ReadControl(); if ($release.Wait(30000) -and $release.Result -ceq ''EXIT'') { exit 0 }; [Threading.Thread]::Sleep([Math]::Max(0, 30000 - [int]$clock.ElapsedMilliseconds)); exit 94'
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($program))
$info = [Diagnostics.ProcessStartInfo]::new("$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe",
    "-NoProfile -NonInteractive -EncodedCommand $encoded")
$info.UseShellExecute = $false
$info.CreateNoWindow = $true
$info.RedirectStandardInput = $true
$info.EnvironmentVariables['CTS_PILOT_JOB_CHILD_HELPER'] = $Helper
$child = [Diagnostics.Process]::Start($info)
$handle = $child.SafeHandle
try {
    [Console]::WriteLine(('{0}|{1}' -f $handle.DangerousGetHandle().ToInt64(), [CtsPilotHarnessProcess]::Created($handle)))
    $accept = [CtsPilotHarnessProcess]::ReadControl()
    if (-not $accept.Wait(12000) -or $accept.Result -cne 'BOUND') { exit 92 }
    [Console]::WriteLine('BOUND')
    if ($Mode -eq 'normal') { $child.StandardInput.WriteLine('EXIT'); $child.StandardInput.Close() }
    if (-not [CtsPilotHarnessProcess]::Wait($handle, 35000)) { throw 'Original child did not exit.' }
    if ($Mode -eq 'hold') { exit 93 }
    if ($child.ExitCode -ne 0) { throw 'Child failed.' }
}
finally {
    if (-not [CtsPilotHarnessProcess]::Wait($handle, 0)) { [CtsPilotHarnessProcess]::Terminate($handle) }
    if (-not [CtsPilotHarnessProcess]::Wait($handle, 5000)) { throw 'Original child cleanup did not settle.' }
    $child.Dispose()
}
'@)

        function Invoke-PilotJobFixture([ValidateSet('hold','normal')][string]$Mode) {
            Assert-PilotHarnessCustody
            $helper = Join-Path $PSScriptRoot 'PilotHarnessFixture.ps1'
            $info = [Diagnostics.ProcessStartInfo]::new($script:PowerShellPath,
                ('-NoProfile -NonInteractive -File "{0}" -Source "{1}" -Helper "{2}" -Mode {3}' -f
                    $script:GuardianScript, $script:Source, $helper, $Mode))
            $info.UseShellExecute = $false
            $info.CreateNoWindow = $true
            $info.RedirectStandardInput = $true
            $info.RedirectStandardOutput = $true
            $guardian = [Diagnostics.Process]::Start($info)
            $guardianHandle = $childHandle = $null
            $launchMayHaveBeenSent = $false
            try {
                $guardianHandle = $guardian.SafeHandle
                [IO.File]::WriteAllText((Join-Path $script:JobEvidence "$Mode-guardian-created.txt"),
                    [string][CtsPilotHarnessProcess]::Created($guardianHandle))
                $ready = $guardian.StandardOutput.ReadLineAsync()
                $launchMayHaveBeenSent = $true
                $guardian.StandardInput.WriteLine('LAUNCH')
                if (-not $ready.Wait(18000) -or $ready.Result -cnotmatch '\A([1-9][0-9]*)\|([1-9][0-9]*)\z') {
                    throw 'No original child handle handoff from the owned guardian.'
                }
                $number, $created = [long]$Matches[1], [long]$Matches[2]
                $candidate = [CtsPilotHarnessProcess]::Observe($guardianHandle, $number)
                try {
                    if ([CtsPilotHarnessProcess]::Created($candidate) -ne $created) { throw 'Child handle creation identity differs.' }
                    $childHandle = $candidate
                    $candidate = $null
                }
                finally { if ($candidate) { $candidate.Dispose() } }
                if ([CtsPilotHarnessProcess]::Wait($childHandle, 0)) { throw 'Original child exited before binding.' }
                [IO.File]::WriteAllText((Join-Path $script:JobEvidence "$Mode-child-created.txt"), [string]$created)
                $bound = $guardian.StandardOutput.ReadLineAsync()
                $guardian.StandardInput.WriteLine('BOUND')
                if (-not $bound.Wait(5000) -or $bound.Result -cne 'BOUND') { throw 'The original guardian did not confirm binding.' }
                if ($Mode -eq 'hold') {
                    if ([CtsPilotHarnessProcess]::Wait($childHandle, 0)) { throw 'Original child is no longer held.' }
                    [CtsPilotHarnessProcess]::Terminate($guardianHandle)
                }
                $guardianExited = [CtsPilotHarnessProcess]::Wait($guardianHandle, 15000)
                $childExited = [CtsPilotHarnessProcess]::Wait($childHandle, 10000)
                if ($guardianExited -and $childExited) {
                    [IO.File]::WriteAllText((Join-Path $script:JobEvidence "$Mode-original-handles-signalled.txt"), 'guardian,child')
                    return $guardian.ExitCode
                }
                throw 'Original guardian or child did not exit within the observation bound.'
            }
            finally {
                try {
                    if ($null -eq $childHandle -and $launchMayHaveBeenSent) {
                        try { $guardian.StandardInput.Close() } catch { }
                        if ($guardianHandle -and -not [CtsPilotHarnessProcess]::Wait($guardianHandle, 18000)) {
                            Set-PilotHarnessCustodyBlock $script:JobEvidence
                        }
                        Set-PilotHarnessCustodyBlock $script:JobEvidence
                    }
                }
                finally {
                    try { Complete-PilotHarnessProcess $guardian $guardianHandle $script:JobEvidence }
                    finally {
                        if ($childHandle) {
                            try {
                                if (-not [CtsPilotHarnessProcess]::Wait($childHandle, 10000)) {
                                    throw 'Original descendant handle did not signal.'
                                }
                            }
                            catch { Set-PilotHarnessCustodyBlock $script:JobEvidence }
                            finally { $childHandle.Dispose() }
                        }
                    }
                }
            }
        }
    }

    It 'terminates a live child when its guardian is terminated' {
        $null = Invoke-PilotJobFixture hold
    }

    It 'allows a guardian and its completed child to exit normally' {
        Invoke-PilotJobFixture normal | Should -Be 0
    }
}
