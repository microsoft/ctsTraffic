#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

<#
Purpose:
    Pester offline harness contract suite (`-Tag OfflineHarnessContracts`)
    verifying scratch opt-in, path guards, custody latches, summary schema
    failure containment (`VLT-02`/`BH-04`), registry isolation (`BH-06`),
    and SUBST/DefineDosDeviceW rejection (`SEC-R1-01`).

Preconditions:
    - Windows PowerShell 5.1 or PowerShell 7+ on Windows with Pester >= 5.0.
    - Sibling `PilotHarnessFixture.ps1`, `Invoke-CtsReliabilityTests.ps1`,
      `PilotGuardianStop.Tests.ps1`, `PilotSupervisorRehearsal.Tests.ps1`,
      `PilotTrackedProcessFixture.ps1`, and `..\CtsReliability.psm1` exist.
    - Scratch-dependent cases require `CTS_PILOT_HARNESS_SCRATCH` (or
      `D:\cts-pilot-scratch`) pointing to a valid owned fixed-drive root;
      otherwise those cases skip cleanly.

Post-conditions:
    - Child PowerShell and Pester invocations inherit the caller's loaded
      Pester manifest/version (or fall back to `-MinimumVersion 5.0`).
    - Cleans owned temporary test directories, SUBST/DOS device mounts, and
      child processes in `finally` blocks.
#>

BeforeDiscovery {
    . (Join-Path $PSScriptRoot 'PilotHarnessFixture.ps1')
    $script:PilotHarnessScratchOptIn = Test-PilotHarnessScratchOptIn
}

Describe 'Independent offline harness contracts' -Tag 'OfflineHarnessContracts' -Skip:(-not $script:PilotHarnessScratchOptIn) {
    BeforeAll {
        . (Join-Path $PSScriptRoot 'PilotHarnessFixture.ps1')
        Initialize-PilotHarnessProcessInterop
        $fixtureHelper = Join-Path $PSScriptRoot 'PilotHarnessFixture.ps1'
        $runner = Join-Path $PSScriptRoot 'Invoke-CtsReliabilityTests.ps1'
        $case = New-PilotHarnessCaseDirectory
        $image = Join-Path $PSHOME $(if ($PSVersionTable.PSEdition -eq 'Desktop') { 'powershell.exe' } else { 'pwsh.exe' })
        $loadedPester = Get-Module -Name Pester |
            Where-Object { $_.Version -ge [version]'5.0' } |
            Sort-Object Version -Descending |
            Select-Object -First 1
        $script:PesterImportStatement = if ($null -ne $loadedPester) {
            $pesterManifest = Join-Path $loadedPester.ModuleBase 'Pester.psd1'
            $pesterModulePath = if (Test-Path -LiteralPath $pesterManifest -PathType Leaf) { $pesterManifest } else { $loadedPester.Path }
            "Import-Module '$($pesterModulePath -replace "'", "''")' -RequiredVersion '$($loadedPester.Version.ToString() -replace "'", "''")' -ErrorAction Stop"
        }
        else {
            'Import-Module Pester -MinimumVersion 5.0'
        }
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

    It 'keeps the unmodified C drive guard and accepts only the exact authorized fixture root' {
        $root = Join-Path $case 'guest'
        $other = Join-Path $case 'other'
        $null = [IO.Directory]::CreateDirectory($root)
        $null = [IO.Directory]::CreateDirectory($other)
        $guard = 'param($directory); if ($directory -notmatch ''^[Cc]:\\[^\\]'' -or $directory -match ''\s'') { throw ''guest path refused'' }'
        $original = [scriptblock]::Create($guard)
        $narrowed = [scriptblock]::Create((Convert-PilotHarnessGuestDrive $guard 'directory' $root))
        { & $original 'Z:\pilot-non-c-refusal' } | Should -Throw '*guest path refused*'
        if ($root -notmatch '^[Cc]:\\') {
            { & $original $root } | Should -Throw '*guest path refused*'
        }
        { & $narrowed $root } | Should -Not -Throw
        { & $narrowed $other } | Should -Throw '*guest path refused*'
        { & $narrowed ($root + '\..') } | Should -Throw '*guest path refused*'
        { & $narrowed 'Z:\pilot-non-c-refusal' } | Should -Throw '*guest path refused*'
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
        $command = "$script:PesterImportStatement; & $($escaped[0]) -Edition @($editions) -ExcludeLive -Path @($($escaped[1]),$($escaped[2])) -OutputDirectory $($escaped[3]); exit `$LASTEXITCODE"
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

    It 'rejects unprotected ACL, shared principal, spaces, and reparse points while allowing validated owned scratch (VLT-03)' {
        $guardRoot = Join-Path $case 'vlt03-guard'
        $null = [IO.Directory]::CreateDirectory($guardRoot)
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try { $sid = $identity.User }
        finally { $identity.Dispose() }

        function Set-OwnerOnlyProtectedAcl([string]$Path) {
            $acl = [Security.AccessControl.DirectorySecurity]::new()
            $acl.SetOwner($sid)
            $acl.SetAccessRuleProtection($true, $false)
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                $sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
            Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop
        }

        $unprotected = Join-Path $guardRoot 'unprotected'
        $sharedAcl = Join-Path $guardRoot 'shared-acl'
        $withSpace = Join-Path $guardRoot 'with space'
        $junctionTarget = Join-Path $guardRoot 'junction-target'
        $junctionLink = Join-Path $guardRoot 'junction-link'
        $validOwned = Join-Path $guardRoot 'valid-owned'
        $savedOptIn = $env:CTS_PILOT_HARNESS_SCRATCH
        try {
            foreach ($dir in $unprotected, $sharedAcl, $withSpace, $junctionTarget, $validOwned) {
                $null = [IO.Directory]::CreateDirectory($dir)
                Set-OwnerOnlyProtectedAcl $dir
            }
            $null = & icacls.exe $unprotected /inheritance:e /Q 2>&1
            if ($LASTEXITCODE -ne 0) { throw "Failed to enable inheritance on $unprotected (exit $LASTEXITCODE)." }

            $null = & icacls.exe $sharedAcl /grant '*S-1-5-11:(OI)(CI)RX' /Q 2>&1
            if ($LASTEXITCODE -ne 0) { throw "Failed to add shared ACL entry on $sharedAcl (exit $LASTEXITCODE)." }

            $null = & $env:ComSpec /c "mklink /J `"$junctionLink`" `"$junctionTarget`"" 2>&1
            if ($LASTEXITCODE -ne 0 -or -not (([IO.DirectoryInfo]::new($junctionLink).Attributes) -band [IO.FileAttributes]::ReparsePoint)) {
                throw 'Failed to create NTFS junction for path-guard test.'
            }

            { Assert-PilotHarnessScratchBase $unprotected } | Should -Throw '*inheritance*'
            { Assert-PilotHarnessScratchBase $sharedAcl } | Should -Throw '*another principal*'
            { Assert-PilotHarnessScratchBase $withSpace } | Should -Throw '*path grammar*'
            { Assert-PilotHarnessScratchBase $junctionLink } | Should -Throw '*redirected*'

            Assert-PilotHarnessScratchBase $validOwned | Should -BeExactly $validOwned
            $env:CTS_PILOT_HARNESS_SCRATCH = $validOwned
            $created = New-PilotHarnessCaseDirectory
            $created | Should -Match ('\A' + [regex]::Escape($validOwned) + '\\pilot-[0-9a-f]{32}\z')
            [IO.Directory]::Exists($created) | Should -BeTrue
            Remove-PilotHarnessScratchTree $created $validOwned
            [IO.Directory]::Exists($created) | Should -BeFalse
        }
        finally {
            $env:CTS_PILOT_HARNESS_SCRATCH = $savedOptIn
            if ([IO.Directory]::Exists($junctionLink)) { [IO.Directory]::Delete($junctionLink) }
        }
    }

    It 'blocks later editions without integrated scratch on <Kind> in edition order <Order> (VLT-02/BH-04)' -ForEach @(
        @{ Kind = 'abnormal-exit'; Order = 'pwsh,powershell' }
        @{ Kind = 'abnormal-exit'; Order = 'powershell,pwsh' }
        @{ Kind = 'corrupt-json'; Order = 'pwsh,powershell' }
        @{ Kind = 'corrupt-json'; Order = 'powershell,pwsh' }
        @{ Kind = 'root-array-json'; Order = 'pwsh,powershell' }
        @{ Kind = 'root-array-json'; Order = 'powershell,pwsh' }
    ) {
        $pair = $Order.Split(',')
        $first, $second = $pair[0], $pair[1]
        $work = Join-Path $case ("vlt02-$Kind-" + ($Order -replace ',', '-'))
        $null = [IO.Directory]::CreateDirectory($work)
        $probe = Join-Path $work 'Probe.Tests.ps1'
        $later = Join-Path $work 'Later.Tests.ps1'
        $out = Join-Path $work 'results'
        $mustNotRun = Join-Path $work 'unexpected-second-edition.txt'

        $payload = switch ($Kind) {
            'corrupt-json' { '{not-valid-json' }
            'root-array-json' {
                '[{"edition":"' + $first + '","psVersion":"7.0","pesterVersion":"5.7.1","passed":1,"failed":0,"skipped":0,"notRun":0,"durationSeconds":0.1,"integratedCustodyBlock":null,"failedTests":[],"files":[]}]'
            }
            default { '' }
        }
        $probeBody = if ($Kind -eq 'abnormal-exit') {
            '[Environment]::Exit(19)'
        } else {
            @'
$summaryPath = $env:CTS_PILOT_HARNESS_CUSTODY_MARKER -replace '\.custody-block$', '.summary.json'
[IO.File]::WriteAllText($summaryPath, $env:CTS_SYNTHETIC_SUMMARY_PAYLOAD, [Text.UTF8Encoding]::new($false))
[Environment]::Exit(0)
'@
        }
        [IO.File]::WriteAllText($probe, @"
Describe 'Markerless host loss probe ($Kind)' {
    It 'simulates $Kind without writing a custody marker' {
        $probeBody
    }
}
"@)
        [IO.File]::WriteAllText($later, @'
Describe 'Later edition sentinel' {
    It 'must not run after unconfirmed custody' {
        [IO.File]::AppendAllText($env:CTS_SYNTHETIC_LATER_SENTINEL, "$($PSVersionTable.PSEdition)`n")
        1 | Should -Be 1
    }
}
'@)
        $escaped = @(@($runner, $probe, $later, $out) | ForEach-Object { "'" + $_.Replace("'", "''") + "'" })
        $command = "$script:PesterImportStatement; & $($escaped[0]) -Edition @('$first','$second') -ExcludeLive -Path @($($escaped[1]),$($escaped[2])) -OutputDirectory $($escaped[3]); exit `$LASTEXITCODE"
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
        $start = [Diagnostics.ProcessStartInfo]::new($image, "-NoProfile -NonInteractive -EncodedCommand $encoded")
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        $start.WorkingDirectory = $work
        $start.EnvironmentVariables['CTS_SYNTHETIC_SUMMARY_PAYLOAD'] = $payload
        $start.EnvironmentVariables['CTS_SYNTHETIC_LATER_SENTINEL'] = $mustNotRun
        $start.EnvironmentVariables.Remove('CTS_PILOT_INTEGRATED_SCRATCH')
        $start.EnvironmentVariables.Remove('CTS_PILOT_INTEGRATED_CUSTODY_BLOCK')
        $start.EnvironmentVariables.Remove('CTS_PILOT_HARNESS_CUSTODY_MARKER')
        $child = [Diagnostics.Process]::Start($start)
        $handle = $null
        try {
            $handle = $child.SafeHandle
            $stdout = $child.StandardOutput.ReadToEndAsync()
            $stderr = $child.StandardError.ReadToEndAsync()
            if (-not $child.WaitForExit(45000) -or -not $stdout.Wait(2000) -or -not $stderr.Wait(2000)) {
                throw "Nested runner timed out for $Kind ($Order)."
            }
            [IO.File]::WriteAllText((Join-Path $work 'stdout.log'), $stdout.Result)
            [IO.File]::WriteAllText((Join-Path $work 'stderr.log'), $stderr.Result)
            $child.ExitCode | Should -Be 4 -Because "markerless $Kind in order $Order must block later editions with exit 4"
            $results = @(Get-ChildItem -LiteralPath $out -Directory)
            $results | Should -HaveCount 1
            $summaryMdPath = Join-Path $results[0].FullName 'summary.md'
            Test-Path -LiteralPath $summaryMdPath | Should -BeTrue
            $summaryMd = Get-Content -LiteralPath $summaryMdPath -Raw
            $summaryMd | Should -Match 'Integrated fixture custody unconfirmed; later editions not started\.'
            @(Get-ChildItem -LiteralPath $results[0].FullName -Filter '*.custody-block') | Should -HaveCount 0
            Test-Path -LiteralPath (Join-Path $results[0].FullName "$second.summary.json") | Should -BeFalse
            $stdout.Result | Should -Not -Match ("=== $second ===")
            Test-Path -LiteralPath $mustNotRun | Should -BeFalse
        }
        finally { Complete-PilotHarnessProcess $child $handle $work }
    }

    It 'runs later editions and exits 1 on a normal test failure with a valid summary in order <Order> (VLT-02/BH-04)' -ForEach @(
        @{ Order = 'pwsh,powershell' }
        @{ Order = 'powershell,pwsh' }
    ) {
        $pair = $Order.Split(',')
        $first, $second = $pair[0], $pair[1]
        $work = Join-Path $case ('vlt02-normal-fail-' + ($Order -replace ',', '-'))
        $null = [IO.Directory]::CreateDirectory($work)
        $probe = Join-Path $work 'Probe.Tests.ps1'
        $later = Join-Path $work 'Later.Tests.ps1'
        $out = Join-Path $work 'results'
        $ranLog = Join-Path $work 'editions-ran.txt'

        [IO.File]::WriteAllText($probe, @'
Describe 'Normal test failure control' {
    It 'fails an ordinary assertion without losing custody' {
        1 | Should -Be 2
    }
}
'@)
        [IO.File]::WriteAllText($later, @'
Describe 'Later selector control' {
    It 'records edition execution' {
        [IO.File]::AppendAllText($env:CTS_SYNTHETIC_RAN_LOG, "$($PSVersionTable.PSEdition)`n")
        1 | Should -Be 1
    }
}
'@)
        $escaped = @(@($runner, $probe, $later, $out) | ForEach-Object { "'" + $_.Replace("'", "''") + "'" })
        $command = "$script:PesterImportStatement; & $($escaped[0]) -Edition @('$first','$second') -ExcludeLive -Path @($($escaped[1]),$($escaped[2])) -OutputDirectory $($escaped[3]); exit `$LASTEXITCODE"
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
        $start = [Diagnostics.ProcessStartInfo]::new($image, "-NoProfile -NonInteractive -EncodedCommand $encoded")
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        $start.WorkingDirectory = $work
        $start.EnvironmentVariables['CTS_SYNTHETIC_RAN_LOG'] = $ranLog
        $start.EnvironmentVariables.Remove('CTS_PILOT_INTEGRATED_SCRATCH')
        $start.EnvironmentVariables.Remove('CTS_PILOT_INTEGRATED_CUSTODY_BLOCK')
        $start.EnvironmentVariables.Remove('CTS_PILOT_HARNESS_CUSTODY_MARKER')
        $child = [Diagnostics.Process]::Start($start)
        $handle = $null
        try {
            $handle = $child.SafeHandle
            $stdout = $child.StandardOutput.ReadToEndAsync()
            $stderr = $child.StandardError.ReadToEndAsync()
            if (-not $child.WaitForExit(60000) -or -not $stdout.Wait(2000) -or -not $stderr.Wait(2000)) {
                throw "Nested runner timed out for normal failure control ($Order)."
            }
            $child.ExitCode | Should -Be 1 -Because 'a normal failing test with valid summaries must run both editions and exit 1'
            $results = @(Get-ChildItem -LiteralPath $out -Directory)
            $results | Should -HaveCount 1
            Test-Path -LiteralPath (Join-Path $results[0].FullName "$first.summary.json") | Should -BeTrue
            Test-Path -LiteralPath (Join-Path $results[0].FullName "$second.summary.json") | Should -BeTrue
            $summaryMd = Get-Content -LiteralPath (Join-Path $results[0].FullName 'summary.md') -Raw
            $summaryMd | Should -Not -Match 'Integrated fixture custody unconfirmed'
            $stdout.Result | Should -Match ("=== $first ===")
            $stdout.Result | Should -Match ("=== $second ===")
            $editionsRan = @(Get-Content -LiteralPath $ranLog | Where-Object { $_ })
            $editionsRan | Should -HaveCount 2
        }
        finally { Complete-PilotHarnessProcess $child $handle $work }
    }

    It 'preserves a pre-existing caller process registry when PilotGuardianStop setup fails at <Stage> and cleans only the case registry on success (BH-06)' -ForEach @(
        @{ Stage = 'custody-check' }
        @{ Stage = 'scratch-directory' }
        @{ Stage = 'setup-success' }
    ) {
        $guardianStopTests = Join-Path $PSScriptRoot 'PilotGuardianStop.Tests.ps1'
        $work = Join-Path $case "bh06-$Stage"
        $null = [IO.Directory]::CreateDirectory($work)
        $reportPath = Join-Path $work 'report.json'
        $nestedScratch = Join-Path $work 'owned-scratch'
        $null = [IO.Directory]::CreateDirectory($nestedScratch)
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try { $sid = $identity.User }
        finally { $identity.Dispose() }
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $acl.SetOwner($sid)
        $acl.SetAccessRuleProtection($true, $false)
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
        Set-Acl -LiteralPath $nestedScratch -AclObject $acl -ErrorAction Stop

        $inner = @"
`$ErrorActionPreference = 'Stop'
$script:PesterImportStatement
`$sentinel = [pscustomobject]@{ Note = 'caller-owned-inert'; PinnedHandle = `$null; Process = `$null }
`$callerRegistry = @{ 'caller-token' = `$sentinel }
`$global:CtsReliabilityPilotProcesses = `$callerRegistry
`$c = New-PesterConfiguration
`$c.Run.Path = '$($guardianStopTests.Replace("'", "''"))'
`$c.Run.PassThru = `$true
`$c.Filter.FullName = '*signals only the matching tracked guardian once*'
`$c.Output.Verbosity = 'None'
`$r = Invoke-Pester -Configuration `$c
`$var = Get-Variable -Name CtsReliabilityPilotProcesses -Scope Global -ErrorAction SilentlyContinue
`$sameRef = `$null -ne `$var -and [object]::ReferenceEquals(`$var.Value, `$callerRegistry)
`$hasKey = `$sameRef -and `$var.Value.ContainsKey('caller-token')
`$note = if (`$hasKey) { `$var.Value['caller-token'].Note } else { '' }
[ordered]@{
    Passed = `$r.PassedCount
    Failed = `$r.FailedCount
    Skipped = `$r.SkippedCount
    VarExists = (`$null -ne `$var)
    SameReference = `$sameRef
    EntryCount = if (`$sameRef) { `$var.Value.Count } else { -1 }
    HasCallerKey = `$hasKey
    CallerNote = `$note
    CustodyBlock = `$env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK
} | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath '$($reportPath.Replace("'", "''"))' -Encoding UTF8
exit 0
"@
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($inner))
        $start = [Diagnostics.ProcessStartInfo]::new($image, "-NoProfile -NonInteractive -EncodedCommand $encoded")
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        $start.WorkingDirectory = $work
        $start.EnvironmentVariables.Remove('CTS_PILOT_HARNESS_CUSTODY_MARKER')
        if ($Stage -eq 'custody-check') {
            $start.EnvironmentVariables['CTS_PILOT_HARNESS_SCRATCH'] = $nestedScratch
            $start.EnvironmentVariables['CTS_PILOT_INTEGRATED_CUSTODY_BLOCK'] = 'synthetic-bh06-preexisting'
        }
        elseif ($Stage -eq 'scratch-directory') {
            $start.EnvironmentVariables['CTS_PILOT_HARNESS_SCRATCH'] = (Join-Path $work 'nonexistent-invalid-scratch')
            $start.EnvironmentVariables.Remove('CTS_PILOT_INTEGRATED_CUSTODY_BLOCK')
        }
        else {
            $start.EnvironmentVariables['CTS_PILOT_HARNESS_SCRATCH'] = $nestedScratch
            $start.EnvironmentVariables.Remove('CTS_PILOT_INTEGRATED_CUSTODY_BLOCK')
        }
        $child = [Diagnostics.Process]::Start($start)
        $handle = $null
        try {
            $handle = $child.SafeHandle
            $stdout = $child.StandardOutput.ReadToEndAsync()
            $stderr = $child.StandardError.ReadToEndAsync()
            if (-not $child.WaitForExit(60000) -or -not $stdout.Wait(2000) -or -not $stderr.Wait(2000)) {
                throw "BH-06 nested test timed out for $Stage."
            }
            $child.ExitCode | Should -Be 0 -Because "nested Pester harness should finish cleanly; stderr: $($stderr.Result)"
            $report = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
            $report.VarExists | Should -BeTrue -Because 'caller global registry variable must never be deleted'
            $report.SameReference | Should -BeTrue -Because 'caller global registry hashtable reference must be preserved'
            $report.EntryCount | Should -Be 1
            $report.HasCallerKey | Should -BeTrue
            $report.CallerNote | Should -BeExactly 'caller-owned-inert'
            if ($Stage -eq 'setup-success') {
                $report.Passed | Should -Be 1
                $report.Failed | Should -Be 0
                $report.Skipped | Should -Be 0
                $report.CustodyBlock | Should -BeNullOrEmpty
            }
            else {
                $report.Failed | Should -BeGreaterThan 0
                $report.Skipped | Should -Be 0
                if ($Stage -eq 'scratch-directory') {
                    $report.CustodyBlock | Should -BeNullOrEmpty -Because 'AfterEach must not tear down caller registry and latch a bogus custody block'
                }
            }
        }
        finally { Complete-PilotHarnessProcess $child $handle $work }
    }

    It 'cleans only the explicit case registry in Clear-TestTrackedProcesses without touching the caller global registry (BH-06)' {
        . (Join-Path $PSScriptRoot 'PilotTrackedProcessFixture.ps1')
        $work = Join-Path $case 'bh06-direct'
        $null = [IO.Directory]::CreateDirectory($work)
        $previous = Get-Variable -Name CtsReliabilityPilotProcesses -Scope Global -ErrorAction SilentlyContinue
        $previousValue = if ($null -ne $previous) { $previous.Value }
        $caller = @{ 'caller-sentinel' = [pscustomobject]@{ Note = 'do-not-touch'; PinnedHandle = $null; Process = $null } }
        $caseRegistry = @{}
        $token = [guid]::NewGuid().ToString('N')
        $stdoutPath = Join-Path $work 'child-out.txt'
        $stderrPath = Join-Path $work 'child-err.txt'
        try {
            $global:CtsReliabilityPilotProcesses = $caseRegistry
            $null = New-TestTrackedProcess $token '-NoProfile -NonInteractive -Command "Start-Sleep -Seconds 30"' $stdoutPath $stderrPath
            $trackedPid = $caseRegistry[$token].Process.Id
            $trackedPin = $caseRegistry[$token].PinnedHandle
            $global:CtsReliabilityPilotProcesses = $caller
            Clear-TestTrackedProcesses $work $caseRegistry
            $trackedPin.IsClosed | Should -BeTrue
            (Get-Process -Id $trackedPid -ErrorAction SilentlyContinue) | Should -BeNullOrEmpty
            [object]::ReferenceEquals($global:CtsReliabilityPilotProcesses, $caller) | Should -BeTrue
            $caller.Count | Should -Be 1
            $caller['caller-sentinel'].Note | Should -BeExactly 'do-not-touch'
            $env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK | Should -BeNullOrEmpty
        }
        finally {
            if ($null -eq $previous) {
                Remove-Variable -Name CtsReliabilityPilotProcesses -Scope Global -ErrorAction SilentlyContinue
            }
            else { $global:CtsReliabilityPilotProcesses = $previousValue }
        }
    }
}

Describe 'Offline harness scratch opt-in and path guard (VLT-03)' -Tag 'OfflineHarnessContracts' {
    BeforeAll {
        . (Join-Path $PSScriptRoot 'PilotHarnessFixture.ps1')
        Initialize-PilotHarnessProcessInterop
        $image = Join-Path $PSHOME $(if ($PSVersionTable.PSEdition -eq 'Desktop') { 'powershell.exe' } else { 'pwsh.exe' })
        $localAppData = [Environment]::GetFolderPath('LocalApplicationData')
        $localTemp = if (-not [string]::IsNullOrWhiteSpace($localAppData)) { Join-Path $localAppData 'Temp' } else { $null }
        $standardDefaultTemp = if (-not [string]::IsNullOrWhiteSpace($localTemp) -and (Test-Path -LiteralPath $localTemp -PathType Container)) {
            [IO.Path]::GetFullPath($localTemp).TrimEnd('\')
        }
        else {
            [IO.Path]::GetFullPath((Join-Path $env:SystemRoot 'Temp')).TrimEnd('\')
        }
        $loadedPester = Get-Module -Name Pester |
            Where-Object { $_.Version -ge [version]'5.0' } |
            Sort-Object Version -Descending |
            Select-Object -First 1
        $script:PesterImportStatement = if ($null -ne $loadedPester) {
            $pesterManifest = Join-Path $loadedPester.ModuleBase 'Pester.psd1'
            $pesterModulePath = if (Test-Path -LiteralPath $pesterManifest -PathType Leaf) { $pesterManifest } else { $loadedPester.Path }
            "Import-Module '$($pesterModulePath -replace "'", "''")' -RequiredVersion '$($loadedPester.Version.ToString() -replace "'", "''")' -ErrorAction Stop"
        }
        else {
            'Import-Module Pester -MinimumVersion 5.0'
        }
    }

    It 'rejects default TEMP and invalid explicit CTS_PILOT_HARNESS_SCRATCH opt-in without weakening the path guard (VLT-03)' {
        $savedOptIn = $env:CTS_PILOT_HARNESS_SCRATCH
        $savedTemp = $env:TEMP
        $savedTmp = $env:TMP
        $defaultTemp = $standardDefaultTemp
        Test-Path -LiteralPath $defaultTemp -PathType Container | Should -BeTrue
        $defaultTemp | Should -Not -Match '\AD:\\cts-pilot-scratch(?:\\|\z)'
        $beforeEntries = @(Get-ChildItem -LiteralPath $defaultTemp -Filter 'pilot-*' -Force -ErrorAction SilentlyContinue | ForEach-Object Name)
        try {
            $env:TEMP = $defaultTemp
            $env:TMP = $defaultTemp

            { Assert-PilotHarnessScratchBase '' } | Should -Throw '*required*'
            { Assert-PilotHarnessScratchBase $defaultTemp } | Should -Throw

            $env:CTS_PILOT_HARNESS_SCRATCH = $null
            Test-PilotHarnessScratchOptIn | Should -BeFalse
            { Get-PilotHarnessScratchBase } | Should -Throw '*opt-in is required*'
            { New-PilotHarnessCaseDirectory } | Should -Throw '*opt-in is required*'

            $env:CTS_PILOT_HARNESS_SCRATCH = $defaultTemp
            Test-PilotHarnessScratchOptIn | Should -BeTrue -Because 'an explicit invalid opt-in must fail closed rather than silently skipping'
            { Get-PilotHarnessScratchBase } | Should -Throw
            { New-PilotHarnessCaseDirectory } | Should -Throw

            $missing = [IO.Path]::GetFullPath((Join-Path $env:SystemRoot ('missing-' + [guid]::NewGuid().ToString('N')))).TrimEnd('\')
            $env:CTS_PILOT_HARNESS_SCRATCH = $missing
            Test-PilotHarnessScratchOptIn | Should -BeTrue
            { Get-PilotHarnessScratchBase } | Should -Throw '*does not exist*'
            { New-PilotHarnessCaseDirectory } | Should -Throw '*does not exist*'
        }
        finally {
            $env:CTS_PILOT_HARNESS_SCRATCH = $savedOptIn
            $env:TEMP = $savedTemp
            $env:TMP = $savedTmp
        }
        $afterEntries = @(Get-ChildItem -LiteralPath $defaultTemp -Filter 'pilot-*' -Force -ErrorAction SilentlyContinue | ForEach-Object Name)
        @($afterEntries | Where-Object { $_ -notin $beforeEntries }) | Should -HaveCount 0
    }

    It 'runs unaffected tests and explicitly skips protected-scratch cases with default TEMP and no opt-in (VLT-03)' {
        $guardianStopTests = Join-Path $PSScriptRoot 'PilotGuardianStop.Tests.ps1'
        $rehearsalTests = Join-Path $PSScriptRoot 'PilotSupervisorRehearsal.Tests.ps1'
        $defaultTemp = $standardDefaultTemp
        Test-Path -LiteralPath $defaultTemp -PathType Container | Should -BeTrue
        $defaultTemp | Should -Not -Match '\AD:\\cts-pilot-scratch(?:\\|\z)'
        $beforeEntries = @(Get-ChildItem -LiteralPath $defaultTemp -Filter 'pilot-*' -Force -ErrorAction SilentlyContinue | ForEach-Object Name)

        $inner = @"
`$ErrorActionPreference = 'Stop'
$script:PesterImportStatement
`$results = @{}
foreach (`$pair in @(
    @{ Name = 'GuardianStop'; Path = '$($guardianStopTests.Replace("'", "''"))' }
    @{ Name = 'Rehearsal'; Path = '$($rehearsalTests.Replace("'", "''"))' }
)) {
    `$c = New-PesterConfiguration
    `$c.Run.Path = `$pair.Path
    `$c.Run.PassThru = `$true
    `$c.Output.Verbosity = 'None'
    `$r = Invoke-Pester -Configuration `$c
    `$results[`$pair.Name] = [ordered]@{
        Passed = `$r.PassedCount
        Failed = `$r.FailedCount
        Skipped = `$r.SkippedCount
    }
}
`$results | ConvertTo-Json -Compress -Depth 4
"@
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($inner))
        $start = [Diagnostics.ProcessStartInfo]::new($image, "-NoProfile -NonInteractive -EncodedCommand $encoded")
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        $start.WorkingDirectory = $PSScriptRoot
        $start.EnvironmentVariables['TEMP'] = $defaultTemp
        $start.EnvironmentVariables['TMP'] = $defaultTemp
        $start.EnvironmentVariables.Remove('CTS_PILOT_HARNESS_SCRATCH')
        $start.EnvironmentVariables.Remove('CTS_PILOT_INTEGRATED_CUSTODY_BLOCK')
        $start.EnvironmentVariables.Remove('CTS_PILOT_HARNESS_CUSTODY_MARKER')
        $child = [Diagnostics.Process]::Start($start)
        $handle = $null
        try {
            $handle = $child.SafeHandle
            $stdout = $child.StandardOutput.ReadToEndAsync()
            $stderr = $child.StandardError.ReadToEndAsync()
            if (-not $child.WaitForExit(60000) -or -not $stdout.Wait(2000) -or -not $stderr.Wait(2000)) {
                throw 'VLT-03 no-opt-in nested test timed out.'
            }
            $child.ExitCode | Should -Be 0 -Because "nested Pester should complete cleanly; stderr: $($stderr.Result)"
            $parsed = ($stdout.Result.Trim() -split '\r?\n')[-1] | ConvertFrom-Json
            $parsed.GuardianStop.Failed | Should -Be 0
            $parsed.GuardianStop.Passed | Should -Be 3
            $parsed.GuardianStop.Skipped | Should -Be 1
            $parsed.Rehearsal.Failed | Should -Be 0
            $parsed.Rehearsal.Passed | Should -BeGreaterThan 0
            $parsed.Rehearsal.Skipped | Should -BeGreaterThan 0
        }
        finally { Complete-PilotHarnessProcess $child $handle $defaultTemp }

        $afterEntries = @(Get-ChildItem -LiteralPath $defaultTemp -Filter 'pilot-*' -Force -ErrorAction SilentlyContinue | ForEach-Object Name)
        @($afterEntries | Where-Object { $_ -notin $beforeEntries }) | Should -HaveCount 0
    }

    It 'rejects a SUBST-mapped drive even when it targets an owned protected directory (SEC-R1-01)' -Skip:(-not $script:PilotHarnessScratchOptIn) {
        $usedDriveLetters = @([IO.DriveInfo]::GetDrives() | ForEach-Object { $_.Name.Substring(0, 1).ToUpperInvariant() })
        $letter = @('Z','Y','X','W','V','U','T','S','R','Q','P','O','N','M','L','K') |
            Where-Object { $_ -notin $usedDriveLetters -and -not (Test-Path -LiteralPath "${_}:\") } |
            Select-Object -First 1
        $letter | Should -Not -BeNullOrEmpty -Because 'a free drive letter is required to verify SUBST rejection'

        $base = Get-PilotHarnessScratchBase
        $caseDir = New-PilotHarnessCaseDirectory
        $target = Join-Path $caseDir 'subst-target'
        $sub = Join-Path $target 'owned-sub'
        $substMounted = $false
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try { $sid = $identity.User }
        finally { $identity.Dispose() }

        try {
            foreach ($dir in @($target, $sub)) {
                $null = [IO.Directory]::CreateDirectory($dir)
                $acl = [Security.AccessControl.DirectorySecurity]::new()
                $acl.SetOwner($sid)
                $acl.SetAccessRuleProtection($true, $false)
                $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                    $sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
                Set-Acl -LiteralPath $dir -AclObject $acl -ErrorAction Stop
            }

            Assert-PilotHarnessScratchBase $sub | Should -BeExactly $sub

            & subst.exe "${letter}:" $target | Out-Null
            $LASTEXITCODE | Should -Be 0 -Because "subst.exe ${letter}: $target must mount"
            $substMounted = $true
            Test-Path -LiteralPath "${letter}:\owned-sub" -PathType Container | Should -BeTrue

            { Assert-PilotHarnessScratchBase "${letter}:\owned-sub" } | Should -Throw '*direct fixed volume*'
        }
        finally {
            try {
                if ($substMounted) {
                    & subst.exe "${letter}:" /d | Out-Null
                    $LASTEXITCODE | Should -Be 0 -Because "subst.exe ${letter}: /d must unmount"
                    Test-Path -LiteralPath "${letter}:\" | Should -BeFalse -Because "SUBST drive ${letter}: must be removed before cleanup"
                }
            }
            finally {
                if ($caseDir -and (Test-Path -LiteralPath $caseDir)) {
                    Remove-PilotHarnessScratchTree $caseDir $base
                }
            }
        }
    }

    It 'rejects a raw DefineDosDeviceW alias to a HarddiskVolume even when it targets an owned protected directory (SEC-R1-01)' -Skip:(-not $script:PilotHarnessScratchOptIn) {
        if (-not ('CtsPilotHarnessDosDeviceTest' -as [type])) {
            Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

public static class CtsPilotHarnessDosDeviceTest
{
    private const uint DDD_RAW_TARGET_PATH = 0x00000001u;
    private const uint DDD_REMOVE_DEFINITION = 0x00000002u;
    private const uint DDD_EXACT_MATCH_ON_REMOVE = 0x00000004u;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint QueryDosDeviceW(string lpDeviceName, [Out] char[] lpTargetPath, uint ucchMax);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool DefineDosDeviceW(uint dwFlags, string lpDeviceName, string lpTargetPath);

    public static bool HasDosDevice(string drive)
    {
        char[] buf = new char[4096];
        return QueryDosDeviceW(drive, buf, (uint)buf.Length) != 0;
    }

    public static string QuerySingleTarget(string drive)
    {
        char[] buf = new char[32768];
        uint chars = QueryDosDeviceW(drive, buf, (uint)buf.Length);
        if (chars == 0)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error());
        }
        string[] targets = new string(buf, 0, (int)chars).Split(
            new[] { '\0' }, StringSplitOptions.RemoveEmptyEntries);
        if (targets.Length != 1)
        {
            throw new InvalidOperationException("Expected a single DOS device target for " + drive);
        }
        return targets[0];
    }

    public static bool DefineRawAlias(string drive, string rawTarget)
    {
        return DefineDosDeviceW(DDD_RAW_TARGET_PATH, drive, rawTarget);
    }

    public static bool RemoveRawAlias(string drive, string rawTarget)
    {
        return DefineDosDeviceW(
            DDD_RAW_TARGET_PATH | DDD_REMOVE_DEFINITION | DDD_EXACT_MATCH_ON_REMOVE,
            drive,
            rawTarget);
    }
}
'@
        }

        $usedDriveLetters = @([IO.DriveInfo]::GetDrives() | ForEach-Object { $_.Name.Substring(0, 1).ToUpperInvariant() })
        $letter = @('Z','Y','X','W','V','U','T','S','R','Q','P','O','N','M','L','K') |
            Where-Object {
                $_ -notin $usedDriveLetters -and
                -not (Test-Path -LiteralPath "${_}:\") -and
                -not [CtsPilotHarnessDosDeviceTest]::HasDosDevice("${_}:")
            } |
            Select-Object -First 1
        $letter | Should -Not -BeNullOrEmpty -Because 'a free drive letter is required to verify raw DefineDosDeviceW rejection'

        $base = Get-PilotHarnessScratchBase
        $sourceDrive = $base.Substring(0, 2)
        $rawTarget = [CtsPilotHarnessDosDeviceTest]::QuerySingleTarget($sourceDrive)
        $rawTarget | Should -Match '\A\\Device\\HarddiskVolume[0-9]+\z'

        $caseDir = New-PilotHarnessCaseDirectory
        $sub = Join-Path $caseDir 'raw-alias-owned'
        $aliasMounted = $false
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try { $sid = $identity.User }
        finally { $identity.Dispose() }

        try {
            $null = [IO.Directory]::CreateDirectory($sub)
            $acl = [Security.AccessControl.DirectorySecurity]::new()
            $acl.SetOwner($sid)
            $acl.SetAccessRuleProtection($true, $false)
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                $sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
            Set-Acl -LiteralPath $sub -AclObject $acl -ErrorAction Stop

            Assert-PilotHarnessScratchBase $sub | Should -BeExactly $sub

            [CtsPilotHarnessDosDeviceTest]::DefineRawAlias("${letter}:", $rawTarget) |
                Should -BeTrue -Because "DefineDosDeviceW(DDD_RAW_TARGET_PATH, ${letter}:, $rawTarget) must mount"
            $aliasMounted = $true
            $aliasPath = "${letter}:" + $sub.Substring(2)
            Test-Path -LiteralPath $aliasPath -PathType Container | Should -BeTrue

            { Assert-PilotHarnessScratchBase $aliasPath } | Should -Throw '*Mount Manager*'
        }
        finally {
            try {
                if ($aliasMounted) {
                    [CtsPilotHarnessDosDeviceTest]::RemoveRawAlias("${letter}:", $rawTarget) |
                        Should -BeTrue -Because "DefineDosDeviceW remove for ${letter}: must succeed"
                    [CtsPilotHarnessDosDeviceTest]::HasDosDevice("${letter}:") |
                        Should -BeFalse -Because "raw DOS device ${letter}: must be removed before cleanup"
                    Test-Path -LiteralPath "${letter}:\" |
                        Should -BeFalse -Because "raw DOS device ${letter}:\ must not remain accessible"
                }
            }
            finally {
                if ($caseDir -and (Test-Path -LiteralPath $caseDir)) {
                    Remove-PilotHarnessScratchTree $caseDir $base
                }
            }
        }
    }
}
