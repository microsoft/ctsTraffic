#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.0'; MaximumVersion = '6.99999.99999' }

<#
Purpose:
    Tests of the Invoke-CtsReliabilityTests.ps1 edition policy: host suite under pwsh 7 / Pester 6 only,
    opt-in Windows PowerShell 5.1 guest smoke, early rejection when the runner is started from Desktop 5.1
    (via -Command and via -File), -Edition validation, launch of the child by $PSHOME\pwsh.exe rather than a
    PATH lookup, and the guest-smoke failure and non-report paths. Plan tests use the -PlanOnly seam (emits the
    run plan, runs nothing, writes nothing); the run tests use a synthetic tree and one trivial Pester file under
    $TestDrive and write only there.
#>

BeforeAll {
    $script:runner = Join-Path $PSScriptRoot 'Invoke-CtsReliabilityTests.ps1'
    $script:pwsh = Join-Path $PSHOME 'pwsh.exe'
    $script:ps51 = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
    function Get-Plan([string]$Exe, [string[]]$RunnerArgs) {
        $quoted = ($RunnerArgs | ForEach-Object { if ($_ -like '-*') { $_ } else { "'$_'" } }) -join ' '
        $cmd = "& '$script:runner' -PlanOnly $quoted | ConvertTo-Json -Depth 6"
        $out = & $Exe -NoProfile -NonInteractive -Command $cmd 2>&1
        [pscustomobject]@{ ExitCode = $LASTEXITCODE; Text = ($out | Out-String) }
    }

    # Copies the real runner (and optionally a replacement GuestScriptParse.ps1) into a synthetic tree and runs it.
    function Invoke-SyntheticRunner([string]$Name, [string]$GuestParseSource, [string[]]$ExtraArgs, [string]$PathPrefix) {
        $root = Join-Path $TestDrive $Name
        $tests = New-Item -ItemType Directory -Path (Join-Path $root 'Tests') -Force
        $src = New-Item -ItemType Directory -Path (Join-Path $root 'src') -Force
        Copy-Item -LiteralPath $script:runner -Destination $tests.FullName
        Copy-Item -LiteralPath (Join-Path (Split-Path -Parent $script:runner) '..\src\HostRequirements.ps1') -Destination $src.FullName
        Copy-Item -LiteralPath $GuestParseSource -Destination (Join-Path $tests.FullName 'GuestScriptParse.ps1')
        $trivial = Join-Path $tests.FullName 'Trivial.Tests.ps1'
        Set-Content -LiteralPath $trivial -Value "Describe 'trivial' { It 'passes' { 1 | Should -Be 1 } }"
        $out = Join-Path $root 'out'
        $savedPath = $env:PATH; $savedBlock = $env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK
        try {
            if ($PathPrefix) { $env:PATH = "$PathPrefix;$env:PATH" }
            $env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK = $null
            $text = & $script:pwsh -NoProfile -NonInteractive -File (Join-Path $tests.FullName 'Invoke-CtsReliabilityTests.ps1') `
                -Path $trivial -OutputDirectory $out @ExtraArgs 2>&1 | Out-String
            $code = $LASTEXITCODE
        }
        finally { $env:PATH = $savedPath; $env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK = $savedBlock }
        $runDir = @(Get-ChildItem -LiteralPath $out -Directory -ErrorAction SilentlyContinue)[0]
        [pscustomobject]@{
            ExitCode = $code; Text = $text; RunDirectory = $runDir
            SummaryMd = if ($runDir -and (Test-Path -LiteralPath (Join-Path $runDir.FullName 'summary.md'))) { Get-Content -LiteralPath (Join-Path $runDir.FullName 'summary.md') -Raw } else { $null }
        }
    }
}

Describe 'Invoke-CtsReliabilityTests run plan' {
    It 'defaults to a single pwsh step on Pester 6 and no 5.1 step' {
        $r = Get-Plan $script:pwsh @()
        $r.ExitCode | Should -Be 0
        $steps = @(($r.Text | ConvertFrom-Json).steps)
        $steps.Count | Should -Be 1
        $steps[0].edition | Should -Be 'pwsh'
        [version]$steps[0].pesterMinimumVersion | Should -BeGreaterOrEqual ([version]'6.0')
        $steps[0].guestSmoke | Should -BeFalse
    }

    It 'adds a Windows PowerShell 5.1 step limited to guest files with -IncludeGuestSmoke, after the pwsh step' {
        $r = Get-Plan $script:pwsh @('-IncludeGuestSmoke')
        $r.ExitCode | Should -Be 0
        $steps = @(($r.Text | ConvertFrom-Json).steps)
        $steps.edition | Should -Be @('pwsh', 'powershell')
        $smoke = $steps[1]
        $smoke.guestSmoke | Should -BeTrue
        @($smoke.paths).Count | Should -BeGreaterThan 0
        ($smoke.paths -join ';') | Should -Match 'GuestConfig\.ps1'
        ($smoke.paths -join ';') | Should -Match 'PilotConnectedGuardian\.ps1'
        @($smoke.paths | Where-Object { $_ -match '\.Tests\.ps1$' }).Count | Should -Be 0
        $smoke.usesPester3 | Should -BeFalse
    }

    It 'never plans the host *.Tests.ps1 suite under 5.1' {
        $r = Get-Plan $script:pwsh @('-IncludeGuestSmoke')
        $steps = @(($r.Text | ConvertFrom-Json).steps)
        @($steps | Where-Object { $_.edition -eq 'powershell' -and $_.guestSmoke -ne $true }).Count | Should -Be 0
    }

    It 'rejects -Edition powershell for the host suite' {
        $r = Get-Plan $script:pwsh @('-Edition', 'powershell')
        $r.ExitCode | Should -Not -Be 0
        $r.Text | Should -Match 'IncludeGuestSmoke'
    }

    It 'fails early with a clear message when the runner is started from Desktop 5.1' {
        $r = Get-Plan $script:ps51 @()
        $r.ExitCode | Should -Not -Be 0
        $r.Text | Should -Match 'requires PowerShell 7'
    }

    It 'gives the same clear message for powershell.exe -File (no parameter-default binding error first)' {
        $text = & $script:ps51 -NoProfile -NonInteractive -File $script:runner -PlanOnly 2>&1 | Out-String
        $LASTEXITCODE | Should -Not -Be 0
        $text | Should -Match 'requires PowerShell 7'
        $text | Should -Not -Match 'Cannot bind|empty string|PSScriptRoot'
    }

    It 'rejects an empty or unsupported -Edition' -ForEach @(
        @{ EditionArg = '@()' }
        @{ EditionArg = "''" }
        @{ EditionArg = "'PWSH'" }
        @{ EditionArg = "'powershell'" }
    ) {
        $text = & $script:pwsh -NoProfile -NonInteractive -Command "& '$script:runner' -PlanOnly -Edition $EditionArg" 2>&1 | Out-String
        $LASTEXITCODE | Should -Not -Be 0
        $text | Should -Match 'Edition'
    }

    It 'plans the child as the verified $PSHOME pwsh.exe, not a PATH lookup' {
        $r = Get-Plan $script:pwsh @('-IncludeGuestSmoke')
        $steps = @(($r.Text | ConvertFrom-Json).steps)
        $steps[0].executable | Should -BeExactly (Join-Path $PSHOME 'pwsh.exe')
        $steps[1].executable | Should -Match '\\WindowsPowerShell\\v1\.0\\powershell\.exe$'
    }
}

Describe 'Invoke-CtsReliabilityTests run paths' {
    It 'ignores a poisoned pwsh.exe earlier on PATH' {
        $poison = New-Item -ItemType Directory -Path (Join-Path $TestDrive 'poison') -Force
        Copy-Item -LiteralPath (Join-Path $env:WINDIR 'System32\cmd.exe') -Destination (Join-Path $poison.FullName 'pwsh.exe')
        $realParse = Join-Path (Split-Path -Parent $script:runner) 'GuestScriptParse.ps1'
        $r = Invoke-SyntheticRunner 'poison' $realParse @() $poison.FullName
        $r.ExitCode | Should -Be 0
        $r.SummaryMd | Should -Match 'pwsh'
    }

    It 'reports a failure summary instead of crashing when the 5.1 smoke child exits 0 with non-JSON output' {
        $stub = Join-Path $TestDrive 'NonJsonParse.ps1'
        Set-Content -LiteralPath $stub -Value @(
            'param([string]$Root, [switch]$EmitParseReport)'
            'function Get-CtsGuestScriptSet { param($Root) @() }'
            'if ($EmitParseReport) { ''this is not json'' }'
        )
        $r = Invoke-SyntheticRunner 'nonjson' $stub @('-IncludeGuestSmoke') $null
        $r.ExitCode | Should -Not -Be 0
        $r.SummaryMd | Should -Not -BeNullOrEmpty
        $r.SummaryMd | Should -Match 'no valid report'
    }
}

Describe 'Invoke-CtsReliabilityTests guest smoke completeness (L2)' {
    BeforeAll {
        # The stub supplies a guest set of 3 and a report; $ReportFiles controls how many it lists.
        function New-StubParse([string]$Name, [int]$ReportFiles) {
            $stub = Join-Path $TestDrive "$Name.ps1"
            Set-Content -LiteralPath $stub -Value @(
                'param([string]$Root, [switch]$EmitParseReport)'
                'function Get-CtsGuestScriptSet { param($Root) 1..3 | ForEach-Object { [pscustomobject]@{ Path = "C:\guest\g$_.ps1"; Relative = "g$_.ps1"; Kind = "Dual" } } }'
                'if ($EmitParseReport) {'
                "  `$f = @(1..$ReportFiles | Where-Object { `$_ -ge 1 } | ForEach-Object { [ordered]@{ path = `"C:\guest\g`$_.ps1`"; errors = @() } })"
                '  [ordered]@{ psVersion = "5.1.0"; psEdition = "Desktop"; missing = @(); files = $f } | ConvertTo-Json -Depth 5'
                '}'
            )
            $stub
        }
    }

    It 'control: a complete clean report is green' {
        $r = Invoke-SyntheticRunner 'smoke-full' (New-StubParse 'Full' 3) @('-IncludeGuestSmoke') $null
        $r.SummaryMd | Should -Not -BeNullOrEmpty
        $r.ExitCode | Should -Be 0
    }

    It 'fails (and still writes summary.md) when a valid report lists no files' {
        $stub = Join-Path $TestDrive 'EmptyFiles.ps1'
        Set-Content -LiteralPath $stub -Value @(
            'param([string]$Root, [switch]$EmitParseReport)'
            'function Get-CtsGuestScriptSet { param($Root) 1..3 | ForEach-Object { [pscustomobject]@{ Path = "C:\guest\g$_.ps1"; Relative = "g$_.ps1"; Kind = "Dual" } } }'
            'if ($EmitParseReport) { ''{"psVersion":"5.1.0","psEdition":"Desktop","missing":[],"files":[]}'' }'
        )
        $r = Invoke-SyntheticRunner 'smoke-empty' $stub @('-IncludeGuestSmoke') $null
        $r.SummaryMd | Should -Not -BeNullOrEmpty
        $r.ExitCode | Should -Not -Be 0
        $r.SummaryMd | Should -Match '(?i)guest.*(no files|zero files|expected 3)'
    }

    It 'fails when the report covers fewer files than the guest set' {
        $r = Invoke-SyntheticRunner 'smoke-short' (New-StubParse 'Short' 2) @('-IncludeGuestSmoke') $null
        $r.SummaryMd | Should -Not -BeNullOrEmpty
        $r.ExitCode | Should -Not -Be 0
        $r.SummaryMd | Should -Match '(?i)expected 3'
    }
}
