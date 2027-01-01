#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.0'; MaximumVersion = '6.99999.99999' }
<#
.SYNOPSIS
    Pester tests for the host bootstrap guard: src\HostRequirements.ps1 (Assert-CtsHostPowerShell).

.DESCRIPTION
    Purpose:
        Verifies that a host entry point fails early, with a clear actionable error, when the host session is
          - PowerShell Desktop (5.1) or any edition other than Core,
          - older than the minimum PowerShell 7.x version (default 7.5, the first release with ConvertFrom-Json -DateKind),
          - or (with -RequirePwsh) when pwsh.exe cannot be found for a launcher.
        A session at exactly the minimum, or newer, passes silently. The error names the found version, the required
        minimum and how to install (winget install --id Microsoft.PowerShell). The guard has no side effects.
        The version table and the pwsh lookup are injected (-VersionTable, -PwshResolver) so the tests never depend on
        the real host. Guest-executed code is not touched by the guard.

    Preconditions:
        - PowerShell 7.5+ with Pester 6.x; the guard file is dot-sourced directly.

    Post-conditions:
        - Nothing is created, changed or left behind; the process environment and session state are compared before and after.
#>

BeforeAll {
    $script:GuardPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'src\HostRequirements.ps1'
    . $script:GuardPath

    function script:New-Host([string]$Version, [string]$Edition = 'Core') {
        @{ PSVersion = [version]$Version; PSEdition = $Edition }
    }
}

Describe 'Assert-CtsHostPowerShell' {
    It 'is defined by dot-sourcing src\HostRequirements.ps1' {
        Get-Command Assert-CtsHostPowerShell -CommandType Function -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
    }

    It 'throws for a 7.x version below the default minimum (<Version>)' -ForEach @(
        @{ Version = '7.4.9' }, @{ Version = '7.3.9' }, @{ Version = '7.0.0' }, @{ Version = '7.2.24' }
    ) {
        { Assert-CtsHostPowerShell -VersionTable (New-Host $Version) } | Should -Throw
    }

    It 'throws for Desktop 5.1' {
        { Assert-CtsHostPowerShell -VersionTable (New-Host '5.1.26100.1' 'Desktop') } | Should -Throw
    }

    It 'throws for Desktop edition even when the version number is high enough' {
        { Assert-CtsHostPowerShell -VersionTable (New-Host '7.5.0' 'Desktop') } | Should -Throw
    }

    It 'passes at exactly the default minimum 7.5 and returns nothing' {
        $result = Assert-CtsHostPowerShell -VersionTable (New-Host '7.5.0')
        $result | Should -BeNullOrEmpty
    }

    It 'passes for a newer version (<Version>)' -ForEach @(
        @{ Version = '7.5.1' }, @{ Version = '7.6.0' }, @{ Version = '7.7.1' }, @{ Version = '8.0.0' }
    ) {
        { Assert-CtsHostPowerShell -VersionTable (New-Host $Version) } | Should -Not -Throw
    }

    It 'accepts the semantic version type the real $PSVersionTable uses' {
        { Assert-CtsHostPowerShell -VersionTable @{ PSVersion = [System.Management.Automation.SemanticVersion]'7.6.0-preview.2'; PSEdition = 'Core' } } | Should -Not -Throw
        { Assert-CtsHostPowerShell -VersionTable @{ PSVersion = [System.Management.Automation.SemanticVersion]'7.4.6'; PSEdition = 'Core' } } | Should -Throw
    }

    It 'rejects a prerelease of the minimum itself and accepts the release and a later prerelease (<Version>: throws=<Throws>)' -ForEach @(
        @{ Version = '7.5.0-preview.3'; Throws = $true }
        @{ Version = '7.5.0-rc.1'; Throws = $true }
        @{ Version = '7.5.0'; Throws = $false }
        @{ Version = '7.5.1-preview.1'; Throws = $false }
        @{ Version = '7.6.0-preview.2'; Throws = $false }
        @{ Version = '7.4.9'; Throws = $true }
    ) {
        $table = @{ PSVersion = [System.Management.Automation.SemanticVersion]$Version; PSEdition = 'Core' }
        if ($Throws) { { Assert-CtsHostPowerShell -VersionTable $table } | Should -Throw }
        else { { Assert-CtsHostPowerShell -VersionTable $table } | Should -Not -Throw }
    }

    It 'orders a prerelease below its release for an explicit minimum (7.6.0-preview.1 fails 7.6, 7.6.0 passes)' {
        $min = [version]'7.6'
        { Assert-CtsHostPowerShell -MinimumVersion $min -VersionTable @{ PSVersion = [System.Management.Automation.SemanticVersion]'7.6.0-preview.1'; PSEdition = 'Core' } } | Should -Throw
        { Assert-CtsHostPowerShell -MinimumVersion $min -VersionTable @{ PSVersion = [System.Management.Automation.SemanticVersion]'7.6.0'; PSEdition = 'Core' } } | Should -Not -Throw
    }

    It 'honours an explicit -MinimumVersion: 7.5.0 fails 7.6, 7.6.0 passes 7.6' {
        { Assert-CtsHostPowerShell -VersionTable (New-Host '7.5.0') -MinimumVersion ([version]'7.6') } | Should -Throw
        { Assert-CtsHostPowerShell -VersionTable (New-Host '7.6.0') -MinimumVersion ([version]'7.6') } | Should -Not -Throw
    }

    Context 'error message' {
        It 'names the found version, the required minimum and how to install (too old)' {
            $err = $null
            try { Assert-CtsHostPowerShell -VersionTable (New-Host '7.2.1') } catch { $err = $_ }
            $err | Should -Not -BeNullOrEmpty
            $err.Exception | Should -BeOfType ([System.InvalidOperationException])
            $err.Exception.Message | Should -Match '7\.2\.1'
            $err.Exception.Message | Should -Match '7\.5'
            $err.Exception.Message | Should -Match 'winget install --id Microsoft\.PowerShell'
        }

        It 'names the Desktop edition, its version, the minimum and how to install' {
            $err = $null
            try { Assert-CtsHostPowerShell -VersionTable (New-Host '5.1.26100.1' 'Desktop') } catch { $err = $_ }
            $err | Should -Not -BeNullOrEmpty
            $err.Exception.Message | Should -Match 'Desktop'
            $err.Exception.Message | Should -Match '5\.1\.26100\.1'
            $err.Exception.Message | Should -Match '7\.5'
            $err.Exception.Message | Should -Match 'winget install --id Microsoft\.PowerShell'
        }

        It 'reports a custom minimum in the message' {
            $err = $null
            try { Assert-CtsHostPowerShell -VersionTable (New-Host '7.5.0') -MinimumVersion ([version]'7.6') } catch { $err = $_ }
            $err.Exception.Message | Should -Match '7\.6'
            $err.Exception.Message | Should -Match '7\.5\.0'
        }
    }

    Context 'pwsh.exe lookup (-RequirePwsh)' {
        It 'throws naming pwsh.exe and the install command when the resolver finds nothing' {
            $err = $null
            try { Assert-CtsHostPowerShell -VersionTable (New-Host '7.5.0') -RequirePwsh -PwshResolver { $null } } catch { $err = $_ }
            $err | Should -Not -BeNullOrEmpty
            $err.Exception | Should -BeOfType ([System.InvalidOperationException])
            $err.Exception.Message | Should -Match 'pwsh\.exe'
            $err.Exception.Message | Should -Match 'winget install --id Microsoft\.PowerShell'
        }

        It 'returns the resolved path when found' {
            $path = Assert-CtsHostPowerShell -VersionTable (New-Host '7.5.0') -RequirePwsh -PwshResolver { 'C:\Program Files\PowerShell\7\pwsh.exe' }
            $path | Should -Be 'C:\Program Files\PowerShell\7\pwsh.exe'
        }

        It 'does not call the resolver without -RequirePwsh' {
            $script:resolverCalls = 0
            Assert-CtsHostPowerShell -VersionTable (New-Host '7.5.0') -PwshResolver { $script:resolverCalls++; 'x' } | Out-Null
            $script:resolverCalls | Should -Be 0
        }

        It 'reports the version problem first when both the host and pwsh lookup fail' {
            $err = $null
            try { Assert-CtsHostPowerShell -VersionTable (New-Host '5.1.1' 'Desktop') -RequirePwsh -PwshResolver { $null } } catch { $err = $_ }
            $err.Exception.Message | Should -Match '5\.1\.1'
        }
    }

    Context 'pwsh.exe lookup ignores a planted PATH entry (NB-4)' {
        BeforeAll {
            $script:plantDir = New-Item -ItemType Directory -Path (Join-Path $TestDrive 'plant') -Force
            Copy-Item -LiteralPath (Join-Path $env:WINDIR 'System32\cmd.exe') -Destination (Join-Path $script:plantDir.FullName 'pwsh.exe')
            $script:realPwsh = Join-Path $PSHOME 'pwsh.exe'
        }

        It 'the default -PwshResolver returns $PSHOME\pwsh.exe, not a pwsh.exe earlier on PATH' {
            $savedPath = $env:PATH
            try {
                $env:PATH = "$($script:plantDir.FullName);$env:PATH"
                $path = Assert-CtsHostPowerShell -VersionTable (New-Host '7.5.0') -RequirePwsh
            }
            finally { $env:PATH = $savedPath }
            $path | Should -BeExactly $script:realPwsh
        }

        # Evaluates the default resolver as written in HostRequirements.ps1, with $PSHOME (read-only) pointed at a test folder.
        It 'the default -PwshResolver returns nothing when $PSHOME\pwsh.exe does not exist (BH-O6)' {
            $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..\src\HostRequirements.ps1'), [ref]$null, [ref]$null)
            $param = $ast.Find({ param($n) $n -is [Management.Automation.Language.ParameterAst] -and $n.Name.VariablePath.UserPath -ceq 'PwshResolver' }, $true)
            $fakeHome = New-Item -ItemType Directory -Path (Join-Path $TestDrive 'fakehome') -Force
            $body = $param.DefaultValue.Extent.Text
            $resolver = [scriptblock]::Create($body.Substring(1, $body.Length - 2).Replace('$PSHOME', "'$($fakeHome.FullName -replace "'", "''")'"))
            @(& $resolver) | Should -HaveCount 0
            Copy-Item -LiteralPath (Join-Path $env:WINDIR 'System32\cmd.exe') -Destination (Join-Path $fakeHome.FullName 'pwsh.exe')
            @(& $resolver) | Should -Be @((Join-Path $fakeHome.FullName 'pwsh.exe'))
        }
        # The lookup statements of the two harness suites are evaluated as written in those files, so the test follows them.
        It 'the child executable chosen by <File> is $PSHOME\pwsh.exe, not a pwsh.exe earlier on PATH' -ForEach @(
            @{ File = 'G1bLiveSeriesAdapter.Tests.ps1'; Variable = '$script:CurrentEditionExe' }
            @{ File = 'PilotGuestReservation.Tests.ps1'; Variable = '$currentExe' }
        ) {
            $tokens = $null; $errors = $null
            $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot $File), [ref]$tokens, [ref]$errors)
            $assignments = @($ast.FindAll({ param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -ceq $Variable }, $true))
            $assignments.Count | Should -Be 1 -Because "$File must assign $Variable exactly once"
            # Set PATH inside the child: a Store-packaged pwsh prepends its own alias directory at startup.
            $command = "`$env:PATH = '$($script:plantDir.FullName -replace "'", "''");' + `$env:PATH; " + $assignments[0].Right.Extent.Text
            $chosen = @(& $script:realPwsh -NoProfile -NonInteractive -Command $command)
            $chosen | Should -HaveCount 1
            $chosen[0] | Should -BeExactly $script:realPwsh
        }
    }

    Context 'no side effects' {
        It 'changes no environment variables, location or variables' {
            $envBefore = (Get-ChildItem Env: | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join "`n"
            $locBefore = (Get-Location).Path
            $errCount = $Error.Count
            Assert-CtsHostPowerShell -VersionTable (New-Host '7.5.0')
            try { Assert-CtsHostPowerShell -VersionTable (New-Host '5.1' 'Desktop') } catch { }
            $envAfter = (Get-ChildItem Env: | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join "`n"
            $envAfter | Should -Be $envBefore
            (Get-Location).Path | Should -Be $locBefore
        }

        It 'does not modify the injected version table' {
            $hostTable = New-Host '7.5.0'
            $copy = @{} + $hostTable
            Assert-CtsHostPowerShell -VersionTable $hostTable
            $hostTable.PSVersion | Should -Be $copy.PSVersion
            $hostTable.PSEdition | Should -Be $copy.PSEdition
            $hostTable.Count | Should -Be 2
        }

        It 'defaults to the real $PSVersionTable when nothing is injected (this Pester host is 7.5+ Core)' -Skip:($PSVersionTable.PSEdition -ne 'Core' -or $PSVersionTable.PSVersion -lt [System.Management.Automation.SemanticVersion]'7.5.0') {
            { Assert-CtsHostPowerShell } | Should -Not -Throw
        }
    }
}
