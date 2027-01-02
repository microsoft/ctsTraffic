#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
# Tests for the thin entry scripts in TestScripts\Reliability. Module functions are mocked; these tests prove
# each script loads the lab definition, passes the right arguments, and plans by default.

BeforeAll {
    $script:Root = Split-Path $PSScriptRoot -Parent
    Import-Module (Join-Path $script:Root 'CtsReliability.psm1') -Force
    function Invoke-Entry([string]$Name, [hashtable]$Arguments = @{}) { & (Join-Path $script:Root $Name) @Arguments }
    # The entry scripts call Get-CtsLabDefinition with no -LocalPath, which would merge the host's
    # <labRoot>\lab.local.json. Every call is redirected to the real loader with a nonexistent -LocalPath, so the
    # checked-in definition (or the -LabDefinitionPath file) loads and no host file is ever read.
    $realGetLabDefinition = Get-Command Get-CtsLabDefinition -Module CtsReliability
    $noLocalLab = Join-Path ([IO.Path]::GetTempPath()) ('cts-entry-no-local-{0}\lab.local.json' -f [guid]::NewGuid().ToString('N'))
    # A closure, because the mock body runs in the caller's session state and cannot see $script: variables.
    Mock Get-CtsLabDefinition ({
            param($Path)
            $loadArguments = @{ LocalPath = $noLocalLab }
            if ($Path) { $loadArguments['Path'] = $Path }
            & $realGetLabDefinition @loadArguments
        }.GetNewClosure())
    function New-TestCredential([string]$User = 'ctsadmin', [string]$Password = 'unused-Pw1') {
        $secure = New-Object System.Security.SecureString
        foreach ($ch in $Password.ToCharArray()) { $secure.AppendChar($ch) }
        New-Object System.Management.Automation.PSCredential($User, $secure)
    }
}

Describe 'Entry script coverage' {
    It 'every module source file has a test file' {
        $missing = Get-ChildItem (Join-Path $script:Root 'src') -Filter *.ps1 |
            Where-Object { -not (Test-Path (Join-Path $PSScriptRoot ($_.BaseName + '.Tests.ps1'))) }
        @($missing).Count | Should -Be 0 -Because "untested: $(@($missing.Name) -join ', ')"
    }
    It 'every entry script is exercised by this file' {
        $text = Get-Content -LiteralPath $PSCommandPath -Raw
        $missing = Get-ChildItem $script:Root -Filter *.ps1 | Where-Object { $text -notmatch [regex]::Escape("'$($_.Name)'") }
        @($missing).Count | Should -Be 0 -Because "untested: $(@($missing.Name) -join ', ')"
    }
    It 'every entry script parses and has a synopsis' {
        foreach ($file in Get-ChildItem $script:Root -Filter *.ps1) {
            $tokens = $null; $errors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errors)
            @($errors).Count | Should -Be 0 -Because $file.Name
            $ast.GetHelpContent().Synopsis | Should -Not -BeNullOrEmpty -Because $file.Name
        }
    }
}

Describe 'Set-CtsGuestCredential.ps1' {
    BeforeEach { Mock Set-CtsStoredCredential { } }

    It 'stores the credential under the configured target without echoing the password' {
        $out = Invoke-Entry 'Set-CtsGuestCredential.ps1' @{ Credential = (New-TestCredential) }
        Should -Invoke Set-CtsStoredCredential -Times 1 -Exactly -ParameterFilter { $Target -eq 'ctsReliability/guest' -and $Credential.UserName -eq 'ctsadmin' }
        "$out" | Should -Match 'ctsReliability/guest'
        "$out" | Should -Not -Match 'unused-Pw1'
    }
    It 'accepts the .\ local-account prefix' {
        Invoke-Entry 'Set-CtsGuestCredential.ps1' @{ Credential = (New-TestCredential '.\ctsadmin') } | Out-Null
        Should -Invoke Set-CtsStoredCredential -Times 1 -Exactly
    }
    It 'prompts with the configured user name when no credential is supplied' {
        Mock Get-Credential { New-TestCredential }
        Invoke-Entry 'Set-CtsGuestCredential.ps1' | Out-Null
        Should -Invoke Get-Credential -Times 1 -Exactly -ParameterFilter { $UserName -eq 'ctsadmin' }
        Should -Invoke Set-CtsStoredCredential -Times 1 -Exactly
    }
    It 'rejects a different user name' {
        { Invoke-Entry 'Set-CtsGuestCredential.ps1' @{ Credential = (New-TestCredential 'someone') } } | Should -Throw '*does not match*'
        Should -Invoke Set-CtsStoredCredential -Times 0
    }
    It 'rejects an empty password' {
        $empty = New-Object System.Management.Automation.PSCredential('ctsadmin', (New-Object System.Security.SecureString))
        { Invoke-Entry 'Set-CtsGuestCredential.ps1' @{ Credential = $empty } } | Should -Throw '*empty*'
        Should -Invoke Set-CtsStoredCredential -Times 0
    }
    It 'writes nothing with -WhatIf' {
        Invoke-Entry 'Set-CtsGuestCredential.ps1' @{ Credential = (New-TestCredential); WhatIf = $true } | Out-Null
        Should -Invoke Set-CtsStoredCredential -Times 0
    }
}

Describe 'New-CtsGoldenImage.ps1' {
    BeforeEach { Mock New-CtsGoldenImage { 'result' } }

    It 'plans by default' {
        Invoke-Entry 'New-CtsGoldenImage.ps1' @{ IsoPath = 'D:\x.iso' } | Should -Be 'result'
        Should -Invoke New-CtsGoldenImage -Times 1 -Exactly -ParameterFilter { $IsoPath -eq 'D:\x.iso' -and -not $Apply -and $Definition.labId -eq 'ctsrel-v1' }
        Should -Invoke Get-CtsLabDefinition -Times 1 -Exactly -ParameterFilter { -not $Path } -Because 'the default read must go through the isolated loader, never the host lab.local.json'
    }
    It 'passes -Apply and -LogPath' {
        Invoke-Entry 'New-CtsGoldenImage.ps1' @{ IsoPath = 'D:\x.iso'; Apply = $true; LogPath = 'C:\l.jsonl' } | Out-Null
        Should -Invoke New-CtsGoldenImage -Times 1 -Exactly -ParameterFilter { $Apply -and $LogPath -eq 'C:\l.jsonl' }
    }
    It 'loads an alternate lab definition' {
        $path = Join-Path $TestDrive 'lab.json'
        $json = Get-Content (Join-Path $script:Root 'lab.v1.json') -Raw | ConvertFrom-Json
        $json.labId = 'ctsrel-alt'
        $json | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $path
        Invoke-Entry 'New-CtsGoldenImage.ps1' @{ IsoPath = 'D:\x.iso'; LabDefinitionPath = $path } | Out-Null
        Should -Invoke New-CtsGoldenImage -Times 1 -Exactly -ParameterFilter { $Definition.labId -eq 'ctsrel-alt' }
    }
    It 'defaults to the cached ISO' {
        Mock Get-CtsIsoCacheEntry { [pscustomobject]@{ isoPath = 'C:\ctsReliability\iso\win11-arm64.iso' } }
        Invoke-Entry 'New-CtsGoldenImage.ps1' | Out-Null
        Should -Invoke New-CtsGoldenImage -Times 1 -Exactly -ParameterFilter { $IsoPath -eq 'C:\ctsReliability\iso\win11-arm64.iso' }
    }
    It 'explains how to get an ISO when none is cached' {
        Mock Get-CtsIsoCacheEntry { $null }
        { Invoke-Entry 'New-CtsGoldenImage.ps1' } | Should -Throw '*Get-CtsWindowsIso.ps1*'
        Should -Invoke New-CtsGoldenImage -Times 0
    }
}

Describe 'Set-CtsLocalConfig.ps1' {
    BeforeEach {
        Mock Set-CtsLocalConfig { 'plan' }
        Mock Get-CtsHostArchitecture { 'arm64' }
        Mock Read-Host { '"\\server.example\share\dbg_arm64.msi" ' }
    }

    It 'prompts for this host architecture when no source is given' {
        Invoke-Entry 'Set-CtsLocalConfig.ps1' | Should -Be 'plan'
        Should -Invoke Read-Host -Times 1 -Exactly
        Should -Invoke Set-CtsLocalConfig -Times 1 -Exactly -ParameterFilter {
            $DebuggerSourceArm64 -eq '\\server.example\share\dbg_arm64.msi' -and -not $DebuggerSourceAmd64 -and -not $Apply -and $Definition.labId -eq 'ctsrel-v1'
        }
    }
    It 'passes given sources and -Apply without prompting' {
        Invoke-Entry 'Set-CtsLocalConfig.ps1' @{ DebuggerSourceAmd64 = '\\s\dbg_amd64.msi'; Apply = $true } | Out-Null
        Should -Invoke Read-Host -Times 0
        Should -Invoke Set-CtsLocalConfig -Times 1 -Exactly -ParameterFilter { $DebuggerSourceAmd64 -eq '\\s\dbg_amd64.msi' -and $Apply -and -not $PSBoundParameters.ContainsKey('LabDefinitionPath') }
    }
}

Describe 'Get-CtsWindowsIso.ps1' {
    BeforeEach { Mock Get-CtsWindowsIso { 'plan' } }

    It 'plans by default and passes only the definition' {
        Invoke-Entry 'Get-CtsWindowsIso.ps1' | Should -Be 'plan'
        Should -Invoke Get-CtsWindowsIso -Times 1 -Exactly -ParameterFilter {
            -not $Apply -and $Definition.labId -eq 'ctsrel-v1' -and -not $PSBoundParameters.ContainsKey('Source') -and -not $PSBoundParameters.ContainsKey('LabDefinitionPath')
        }
    }
    It 'passes the source, hash, and switches' {
        Invoke-Entry 'Get-CtsWindowsIso.ps1' @{ Source = 'https://x/y.iso'; ExpectedSha256 = ('a' * 64); Refresh = $true; Apply = $true } | Out-Null
        Should -Invoke Get-CtsWindowsIso -Times 1 -Exactly -ParameterFilter { $Source -eq 'https://x/y.iso' -and $ExpectedSha256 -eq ('a' * 64) -and $Refresh -and $Apply -and -not $AllowUnverified }
    }
}

Describe 'Invoke-CtsLabProvision.ps1' {
    BeforeEach { Mock Invoke-CtsLabProvision { } }

    It 'plans by default and passes only the definition' {
        Invoke-Entry 'Invoke-CtsLabProvision.ps1' | Out-Null
        Should -Invoke Invoke-CtsLabProvision -Times 1 -Exactly -ParameterFilter {
            -not $Apply -and $Definition.labId -eq 'ctsrel-v1' -and -not $PSBoundParameters.ContainsKey('VmCount') -and -not $PSBoundParameters.ContainsKey('LabDefinitionPath')
        }
    }
    It 'passes through apply options' {
        Invoke-Entry 'Invoke-CtsLabProvision.ps1' @{ Apply = $true; VmCount = 3; SkipSnapshot = $true; GuestReadyTimeoutSeconds = 60 } | Out-Null
        Should -Invoke Invoke-CtsLabProvision -Times 1 -Exactly -ParameterFilter { $Apply -and $VmCount -eq 3 -and $SkipSnapshot -and $GuestReadyTimeoutSeconds -eq 60 }
    }
}

Describe 'Set-CtsGuestClock.ps1' {
    It 'plans by default and saves the plan when requested' {
        Mock Get-CtsGuestClockPlan { [pscustomobject]@{ schema = 'ctsReliability.clockAlignmentPlan/1' } }
        Mock Save-CtsGuestClockPlan { [pscustomobject]@{ ApprovalSha256 = 'a' * 64 } }
        Invoke-Entry 'Set-CtsGuestClock.ps1' @{ ToleranceMilliseconds = 250; PlanPath = 'C:\clock-plan.json' } | Out-Null
        Should -Invoke Get-CtsGuestClockPlan -Times 1 -Exactly -ParameterFilter {
            $ToleranceMilliseconds -eq 250 -and $Definition.labId -eq 'ctsrel-v1'
        }
        Should -Invoke Save-CtsGuestClockPlan -Times 1 -Exactly -ParameterFilter {
            $Path -eq 'C:\clock-plan.json' -and $Plan.schema -eq 'ctsReliability.clockAlignmentPlan/1'
        }
    }

    It 'requires the approved hash and evidence path before apply' {
        Mock Set-CtsGuestClock { [pscustomobject]@{ status = 'Ready' } }
        { Invoke-Entry 'Set-CtsGuestClock.ps1' @{
                ToleranceMilliseconds = 250; PlanPath = 'C:\clock-plan.json'; Apply = $true
            } } | Should -Throw '*require -PlanPath, -ApprovedPlanSha256, and -EvidencePath*'
        Should -Invoke Set-CtsGuestClock -Times 0
    }

    It 'passes an explicit approved plan and tolerance to apply' {
        Mock Set-CtsGuestClock { [pscustomobject]@{ status = 'Ready' } }
        Invoke-Entry 'Set-CtsGuestClock.ps1' @{
            ToleranceMilliseconds = 250; PlanPath = 'C:\clock-plan.json'
            ApprovedPlanSha256 = 'a' * 64; EvidencePath = 'C:\clock-evidence.json'; Apply = $true
        } | Out-Null
        Should -Invoke Set-CtsGuestClock -Times 1 -Exactly -ParameterFilter {
            $Apply -and $ToleranceMilliseconds -eq 250 -and $ApprovedPlanSha256 -eq ('a' * 64) -and
            $PlanPath -eq 'C:\clock-plan.json' -and $EvidencePath -eq 'C:\clock-evidence.json'
        }
    }

    It 'routes the pre-traffic check to the read-only check with the approved inputs' {
        Mock Set-CtsGuestClock { [pscustomobject]@{ status = 'Ready' } }
        Mock Test-CtsGuestClock { [pscustomobject]@{ status = 'Ready'; operation = 'preTrafficCheck' } }
        $out = Invoke-Entry 'Set-CtsGuestClock.ps1' @{
            ToleranceMilliseconds = 250; PlanPath = 'C:\clock-plan.json'; ApprovedPlanSha256 = 'a' * 64
            EvidencePath = 'C:\clock-evidence.json'; TimeoutSeconds = 45; PreTrafficCheck = $true
        }
        $out.operation | Should -BeExactly 'preTrafficCheck'
        Should -Invoke Test-CtsGuestClock -Times 1 -Exactly -ParameterFilter {
            $Definition.labId -eq 'ctsrel-v1' -and $PlanPath -eq 'C:\clock-plan.json' -and
            $ApprovedPlanSha256 -eq ('a' * 64) -and $ToleranceMilliseconds -eq 250 -and
            $EvidencePath -eq 'C:\clock-evidence.json' -and $TimeoutSeconds -eq 45
        }
        Should -Invoke Set-CtsGuestClock -Times 0
    }

    It 'routes a pre-traffic check without approval inputs to the read-only check' {
        Mock Set-CtsGuestClock { throw 'must not apply' }
        Mock Test-CtsGuestClock { [pscustomobject]@{ status = 'Ready'; operation = 'preTrafficCheck' } }
        $requestedEvidencePath = Join-Path $TestDrive 'clean-clock-evidence.json'

        $out = Invoke-Entry 'Set-CtsGuestClock.ps1' @{
            PreTrafficCheck = $true; ToleranceMilliseconds = 1000; EvidencePath = $requestedEvidencePath
        }

        $out.status | Should -BeExactly 'Ready'
        Should -Invoke Test-CtsGuestClock -Times 1 -Exactly -ParameterFilter {
            $Definition.labId -eq 'ctsrel-v1' -and $ToleranceMilliseconds -eq 1000 -and $Policy -eq 'Baseline' -and
            $EvidencePath -eq $requestedEvidencePath -and -not $PlanPath -and -not $ApprovedPlanSha256
        }
        Should -Invoke Set-CtsGuestClock -Times 0
    }

    It 'rejects planless baseline tolerance <Tolerance> through the real consumer before writing evidence' -ForEach @(
        @{ Tolerance = 100 }, @{ Tolerance = 999 }, @{ Tolerance = 1001 }
    ) {
        Mock Set-CtsGuestClock { throw 'must not apply' }
        $evidencePath = Join-Path $TestDrive "invalid-baseline-$Tolerance.json"
        { Invoke-Entry 'Set-CtsGuestClock.ps1' @{
                PreTrafficCheck = $true; ToleranceMilliseconds = $Tolerance; EvidencePath = $evidencePath
            } } | Should -Throw '*Baseline clock policy requires a 1000 ms tolerance*'
        Test-Path -LiteralPath $evidencePath | Should -BeFalse
        Should -Invoke Set-CtsGuestClock -Times 0
    }

    It 'rejects a lone <Name> before checking the clock' -ForEach @(
        @{ Name = 'PlanPath'; Value = 'C:\clock-plan.json' }
        @{ Name = 'ApprovedPlanSha256'; Value = 'a' * 64 }
    ) {
        Mock Set-CtsGuestClock { [pscustomobject]@{ status = 'Ready' } }
        Mock Test-CtsGuestClock { [pscustomobject]@{ status = 'Ready' } }
        $evidencePath = Join-Path $TestDrive "lone-$Name-evidence.json"

        { Invoke-Entry 'Set-CtsGuestClock.ps1' @{
                PreTrafficCheck = $true; ToleranceMilliseconds = 100; EvidencePath = $evidencePath; $Name = $Value
            } } | Should -Throw

        Should -Invoke Test-CtsGuestClock -Times 0
        Should -Invoke Set-CtsGuestClock -Times 0
        Test-Path -LiteralPath $evidencePath | Should -BeFalse
    }

    It 'blocks traffic when <Mode> returns <Status>' -ForEach @(
        @{ Mode = 'Apply'; Status = 'Blocked' }
        @{ Mode = 'Apply'; Status = 'Unknown' }
        @{ Mode = 'PreTrafficCheck'; Status = 'Blocked' }
        @{ Mode = 'PreTrafficCheck'; Status = 'Unknown' }
    ) {
        $mockBody = [scriptblock]::Create("[pscustomobject]@{ status = '$Status' }")
        Mock Set-CtsGuestClock $mockBody
        Mock Test-CtsGuestClock $mockBody
        $arguments = @{
            ToleranceMilliseconds = 250; PlanPath = 'C:\clock-plan.json'; ApprovedPlanSha256 = 'a' * 64
            EvidencePath = 'C:\clock-evidence.json'; $Mode = $true
        }
        { Invoke-Entry 'Set-CtsGuestClock.ps1' $arguments | Out-Null } |
            Should -Throw -ExpectedMessage "Clock operation is $Status; block traffic and inspect 'C:\clock-evidence.json'."
        Should -Invoke Set-CtsGuestClock -Times ([int]($Mode -eq 'Apply')) -Exactly
        Should -Invoke Test-CtsGuestClock -Times ([int]($Mode -eq 'PreTrafficCheck')) -Exactly
    }

    It 'rejects -Apply together with -PreTrafficCheck before any clock operation' {
        Mock Set-CtsGuestClock { [pscustomobject]@{ status = 'Ready' } }
        Mock Test-CtsGuestClock { [pscustomobject]@{ status = 'Ready' } }
        Mock Get-CtsGuestClockPlan { }
        { Invoke-Entry 'Set-CtsGuestClock.ps1' @{
                ToleranceMilliseconds = 250; PlanPath = 'C:\clock-plan.json'; ApprovedPlanSha256 = 'a' * 64
                EvidencePath = 'C:\clock-evidence.json'; Apply = $true; PreTrafficCheck = $true
            } } | Should -Throw -ExpectedMessage 'Choose either -Apply or -PreTrafficCheck, not both.'
        Should -Invoke Set-CtsGuestClock -Times 0
        Should -Invoke Test-CtsGuestClock -Times 0
        Should -Invoke Get-CtsGuestClockPlan -Times 0
    }

    It 'rejects <Name> in plan mode before planning' -ForEach @(
        @{ Name = 'ApprovedPlanSha256'; Value = 'a' * 64 }
        @{ Name = 'EvidencePath'; Value = 'C:\clock-evidence.json' }
    ) {
        Mock Get-CtsGuestClockPlan { }
        Mock Save-CtsGuestClockPlan { }
        { Invoke-Entry 'Set-CtsGuestClock.ps1' @{ ToleranceMilliseconds = 250; PlanPath = 'C:\clock-plan.json'; $Name = $Value } } |
            Should -Throw -ExpectedMessage 'Approval and evidence parameters are only valid with -Apply or -PreTrafficCheck.'
        Should -Invoke Get-CtsGuestClockPlan -Times 0
        Should -Invoke Save-CtsGuestClockPlan -Times 0
    }
}

Describe 'New-CtsSystemSnapshot.ps1' {
    BeforeEach {
        Mock New-CtsSnapshot { }
        Mock Get-CtsStoredCredential { New-TestCredential }
    }

    It 'uses the stored guest credential' {
        Invoke-Entry 'New-CtsSystemSnapshot.ps1' @{ Channel = 'WinRM' } | Out-Null
        Should -Invoke Get-CtsStoredCredential -Times 1 -Exactly -ParameterFilter { $Target -eq 'ctsReliability/guest' }
        Should -Invoke New-CtsSnapshot -Times 1 -Exactly -ParameterFilter { $Channel -eq 'WinRM' -and $Credential.UserName -eq 'ctsadmin' }
    }
    It 'does not need a credential for -HostOnly' {
        Invoke-Entry 'New-CtsSystemSnapshot.ps1' @{ HostOnly = $true; OutputRoot = 'C:\o' } | Out-Null
        Should -Invoke Get-CtsStoredCredential -Times 0
        Should -Invoke New-CtsSnapshot -Times 1 -Exactly -ParameterFilter { $HostOnly -and $OutputRoot -eq 'C:\o' -and $null -eq $Credential }
    }
}

Describe 'Invoke-CtsBugcheckCaptureTest.ps1' {
    BeforeEach {
        Mock Invoke-CtsBugcheckCaptureTest { 'result' }
        Mock Get-CtsStoredCredential { New-TestCredential }
    }

    It 'plans by default with the lab definition and the stored guest credential' {
        Invoke-Entry 'Invoke-CtsBugcheckCaptureTest.ps1' @{ VMName = 'ctsRel-A'; Stage = 'Prepare'; NotMyFaultPath = 'C:\n\notmyfaultc64.exe' } | Should -Be 'result'
        Should -Invoke Get-CtsStoredCredential -Times 1 -Exactly -ParameterFilter { $Target -eq 'ctsReliability/guest' }
        Should -Invoke Invoke-CtsBugcheckCaptureTest -Times 1 -Exactly -ParameterFilter {
            $VMName -eq 'ctsRel-A' -and $Stage -eq 'Prepare' -and $NotMyFaultPath -eq 'C:\n\notmyfaultc64.exe' -and -not $Apply -and
            $Definition.labId -eq 'ctsrel-v1' -and $Credential.UserName -eq 'ctsadmin' -and -not $PSBoundParameters.ContainsKey('LabDefinitionPath')
        }
    }
    It 'passes -Apply and the optional crash parameters' {
        Invoke-Entry 'Invoke-CtsBugcheckCaptureTest.ps1' @{
            VMName = 'ctsRel-A'; Stage = 'Crash'; NotMyFaultPath = 'C:\n.exe'; Apply = $true; WaitSeconds = 120
            RecoveryDeadlineSeconds = 900; DebuggerPath = 'C:\d\cdb.exe'; PreviousAttemptReviewed = 'C:\e\bugcheck-x'
        } | Out-Null
        Should -Invoke Invoke-CtsBugcheckCaptureTest -Times 1 -Exactly -ParameterFilter {
            $Stage -eq 'Crash' -and $Apply -and $WaitSeconds -eq 120 -and $RecoveryDeadlineSeconds -eq 900 -and
            $DebuggerPath -eq 'C:\d\cdb.exe' -and $PreviousAttemptReviewed -eq 'C:\e\bugcheck-x'
        }
    }
    It 'forwards -Architecture <Value> to the capture test' -ForEach @(@{ Value = 'arm64' }, @{ Value = 'amd64' }) {
        Invoke-Entry 'Invoke-CtsBugcheckCaptureTest.ps1' @{ VMName = 'ctsRel-A'; Stage = 'Prepare'; NotMyFaultPath = 'C:\n.exe'; Architecture = $Value } | Out-Null
        Should -Invoke Invoke-CtsBugcheckCaptureTest -Times 1 -Exactly -ParameterFilter { $Architecture -eq $Value }
    }
    It 'defaults to amd64: it forwards nothing or amd64 when -Architecture is omitted' {
        Invoke-Entry 'Invoke-CtsBugcheckCaptureTest.ps1' @{ VMName = 'ctsRel-A'; Stage = 'Prepare'; NotMyFaultPath = 'C:\n.exe' } | Out-Null
        Should -Invoke Invoke-CtsBugcheckCaptureTest -Times 1 -Exactly -ParameterFilter { -not $PSBoundParameters.ContainsKey('Architecture') -or $Architecture -eq 'amd64' }
    }
    It 'rejects the invalid -Architecture value <Value>' -ForEach @(@{ Value = 'x86' }, @{ Value = 'arm' }, @{ Value = '' }) {
        { Invoke-Entry 'Invoke-CtsBugcheckCaptureTest.ps1' @{ VMName = 'ctsRel-A'; Stage = 'Prepare'; NotMyFaultPath = 'C:\n.exe'; Architecture = $Value } } |
            Should -Throw -ExpectedMessage "*'Architecture'*does not belong to the set*amd64,arm64*"
        Should -Invoke Invoke-CtsBugcheckCaptureTest -Times 0
    }
    It 'declares -Architecture on the Run parameter set with ValidateSet amd64, arm64' {
        $parameter = (Get-Command (Join-Path $script:Root 'Invoke-CtsBugcheckCaptureTest.ps1')).Parameters['Architecture']
        $parameter | Should -Not -BeNullOrEmpty
        @($parameter.Attributes | Where-Object { $_ -is [Management.Automation.ValidateSetAttribute] } | ForEach-Object { $_.ValidValues }) | Should -Be @('amd64', 'arm64')
        $parameter.Attributes.Where({ $_ -is [Management.Automation.ParameterAttribute] }).ParameterSetName | Should -Be 'Run'
    }
    It 'runs the supervisor mode without a credential' {
        Invoke-Entry 'Invoke-CtsBugcheckCaptureTest.ps1' @{ SupervisedRecovery = $true; EvidenceDirectory = 'C:\e\bugcheck-x' } | Out-Null
        Should -Invoke Get-CtsStoredCredential -Times 0
        Should -Invoke Invoke-CtsBugcheckCaptureTest -Times 1 -Exactly -ParameterFilter { $SupervisedRecovery -and $EvidenceDirectory -eq 'C:\e\bugcheck-x' }
    }
    It 'rejects a stage other than Prepare or Crash' {
        { Invoke-Entry 'Invoke-CtsBugcheckCaptureTest.ps1' @{ VMName = 'ctsRel-A'; Stage = 'Trigger'; NotMyFaultPath = 'C:\n.exe' } } | Should -Throw
        Should -Invoke Invoke-CtsBugcheckCaptureTest -Times 0
    }
}

Describe 'Compare-CtsSystemSnapshot.ps1' {
    BeforeEach {
        foreach ($n in 'a', 'b') {
            $d = Join-Path $TestDrive $n
            New-Item -ItemType Directory -Path $d -Force | Out-Null
            "{ ""snapshotId"": ""$n"" }" | Set-Content -LiteralPath (Join-Path $d 'snapshot.json')
        }
        Mock Test-CtsSnapshot { }
        Mock Compare-CtsSnapshot { 'drift' }
    }

    It 'validates both snapshots then compares them' {
        Invoke-Entry 'Compare-CtsSystemSnapshot.ps1' @{ Reference = (Join-Path $TestDrive 'a'); Difference = (Join-Path $TestDrive 'b\snapshot.json') } | Should -Be 'drift'
        Should -Invoke Test-CtsSnapshot -Times 2 -Exactly
        Should -Invoke Compare-CtsSnapshot -Times 1 -Exactly -ParameterFilter {
            $Reference.snapshotId -eq 'a' -and $Difference.snapshotId -eq 'b' -and -not $PSBoundParameters.ContainsKey('IgnorePath')
        }
    }
    It 'adds -IgnorePath to the default ignore list' {
        Invoke-Entry 'Compare-CtsSystemSnapshot.ps1' @{ Reference = (Join-Path $TestDrive 'a'); Difference = (Join-Path $TestDrive 'b'); IgnorePath = 'extra.*' } | Out-Null
        Should -Invoke Compare-CtsSnapshot -Times 1 -Exactly -ParameterFilter { $IgnorePath -contains 'extra.*' -and @($IgnorePath).Count -gt 1 }
    }
    It 'refuses an invalid snapshot' {
        Mock Test-CtsSnapshot { 'hash mismatch snapshot.json' }
        { Invoke-Entry 'Compare-CtsSystemSnapshot.ps1' @{ Reference = (Join-Path $TestDrive 'a'); Difference = (Join-Path $TestDrive 'b') } } | Should -Throw '*hash mismatch*'
        Should -Invoke Compare-CtsSnapshot -Times 0
    }
}

Describe 'Get-CtsPoolTagSnapshot.ps1' {
    It 'passes the output path' {
        Mock Get-CtsPoolTagSnapshot { }
        Invoke-Entry 'Get-CtsPoolTagSnapshot.ps1' @{ Path = 'C:\p.csv' } | Out-Null
        Should -Invoke Get-CtsPoolTagSnapshot -Times 1 -Exactly -ParameterFilter { $Path -eq 'C:\p.csv' -and $null -eq $GuestSession }
    }
}

Describe 'Compare-CtsPoolTagSnapshot.ps1' {
    BeforeEach {
        Mock Compare-CtsPoolTagSnapshot {
            [pscustomobject]@{ Tag = 'Tcp '; PagedUsedDelta = 64; NonPagedUsedDelta = 128
                TotalUsedDelta = 192; OutstandingAllocsDelta = 2; OnlyIn = $null }
        }
        'Tag' | Set-Content (Join-Path $TestDrive 'r.csv')
        'Tag' | Set-Content (Join-Path $TestDrive 'd.csv')
    }

    It 'compares two capture files' {
        $result = Invoke-Entry 'Compare-CtsPoolTagSnapshot.ps1' @{ Reference = (Join-Path $TestDrive 'r.csv'); Difference = (Join-Path $TestDrive 'd.csv'); MinimumBytes = 4096 }
        $result.PagedUsedDeltaBytes | Should -Be 64
        $result.NonPagedUsedDeltaBytes | Should -Be 128
        $result.TotalUsedDeltaBytes | Should -Be 192
        $result.OutstandingAllocsDeltaCount | Should -Be 2
        Should -Invoke Compare-CtsPoolTagSnapshot -Times 1 -Exactly -ParameterFilter { $MinimumBytes -eq 4096 -and $Reference -like '*r.csv' }
    }
    It 'fails clearly when a capture is missing' {
        { Invoke-Entry 'Compare-CtsPoolTagSnapshot.ps1' @{ Reference = (Join-Path $TestDrive 'r.csv'); Difference = (Join-Path $TestDrive 'none.csv') } } | Should -Throw '*not found*'
    }
}

Describe 'Update-CtsDebuggerCache.ps1' {
    BeforeEach {
        Mock Update-CtsDebuggerCache { }
        Mock Get-CtsHostArchitecture { 'arm64' }
    }

    It 'defaults to the host architecture' {
        Invoke-Entry 'Update-CtsDebuggerCache.ps1' | Out-Null
        Should -Invoke Update-CtsDebuggerCache -Times 1 -Exactly -ParameterFilter { $Architecture -eq 'arm64' }
    }
    It 'refreshes each requested architecture' {
        Invoke-Entry 'Update-CtsDebuggerCache.ps1' @{ Architecture = @('amd64', 'arm64') } | Out-Null
        Should -Invoke Update-CtsDebuggerCache -Times 2 -Exactly
        Should -Invoke Update-CtsDebuggerCache -Times 1 -Exactly -ParameterFilter { $Architecture -eq 'amd64' }
    }
}

Describe 'Invoke-CtsScenarioRun.ps1' {
    It 'passes the phase to the runner and requires -RunId after Review' {
        Mock -ModuleName CtsReliability Invoke-CtsScenarioRunner { "$Phase|$RunId|$(Split-Path -Leaf $LabPath)" }
        Invoke-Entry 'Invoke-CtsScenarioRun.ps1' @{ ScenarioPath = 's'; SnapshotPath = 'n' } | Should -Match '^Review\|[0-9a-f-]{36}\|lab\.v1\.json$'
        { Invoke-Entry 'Invoke-CtsScenarioRun.ps1' @{ Phase = 'Firewall'; ScenarioPath = 's'; SnapshotPath = 'n' } } | Should -Throw '*requires the -RunId*'
    }
    It 'passes -Architecture to the runner (default amd64) and refuses other values' {
        Mock -ModuleName CtsReliability Invoke-CtsScenarioRunner { "$($PesterBoundParameters['Architecture'])" }
        Invoke-Entry 'Invoke-CtsScenarioRun.ps1' @{ ScenarioPath = 's'; SnapshotPath = 'n' } | Should -BeExactly 'amd64'
        Invoke-Entry 'Invoke-CtsScenarioRun.ps1' @{ ScenarioPath = 's'; SnapshotPath = 'n'; Architecture = 'arm64' } | Should -BeExactly 'arm64'
        { Invoke-Entry 'Invoke-CtsScenarioRun.ps1' @{ ScenarioPath = 's'; SnapshotPath = 'n'; Architecture = 'x86' } } | Should -Throw '*Architecture*'
        Should -Invoke -ModuleName CtsReliability Invoke-CtsScenarioRunner -Times 2 -Exactly
    }
}

Describe 'Set-CtsTestNetwork.ps1' {
    BeforeEach {
        Mock Get-CtsTestNetworkPlan { [pscustomobject]@{ status = 'ApplyRequired' } }
        Mock Save-CtsTestNetworkPlan { [pscustomobject]@{ ApprovalSha256 = 'A' * 64 } }
        Mock Set-CtsTestNetwork { [pscustomobject]@{ Status = 'Ready' } }
        Mock Test-CtsTestNetwork { [pscustomobject]@{ status = 'Ready' } }
        Mock -ModuleName CtsReliability Get-CtsScenarioNetworkApproval { [pscustomobject]@{ Envelope = 'env'; ApprovalContext = @{ } } }
        $envelopeArguments = @{ ApprovalEnvelopePath = 'C:\e.json'; ScenarioPath = 'C:\s.json'; SnapshotPath = 'C:\n.json'; RunId = '00000000-0000-0000-0000-000000000001' }
    }

    It 'plans read-only by default and saves to the given plan path' {
        Invoke-Entry 'Set-CtsTestNetwork.ps1' @{ AddressFamily = 'IPv6'; PlanPath = 'C:\p.json' } | Out-Null
        Should -Invoke Get-CtsTestNetworkPlan -Times 1 -Exactly -ParameterFilter { $AddressFamily -eq 'IPv6' -and $Definition.labId -eq 'ctsrel-v1' }
        Should -Invoke Save-CtsTestNetworkPlan -Times 1 -Exactly -ParameterFilter { $Path -eq 'C:\p.json' }
        Should -Invoke Set-CtsTestNetwork -Times 0
        Should -Invoke Test-CtsTestNetwork -Times 0
    }
    It 'applies only with the plan, its hash, an evidence path and an approval envelope' {
        $full = @{ AddressFamily = 'IPv4'; Apply = $true; PlanPath = 'C:\p.json'; ApprovedPlanSha256 = 'A' * 64; EvidencePath = 'C:\j.jsonl' } + $envelopeArguments
        Invoke-Entry 'Set-CtsTestNetwork.ps1' $full | Out-Null
        Should -Invoke Set-CtsTestNetwork -Times 1 -Exactly -ParameterFilter {
            $Apply -and $AddressFamily -eq 'IPv4' -and $PlanPath -eq 'C:\p.json' -and $ApprovedPlanSha256 -eq ('A' * 64) -and $EvidencePath -eq 'C:\j.jsonl' -and $ApprovalEnvelope -eq 'env'
        }
        foreach ($missing in @('PlanPath', 'ApprovedPlanSha256', 'EvidencePath') + @($envelopeArguments.Keys)) {
            $arguments = $full.Clone()
            $arguments.Remove($missing)
            { Invoke-Entry 'Set-CtsTestNetwork.ps1' $arguments } | Should -Throw '*-Apply requires*'
        }
        Should -Invoke Set-CtsTestNetwork -Times 1 -Exactly
        Should -Invoke Get-CtsTestNetworkPlan -Times 0
    }
    It 'builds the network approval for -Architecture <Expect>' -ForEach @(
        @{ Extra = @{}; Expect = 'amd64' }
        @{ Extra = @{ Architecture = 'arm64' }; Expect = 'arm64' }
    ) {
        $full = @{ AddressFamily = 'IPv4'; Apply = $true; PlanPath = 'C:\p.json'; ApprovedPlanSha256 = 'A' * 64; EvidencePath = 'C:\j.jsonl' } + $envelopeArguments + $Extra
        Invoke-Entry 'Set-CtsTestNetwork.ps1' $full | Out-Null
        Should -Invoke -ModuleName CtsReliability Get-CtsScenarioNetworkApproval -Times 1 -Exactly -ParameterFilter { $Architecture -ceq $Expect }
    }
    It 'refuses an unknown -Architecture before planning or applying' {
        { Invoke-Entry 'Set-CtsTestNetwork.ps1' @{ AddressFamily = 'IPv4'; Architecture = 'x86' } } | Should -Throw '*Architecture*'
        Should -Invoke Get-CtsTestNetworkPlan -Times 0
        Should -Invoke Set-CtsTestNetwork -Times 0
    }
    It 'rejects -Architecture <Value> without -Apply when <Mode>, before planning or verifying' -ForEach @(
        @{ Mode = 'planning'; Value = 'arm64'; Extra = @{ PlanPath = 'C:\p.json' } }
        @{ Mode = 'planning'; Value = 'amd64'; Extra = @{} }
        @{ Mode = 'verifying'; Value = 'arm64'; Extra = @{ Verify = $true; EvidencePath = 'C:\v.json' } }
    ) {
        { Invoke-Entry 'Set-CtsTestNetwork.ps1' (@{ AddressFamily = 'IPv4'; Architecture = $Value } + $Extra) } |
            Should -Throw '*-Architecture is only valid with -Apply*'
        Should -Invoke Get-CtsTestNetworkPlan -Times 0
        Should -Invoke Test-CtsTestNetwork -Times 0
    }
    It 'throws after an apply that is not Ready' {
        Mock Set-CtsTestNetwork { [pscustomobject]@{ Status = 'Unknown' } }
        { Invoke-Entry 'Set-CtsTestNetwork.ps1' (@{ AddressFamily = 'IPv4'; Apply = $true; PlanPath = 'C:\p.json'; ApprovedPlanSha256 = 'A' * 64; EvidencePath = 'C:\j.jsonl' } + $envelopeArguments) } |
            Should -Throw '*apply is Unknown*'
    }
    It 'verifies with an evidence path and rejects plan or approval parameters' {
        Invoke-Entry 'Set-CtsTestNetwork.ps1' @{ AddressFamily = 'IPv6'; Verify = $true; EvidencePath = 'C:\v.json' } | Out-Null
        Should -Invoke Test-CtsTestNetwork -Times 1 -Exactly -ParameterFilter { $AddressFamily -eq 'IPv6' -and $EvidencePath -eq 'C:\v.json' }
        { Invoke-Entry 'Set-CtsTestNetwork.ps1' @{ AddressFamily = 'IPv6'; Verify = $true } } | Should -Throw '*-Verify requires*'
        { Invoke-Entry 'Set-CtsTestNetwork.ps1' @{ AddressFamily = 'IPv6'; Verify = $true; EvidencePath = 'C:\v.json'; PlanPath = 'C:\p.json' } } | Should -Throw '*not valid with -Verify*'
        { Invoke-Entry 'Set-CtsTestNetwork.ps1' @{ AddressFamily = 'IPv6'; Verify = $true; EvidencePath = 'C:\v.json'; ApprovedPlanSha256 = 'A' * 64 } } | Should -Throw '*not valid with -Verify*'
        Mock Test-CtsTestNetwork { [pscustomobject]@{ status = 'InsufficientEvidence' } }
        { Invoke-Entry 'Set-CtsTestNetwork.ps1' @{ AddressFamily = 'IPv6'; Verify = $true; EvidencePath = 'C:\v.json' } } | Should -Throw '*InsufficientEvidence*'
        Should -Invoke Test-CtsTestNetwork -Times 2 -Exactly -Scope It
    }
    It 'accepts -Mesh only with -Apply or -Verify, and -AddressFamily Both only with -Verify, and passes them through' {
        Mock Get-CtsLabDefinition { [pscustomobject]@{ labId = 'ctsrel-v1' } }
        { Invoke-Entry 'Set-CtsTestNetwork.ps1' @{ AddressFamily = 'IPv4'; Mesh = $true } } | Should -Throw '*-Mesh is only valid with -Apply or -Verify*'
        { Invoke-Entry 'Set-CtsTestNetwork.ps1' @{ AddressFamily = 'IPv4'; Mesh = $true; PlanPath = 'C:\p.json' } } | Should -Throw '*-Mesh is only valid*'
        foreach ($mode in @{ }, @{ PlanPath = 'C:\p.json' }, @{ Apply = $true; PlanPath = 'C:\p.json'; ApprovedPlanSha256 = 'A' * 64; EvidencePath = 'C:\j.jsonl' }) {
            $arguments = @{ AddressFamily = 'Both' } + $mode
            { Invoke-Entry 'Set-CtsTestNetwork.ps1' $arguments } | Should -Throw '*Both is valid only with -Verify*'
        }
        # ValidateSet is case-insensitive, so the spelling of Both must not bypass the rule.
        foreach ($spelling in 'both', 'BOTH', 'bOTh') {
            { Invoke-Entry 'Set-CtsTestNetwork.ps1' @{ AddressFamily = $spelling } } | Should -Throw '*Both is valid only with -Verify*'
            { Invoke-Entry 'Set-CtsTestNetwork.ps1' @{ AddressFamily = $spelling; PlanPath = 'C:\p.json' } } | Should -Throw '*Both is valid only with -Verify*'
        }
        Should -Invoke Get-CtsLabDefinition -Times 0 -Scope It
        Should -Invoke Get-CtsTestNetworkPlan -Times 0 -Scope It
        Should -Invoke Set-CtsTestNetwork -Times 0 -Scope It
        Should -Invoke Test-CtsTestNetwork -Times 0 -Scope It

        Invoke-Entry 'Set-CtsTestNetwork.ps1' @{ AddressFamily = 'Both'; Verify = $true; Mesh = $true; EvidencePath = 'C:\v.json' } | Out-Null
        Should -Invoke Test-CtsTestNetwork -Times 1 -Exactly -Scope It -ParameterFilter { $AddressFamily -eq 'Both' -and $Mesh -and $EvidencePath -eq 'C:\v.json' }
        Invoke-Entry 'Set-CtsTestNetwork.ps1' @{ AddressFamily = 'IPv4'; Verify = $true; EvidencePath = 'C:\v.json' } | Out-Null
        Should -Invoke Test-CtsTestNetwork -Times 1 -Exactly -Scope It -ParameterFilter { $AddressFamily -eq 'IPv4' -and -not $Mesh }
        Invoke-Entry 'Set-CtsTestNetwork.ps1' (@{ AddressFamily = 'IPv6'; Apply = $true; Mesh = $true; PlanPath = 'C:\p.json'; ApprovedPlanSha256 = 'A' * 64; EvidencePath = 'C:\j.jsonl' } + $envelopeArguments) | Out-Null
        Should -Invoke Set-CtsTestNetwork -Times 1 -Exactly -Scope It -ParameterFilter { $Apply -and $Mesh -and $AddressFamily -eq 'IPv6' }
    }
    It 'rejects -Apply with -Verify, and approval or evidence parameters when planning' {
        { Invoke-Entry 'Set-CtsTestNetwork.ps1' @{ AddressFamily = 'IPv4'; Apply = $true; Verify = $true; PlanPath = 'C:\p.json'; ApprovedPlanSha256 = 'A' * 64; EvidencePath = 'C:\j.jsonl' } } |
            Should -Throw '*either -Apply or -Verify*'
        { Invoke-Entry 'Set-CtsTestNetwork.ps1' @{ AddressFamily = 'IPv4'; ApprovedPlanSha256 = 'A' * 64 } } | Should -Throw '*only valid with -Apply or -Verify*'
        { Invoke-Entry 'Set-CtsTestNetwork.ps1' @{ AddressFamily = 'IPv4'; EvidencePath = 'C:\j.jsonl' } } | Should -Throw '*only valid with -Apply or -Verify*'
        Should -Invoke Get-CtsTestNetworkPlan -Times 0
        Should -Invoke Set-CtsTestNetwork -Times 0
        Should -Invoke Test-CtsTestNetwork -Times 0
    }
}