# Guest-script inventory and Windows PowerShell 5.1 parse check. Must stay parseable and runnable on 5.1:
# the runner's -IncludeGuestSmoke step and GuestScriptParseGate.Tests.ps1 both use it.
# Dot-source it to get the functions; run it with -EmitParseReport under powershell.exe to get a JSON report.
param(
    [string]$Root = (Split-Path -Parent $PSScriptRoot),
    [switch]$EmitParseReport
)

# Files copied to and executed on guests (classification: docs tooling-tests.md). Dual and guest-only files run
# whole on 5.1. Mixed files hold host code plus blocks that run on guests; the whole file is parsed as a
# conservative superset so guest blocks cannot silently gain 7-only syntax.
$script:CtsGuestDual = @(
    'src\PilotCustodyNative.ps1', 'src\PilotOriginalProcessHandle.ps1', 'src\PilotFiniteFence.ps1',
    'src\PilotSuspendedLaunch.ps1', 'src\PilotGuestReservation.ps1', 'src\PilotTransportAuth.ps1',
    'src\SafePath.ps1', 'src\CtsTrafficArguments.ps1')
$script:CtsGuestOnly = @('support\PilotConnectedGuardian.ps1', 'support\PilotGuardian.ps1')
$script:CtsGuestMixed = @(
    'BugcheckTest', 'Clock', 'DebuggerCache', 'G1bLiveSeriesAdapter', 'GuestConfig', 'Inventory', 'PoolTag',
    'PilotDirectory', 'Snapshot', 'TestNetwork', 'PilotBinary', 'PilotConnectedLaunch', 'PilotCrash',
    'PilotCrashCapture', 'PilotGuardianResult', 'PilotGuardianStage', 'PilotGuardianStartup', 'PilotGuardianStop',
    'PilotHealth', 'PilotHeartbeat', 'PilotListener', 'PilotNetwork', 'PilotProcess', 'PilotReboot',
    'PilotRebootRecovery', 'PilotRunCloseout', 'PilotRunner', 'PilotSystemDump', 'PilotWer', 'PilotWerTransfer',
    'Provision', 'Transport', 'LinkLocal') | ForEach-Object { "src\$_.ps1" }
$script:CtsGuestBootstrap = @('src\HostRequirements.ps1')
$script:CtsGuestStandalone = @('..\ctsTraffic_reliability_capture_device_profile.ps1',
    '..\ctsTraffic_reliability_populate_template.ps1')

function Get-CtsGuestScriptSet {
    [CmdletBinding()]
    param([string]$Root = (Split-Path -Parent $PSScriptRoot))
    $make = {
        param($Kind, $Items)
        foreach ($item in $Items) {
            [pscustomobject]@{ Kind = $Kind; Relative = $item
                Path = [IO.Path]::GetFullPath((Join-Path $Root $item)) }
        }
    }
    @(& $make 'Dual' $script:CtsGuestDual) + @(& $make 'GuestOnly' $script:CtsGuestOnly) +
        @(& $make 'Mixed' $script:CtsGuestMixed) + @(& $make 'Bootstrap' $script:CtsGuestBootstrap) +
        @(& $make 'Standalone' $script:CtsGuestStandalone)
}

# Runtime constructs that parse on 5.1 (or are only tokens there) but fail or misbehave on Windows PowerShell 5.1.
# Reasons for each allow-list entry are mandatory; keys are '<relative path>|<construct>'.
# The scan is token/AST based and conservative: it covers whole mixed files, so host-only code in a mixed file
# that legitimately uses a 7 construct needs an allow-list entry explaining why that code never runs on a guest.
$script:CtsGuestSevenOnlyAllow = @{}
$script:CtsSevenOnlyTokenKinds = @('QuestionDot', 'QuestionLBracket', 'QuestionQuestion', 'QuestionQuestionEquals',
    'QuestionMark', 'AndAnd', 'OrOr')
# Command is a list of cmdlet names; a command is first reduced to its cmdlet (module qualifier dropped, alias resolved
# through CtsCommandAlias). A command whose name cannot be resolved statically ('& $c', '& (''a'' + ''b'')') is checked
# against every parameter, by exact name only because an abbreviation cannot be attributed to any cmdlet.
# Heuristic limits, not covered: splatted parameters (@args), Set-Alias or New-Alias definitions, Invoke-Expression strings.
$script:CtsCommandAlias = @{
    '%' = 'ForEach-Object'; 'foreach' = 'ForEach-Object'
    'gc' = 'Get-Content'; 'cat' = 'Get-Content'; 'type' = 'Get-Content'
    'sc' = 'Set-Content'; 'ac' = 'Add-Content'
    'irm' = 'Invoke-RestMethod'; 'iwr' = 'Invoke-WebRequest'; 'curl' = 'Invoke-WebRequest'; 'wget' = 'Invoke-WebRequest'
}
$script:CtsSevenOnlyParameters = @(
    @{ Name = 'AsHashtable'; Command = @('ConvertFrom-Json') }, @{ Name = 'DateKind'; Command = @('ConvertFrom-Json') },
    @{ Name = 'AsByteStream'; Command = @('Get-Content', 'Set-Content', 'Add-Content') },
    @{ Name = 'Parallel'; Command = @('ForEach-Object') },
    @{ Name = 'ThrottleLimit'; Command = @('ForEach-Object') }, @{ Name = 'NoNewline'; Command = @('Join-String') },
    @{ Name = 'EnumsAsStrings'; Command = @('ConvertTo-Json') },
    @{ Name = 'SkipHttpErrorCheck'; Command = @('Invoke-RestMethod', 'Invoke-WebRequest') })
# Commands that do not exist in Windows PowerShell 5.1.
$script:CtsSevenOnlyCommands = @('Join-String', 'Get-Error', 'Test-Json')

# Tokens inside an expandable string or here-string ("$($a ?? 1)") are only reachable through NestedTokens.
function Get-CtsFlatToken {
    param($Tokens)
    foreach ($t in @($Tokens)) {
        $t
        $nested = $t.PSObject.Properties['NestedTokens']
        if ($null -ne $nested -and $null -ne $nested.Value) { Get-CtsFlatToken $nested.Value }
    }
}

function Resolve-CtsCommandName {
    param([string]$Name)
    if ([string]::IsNullOrEmpty($Name)) { return $null }
    # 'Microsoft.PowerShell.Utility\Join-String' is the same command as 'Join-String'.
    $qualified = [regex]::Match($Name, '^[\w.-]+\\([^\\]+)$')
    if ($qualified.Success) { $Name = $qualified.Groups[1].Value }
    if ($script:CtsCommandAlias.ContainsKey($Name)) { return $script:CtsCommandAlias[$Name] }
    $Name
}

# Validates every allow-list entry, whether or not its file is scanned: a malformed key or a blank reason is a finding.
function Test-CtsGuestAllowList {
    [CmdletBinding()]
    param([hashtable]$Allow = $script:CtsGuestSevenOnlyAllow)
    foreach ($key in @($Allow.get_Keys())) {
        if ($key -isnot [string] -or $key -notmatch '^[^|]+\|.+$') {
            ("allow-list key '{0}' is not '<relative path>|<construct>'" -f $key)
            continue
        }
        if ([string]::IsNullOrWhiteSpace([string]$Allow[$key])) { ("allow-list entry '{0}' has no reason, so it is not honored" -f $key) }
    }
}

function Find-CtsSevenOnlyConstruct {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Ast, $Tokens, [string]$Relative = '', [hashtable]$Allow = $script:CtsGuestSevenOnlyAllow)
    $found = New-Object System.Collections.Generic.List[string]
    # An allow-list entry is honored only with a non-blank reason; the entry itself is reported so it cannot suppress silently.
    $add = { param($Name, $Line)
        $key = "$Relative|$Name"
        if (-not ($Allow.ContainsKey($key) -and -not [string]::IsNullOrWhiteSpace([string]$Allow[$key]))) { $found.Add(('{0}:SevenOnly {1} is not available in Windows PowerShell 5.1' -f $Line, $Name)) }
    }
    foreach ($key in @($Allow.get_Keys())) {
        if (([string]$key).StartsWith("$Relative|", [StringComparison]::OrdinalIgnoreCase) -and [string]::IsNullOrWhiteSpace([string]$Allow[$key])) {
            $found.Add(("0:SevenOnly allow-list entry '{0}' has no reason, so it is not honored" -f $key))
        }
    }
    foreach ($t in @(Get-CtsFlatToken $Tokens)) {
        $kind = $t.Kind.ToString()
        if ($script:CtsSevenOnlyTokenKinds -contains $kind) { & $add $t.Text $t.Extent.StartLineNumber }
    }
    foreach ($node in @($Ast.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] -or
                $n -is [Management.Automation.Language.StringConstantExpressionAst] -or
                $n -is [Management.Automation.Language.VariableExpressionAst] }, $true))) {
        if ($node -is [Management.Automation.Language.StringConstantExpressionAst]) {
            if ($node.Value -ieq 'utf8NoBOM') { & $add 'utf8NoBOM' $node.Extent.StartLineNumber }
            continue
        }
        if ($node -is [Management.Automation.Language.VariableExpressionAst]) {
            if ($node.VariablePath.UserPath -imatch '^(?:(?:global|script|local|private|using|variable):)?PSStyle$') { & $add '$PSStyle' $node.Extent.StartLineNumber }
            continue
        }
        if ($node -isnot [Management.Automation.Language.CommandAst]) { continue }
        $name = Resolve-CtsCommandName $node.GetCommandName()
        foreach ($sevenOnly in $script:CtsSevenOnlyCommands) {
            if ($name -ieq $sevenOnly) { & $add $sevenOnly $node.Extent.StartLineNumber }
        }
        foreach ($element in $node.CommandElements) {
            if ($element -isnot [Management.Automation.Language.CommandParameterAst]) { continue }
            foreach ($p in $script:CtsSevenOnlyParameters) {
                if ($null -ne $name -and @($p.Command | Where-Object { $_ -ieq $name }).Count -eq 0) { continue }
                # A literal command name lets an abbreviation be attributed to it, so match any prefix; for an unresolved
                # name ('& $c') only the full parameter name is certain, or an abbreviation could belong to any cmdlet.
                $matched = if ($null -eq $name) { $element.ParameterName -ieq $p.Name }
                    else { $element.ParameterName.Length -ge 2 -and $p.Name.StartsWith($element.ParameterName, [StringComparison]::OrdinalIgnoreCase) }
                if ($matched) { & $add ('-' + $p.Name) $element.Extent.StartLineNumber }
            }
        }
    }
    @($found)
}

# TypeNotFound is excluded: PilotGuestReservation.ps1 references a class defined in its dot-sourced sibling
# PilotFiniteFence.ps1, which the parser cannot see when parsing one file.
function Test-CtsGuestParse {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string[]]$Path, [string]$Root = '', [hashtable]$Allow = $script:CtsGuestSevenOnlyAllow)
    foreach ($file in $Path) {
        $tokens = $null; $errors = $null
        $ast = [Management.Automation.Language.Parser]::ParseFile($file, [ref]$tokens, [ref]$errors)
        $real = @($errors | Where-Object { $_.ErrorId -ne 'TypeNotFound' })
        $relative = if ($Root -and $file.StartsWith($Root, [StringComparison]::OrdinalIgnoreCase)) { $file.Substring($Root.Length).TrimStart('\') } else { $file }
        $runtime = @(if ($null -ne $ast) { Find-CtsSevenOnlyConstruct -Ast $ast -Tokens $tokens -Relative $relative -Allow $Allow })
        [pscustomobject]@{ Path = $file; Errors = @($real | ForEach-Object {
            '{0}:{1} {2}' -f $_.Extent.StartLineNumber, $_.ErrorId, $_.Message }) + $runtime }
    }
}

if ($EmitParseReport) {
    $set = @(Get-CtsGuestScriptSet -Root $Root)
    $missing = @($set | Where-Object { -not (Test-Path -LiteralPath $_.Path -PathType Leaf) } | ForEach-Object Relative)
    $present = @($set | Where-Object { Test-Path -LiteralPath $_.Path -PathType Leaf })
    $results = @(Test-CtsGuestParse -Path @($present | ForEach-Object Path) -Root ([IO.Path]::GetFullPath($Root)))
    [ordered]@{
        psVersion = $PSVersionTable.PSVersion.ToString()
        psEdition = $PSVersionTable.PSEdition
        missing = $missing
        files = @($results | ForEach-Object { [ordered]@{ path = $_.Path; errors = @($_.Errors) } })
    } | ConvertTo-Json -Depth 5
}
