<#
.SYNOPSIS
    Offline PowerShell 5.1 and PowerShell 7+ ACL compatibility regression test.

.DESCRIPTION
    Purpose:
      Standalone offline regression test that verifies cross-version (Windows PowerShell
      5.1 and PowerShell 7+) filesystem ACL API compatibility and remote/serialized
      scriptblock isolation across TestScripts\*.ps1 without launching ctsTraffic.exe,
      CDB, Hyper-V VMs, or network traffic.
      - Part A (Static AST audit): parses all TestScripts\*.ps1 files with 0 parse errors;
        verifies zero unguarded instance .GetAccessControl() calls and zero unguarded
        2-argument Directory::CreateDirectory($path, $acl) calls outside a
        System.IO.FileSystemAclExtensions fallback branch; verifies remote/serialized
        blocks (ctsTraffic_DuplexGuestSetup.ps1, ctsTraffic_DuplexStress.ps1::Assert-ProtectedPath,
        and all Invoke-CtsGuestCommand blocks in ctsTraffic_DuplexVm.ps1 including
        ReserveStage) never call host-only helpers.
      - Part B (Live offline ACL behavior): dot-sources ctsTraffic_AcceptancePeer.ps1 and
        ctsTraffic_DuplexStress.ps1 -WorkerLibrary; exercises New-PrivateRunDirectory and
        Assert-ProtectedPath (directly and serialized inside clean isolated runspaces) on
        valid private paths and confirms rejection of unauthorized BUILTIN\Users
        (S-1-5-32-545) Modify and Everyone (S-1-1-0) Write ACEs.

    Preconditions:
      - Windows PowerShell 5.1 (powershell.exe) or PowerShell 7+ (pwsh.exe) on Windows;
        no elevation, built binaries, debugger, Hyper-V, or network access required.
      - Sibling scripts under TestScripts\ (including ctsTraffic_AcceptancePeer.ps1,
        ctsTraffic_DuplexStress.ps1, ctsTraffic_DuplexVm.ps1, and
        ctsTraffic_DuplexGuestSetup.ps1) must exist and parse without syntax errors.
      - %LOCALAPPDATA% must reside on a fixed local drive with an existing, non-reparse,
        trusted-owner/ACL ancestor chain (required by New-PrivateRunDirectory).

    Post-conditions:
      - On success: writes "PASS: ctsTraffic_AclCompatibilityTest (PS <version>)" to
        stdout and exits 0.
      - On failure: throws a terminating exception naming the failed check/assertion
        (non-zero exit code).
      - Removes the temporary private directory under %LOCALAPPDATA% and disposes all
        isolated PowerShell runspaces in finally blocks; leaves no persistent artifacts
        or system state changes.
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-True {
    param([bool] $Condition, [string] $Message)
    if (-not $Condition) {
        throw "Assertion failed: $Message"
    }
}

function Assert-Throws {
    param([scriptblock] $Action, [string] $ExpectedPattern, [string] $Message)
    $threw = $false
    $errorText = ''
    try {
        & $Action
    } catch {
        $threw = $true
        $errorText = $_.Exception.Message
    }
    if (-not $threw) {
        throw "Expected exception was not thrown: $Message"
    }
    if ($ExpectedPattern -and $errorText -notmatch $ExpectedPattern) {
        throw "Exception message did not match '$ExpectedPattern' ($Message): $errorText"
    }
}

function Get-TestFileSystemAcl {
    param([System.IO.FileSystemInfo] $Item)
    $sections = [Security.AccessControl.AccessControlSections]'Owner, Access'
    $aclExt = 'System.IO.FileSystemAclExtensions' -as [type]
    if ($aclExt) {
        return $aclExt::GetAccessControl($Item, $sections)
    }
    return $Item.GetAccessControl($sections)
}

function Set-TestFileSystemAcl {
    param([System.IO.FileSystemInfo] $Item, [Security.AccessControl.FileSystemSecurity] $Acl)
    $aclExt = 'System.IO.FileSystemAclExtensions' -as [type]
    if ($aclExt) {
        $aclExt::SetAccessControl($Item, $Acl)
    } else {
        $Item.SetAccessControl($Acl)
    }
}

function Test-StaticTargetIsFileSystemAclExtensions {
    param(
        [System.Management.Automation.Language.InvokeMemberExpressionAst] $CallAst,
        [System.Management.Automation.Language.Ast] $ScopeRoot
    )
    if (-not $CallAst.Static) {
        return $false
    }
    if ($CallAst.Expression -is [System.Management.Automation.Language.TypeExpressionAst]) {
        return $CallAst.Expression.TypeName.FullName -match '(^|\.)FileSystemAclExtensions$'
    }
    if ($CallAst.Expression -is [System.Management.Automation.Language.VariableExpressionAst]) {
        $varName = $CallAst.Expression.VariablePath.UserPath
        $assignments = $ScopeRoot.FindAll({
            param($node)
            $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
            $node.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and
            $node.Left.VariablePath.UserPath -eq $varName -and
            $node.Right.Extent.Text -match 'FileSystemAclExtensions'
        }, $true)
        return @($assignments).Count -gt 0
    }
    return $false
}

function Test-IsGuardedByFileSystemAclExtensionsFallback {
    param(
        [System.Management.Automation.Language.InvokeMemberExpressionAst] $FallbackCall,
        [string] $ExpectedStaticMember,
        [System.Management.Automation.Language.Ast] $FileAst
    )
    for ($node = $FallbackCall.Parent; $node; $node = $node.Parent) {
        if ($node -is [System.Management.Automation.Language.IfStatementAst]) {
            $allStaticCalls = @($node.FindAll({
                param($child)
                $child -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and
                $child.Static -and
                $child.Member -is [System.Management.Automation.Language.StringConstantExpressionAst] -and
                $child.Member.Value -eq $ExpectedStaticMember -and
                (Test-StaticTargetIsFileSystemAclExtensions -CallAst $child -ScopeRoot $FileAst)
            }, $true))
            if ($allStaticCalls.Count -eq 0) {
                continue
            }
            # Ensure the fallback call and the FileSystemAclExtensions call are in separate branches of this if/else.
            $branches = [System.Collections.Generic.List[System.Management.Automation.Language.Ast]]::new()
            foreach ($clause in $node.Clauses) {
                $branches.Add($clause.Item2)
            }
            if ($node.ElseClause) {
                $branches.Add($node.ElseClause)
            }
            $fallbackBranch = $null
            foreach ($branch in $branches) {
                if ($FallbackCall.Extent.StartOffset -ge $branch.Extent.StartOffset -and
                    $FallbackCall.Extent.EndOffset -le $branch.Extent.EndOffset) {
                    $fallbackBranch = $branch
                    break
                }
            }
            if ($fallbackBranch) {
                foreach ($staticCall in $allStaticCalls) {
                    $sameBranch = $staticCall.Extent.StartOffset -ge $fallbackBranch.Extent.StartOffset -and
                        $staticCall.Extent.EndOffset -le $fallbackBranch.Extent.EndOffset
                    if (-not $sameBranch) {
                        return $true
                    }
                }
            }
        } elseif ($node -is [System.Management.Automation.Language.CatchClauseAst] -and
                  $node.Parent -is [System.Management.Automation.Language.TryStatementAst]) {
            $tryBody = $node.Parent.Body
            $tryCalls = @($tryBody.FindAll({
                param($child)
                $child -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and
                $child.Static -and
                $child.Member -is [System.Management.Automation.Language.StringConstantExpressionAst] -and
                $child.Member.Value -eq $ExpectedStaticMember -and
                (Test-StaticTargetIsFileSystemAclExtensions -CallAst $child -ScopeRoot $FileAst)
            }, $true))
            if ($tryCalls.Count -gt 0) {
                return $true
            }
        } elseif ($node -is [System.Management.Automation.Language.StatementBlockAst] -or
                  $node -is [System.Management.Automation.Language.NamedBlockAst]) {
            # Also recognize early-return guard in the same statement block:
            #   if ($aclExt) { return $aclExt::GetAccessControl(...) }
            #   return $item.GetAccessControl(...)
            foreach ($stmt in $node.Statements) {
                if ($stmt.Extent.EndOffset -ge $FallbackCall.Extent.StartOffset) {
                    break
                }
                if ($stmt -is [System.Management.Automation.Language.IfStatementAst] -and -not $stmt.ElseClause) {
                    $branchBody = $stmt.Clauses[0].Item2
                    $hasStaticCall = @($branchBody.FindAll({
                        param($child)
                        $child -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and
                        $child.Static -and
                        $child.Member -is [System.Management.Automation.Language.StringConstantExpressionAst] -and
                        $child.Member.Value -eq $ExpectedStaticMember -and
                        (Test-StaticTargetIsFileSystemAclExtensions -CallAst $child -ScopeRoot $FileAst)
                    }, $true)).Count -gt 0
                    $lastStmt = if ($branchBody.Statements.Count -gt 0) { $branchBody.Statements[$branchBody.Statements.Count - 1] } else { $null }
                    $terminatesBranch = $lastStmt -is [System.Management.Automation.Language.ReturnStatementAst] -or
                        $lastStmt -is [System.Management.Automation.Language.ThrowStatementAst]
                    if ($hasStaticCall -and $terminatesBranch) {
                        return $true
                    }
                }
            }
        }
    }
    return $false
}

function Get-DefinedFunctionNames {
    param([System.Management.Automation.Language.Ast] $Ast)
    $names = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($fn in $Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
        [void]$names.Add($fn.Name)
    }
    return $names
}

function Assert-BlockDoesNotCallHostOnlyHelpers {
    param(
        [System.Management.Automation.Language.Ast] $BlockAst,
        [System.Collections.Generic.HashSet[string]] $HostHelperNames,
        [string] $BlockLabel
    )
    $localFunctions = Get-DefinedFunctionNames -Ast $BlockAst
    $invocations = $BlockAst.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.CommandAst]
    }, $true)
    foreach ($cmd in $invocations) {
        $name = $cmd.GetCommandName()
        if ([string]::IsNullOrWhiteSpace($name)) {
            continue
        }
        if ($HostHelperNames.Contains($name) -and -not $localFunctions.Contains($name)) {
            throw "Remote/serialized block '$BlockLabel' calls host-only helper '$name' at line $($cmd.Extent.StartLineNumber)"
        }
    }
}

# ---------------------------------------------------------------------------
# Part A: Static AST audit across ALL TestScripts\*.ps1
# ---------------------------------------------------------------------------
$allScripts = @(Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.ps1' -File | Sort-Object Name)
Assert-True ($allScripts.Count -ge 4) 'Expected TestScripts\*.ps1 scripts to exist'

$parsedScripts = @{}
foreach ($scriptFile in $allScripts) {
    $tokens = $null
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptFile.FullName, [ref]$tokens, [ref]$parseErrors)
    Assert-True ($parseErrors.Count -eq 0) ("Parse errors in $($scriptFile.Name): " + (($parseErrors | ForEach-Object { $_.Message }) -join '; '))
    $parsedScripts[$scriptFile.Name] = $ast
}

foreach ($scriptFile in $allScripts) {
    if ($scriptFile.FullName -eq $PSCommandPath) {
        continue
    }
    $ast = $parsedScripts[$scriptFile.Name]

    # A1: Zero unguarded instance .GetAccessControl(...) calls outside a FileSystemAclExtensions fallback branch.
    $instanceGetAclCalls = @($ast.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and
        -not $node.Static -and
        $node.Member -is [System.Management.Automation.Language.StringConstantExpressionAst] -and
        $node.Member.Value -eq 'GetAccessControl'
    }, $true))
    foreach ($call in $instanceGetAclCalls) {
        $guarded = Test-IsGuardedByFileSystemAclExtensionsFallback -FallbackCall $call -ExpectedStaticMember 'GetAccessControl' -FileAst $ast
        Assert-True $guarded "Unguarded .GetAccessControl() call in $($scriptFile.Name):$($call.Extent.StartLineNumber): $($call.Extent.Text)"
    }

    # A2: Zero unguarded 2-arg [System.IO.Directory]::CreateDirectory($path, $acl) / [IO.Directory]::CreateDirectory($path, $acl) calls.
    $twoArgCreateDirCalls = @($ast.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and
        $node.Static -and
        $node.Member -is [System.Management.Automation.Language.StringConstantExpressionAst] -and
        $node.Member.Value -eq 'CreateDirectory' -and
        $node.Arguments -and
        $node.Arguments.Count -eq 2 -and
        $node.Expression -is [System.Management.Automation.Language.TypeExpressionAst] -and
        $node.Expression.TypeName.FullName -match '^(System\.IO\.|IO\.)?Directory$'
    }, $true))
    foreach ($call in $twoArgCreateDirCalls) {
        $guarded = Test-IsGuardedByFileSystemAclExtensionsFallback -FallbackCall $call -ExpectedStaticMember 'CreateDirectory' -FileAst $ast
        Assert-True $guarded "Unguarded 2-arg Directory::CreateDirectory() call in $($scriptFile.Name):$($call.Extent.StartLineNumber): $($call.Extent.Text)"
    }
}

# A3: Verify remote / serialized scriptblocks are self-contained (do not call host-only helpers).
$hostHelperNames = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($hostScriptName in @('ctsTraffic_AcceptancePeer.ps1', 'ctsTraffic_DuplexStress.ps1', 'ctsTraffic_DuplexVm.ps1')) {
    Assert-True ($parsedScripts.ContainsKey($hostScriptName)) "Missing required script $hostScriptName"
    foreach ($fnName in (Get-DefinedFunctionNames -Ast $parsedScripts[$hostScriptName])) {
        [void]$hostHelperNames.Add($fnName)
    }
}

# A3.1: ctsTraffic_DuplexGuestSetup.ps1 runs inside guest sessions.
Assert-True ($parsedScripts.ContainsKey('ctsTraffic_DuplexGuestSetup.ps1')) 'Missing ctsTraffic_DuplexGuestSetup.ps1'
Assert-BlockDoesNotCallHostOnlyHelpers `
    -BlockAst $parsedScripts['ctsTraffic_DuplexGuestSetup.ps1'] `
    -HostHelperNames $hostHelperNames `
    -BlockLabel 'ctsTraffic_DuplexGuestSetup.ps1'

# A3.2: Assert-ProtectedPath in ctsTraffic_DuplexStress.ps1 is serialized into worker/remote scopes.
$stressAst = $parsedScripts['ctsTraffic_DuplexStress.ps1']
$assertProtectedPathFn = @($stressAst.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
    $node.Name -eq 'Assert-ProtectedPath'
}, $true))
Assert-True ($assertProtectedPathFn.Count -eq 1) 'Expected exactly one Assert-ProtectedPath definition in ctsTraffic_DuplexStress.ps1'
Assert-BlockDoesNotCallHostOnlyHelpers `
    -BlockAst $assertProtectedPathFn[0].Body `
    -HostHelperNames $hostHelperNames `
    -BlockLabel 'ctsTraffic_DuplexStress.ps1::Assert-ProtectedPath'

# A3.3: All remote guest scriptblocks in ctsTraffic_DuplexVm.ps1 (including ReserveStage).
$vmAst = $parsedScripts['ctsTraffic_DuplexVm.ps1']
$guestCmdCalls = @($vmAst.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.CommandAst] -and
    $node.GetCommandName() -eq 'Invoke-CtsGuestCommand'
}, $true))
Assert-True ($guestCmdCalls.Count -ge 1) 'Expected Invoke-CtsGuestCommand calls in ctsTraffic_DuplexVm.ps1'
$checkedReserveStage = $false
foreach ($guestCall in $guestCmdCalls) {
    $operationName = "line-$($guestCall.Extent.StartLineNumber)"
    for ($i = 1; $i -lt $guestCall.CommandElements.Count; $i++) {
        $elem = $guestCall.CommandElements[$i]
        if ($elem -is [System.Management.Automation.Language.CommandParameterAst] -and $elem.ParameterName -eq 'Operation' -and ($i + 1) -lt $guestCall.CommandElements.Count) {
            $opNode = $guestCall.CommandElements[$i + 1]
            if ($opNode -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
                $operationName = $opNode.Value
            }
        }
        if ($elem -is [System.Management.Automation.Language.ScriptBlockExpressionAst]) {
            if ($operationName -eq 'ReserveStage') {
                $checkedReserveStage = $true
            }
            Assert-BlockDoesNotCallHostOnlyHelpers `
                -BlockAst $elem.ScriptBlock `
                -HostHelperNames $hostHelperNames `
                -BlockLabel "ctsTraffic_DuplexVm.ps1::Invoke-CtsGuestCommand($operationName)"
        }
    }
}
Assert-True $checkedReserveStage 'Expected to inspect ReserveStage remote scriptblock in ctsTraffic_DuplexVm.ps1'

# ---------------------------------------------------------------------------
# Part B: Live offline ACL execution under current PowerShell host (5.1 or 7+)
# ---------------------------------------------------------------------------
. (Join-Path $PSScriptRoot 'ctsTraffic_AcceptancePeer.ps1')
. (Join-Path $PSScriptRoot 'ctsTraffic_DuplexStress.ps1') -WorkerLibrary

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $currentUserSid = $identity.User
    $operatorSid = $currentUserSid.Value
} finally {
    $identity.Dispose()
}

$privateDir = $null
try {
    # B1: New-PrivateRunDirectory creates an atomically protected directory with inheritance disabled
    #     and explicit owner + current-user FullControl ACE (and no unauthorized ACEs).
    $privateDir = New-PrivateRunDirectory
    Assert-True (-not [string]::IsNullOrWhiteSpace($privateDir) -and (Test-Path -LiteralPath $privateDir -PathType Container)) `
        'New-PrivateRunDirectory must return an existing directory path'

    $privateDirInfo = [System.IO.DirectoryInfo]::new($privateDir)
    $createdAcl = Get-TestFileSystemAcl -Item $privateDirInfo
    Assert-True $createdAcl.AreAccessRulesProtected 'New-PrivateRunDirectory must disable ACL inheritance'
    $sidType = [Security.Principal.SecurityIdentifier]
    Assert-True ($createdAcl.GetOwner($sidType).Value -eq $currentUserSid.Value) 'New-PrivateRunDirectory owner must be current user'

    $rules = @($createdAcl.GetAccessRules($true, $true, $sidType))
    $trustedSids = @($currentUserSid.Value, 'S-1-5-18', 'S-1-5-32-544',
        'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $ownerRule = @($rules | Where-Object {
        $_.AccessControlType -eq 'Allow' -and
        $_.IdentityReference.Value -eq $currentUserSid.Value -and
        ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::FullControl) -eq [Security.AccessControl.FileSystemRights]::FullControl
    })
    Assert-True ($ownerRule.Count -ge 1) 'New-PrivateRunDirectory must grant current user FullControl'

    $untrustedRules = @($rules | Where-Object {
        $_.AccessControlType -eq 'Allow' -and
        $_.IdentityReference.Value -notin $trustedSids
    })
    Assert-True ($untrustedRules.Count -eq 0) 'New-PrivateRunDirectory must not grant any untrusted SID access'

    # B2: Valid private directory and file pass Assert-ProtectedPath.
    $protectedFile = Join-Path $privateDir 'protected-sample.txt'
    [System.IO.File]::WriteAllText($protectedFile, 'offline-acl-check')
    Assert-ProtectedPath -Path $privateDir -SearchDirectory
    Assert-ProtectedPath -Path $protectedFile

    # B3: Serialized standalone Assert-ProtectedPath runs in a clean isolated runspace (zero host helpers).
    $serializedBody = ${function:Assert-ProtectedPath}.ToString()
    $isolatedPs = [powershell]::Create()
    try {
        [void]$isolatedPs.AddScript(@'
param([string] $FnBody, [string] $OpSid, [string] $TargetDir, [string] $TargetFile)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$operatorSid = $OpSid
$sb = [scriptblock]::Create($FnBody)
& $sb -Path $TargetDir -SearchDirectory
& $sb -Path $TargetFile
'@).AddArgument($serializedBody).AddArgument($operatorSid).AddArgument($privateDir).AddArgument($protectedFile)
        [void]$isolatedPs.Invoke()
        if ($isolatedPs.HadErrors) {
            throw ('Serialized Assert-ProtectedPath failed in clean runspace: ' + (($isolatedPs.Streams.Error | ForEach-Object { $_.ToString() }) -join '; '))
        }
    } finally {
        $isolatedPs.Dispose()
    }

    # B4: Directory with unauthorized BUILTIN\Users (S-1-5-32-545) write/modify ACE MUST be rejected.
    $usersExposedDir = Join-Path $privateDir 'exposed-users'
    $null = [System.IO.Directory]::CreateDirectory($usersExposedDir)
    $usersDirInfo = [System.IO.DirectoryInfo]::new($usersExposedDir)
    $usersAcl = Get-TestFileSystemAcl -Item $usersDirInfo
    $usersSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
    $usersAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        $usersSid, 'Modify', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
    Set-TestFileSystemAcl -Item $usersDirInfo -Acl $usersAcl

    $usersExposedFile = Join-Path $usersExposedDir 'exposed-sample.txt'
    [System.IO.File]::WriteAllText($usersExposedFile, 'untrusted-acl-check')

    Assert-Throws -Action { Assert-ProtectedPath -Path $usersExposedDir -SearchDirectory } `
        -ExpectedPattern 'Path not protected from untrusted modification' `
        -Message 'Directory granting BUILTIN\Users Modify must be rejected'
    Assert-Throws -Action { Assert-ProtectedPath -Path $usersExposedFile } `
        -ExpectedPattern 'Path not protected from untrusted modification' `
        -Message 'File inheriting BUILTIN\Users Modify must be rejected'

    # B5: Directory with unauthorized Everyone (S-1-1-0) write ACE MUST be rejected.
    $everyoneExposedDir = Join-Path $privateDir 'exposed-everyone'
    $null = [System.IO.Directory]::CreateDirectory($everyoneExposedDir)
    $everyoneDirInfo = [System.IO.DirectoryInfo]::new($everyoneExposedDir)
    $everyoneAcl = Get-TestFileSystemAcl -Item $everyoneDirInfo
    $everyoneSid = [Security.Principal.SecurityIdentifier]::new('S-1-1-0')
    $everyoneAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        $everyoneSid, 'Write', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
    Set-TestFileSystemAcl -Item $everyoneDirInfo -Acl $everyoneAcl

    Assert-Throws -Action { Assert-ProtectedPath -Path $everyoneExposedDir -SearchDirectory } `
        -ExpectedPattern 'Path not protected from untrusted modification' `
        -Message 'Directory granting Everyone Write must be rejected'

    # B6: Confirm serialized Assert-ProtectedPath ALSO rejects unauthorized ACE in isolated runspace.
    $isolatedRejectPs = [powershell]::Create()
    try {
        [void]$isolatedRejectPs.AddScript(@'
param([string] $FnBody, [string] $OpSid, [string] $BadDir)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$operatorSid = $OpSid
$sb = [scriptblock]::Create($FnBody)
$rejected = $false
try {
    & $sb -Path $BadDir -SearchDirectory
} catch {
    if ($_.Exception.Message -match 'Path not protected from untrusted modification') {
        $rejected = $true
    } else {
        throw
    }
}
if (-not $rejected) {
    throw 'Serialized Assert-ProtectedPath failed to reject unauthorized ACE'
}
return $true
'@).AddArgument($serializedBody).AddArgument($operatorSid).AddArgument($usersExposedDir)
        $rejectResult = @($isolatedRejectPs.Invoke())
        if ($isolatedRejectPs.InvocationStateInfo.State -ne 'Completed' -or
            $isolatedRejectPs.Streams.Error.Count -gt 0 -or
            $rejectResult.Count -ne 1 -or
            -not [bool]$rejectResult[0]) {
            $errDetail = ($isolatedRejectPs.Streams.Error | ForEach-Object { $_.ToString() }) -join '; '
            if (-not $errDetail -and $isolatedRejectPs.InvocationStateInfo.Reason) {
                $errDetail = $isolatedRejectPs.InvocationStateInfo.Reason.Message
            }
            throw "Serialized Assert-ProtectedPath rejection check failed: $errDetail"
        }
    } finally {
        $isolatedRejectPs.Dispose()
    }
} finally {
    if ($privateDir -and (Test-Path -LiteralPath $privateDir)) {
        Remove-Item -LiteralPath $privateDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Output ("PASS: ctsTraffic_AclCompatibilityTest (PS {0})" -f $PSVersionTable.PSVersion.ToString())
