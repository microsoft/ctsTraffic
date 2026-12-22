<#
.SYNOPSIS
    Protect the Duplex staging paths and enable locally staged guest worker scripts.

.DESCRIPTION
    Purpose:
      Standalone Hyper-V host setup script (supporting -WhatIf / -Confirm) that prepares
      the two guest VMs (ctsRel-A and ctsRel-B) for Two-VM Duplex stress runs over
      PowerShell Direct:
      1. Ensures the guest worker account's effective Windows PowerShell execution policy
         is RemoteSigned (changing CurrentUser from default Restricted only when no scope
         is explicitly configured, and verifying a fresh powershell.exe child sees
         RemoteSigned).
      2. Validates <guest.rootPath> is a non-root, non-reparse directory owned by a
         trusted SID (guest user, SYSTEM, Administrators, or TrustedInstaller), creates
         <guest.rootPath>\runs if absent, disables inherited ACLs if needed, removes
         Authenticated Users (*S-1-5-11) write grants via icacls.exe, confirms no untrusted
         principal retains write/delete/permission rights, and verifies write access via a
         DeleteOnClose probe file.

    Preconditions:
      - Run from Windows PowerShell on the Hyper-V host with privileges for Get-VM and
        PowerShell Direct sessions (New-CtsGuestSession -Channel Direct).
      - Mandatory parameters: -LabDefinitionPath (with sibling CtsReliability.psm1),
        -ServerVMId, and -ClientVMId (two distinct non-empty GUIDs).
      - Lab definition must describe the two-guest ctsRel lab (namePrefix = 'ctsRel',
        vm.count = 2); ctsRel-A and ctsRel-B must exist, match the supplied VM IDs, and
        be Running.
      - Stored guest credential (definition.guest.credentialTarget) available via
        Get-CtsStoredCredential; <labRoot>\duplex-stress-admission.json not exclusively
        locked by another run.
      - Guest <guest.rootPath> must already exist without reparse points in its ancestry
        and without writable grants to untrusted principals other than S-1-5-11.

    Post-conditions:
      - Emits one summary object per configured guest (Guest, Account, PreviousPolicy,
        EffectivePolicy, ProtectedRuns) to stdout; throws on any validation or setup error.
      - Persistently updates each guest (unless -WhatIf): CurrentUser execution policy
        set to RemoteSigned (if previously default Restricted), <guest.rootPath>\runs
        created if missing, and staging ACLs locked down with Authenticated Users write
        grants removed. Does not change host policy, guest machine policy, firewall, or
        verifier settings.
      - Opens/creates <labRoot>\duplex-stress-admission.json without altering its contents,
        releases the lock, deletes the DeleteOnClose probe file, and removes all guest
        PowerShell sessions in finally blocks.

.NOTES
    Run from Windows PowerShell on the Hyper-V host after provisioning the lab.
    Does not change host policy, guest machine policy, or the admission record.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)] [string] $LabDefinitionPath,
    [Parameter(Mandatory)] [guid] $ServerVMId,
    [Parameter(Mandatory)] [guid] $ClientVMId
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$definitionPath = (Resolve-Path -LiteralPath $LabDefinitionPath).Path
Import-Module (Join-Path (Split-Path -Parent $definitionPath) 'CtsReliability.psm1')
$definition = Get-CtsLabDefinition -Path $definitionPath
if ($definition.namePrefix -ne 'ctsRel' -or $definition.vm.count -ne 2 -or
    $ServerVMId -eq $ClientVMId -or $ServerVMId -eq [guid]::Empty -or $ClientVMId -eq [guid]::Empty) {
    throw 'Setup requires the two-guest ctsRel lab and two distinct VM IDs'
}

$targets = [ordered]@{ 'ctsRel-A' = $ServerVMId; 'ctsRel-B' = $ClientVMId }
$admissionPath = Join-Path $definition.labRoot 'duplex-stress-admission.json'
$admission = [IO.File]::Open($admissionPath, 'OpenOrCreate', 'ReadWrite', 'None')
try {
    foreach ($name in $targets.Keys) {
        $vm = Get-VM -Name $name
        if ($vm.Id -ne $targets[$name] -or $vm.State -ne 'Running') {
            throw "VM identity/state mismatch: $name"
        }
    }

    $credential = Get-CtsStoredCredential -Target $definition.guest.credentialTarget
    foreach ($name in $targets.Keys) {
        if (-not $PSCmdlet.ShouldProcess($name, 'Protect Duplex staging and configure the guest test account')) { continue }
        $session = New-CtsGuestSession -VMName $name -Channel Direct -Credential $credential
        try {
            Invoke-CtsGuestCommand -GuestSession $session -Operation ConfigureDuplexWorker `
                -ArgumentList @($definition.guest.rootPath) -ScriptBlock {
                param([string] $root)
                $ErrorActionPreference = 'Stop'
                $exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
                $configured = & $exe -NoProfile -NonInteractive -Command {
                    $ErrorActionPreference = 'Stop'
                    $before = Get-ExecutionPolicy
                    if ($before -ne 'RemoteSigned') {
                        $explicit = @(Get-ExecutionPolicy -List | Where-Object ExecutionPolicy -ne 'Undefined')
                        if ($before -ne 'Restricted' -or $explicit.Count) {
                            throw "Execution policy '$before' is explicitly configured or unexpected; leaving it unchanged"
                        }
                        Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned -Force
                    }
                    [string]$before
                }
                if ($LASTEXITCODE -ne 0) { throw 'Worker account execution policy setup failed' }
                $effective = & $exe -NoProfile -NonInteractive -Command Get-ExecutionPolicy
                if ($LASTEXITCODE -ne 0 -or $effective -ne 'RemoteSigned') {
                    throw "A fresh worker shell did not pick up RemoteSigned: $effective"
                }

                $rootItem = Get-Item -LiteralPath $root
                if (-not ($rootItem -is [IO.DirectoryInfo]) -or -not $rootItem.Parent) { throw 'Expected a dedicated guest lab directory' }
                for ($entry = $rootItem; $entry; $entry = $entry.Parent) {
                    if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                        throw "Refusing to modify ACLs through a reparse point: $($entry.FullName)"
                    }
                }
                $runs = Join-Path $root 'runs'
                $principals = [Security.AccessControl.AccessControlSections]'Owner, Access'
                $sidType = [Security.Principal.SecurityIdentifier]
                $trusted = @([Security.Principal.WindowsIdentity]::GetCurrent().User.Value,
                    'S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
                $writeMask = [int][Security.AccessControl.FileSystemRights]'Write, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'
                $writeMask = $writeMask -bor 0x50000000
                foreach ($path in $root, $runs) {
                    if ($path -eq $runs -and -not (Test-Path -LiteralPath $runs)) {
                        $null = [IO.Directory]::CreateDirectory($runs)
                    }
                    $item = Get-Item -LiteralPath $path
                    if (-not ($item -is [IO.DirectoryInfo]) -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                        throw "Refusing to modify ACLs on an unsafe staging path: $path"
                    }
                    $aclExt = 'System.IO.FileSystemAclExtensions' -as [type]
                    $acl = if ($aclExt) { $aclExt::GetAccessControl($item, $principals) } else { $item.GetAccessControl($principals) }
                    if ($acl.GetOwner($sidType).Value -notin $trusted) { throw "Untrusted staging owner: $path" }
                    $allowed = @($acl.GetAccessRules($true, $true, $sidType) |
                        Where-Object { $_.AccessControlType -eq 'Allow' -and ($_.FileSystemRights -band $writeMask) -and
                            $_.IdentityReference.Value -notin $trusted })
                    if (@($allowed | Where-Object { $_.IdentityReference.Value -ne 'S-1-5-11' }).Count) {
                        throw "Unexpected writable principal on staging path: $path"
                    }
                    if ($allowed.Count) {
                        $icacls = Join-Path $env:SystemRoot 'System32\icacls.exe'
                        if (@($allowed | Where-Object IsInherited).Count) {
                            $output = & $icacls $path /inheritance:d
                            if ($LASTEXITCODE -ne 0) { throw "Could not protect inherited ACL on $path`: $output" }
                        }
                        $output = & $icacls $path /remove:g '*S-1-5-11'
                        if ($LASTEXITCODE -ne 0) { throw "Could not remove Authenticated Users grant on $path`: $output" }
                    }
                    $actual = Get-Acl -LiteralPath $path
                    if (@($actual.GetAccessRules($true, $true, $sidType) | Where-Object {
                        $_.AccessControlType -eq 'Allow' -and ($_.FileSystemRights -band $writeMask) -and
                        $_.IdentityReference.Value -notin $trusted
                    }).Count) { throw "Staging path remains writable by an untrusted principal: $path" }
                }
                $probe = Join-Path $runs ('duplex-acl-check-' + [guid]::NewGuid().ToString('N'))
                $stream = [IO.FileStream]::new($probe, 'CreateNew', 'ReadWrite', 'None', 4096, 'DeleteOnClose')
                try {
                    $stream.WriteByte(42)
                    $stream.Position = 0
                    if ($stream.ReadByte() -ne 42) { throw 'Staging read/write probe failed' }
                } finally { $stream.Dispose() }
                [pscustomobject]@{
                    Guest = $env:COMPUTERNAME
                    Account = [Security.Principal.WindowsIdentity]::GetCurrent().Name
                    PreviousPolicy = $configured
                    EffectivePolicy = $effective
                    ProtectedRuns = $runs
                }
            }
        } finally { Remove-PSSession -Session $session.Session }
    }
} finally { $admission.Dispose() }
