<#
.SYNOPSIS
Plans test-NIC addressing and external isolation for one address family, or applies/verifies an approved plan.

.DESCRIPTION
The default operation is read-only: it observes the host and every declared lab VM, evaluates the
isolation rules and writes a hashed plan. Guest changes require -Apply with that plan, its SHA-256 and a
new evidence (journal) path. -Verify is read-only and writes new evidence; run it before and after every
traffic run. The host is never changed. An interrupted apply is Unknown; recover by re-planning or by
restoring a guest checkpoint. Needs Hyper-V Administrators for PowerShell Direct and Hyper-V queries.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('IPv4', 'IPv6')][string]$AddressFamily,
    [string]$LabDefinitionPath,
    [string]$PlanPath,
    [string]$ApprovedPlanSha256,
    [string]$EvidencePath,
    [switch]$Apply,
    [switch]$Verify,
    [ValidateRange(1, 600)][int]$TimeoutSeconds = 120
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$modulePath = Join-Path $PSScriptRoot 'CtsReliability.psm1'
if (-not (Get-Module -Name CtsReliability | Where-Object { $_.Path -eq $modulePath })) {
    Import-Module $modulePath -Force
}
if ($Apply -and $Verify) { throw 'Choose either -Apply or -Verify, not both.' }

$definition = if ($LabDefinitionPath) { Get-CtsLabDefinition -Path $LabDefinitionPath } else { Get-CtsLabDefinition }
if ($Apply) {
    if (-not $PlanPath -or -not $ApprovedPlanSha256 -or -not $EvidencePath) {
        throw '-Apply requires -PlanPath, -ApprovedPlanSha256, and -EvidencePath.'
    }
    $result = Set-CtsTestNetwork -Definition $definition -AddressFamily $AddressFamily -PlanPath $PlanPath `
        -ApprovedPlanSha256 $ApprovedPlanSha256 -EvidencePath $EvidencePath -TimeoutSeconds $TimeoutSeconds -Apply
    $result
    if ($result.Status -ne 'Ready') { throw "Test network apply is $($result.Status); block traffic and inspect '$EvidencePath'." }
    return
}
if ($Verify) {
    if (-not $EvidencePath) { throw '-Verify requires -EvidencePath.' }
    if ($PlanPath -or $ApprovedPlanSha256) { throw 'Plan and approval parameters are not valid with -Verify.' }
    $result = Test-CtsTestNetwork -Definition $definition -AddressFamily $AddressFamily -EvidencePath $EvidencePath `
        -TimeoutSeconds $TimeoutSeconds
    $result
    if ($result.status -ne 'Ready') { throw "Test network is $($result.status); block traffic and inspect '$EvidencePath'." }
    return
}
if ($ApprovedPlanSha256 -or $EvidencePath) {
    throw 'Approval and evidence parameters are only valid with -Apply or -Verify.'
}
$plan = Get-CtsTestNetworkPlan -Definition $definition -AddressFamily $AddressFamily -TimeoutSeconds $TimeoutSeconds
Save-CtsTestNetworkPlan -Plan $plan -Path $PlanPath