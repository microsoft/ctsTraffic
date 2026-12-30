<#
.SYNOPSIS
Plans test-NIC addressing and external isolation for one address family, or applies/verifies an approved plan.

.DESCRIPTION
Purpose: plan (default), apply (-Apply) or verify (-Verify) the lab test-NIC addressing: N addresses per test
NIC and family (up to 24 IPv4 / 64 IPv6), external isolation (G1-G5, I6) and per-pair reachability.
Preconditions: the default and -Verify operations are read-only: they observe the host and every declared lab
VM. Guest changes require -Apply with a plan/2 file, its SHA-256 and a new evidence (journal) path; the plan
is refused when any observed state, the address plan or the host differs from it, and on a Hyper-V host the
guest-side guard refuses (there is no override). -AddressFamily Both is valid only with -Verify. -Mesh
checks every source address against every peer address (default: address k to address k). Needs Hyper-V
Administrators for PowerShell Direct and Hyper-V queries.
Post-conditions: plan and verify write new files and never overwrite; apply changes only the guest test-NIC
addresses (and planned GR1); the host is never changed. An interrupted apply is Unknown; recover by
re-planning or by restoring a guest checkpoint. Run -Verify before and after every traffic run.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('IPv4', 'IPv6', 'Both')][string]$AddressFamily,
    [string]$LabDefinitionPath,
    [string]$PlanPath,
    [string]$ApprovedPlanSha256,
    [string]$EvidencePath,
    [switch]$Apply,
    [switch]$Verify,
    [switch]$Mesh,
    [ValidateRange(1, 600)][int]$TimeoutSeconds = 120
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$modulePath = Join-Path $PSScriptRoot 'CtsReliability.psm1'
if (-not (Get-Module -Name CtsReliability | Where-Object { $_.Path -eq $modulePath })) {
    Import-Module $modulePath -Force
}
if ($Apply -and $Verify) { throw 'Choose either -Apply or -Verify, not both.' }
if ($AddressFamily -ieq 'Both' -and -not $Verify) { throw '-AddressFamily Both is valid only with -Verify; plan and apply take IPv4 or IPv6.' }
if ($Mesh -and -not ($Apply -or $Verify)) { throw '-Mesh is only valid with -Apply or -Verify.' }

$definition = if ($LabDefinitionPath) { Get-CtsLabDefinition -Path $LabDefinitionPath } else { Get-CtsLabDefinition }
if ($Apply) {
    if (-not $PlanPath -or -not $ApprovedPlanSha256 -or -not $EvidencePath) {
        throw '-Apply requires -PlanPath, -ApprovedPlanSha256, and -EvidencePath.'
    }
    $result = Set-CtsTestNetwork -Definition $definition -AddressFamily $AddressFamily -PlanPath $PlanPath `
        -ApprovedPlanSha256 $ApprovedPlanSha256 -EvidencePath $EvidencePath -TimeoutSeconds $TimeoutSeconds -Apply -Mesh:$Mesh
    $result
    if ($result.Status -ne 'Ready') { throw "Test network apply is $($result.Status); block traffic and inspect '$EvidencePath'." }
    return
}
if ($Verify) {
    if (-not $EvidencePath) { throw '-Verify requires -EvidencePath.' }
    if ($PlanPath -or $ApprovedPlanSha256) { throw 'Plan and approval parameters are not valid with -Verify.' }
    $result = Test-CtsTestNetwork -Definition $definition -AddressFamily $AddressFamily -EvidencePath $EvidencePath `
        -TimeoutSeconds $TimeoutSeconds -Mesh:$Mesh
    $result
    if ($result.status -ne 'Ready') { throw "Test network is $($result.status); block traffic and inspect '$EvidencePath'." }
    return
}
if ($ApprovedPlanSha256 -or $EvidencePath) {
    throw 'Approval and evidence parameters are only valid with -Apply or -Verify.'
}
$plan = Get-CtsTestNetworkPlan -Definition $definition -AddressFamily $AddressFamily -TimeoutSeconds $TimeoutSeconds
Save-CtsTestNetworkPlan -Plan $plan -Path $PlanPath