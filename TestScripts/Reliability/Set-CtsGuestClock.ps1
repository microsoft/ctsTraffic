<#
.SYNOPSIS
Plans UTC alignment for all declared lab guests, or applies/rechecks an approved plan.

.DESCRIPTION
The default operation is read-only and creates a hashed identity-and-tolerance plan.
Clock changes require -Apply, that plan, its SHA-256, an identical explicit tolerance,
and an evidence path. -PreTrafficCheck is read-only and must be run immediately before
traffic. An interrupted apply is unknown and the plan's durable claim prevents retry.
#>
[CmdletBinding()]
param(
    [string]$LabDefinitionPath,
    [string]$PlanPath,
    [string]$ApprovedPlanSha256,
    [Parameter(Mandatory)][ValidateRange(1, 300000)][int]$ToleranceMilliseconds,
    [string]$EvidencePath,
    [switch]$Apply,
    [switch]$PreTrafficCheck,
    [ValidateRange(1, 600)][int]$TimeoutSeconds = 60,
    [ValidateRange(1, 300)][int]$StabilityDelaySeconds = 30
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$modulePath = Join-Path $PSScriptRoot 'CtsReliability.psm1'
if (-not (Get-Module -Name CtsReliability | Where-Object { $_.Path -eq $modulePath })) {
    Import-Module $modulePath -Force
}
if ($Apply -and $PreTrafficCheck) { throw 'Choose either -Apply or -PreTrafficCheck, not both.' }

$definition = if ($LabDefinitionPath) { Get-CtsLabDefinition -Path $LabDefinitionPath } else { Get-CtsLabDefinition }
if ($Apply -or $PreTrafficCheck) {
    if (-not $PlanPath -or -not $ApprovedPlanSha256 -or -not $EvidencePath) {
        throw '-Apply and -PreTrafficCheck require -PlanPath, -ApprovedPlanSha256, and -EvidencePath.'
    }
    if ($Apply) {
        $result = Set-CtsGuestClock -Definition $definition -PlanPath $PlanPath `
            -ApprovedPlanSha256 $ApprovedPlanSha256 -ToleranceMilliseconds $ToleranceMilliseconds `
            -EvidencePath $EvidencePath -TimeoutSeconds $TimeoutSeconds `
            -StabilityDelaySeconds $StabilityDelaySeconds -Apply
    } else {
        $result = Test-CtsGuestClock -Definition $definition -PlanPath $PlanPath `
            -ApprovedPlanSha256 $ApprovedPlanSha256 -ToleranceMilliseconds $ToleranceMilliseconds `
            -EvidencePath $EvidencePath -TimeoutSeconds $TimeoutSeconds
    }
    $result
    if ($result.status -ne 'Ready') { throw "Clock operation is $($result.status); block traffic and inspect '$EvidencePath'." }
    return
}
if ($ApprovedPlanSha256 -or $EvidencePath) {
    throw 'Approval and evidence parameters are only valid with -Apply or -PreTrafficCheck.'
}
$plan = Get-CtsGuestClockPlan -Definition $definition -ToleranceMilliseconds $ToleranceMilliseconds -TimeoutSeconds $TimeoutSeconds
Save-CtsGuestClockPlan -Plan $plan -Path $PlanPath
