<#
.SYNOPSIS
Checks UTC alignment for all declared lab guests, or plans/applies a legacy correction.

.DESCRIPTION
The default operation is read-only and creates a hashed identity-and-tolerance plan.
Clock changes require -Apply, that plan, its SHA-256, an identical explicit tolerance,
and an evidence path. For normal use, run -PreTrafficCheck with an explicit tolerance
of 1000 ms and a fresh evidence path immediately before traffic; no plan or apply
is required. This selects the read-only Baseline policy: timing-only unavailable
measurements warn, confirmed offsets outside +/-1000 ms block, and identity,
configuration, transport and evidence failures still block or remain unknown.
Supplying both plan and approval hash selects the legacy check, which requires a
matching Ready apply claim and blocks on unresolved claims. The normal check
does not consult apply claims. Both checks use the shared lab operation lock.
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
if ($PreTrafficCheck) {
    if (-not $EvidencePath) { throw '-PreTrafficCheck requires -EvidencePath.' }
    if ($PSBoundParameters.ContainsKey('PlanPath') -or $PSBoundParameters.ContainsKey('ApprovedPlanSha256')) {
        if (-not $PlanPath -or -not $ApprovedPlanSha256) {
            throw 'Legacy -PreTrafficCheck requires both -PlanPath and -ApprovedPlanSha256; omit both for validation only.'
        }
    }
}

$definition = if ($LabDefinitionPath) { Get-CtsLabDefinition -Path $LabDefinitionPath } else { Get-CtsLabDefinition }
if ($Apply -or $PreTrafficCheck) {
    if ($Apply) {
        if (-not $PlanPath -or -not $ApprovedPlanSha256 -or -not $EvidencePath) {
            throw '-Apply and -PreTrafficCheck require -PlanPath, -ApprovedPlanSha256, and -EvidencePath.'
        }
        $result = Set-CtsGuestClock -Definition $definition -PlanPath $PlanPath `
            -ApprovedPlanSha256 $ApprovedPlanSha256 -ToleranceMilliseconds $ToleranceMilliseconds `
            -EvidencePath $EvidencePath -TimeoutSeconds $TimeoutSeconds `
            -StabilityDelaySeconds $StabilityDelaySeconds -Apply
    } else {
        $approval = @{}
        if ($PlanPath) { $approval = @{ PlanPath = $PlanPath; ApprovedPlanSha256 = $ApprovedPlanSha256 } }
        else { $approval.Policy = 'Baseline' }
        $result = Test-CtsGuestClock @approval -Definition $definition -ToleranceMilliseconds $ToleranceMilliseconds `
            -EvidencePath $EvidencePath -TimeoutSeconds $TimeoutSeconds
    }
    $result
    if ($result.status -notin @('Ready', 'ReadyWithWarnings')) { throw "Clock operation is $($result.status); block traffic and inspect '$EvidencePath'." }
    if ($result.status -eq 'ReadyWithWarnings') { Write-Warning "Baseline clock timing has warnings; inspect '$EvidencePath'. Unavailable alignment is not successful alignment." }
    return
}
if ($ApprovedPlanSha256 -or $EvidencePath) {
    throw 'Approval and evidence parameters are only valid with -Apply or -PreTrafficCheck.'
}
$plan = Get-CtsGuestClockPlan -Definition $definition -ToleranceMilliseconds $ToleranceMilliseconds -TimeoutSeconds $TimeoutSeconds
Save-CtsGuestClockPlan -Plan $plan -Path $PlanPath
