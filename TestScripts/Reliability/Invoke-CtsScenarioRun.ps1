<#
.SYNOPSIS
Runs one finite TCP smoke scenario on the lab VMs in approved phases: Review, Firewall, Run, Cleanup.

.DESCRIPTION
Purpose: S16-min scenario runner. Review (default, offline) prints the plan hash, approval digests, argv and
firewall rules. Firewall creates only the absent approved ctsRel rules and plans the test network. Run verifies
firewall and network, stages the pinned Releases\2.0.4.0 ctsTraffic.exe of -Architecture (amd64 default: x64; arm64:
arm64; use the same value in every phase, it is part of the plan), runs each server/client pair
through the connected launch engine, copies the artifacts, judges them and cleans up. Cleanup removes what the
journals of this RunId say was created. Procedure: documents\reliability\scenario-runner.md.
Preconditions: the admin-only runner config; Firewall, Run and Cleanup need an elevated shell and the guest
credential; Firewall and Run also need an enrolled, Idle host and signed approval envelopes. Use the same
-ScenarioPath, -SnapshotPath, -LabPath and -RunId in every phase.
Post-conditions: a changed input changes the plan hash, so old envelopes are refused. Envelopes are consumed
before the change they approve and nothing is retried. Anything that cannot be undone safely is reported, not
removed. Throws when a run is not Succeeded.
#>
[CmdletBinding()]
param(
    [ValidateSet('Review', 'Firewall', 'Run', 'Cleanup')][string]$Phase = 'Review',
    [Parameter(Mandatory)][string]$ScenarioPath,
    [Parameter(Mandatory)][string]$SnapshotPath,
    [string]$LabPath,
    [string]$RunId,
    [string]$FirewallEnvelopePath,
    [string]$NetworkEnvelopePath,
    [string]$BinaryStageEnvelopePath,
    [string]$RunEnvelopePath,
    [string]$NetworkPlanPath,
    [string]$NetworkPlanSha256,
    [ValidateSet('amd64', 'arm64')][string]$Architecture = 'amd64'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$modulePath = Join-Path $PSScriptRoot 'CtsReliability.psm1'
if (-not (Get-Module -Name CtsReliability | Where-Object { $_.Path -eq $modulePath })) {
    Import-Module $modulePath -Force
}
if (-not $RunId) {
    if ($Phase -ne 'Review') { throw "-Phase $Phase requires the -RunId used for Review." }
    $RunId = [guid]::NewGuid().ToString('D')
}
if (-not $LabPath) { $LabPath = Join-Path $PSScriptRoot 'lab.v1.json' }

$arguments = @{
    Phase = $Phase; ScenarioPath = $ScenarioPath; SnapshotPath = $SnapshotPath; LabPath = $LabPath; RunId = $RunId
    FirewallEnvelopePath = $FirewallEnvelopePath; NetworkEnvelopePath = $NetworkEnvelopePath
    BinaryEnvelopePath = $BinaryStageEnvelopePath; RunEnvelopePath = $RunEnvelopePath
    NetworkPlanPath = $NetworkPlanPath; NetworkPlanSha256 = $NetworkPlanSha256; Architecture = $Architecture
}
$result = & (Get-Module CtsReliability | Where-Object { $_.Path -eq $modulePath }) {
    param($p) Invoke-CtsScenarioRunner @p
} $arguments
$result
if ($Phase -eq 'Run' -and $result.verdict -cne 'Succeeded') {
    throw "Scenario run is $($result.verdict); see '$($result.summaryPath)'."
}
