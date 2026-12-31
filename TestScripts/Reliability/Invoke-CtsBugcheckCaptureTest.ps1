<#
.SYNOPSIS
Deliberate bugcheck and MEMORY.DMP capture test on one lab guest, using Sysinternals NotMyFault (crash 0x01).

.DESCRIPTION
Without -Apply this is read-only for both stages and returns Ready or Blocked with findings.
-Stage Prepare -Apply stages the exe in a guest run folder and verifies the EULA by observation.
-Stage Crash -Apply bugchecks the guest once, supervises reboot recovery with an overall deadline, reads the
dump with cdb and checks bugcheck events and Defender state. It passes only for a dump that cdb reports as covering
the full address space (a Bitmap or legacy Complete dump). Kernel, active and triage dumps, and cdb output that is not
recognized, fail. Evidence goes to
<labRoot>\lab\bugcheck-<yyyyMMddTHHmmssZ>-<vm>. Both -Apply stages are crash-capable: each needs separate
user approval and is never retried automatically. Both plans block unless the VM's ctsReliability-clean
checkpoint is recorded in the ownership journal and the live checkpoint still has the recorded Id.
-SupervisedRecovery is the internal child-process mode and is not run by hand.
-Architecture (amd64 or arm64, default amd64) is the guest architecture: it selects the expected PE machine of the
NotMyFault exe and its metadata.json peMachine, and must match the guest. The debugger is checked against the host
architecture separately (use -DebuggerPath to override the host-selected default cdb path).

.EXAMPLE
.\TestScripts\Reliability\Invoke-CtsBugcheckCaptureTest.ps1 -VMName ctsRel-A -Stage Prepare -NotMyFaultPath C:\ctsReliability\cache\notmyfault\<version>\notmyfaultc64.exe
#>
[CmdletBinding(DefaultParameterSetName = 'Run')]
param(
    [Parameter(ParameterSetName = 'Run')][string]$LabDefinitionPath,
    [Parameter(Mandatory, ParameterSetName = 'Run')][string]$VMName,
    [Parameter(Mandatory, ParameterSetName = 'Run')][string]$NotMyFaultPath,
    [Parameter(Mandatory, ParameterSetName = 'Run')][ValidateSet('Prepare', 'Crash')][string]$Stage,
    [Parameter(ParameterSetName = 'Run')][switch]$Apply,
    [Parameter(ParameterSetName = 'Run')][ValidateRange(60, 1800)][int]$WaitSeconds = 600,
    [Parameter(ParameterSetName = 'Run')][ValidateRange(1, 600)][int]$StepTimeoutSeconds = 600,
    [Parameter(ParameterSetName = 'Run')][ValidateRange(300, 14400)][int]$RecoveryDeadlineSeconds = 3600,
    [Parameter(ParameterSetName = 'Run')][string]$DebuggerPath,
    [Parameter(ParameterSetName = 'Run')][ValidateSet('amd64', 'arm64')][string]$Architecture = 'amd64',
    [Parameter(ParameterSetName = 'Run')][string]$PreviousAttemptReviewed,
    [Parameter(Mandatory, ParameterSetName = 'Supervisor')][switch]$SupervisedRecovery,
    [Parameter(Mandatory, ParameterSetName = 'Supervisor')][string]$EvidenceDirectory
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$modulePath = Join-Path $PSScriptRoot 'CtsReliability.psm1'
if (-not (Get-Module -Name CtsReliability | Where-Object { $_.Path -eq $modulePath })) { Import-Module $modulePath -Force }

if ($SupervisedRecovery) {
    Invoke-CtsBugcheckCaptureTest -SupervisedRecovery -EvidenceDirectory $EvidenceDirectory
    return
}
$definition = if ($LabDefinitionPath) { Get-CtsLabDefinition -Path $LabDefinitionPath } else { Get-CtsLabDefinition }
$arguments = @{} + $PSBoundParameters
$arguments.Remove('LabDefinitionPath')
$arguments.Definition = $definition
$arguments.Credential = Get-CtsStoredCredential -Target $definition.guest.credentialTarget
Invoke-CtsBugcheckCaptureTest @arguments
