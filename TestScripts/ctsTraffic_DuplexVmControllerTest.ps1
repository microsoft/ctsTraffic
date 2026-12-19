# Offline controller regression test; replace lab access with deterministic receipts.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'ctsTraffic_DuplexVm.ps1') -Library

function Update-VmController {}
function Import-VmLabHelpers {}
function Assert-ProtectedPath {}
function Assert-VmIdentity {}
function Get-CtsStoredCredential { param($Target) 'test-credential' }
function Get-VmBuildInputs {
    @{ Release = @{ exe = @{ path = $PSCommandPath; sha256 = 'test' }; pdb = @{ path = $PSCommandPath; sha256 = 'test' } } }
}
function New-CtsGuestSession { param($VMName, $Channel, $Credential) @{ Session = 'test-session' } }
function Remove-PSSession { param($Session, $ErrorAction) }
function Invoke-CtsGuestCommand {
    param($GuestSession, $Operation, $ArgumentList, $ScriptBlock)
    if ($Operation -eq 'WorkerPrerequisites') { 'RemoteSigned' }
}
function Copy-CtsToGuest { param($GuestSession, $Path, $Destination) }
function Get-VmGuestObservation { [pscustomobject]@{ Boot = 'boot'; GuestUtc = '2026-01-01T00:00:00Z' } }
function Invoke-VmLeaseRehearsal {}
function Write-VmJson {
    param($Path, $Value)
    if ($Path -like '*completed-runs.json') { $script:journal = @($Value.Runs) }
}
function Wait-VmListener {}
function Wait-VmRowActivity { $true }
function Get-ConnectionBudget { 1 }
function Get-EpochLimit { [pscustomobject]@{ DeadlineMs = 7000 } }

function Start-VmWorker {
    param($Endpoint, $Lane, $Case, $Role, $Budget, $LimitMs, $Baseline, $HardMs, $ServerWorkerId)
    $state = [pscustomobject]@{ State = 'Running'; Crash = $false; Reason = ''; Cleanup = 'UNKNOWN'; Dump = 'NOT_REQUIRED' }
    $worker = @{ Id = $Role; Role = $Role; Endpoint = $Endpoint; Last = $state
        HeartbeatClock = [Diagnostics.Stopwatch]::new(); RenewalIntervalMs = 5000; ProductObserved = $true; Collected = $null }
    $script:rowWorkers.Add($worker)
    $script:allWorkers.Add($worker)
    return $worker
}

function Invoke-VmHeartbeat {
    param($Worker, [switch] $Stop, [switch] $Withhold, [switch] $TimedOut)
    if ($script:rowWorkers.Count -ge 2 -or $Stop) {
        if ($script:hold -and $script:controllerPhase -eq 'Baseline' -and $script:controllerRow -eq 2 -and $Worker.Role -eq 'client') {
            throw 'PowerShell Direct disconnected'
        }
        $crash = $script:controllerPhase -eq 'Baseline' -and $script:controllerRow -eq 2 -and $Worker.Role -eq 'client'
        $Worker.Last = [pscustomobject]@{
            State = $(if ($crash) { 'Failed' } else { 'Exited' })
            Crash = $crash; Reason = $(if ($crash) { 'Crash or debugger stop' } else { '' }); Cleanup = 'CONFIRMED'
            Dump = $(if ($crash) { 'COLLECTED' } else { 'NOT_REQUIRED' })
        }
    }
    return $Worker.Last
}

function Receive-VmWorker { param($Worker) $Worker.Last }
function Test-VmRowEvidence {
    param($Case, $Baseline, $Count, $Workers)
    if ($Case.Row -eq 1 -and $script:controllerPhase -eq 'Baseline') { throw 'Control counts/bytes/errors invalid' }
    [pscustomobject]@{ Result = 'PASS'; Cleanup = 'CONFIRMED'; Dump = 'NOT_REQUIRED'; Row = $Case.Row; Baseline = $Baseline }
}
function Assert-VmBoot {
    if ($script:hold -and $script:controllerPhase -eq 'Baseline' -and $script:controllerRow -eq 2) {
        throw 'Guest boot identity changed: ctsRel-A'
    }
}
function Get-VmGuestIncidents {
    if ($script:hold) { [pscustomobject]@{ VM = 'ctsRel-B'; VmId = 'b'; Kind = 'BUGCHECK' } }
}

$matrix = @(1..6 | ForEach-Object { [pscustomobject]@{ Row = $_; Fault = 'mismatch' } })
$Mode = 'All'; $Row = '1,2,3,4,5,6'; $StartupSeconds = 1; $DurationSeconds = 2; $DrainSeconds = 1
$BaselineConnections = 1; $BaselineIterations = 1; $BaselineTimeoutSeconds = 2; $DumpGraceSeconds = 1
$WatchdogSeconds = 1; $Connections = 1; $ClientInstances = 1; $Seed = 42
$request = [pscustomobject]@{
    Flavors = @('Release'); RunRoot = $PSScriptRoot; RunId = 'test'
    Definition = [pscustomobject]@{ namePrefix = 'ctsRel'; guest = @{ credentialTarget = 'test'; rootPath = $PSScriptRoot } }
    Options = [pscustomobject]@{ ServerVMId = 'a'; ClientVMId = 'b'; Debugger = 'debugger'
        ExpectedDebuggerSha256 = 'test'; ExpectedVerifierFlags = 0; MinFreeGiB = 1; Preflight = $false }
    Harness = $PSCommandPath; PeerHelper = $PSCommandPath; Helper = $PSCommandPath
}

$script:hold = $false
$result = Invoke-VmController
if ($result.Result -ne 'FAIL' -or $result.ExitCode -ne 1 -or $result.Runs.Count -ne 13 -or $result.Dump -ne 'COLLECTED' -or
    $result.Runs[0].Phase -ne 'Smoke' -or
    $result.Runs[1].Result -ne 'FAIL' -or $result.Runs[2].Dump -ne 'COLLECTED' -or $result.Runs[7].Phase -ne 'Failure' -or
    $script:journal.Count -ne 13) {
    throw ('The suite did not continue after an unexpected result and a product crash: ' + ($result | ConvertTo-Json -Depth 6 -Compress))
}
if (($result | ConvertTo-Json -Depth 8) -match '"Reason"\s*:') { throw 'Unexpected Reason field in the results' }

$script:hold = $true
$stopVmRow = ${function:Stop-VmRow}
function Stop-VmRow {
    param([switch] $TimedOut)
    if ($script:controllerPhase -eq 'Baseline' -and $script:controllerRow -eq 2) { return $false }
    & $stopVmRow -TimedOut:$TimedOut
}
$result = Invoke-VmController
if ($result.Result -ne 'UNKNOWN' -or $result.ExitCode -ne 3 -or $result.Runs.Count -ne 3 -or $result.StoppedAt.Row -ne 2 -or
    $result.GuestIncidents[0].Kind -ne 'BUGCHECK' -or ($result.GuestIncidents[0].InterruptedWorkerIds -join ',') -ne 'client' -or
    $result.StopReason -notmatch 'Guest hold') {
    throw ('The suite did not hold after the guest bugcheck: ' + ($result | ConvertTo-Json -Depth 6 -Compress))
}
