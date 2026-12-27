<#
Purpose:
    Dot-sourced helper library loaded by `CtsReliability.psm1` providing offline
    G1B snapshot bundle validation/normalization, fixed-interval idle noise
    scheduling, quiescence evaluation, and OLS leak series analysis.

Preconditions:
    - Windows PowerShell 5.1 or PowerShell 7+ on Windows under
      `Set-StrictMode -Version Latest`, dot-sourced alongside sibling helpers in
      `CtsReliability.psm1` (uses `Get-CtsPropValue` and `Test-CtsEvidenceMap`).
    - Callers supply monotonic millisecond clock (`GetElapsedMs`), wait
      (`WaitMs`), probe, and capture scriptblocks; performs no live VM I/O.

Post-conditions:
    - Defines `New-CtsG1bSnapshotBundle`, `Invoke-CtsG1bIdleNoiseSchedule`,
      `Test-CtsG1bQuiescence`, `Get-CtsG1bLeakSeriesAnalysis`, and supporting
      helpers in module scope without executing side effects on import.
    - Returns structured fail-closed results (`IntervalOverrun`, `CaptureOverrun`,
      `CaptureFailed`, `HealthFailed`, `BudgetExhausted`, `WatchdogExpired`)
      without modifying disk or system state.
#>
# Offline G1B snapshot bundle builder, idle noise scheduler, quiescence evaluator, and leak series analysis.
# Compatible with Windows PowerShell 5.1 and PowerShell 7 under Set-StrictMode -Version Latest.

function Test-CtsG1bSignedInteger($Value) {
    ($Value -is [int] -or $Value -is [long])
}

function Test-CtsG1bFiniteNumber($Value) {
    if ($Value -is [int] -or $Value -is [long] -or $Value -is [decimal]) { return $true }
    if ($Value -is [double] -or $Value -is [single]) {
        return -not [double]::IsNaN([double]$Value) -and -not [double]::IsInfinity([double]$Value)
    }
    return $false
}

function Read-CtsG1bMonotonicMs {
    param(
        [Parameter(Mandatory)][scriptblock]$GetElapsedMs,
        $PreviousMs,
        [Parameter(Mandatory)][string]$Context
    )
    $raw = & $GetElapsedMs
    if (-not (Test-CtsG1bNonnegativeInteger $raw)) {
        throw "$Context clock must return a nonnegative integer millisecond value."
    }
    [long]$current = $raw
    if ($null -ne $PreviousMs -and $current -lt [long]$PreviousMs) {
        throw "$Context observed a non-monotonic clock jump ($current < $PreviousMs)."
    }
    return $current
}

function Read-CtsG1bIntegerCategory {
    param(
        $InputMap,
        [Parameter(Mandatory)][string]$CategoryName,
        [Parameter(Mandatory)][string[]]$Fields,
        [string[]]$PositiveFields = @(),
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$ErrorList
    )
    if ($null -eq $InputMap) {
        return @{ value = $null; status = 'Missing' }
    }
    if (-not (Test-CtsEvidenceMap $InputMap)) {
        $ErrorList.Add("$CategoryName must be an object or hashtable.")
        return @{ value = $null; status = 'Missing' }
    }
    $out = [ordered]@{}
    $validCount = 0
    foreach ($field in $Fields) {
        $raw = Get-CtsPropValue $InputMap $field
        if ($null -eq $raw) {
            $out[$field] = $null
            continue
        }
        $isPositiveOnly = $field -cin $PositiveFields
        if ((Test-CtsG1bNonnegativeInteger $raw) -and (-not $isPositiveOnly -or [long]$raw -gt 0L)) {
            $out[$field] = [long]$raw
            $validCount++
        } else {
            $out[$field] = $null
            $ErrorList.Add("Invalid $CategoryName.$field value.")
        }
    }
    $status = if ($validCount -eq $Fields.Count) { 'Complete' }
        elseif ($validCount -gt 0) { 'Partial' }
        else { 'Missing' }
    return @{ value = [pscustomobject]$out; status = $status }
}

function Get-CtsG1bHealthFailure {
    param($HealthCheck, [long]$ElapsedMs)
    if ($null -eq $HealthCheck) { return $null }
    $res = & $HealthCheck $ElapsedMs
    if ($null -eq $res) { return $null }
    if (-not (Test-CtsEvidenceMap $res)) {
        throw 'G1B health check must return an object or hashtable.'
    }
    $rebooted = Get-CtsPropValue $res 'rebooted'
    $crashed = Get-CtsPropValue $res 'crashed'
    $detail = Get-CtsPropValue $res 'detail'
    if ($rebooted -is [bool] -and $rebooted) {
        return [pscustomobject]@{
            kind = 'RebootDetected'
            detail = if ($detail -is [string] -and -not [string]::IsNullOrWhiteSpace($detail)) { $detail } else { 'Endpoint reboot detected.' }
        }
    }
    if ($crashed -is [bool] -and $crashed) {
        return [pscustomobject]@{
            kind = 'EndpointCrash'
            detail = if ($detail -is [string] -and -not [string]::IsNullOrWhiteSpace($detail)) { $detail } else { 'Endpoint crash detected.' }
        }
    }
    return $null
}

function New-CtsG1bSnapshotBundle {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$CapturePoint,
        [Parameter(Mandatory)][string]$DeviceId,
        [Parameter(Mandatory)][string]$Role,
        [Parameter(Mandatory)]$ElapsedMs,
        $BootId = $null,
        $Quiescence = $null,
        $PoolTags = $null,
        $PoolTotals = $null,
        $SystemMemory = $null,
        $SystemObjects = $null,
        $ServerProcess = $null,
        $NetworkState = $null,
        $CumulativeWork = $null,
        [string[]]$Errors = @()
    )

    if ($CapturePoint -cnotin @('Noise0', 'Noise1', 'Noise2', 'S0', 'S1', 'S2', 'S3', 'S4', 'S5', 'PostCooldown')) {
        throw 'Invalid G1B snapshot capture point.'
    }
    if ($DeviceId -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\z') {
        throw 'Invalid G1B snapshot device identifier.'
    }
    if ($Role -cnotin @('server', 'client')) {
        throw 'Invalid G1B snapshot role.'
    }
    if (-not (Test-CtsG1bNonnegativeInteger $ElapsedMs)) {
        throw 'G1B snapshot elapsedMs must be a nonnegative integer.'
    }

    $bootIdValue = $null
    $bootIdStatus = 'Missing'
    if ($null -ne $BootId) {
        if ($BootId -isnot [string] -or $BootId -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\z') {
            throw 'Invalid G1B snapshot bootId.'
        }
        $bootIdValue = $BootId
        $bootIdStatus = 'Present'
    }

    $errorList = [System.Collections.Generic.List[string]]::new()
    foreach ($err in @($Errors)) {
        if ($null -ne $err -and -not [string]::IsNullOrWhiteSpace($err)) {
            $errorList.Add([string]$err)
        }
    }

    $isSPoint = $CapturePoint -cmatch '\AS[0-5]\z'
    $quiescenceStatus = 'NotApplicable'
    $quiescent = $null
    $quiescenceObj = $null
    if ($isSPoint) {
        if ($null -eq $Quiescence) {
            $quiescenceStatus = 'Missing'
        } elseif (-not (Test-CtsEvidenceMap $Quiescence)) {
            $quiescenceStatus = 'NotQuiescent'
            $quiescent = $false
            $errorList.Add('quiescence must be an object or hashtable.')
        } else {
            $qFlag = Get-CtsPropValue $Quiescence 'quiescent'
            $qStatus = Get-CtsPropValue $Quiescence 'status'
            $qElapsed = Get-CtsPropValue $Quiescence 'elapsedMs'
            $qReason = Get-CtsPropValue $Quiescence 'reason'
            if ($qFlag -is [bool] -and $qFlag) {
                $quiescenceStatus = 'Quiescent'
                $quiescent = $true
            } else {
                $quiescenceStatus = 'NotQuiescent'
                $quiescent = $false
            }
            $quiescenceObj = [pscustomobject][ordered]@{
                quiescent = $quiescent
                status    = if ($qStatus -is [string] -and -not [string]::IsNullOrWhiteSpace($qStatus)) { $qStatus } else { $quiescenceStatus }
                elapsedMs = if (Test-CtsG1bNonnegativeInteger $qElapsed) { [long]$qElapsed } else { $null }
                reason    = if ($qReason -is [string] -and -not [string]::IsNullOrWhiteSpace($qReason)) { $qReason } else { $null }
            }
        }
    }

    # Pool tags: keep valid rows sorted by Tag; record malformed or duplicate rows in errors.
    $validTags = [System.Collections.Generic.List[object]]::new()
    $poolTagsStatus = 'Missing'
    if ($null -ne $PoolTags) {
        $seenTags = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $hasInvalidTag = $false
        $rawRows = @($PoolTags)
        for ($i = 0; $i -lt $rawRows.Count; $i++) {
            $row = $rawRows[$i]
            if (-not (Test-CtsEvidenceMap $row)) {
                $hasInvalidTag = $true
                $errorList.Add("Malformed pool tag row at index $i.")
                continue
            }
            $tag = Get-CtsPropValue $row 'Tag'
            if ($tag -isnot [string] -or [string]::IsNullOrWhiteSpace($tag)) {
                $hasInvalidTag = $true
                $errorList.Add("Invalid pool tag name at index $i.")
                continue
            }
            $pAllocs = Get-CtsPropValue $row 'PagedAllocs'
            $pFrees = Get-CtsPropValue $row 'PagedFrees'
            $pDiff = Get-CtsPropValue $row 'PagedDiff'
            $pUsed = Get-CtsPropValue $row 'PagedUsed'
            $npAllocs = Get-CtsPropValue $row 'NonPagedAllocs'
            $npFrees = Get-CtsPropValue $row 'NonPagedFrees'
            $npDiff = Get-CtsPropValue $row 'NonPagedDiff'
            $npUsed = Get-CtsPropValue $row 'NonPagedUsed'
            $rowValid = (Test-CtsG1bNonnegativeInteger $pAllocs) -and
                (Test-CtsG1bNonnegativeInteger $pFrees) -and
                (Test-CtsG1bSignedInteger $pDiff) -and
                (Test-CtsG1bNonnegativeInteger $pUsed) -and
                (Test-CtsG1bNonnegativeInteger $npAllocs) -and
                (Test-CtsG1bNonnegativeInteger $npFrees) -and
                (Test-CtsG1bSignedInteger $npDiff) -and
                (Test-CtsG1bNonnegativeInteger $npUsed)
            if (-not $rowValid) {
                $hasInvalidTag = $true
                $errorList.Add("Malformed pool tag metrics for '$tag' at index $i.")
                continue
            }
            if (-not $seenTags.Add($tag)) {
                $hasInvalidTag = $true
                $errorList.Add("Duplicate pool tag '$tag' at index $i.")
                continue
            }
            $validTags.Add([pscustomobject][ordered]@{
                Tag            = $tag
                PagedAllocs    = [long]$pAllocs
                PagedFrees     = [long]$pFrees
                PagedDiff      = [long]$pDiff
                PagedUsed      = [long]$pUsed
                NonPagedAllocs = [long]$npAllocs
                NonPagedFrees  = [long]$npFrees
                NonPagedDiff   = [long]$npDiff
                NonPagedUsed   = [long]$npUsed
            })
        }
        $poolTagsStatus = if ($validTags.Count -eq 0) { 'Missing' }
            elseif ($hasInvalidTag) { 'Partial' }
            else { 'Complete' }
    }
    [object[]]$sortedTags = if ($validTags.Count -gt 0) {
        @($validTags.ToArray() | Sort-Object -CaseSensitive -Property Tag)
    } else { @() }

    $poolTotalsRes = Read-CtsG1bIntegerCategory -InputMap $PoolTotals -CategoryName 'poolTotals' `
        -Fields @('pagedBytes', 'nonPagedBytes') -ErrorList $errorList
    $systemMemoryRes = Read-CtsG1bIntegerCategory -InputMap $SystemMemory -CategoryName 'systemMemory' `
        -Fields @('committedBytes', 'availableBytes') -ErrorList $errorList
    $systemObjectsRes = Read-CtsG1bIntegerCategory -InputMap $SystemObjects -CategoryName 'systemObjects' `
        -Fields @('handleCount', 'processCount', 'threadCount') -ErrorList $errorList

    $serverProcessObj = $null
    $serverProcessStatus = 'NotApplicable'
    if ($Role -ceq 'server') {
        $spRes = Read-CtsG1bIntegerCategory -InputMap $ServerProcess -CategoryName 'serverProcess' `
            -Fields @('pid', 'privateBytes', 'workingSetBytes', 'handleCount', 'threadCount') `
            -PositiveFields @('pid') -ErrorList $errorList
        $serverProcessObj = $spRes.value
        $serverProcessStatus = $spRes.status
    }

    $networkObj = $null
    $networkStatus = 'Missing'
    if ($null -ne $NetworkState) {
        if (-not (Test-CtsEvidenceMap $NetworkState)) {
            $errorList.Add('networkState must be an object or hashtable.')
        } else {
            $rawResidual = Get-CtsPropValue $NetworkState 'residualNonListenerTestPortCount'
            $residualValid = $false
            $residualVal = $null
            if ($null -ne $rawResidual) {
                if (Test-CtsG1bNonnegativeInteger $rawResidual) {
                    $residualVal = [long]$rawResidual
                    $residualValid = $true
                } else {
                    $errorList.Add('Invalid networkState.residualNonListenerTestPortCount value.')
                }
            }

            $rawTcpStates = Get-CtsPropValue $NetworkState 'tcpStates'
            $tcpStatesObj = $null
            $tcpStatesPresent = $false
            $tcpStatesInvalid = $false
            $validStateCount = 0
            if ($null -ne $rawTcpStates) {
                if (-not (Test-CtsEvidenceMap $rawTcpStates)) {
                    $tcpStatesInvalid = $true
                    $errorList.Add('networkState.tcpStates must be an object or hashtable.')
                } else {
                    $tcpStatesPresent = $true
                    $stateMap = [ordered]@{}
                    [object[]]$stateKeys = if ($rawTcpStates -is [System.Collections.IDictionary]) {
                        @($rawTcpStates.Keys | Sort-Object -CaseSensitive)
                    } else {
                        @($rawTcpStates.PSObject.Properties | ForEach-Object { $_.Name } | Sort-Object -CaseSensitive)
                    }
                    foreach ($sk in $stateKeys) {
                        if ($sk -isnot [string] -or [string]::IsNullOrWhiteSpace($sk)) {
                            $tcpStatesInvalid = $true
                            $errorList.Add('Invalid networkState.tcpStates key.')
                            continue
                        }
                        $sv = Get-CtsPropValue $rawTcpStates $sk
                        if (Test-CtsG1bNonnegativeInteger $sv) {
                            $stateMap[$sk] = [long]$sv
                            $validStateCount++
                        } else {
                            $stateMap[$sk] = $null
                            $tcpStatesInvalid = $true
                            $errorList.Add("Invalid networkState.tcpStates.$sk value.")
                        }
                    }
                    $tcpStatesObj = [pscustomobject]$stateMap
                }
            }

            $networkObj = [pscustomobject][ordered]@{
                tcpStates                        = $tcpStatesObj
                residualNonListenerTestPortCount = $residualVal
            }
            $networkStatus = if ($residualValid -and $tcpStatesPresent -and -not $tcpStatesInvalid) { 'Complete' }
                elseif ($residualValid -or $validStateCount -gt 0 -or ($tcpStatesPresent -and -not $tcpStatesInvalid)) { 'Partial' }
                else { 'Missing' }
        }
    }

    $cumulativeWorkObj = $null
    $cumulativeWorkStatus = 'NotApplicable'
    if ($isSPoint -or $null -ne $CumulativeWork) {
        $cwRes = Read-CtsG1bIntegerCategory -InputMap $CumulativeWork -CategoryName 'cumulativeWork' `
            -Fields @('completedConnections', 'bytesSent', 'bytesRecv') -ErrorList $errorList
        $cumulativeWorkObj = $cwRes.value
        $cumulativeWorkStatus = $cwRes.status
    }

    $categoryStatus = [pscustomobject][ordered]@{
        poolTags       = $poolTagsStatus
        poolTotals     = $poolTotalsRes.status
        systemMemory   = $systemMemoryRes.status
        systemObjects  = $systemObjectsRes.status
        serverProcess  = $serverProcessStatus
        networkState   = $networkStatus
        cumulativeWork = $cumulativeWorkStatus
    }

    $applicableStatuses = @($categoryStatus.PSObject.Properties |
        Where-Object { $_.Value -cne 'NotApplicable' } |
        ForEach-Object { $_.Value })
    $allComplete = (@($applicableStatuses | Where-Object { $_ -cne 'Complete' }).Count -eq 0)
    $anyData = (@($applicableStatuses | Where-Object { $_ -ceq 'Complete' -or $_ -ceq 'Partial' }).Count -gt 0)

    $status = if ($allComplete -and $bootIdStatus -ceq 'Present' -and $errorList.Count -eq 0) { 'Complete' }
        elseif ($anyData) { 'Partial' }
        else { 'Missing' }
    $leakAnalysisEligible = ($status -ceq 'Complete') -and (-not $isSPoint -or $quiescent -eq $true)

    return [pscustomobject][ordered]@{
        capturePoint         = $CapturePoint
        deviceId             = $DeviceId
        role                 = $Role
        elapsedMs            = [long]$ElapsedMs
        bootId               = $bootIdValue
        bootIdStatus         = $bootIdStatus
        quiescenceStatus     = $quiescenceStatus
        quiescent            = $quiescent
        quiescence           = $quiescenceObj
        poolTags             = $sortedTags
        poolTotals           = $poolTotalsRes.value
        systemMemory         = $systemMemoryRes.value
        systemObjects        = $systemObjectsRes.value
        serverProcess        = $serverProcessObj
        networkState         = $networkObj
        cumulativeWork       = $cumulativeWorkObj
        categoryStatus       = $categoryStatus
        status               = $status
        leakAnalysisEligible = $leakAnalysisEligible
        errors               = @($errorList.ToArray())
    }
}

function Invoke-CtsG1bIdleNoiseSchedule {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][scriptblock]$CaptureCallback,
        [Parameter(Mandatory)][scriptblock]$GetElapsedMs,
        [Parameter(Mandatory)][scriptblock]$WaitMs,
        [int]$SnapshotCount = 3,
        [long]$IntervalMs = 60000,
        [long]$MaxCaptureMs = 120000,
        [scriptblock]$BudgetGuard = $null,
        [scriptblock]$HealthCheck = $null,
        [ValidateRange(0, 5000)][long]$IntervalJitterToleranceMs = 0
    )

    if ($SnapshotCount -lt 2) { throw 'G1B idle noise schedule requires at least 2 snapshots.' }
    if ($IntervalMs -le 0) { throw 'G1B idle noise intervalMs must be positive.' }
    if ($MaxCaptureMs -le 0) { throw 'G1B idle noise maxCaptureMs must be positive.' }

    $now = Read-CtsG1bMonotonicMs -GetElapsedMs $GetElapsedMs -PreviousMs $null -Context 'Invoke-CtsG1bIdleNoiseSchedule'
    $lastElapsedMs = $now

    $snapshots = [System.Collections.Generic.List[object]]::new()
    $timings = [System.Collections.Generic.List[object]]::new()
    $errors = [System.Collections.Generic.List[string]]::new()
    $outcome = 'Completed'
    $fixedIntervalValid = $true
    $intervalOverrun = $false
    [long]$overrunMs = 0L
    $complete = $false
    $refusedPhase = $null
    $healthFailureKind = $null

    if ($null -ne $HealthCheck) {
        $hf = Get-CtsG1bHealthFailure -HealthCheck $HealthCheck -ElapsedMs $now
        $now = Read-CtsG1bMonotonicMs -GetElapsedMs $GetElapsedMs -PreviousMs $lastElapsedMs -Context 'Invoke-CtsG1bIdleNoiseSchedule'
        $lastElapsedMs = $now
        if ($null -ne $hf) {
            $outcome = 'HealthFailed'
            $healthFailureKind = $hf.kind
            $fixedIntervalValid = $false
            $errors.Add($hf.detail)
        }
    }

    $scheduleStartMs = $now

    for ($i = 0; $i -lt $SnapshotCount -and $outcome -ceq 'Completed'; $i++) {
        $pointName = "Noise$i"
        $targetMs = $scheduleStartMs + ([long]$i * $IntervalMs)

        if ($i -gt 0) {
            if ($null -ne $HealthCheck) {
                $hf = Get-CtsG1bHealthFailure -HealthCheck $HealthCheck -ElapsedMs $now
                $now = Read-CtsG1bMonotonicMs -GetElapsedMs $GetElapsedMs -PreviousMs $lastElapsedMs -Context 'Invoke-CtsG1bIdleNoiseSchedule'
                $lastElapsedMs = $now
                if ($null -ne $hf) {
                    $outcome = 'HealthFailed'
                    $healthFailureKind = $hf.kind
                    $fixedIntervalValid = $false
                    $errors.Add($hf.detail)
                    break
                }
            }
            if ($null -ne $BudgetGuard) {
                $waitPhase = "NoiseWait$i"
                $decision = & $BudgetGuard $waitPhase $now
                $admitted = Get-CtsPropValue $decision 'admitted'
                $decOutcome = Get-CtsPropValue $decision 'outcome'
                if (-not ($admitted -is [bool] -and $admitted)) {
                    $outcome = if ($decOutcome -ceq 'WatchdogExpired') { 'WatchdogExpired' } else { 'BudgetExhausted' }
                    $refusedPhase = $waitPhase
                    $fixedIntervalValid = $false
                    break
                }
            }
            if ($now -gt ($targetMs + $IntervalJitterToleranceMs)) {
                $intervalOverrun = $true
                $overrunMs = $now - $targetMs
                $fixedIntervalValid = $false
                $outcome = 'IntervalOverrun'
                $errors.Add("Noise interval $i overran scheduled start by $overrunMs ms.")
                break
            }
            while ($now -lt $targetMs) {
                $beforeWait = $now
                & $WaitMs ($targetMs - $now)
                $now = Read-CtsG1bMonotonicMs -GetElapsedMs $GetElapsedMs -PreviousMs $lastElapsedMs -Context 'Invoke-CtsG1bIdleNoiseSchedule'
                if ($now -le $beforeWait) {
                    throw 'Invoke-CtsG1bIdleNoiseSchedule WaitMs did not advance monotonic clock.'
                }
                $lastElapsedMs = $now
                if ($now -lt $targetMs -and $null -ne $HealthCheck) {
                    $hf = Get-CtsG1bHealthFailure -HealthCheck $HealthCheck -ElapsedMs $now
                    $now = Read-CtsG1bMonotonicMs -GetElapsedMs $GetElapsedMs -PreviousMs $lastElapsedMs -Context 'Invoke-CtsG1bIdleNoiseSchedule'
                    $lastElapsedMs = $now
                    if ($null -ne $hf) {
                        $outcome = 'HealthFailed'
                        $healthFailureKind = $hf.kind
                        $fixedIntervalValid = $false
                        $errors.Add($hf.detail)
                        break
                    }
                }
            }
            if ($outcome -cne 'Completed') { break }
            if ($now -gt ($targetMs + $IntervalJitterToleranceMs)) {
                $intervalOverrun = $true
                $overrunMs = $now - $targetMs
                $fixedIntervalValid = $false
                $outcome = 'IntervalOverrun'
                $errors.Add("Noise interval $i woke $overrunMs ms past scheduled target.")
                break
            }
        }

        if ($null -ne $BudgetGuard) {
            $snapPhase = "NoiseSnapshot$i"
            $decision = & $BudgetGuard $snapPhase $now
            $admitted = Get-CtsPropValue $decision 'admitted'
            $decOutcome = Get-CtsPropValue $decision 'outcome'
            if (-not ($admitted -is [bool] -and $admitted)) {
                $outcome = if ($decOutcome -ceq 'WatchdogExpired') { 'WatchdogExpired' } else { 'BudgetExhausted' }
                $refusedPhase = $snapPhase
                $fixedIntervalValid = $false
                break
            }
        }

        $captureStartMs = $now
        $captureDeadlineMs = $captureStartMs + $MaxCaptureMs
        $captured = $null
        try {
            $captured = & $CaptureCallback $i $pointName $captureStartMs $captureDeadlineMs
        } catch {
            $outcome = 'CaptureFailed'
            $fixedIntervalValid = $false
            $errors.Add("Capture $pointName failed: $($_.Exception.Message)")
            break
        }
        $afterCaptureMs = Read-CtsG1bMonotonicMs -GetElapsedMs $GetElapsedMs -PreviousMs $lastElapsedMs -Context 'Invoke-CtsG1bIdleNoiseSchedule'
        $lastElapsedMs = $afterCaptureMs
        $now = $afterCaptureMs
        $durationMs = $afterCaptureMs - $captureStartMs

        if ($null -eq $captured) {
            $outcome = 'CaptureFailed'
            $fixedIntervalValid = $false
            $errors.Add("Capture $pointName returned null.")
            break
        }

        $timings.Add([pscustomobject][ordered]@{
            index            = $i
            capturePoint     = $pointName
            scheduledStartMs = $targetMs
            actualStartMs    = $captureStartMs
            endMs            = $afterCaptureMs
            durationMs       = $durationMs
        })
        $snapshots.Add($captured)

        if ($durationMs -gt $MaxCaptureMs) {
            $outcome = 'CaptureOverrun'
            $fixedIntervalValid = $false
            $errors.Add("Capture $pointName exceeded MaxCaptureMs ($durationMs > $MaxCaptureMs).")
            break
        }

        if ($null -ne $HealthCheck) {
            $hf = Get-CtsG1bHealthFailure -HealthCheck $HealthCheck -ElapsedMs $now
            $now = Read-CtsG1bMonotonicMs -GetElapsedMs $GetElapsedMs -PreviousMs $lastElapsedMs -Context 'Invoke-CtsG1bIdleNoiseSchedule'
            $lastElapsedMs = $now
            if ($null -ne $hf) {
                $outcome = 'HealthFailed'
                $healthFailureKind = $hf.kind
                $fixedIntervalValid = $false
                $errors.Add($hf.detail)
                break
            }
        }
    }

    if ($outcome -ceq 'Completed' -and $snapshots.Count -eq $SnapshotCount) {
        $complete = $true
    } else {
        $complete = $false
        $fixedIntervalValid = $false
    }

    return [pscustomobject][ordered]@{
        outcome            = $outcome
        fixedIntervalValid = $fixedIntervalValid
        intervalOverrun    = $intervalOverrun
        overrunMs          = $overrunMs
        complete           = $complete
        refusedPhase       = $refusedPhase
        healthFailureKind  = $healthFailureKind
        snapshots          = @($snapshots.ToArray())
        timings            = @($timings.ToArray())
        errors             = @($errors.ToArray())
    }
}

function Test-CtsG1bQuiescence {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][scriptblock]$ProbeCallback,
        [Parameter(Mandatory)][scriptblock]$GetElapsedMs,
        [Parameter(Mandatory)][scriptblock]$WaitMs,
        $ClientExitCode = $null,
        [long]$PollIntervalMs = 5000,
        [long]$SettleMs = 60000,
        [long]$TimeoutMs = 300000,
        [long]$MaxSampleGapMs = 0,
        [double]$CpuBelowPercent = 5.0,
        [scriptblock]$HealthCheck = $null
    )

    if ($null -ne $ClientExitCode -and $ClientExitCode -isnot [int]) {
        throw 'G1B quiescence ClientExitCode must be an integer or null.'
    }
    if ($PollIntervalMs -le 0) { throw 'G1B quiescence PollIntervalMs must be positive.' }
    if ($SettleMs -le 1) { throw 'G1B quiescence SettleMs must be greater than 1 ms.' }
    if ($TimeoutMs -lt $SettleMs) { throw 'G1B quiescence TimeoutMs must be at least SettleMs.' }
    if (-not (Test-CtsG1bFiniteNumber $CpuBelowPercent) -or $CpuBelowPercent -le 0.0 -or $CpuBelowPercent -gt 100.0) {
        throw 'G1B quiescence CpuBelowPercent must be finite and in (0, 100].'
    }

    $effectiveMaxGapMs = if ($MaxSampleGapMs -eq 0) {
        [Math]::Min($PollIntervalMs * 2L, $SettleMs - 1L)
    } else {
        if ($MaxSampleGapMs -le 0 -or $MaxSampleGapMs -ge $SettleMs) {
            throw 'G1B quiescence MaxSampleGapMs must be positive and strictly less than SettleMs.'
        }
        $MaxSampleGapMs
    }

    $startMs = Read-CtsG1bMonotonicMs -GetElapsedMs $GetElapsedMs -PreviousMs $null -Context 'Test-CtsG1bQuiescence'
    $lastElapsedMs = $startMs
    $now = $startMs
    $deadlineMs = $startMs + $TimeoutMs

    $settleStartMs = $null
    $lastQualifyingMs = $null
    $qualifyingCount = 0
    $sampleCount = 0
    $missingSampleCount = 0
    $lastFailureReason = $null
    $lastClientsExited = $null
    $lastResidual = $null
    $lastCpu = $null
    $recordedExitCode = $ClientExitCode

    while ($true) {
        if ($null -ne $HealthCheck) {
            $hf = Get-CtsG1bHealthFailure -HealthCheck $HealthCheck -ElapsedMs $now
            $now = Read-CtsG1bMonotonicMs -GetElapsedMs $GetElapsedMs -PreviousMs $lastElapsedMs -Context 'Test-CtsG1bQuiescence'
            $lastElapsedMs = $now
            if ($null -ne $hf) {
                return [pscustomobject][ordered]@{
                    quiescent                   = $false
                    status                      = 'NotQuiescent'
                    timedOut                    = $false
                    elapsedMs                   = $now - $startMs
                    settleElapsedMs             = 0L
                    sampleCount                 = $sampleCount
                    missingSampleCount          = $missingSampleCount
                    clientExitCode              = $recordedExitCode
                    lastClientsExited           = $lastClientsExited
                    lastResidualConnectionCount = $lastResidual
                    lastCpuPercent              = $lastCpu
                    reason                      = $hf.kind
                    healthFailureKind           = $hf.kind
                }
            }
        }

        $sampleCount++
        $probe = $null
        $probeThrew = $null
        try {
            $probe = & $ProbeCallback $now $deadlineMs
        } catch {
            $probeThrew = $_.Exception.Message
        }
        $now = Read-CtsG1bMonotonicMs -GetElapsedMs $GetElapsedMs -PreviousMs $lastElapsedMs -Context 'Test-CtsG1bQuiescence'
        $lastElapsedMs = $now

        $qualifies = $true
        $sampleMissing = $false
        $sampleReason = $null

        if ($null -ne $probeThrew) {
            $qualifies = $false
            $sampleMissing = $true
            $sampleReason = "ProbeError: $probeThrew"
        } elseif (-not (Test-CtsEvidenceMap $probe)) {
            $qualifies = $false
            $sampleMissing = $true
            $sampleReason = 'MissingProbeResult'
        } else {
            $probeError = Get-CtsPropValue $probe 'error'
            if ($null -ne $probeError -and (-not ($probeError -is [string]) -or -not [string]::IsNullOrWhiteSpace($probeError))) {
                $qualifies = $false
                $sampleMissing = $true
                $sampleReason = "ProbeError: $probeError"
            }

            $clientsExited = Get-CtsPropValue $probe 'clientsExited'
            if ($clientsExited -is [bool]) {
                $lastClientsExited = $clientsExited
                if (-not $clientsExited) {
                    $qualifies = $false
                    if ($null -eq $sampleReason) { $sampleReason = 'ClientsStillRunning' }
                }
            } else {
                $lastClientsExited = $null
                $qualifies = $false
                $sampleMissing = $true
                if ($null -eq $sampleReason) { $sampleReason = 'MissingClientsExited' }
            }

            $probeExitCode = Get-CtsPropValue $probe 'clientExitCode'
            if ($null -ne $probeExitCode -and $probeExitCode -isnot [int]) {
                $qualifies = $false
                $sampleMissing = $true
                if ($null -eq $sampleReason) { $sampleReason = 'InvalidClientExitCode' }
            } elseif ($null -ne $ClientExitCode -and $null -ne $probeExitCode -and $ClientExitCode -ne $probeExitCode) {
                $qualifies = $false
                if ($null -eq $sampleReason) { $sampleReason = 'ClientExitCodeMismatch' }
            } else {
                $effectiveCode = if ($null -ne $probeExitCode) { $probeExitCode } else { $ClientExitCode }
                if ($null -eq $effectiveCode) {
                    $qualifies = $false
                    $sampleMissing = $true
                    if ($null -eq $sampleReason) { $sampleReason = 'MissingClientExitCode' }
                } else {
                    $recordedExitCode = $effectiveCode
                }
            }

            $residual = Get-CtsPropValue $probe 'residualNonListenerTestPortCount'
            if (Test-CtsG1bNonnegativeInteger $residual) {
                $lastResidual = [long]$residual
                if ($lastResidual -ne 0L) {
                    $qualifies = $false
                    if ($null -eq $sampleReason) { $sampleReason = 'ResidualTestPortConnections' }
                }
            } else {
                $lastResidual = $null
                $qualifies = $false
                $sampleMissing = $true
                if ($null -eq $sampleReason) { $sampleReason = 'MissingResidualConnectionCount' }
            }

            $cpu = Get-CtsPropValue $probe 'cpuPercent'
            if ((Test-CtsG1bFiniteNumber $cpu) -and [double]$cpu -ge 0.0) {
                $lastCpu = [double]$cpu
                if ($lastCpu -ge $CpuBelowPercent) {
                    $qualifies = $false
                    if ($null -eq $sampleReason) { $sampleReason = 'CpuAboveThreshold' }
                }
            } else {
                $lastCpu = $null
                $qualifies = $false
                $sampleMissing = $true
                if ($null -eq $sampleReason) { $sampleReason = 'MissingCpuPercent' }
            }
        }

        if ($qualifies) {
            if ($null -eq $settleStartMs -or ($now - $lastQualifyingMs) -gt $effectiveMaxGapMs) {
                $settleStartMs = $now
                $qualifyingCount = 1
            } else {
                $qualifyingCount++
            }
            $lastQualifyingMs = $now
            $settleElapsed = $now - $settleStartMs
            if ($qualifyingCount -ge 2 -and $settleElapsed -ge $SettleMs) {
                return [pscustomobject][ordered]@{
                    quiescent                   = $true
                    status                      = 'Quiescent'
                    timedOut                    = $false
                    elapsedMs                   = $now - $startMs
                    settleElapsedMs             = $settleElapsed
                    sampleCount                 = $sampleCount
                    missingSampleCount          = $missingSampleCount
                    clientExitCode              = $recordedExitCode
                    lastClientsExited           = $true
                    lastResidualConnectionCount = 0L
                    lastCpuPercent              = $lastCpu
                    reason                      = $null
                    healthFailureKind           = $null
                }
            }
        } else {
            if ($sampleMissing) { $missingSampleCount++ }
            $settleStartMs = $null
            $lastQualifyingMs = $null
            $qualifyingCount = 0
            $lastFailureReason = $sampleReason
        }

        if (($now - $startMs) -ge $TimeoutMs) {
            return [pscustomobject][ordered]@{
                quiescent                   = $false
                status                      = 'NotQuiescent'
                timedOut                    = $true
                elapsedMs                   = $now - $startMs
                settleElapsedMs             = if ($null -ne $settleStartMs) { $now - $settleStartMs } else { 0L }
                sampleCount                 = $sampleCount
                missingSampleCount          = $missingSampleCount
                clientExitCode              = $recordedExitCode
                lastClientsExited           = $lastClientsExited
                lastResidualConnectionCount = $lastResidual
                lastCpuPercent              = $lastCpu
                reason                      = if ($null -ne $lastFailureReason) { $lastFailureReason } else { 'SettleWindowIncomplete' }
                healthFailureKind           = $null
            }
        }

        $waitStep = [Math]::Min($PollIntervalMs, $deadlineMs - $now)
        $beforeWait = $now
        & $WaitMs $waitStep
        $now = Read-CtsG1bMonotonicMs -GetElapsedMs $GetElapsedMs -PreviousMs $lastElapsedMs -Context 'Test-CtsG1bQuiescence'
        if ($now -le $beforeWait) {
            throw 'Test-CtsG1bQuiescence WaitMs did not advance monotonic clock.'
        }
        $lastElapsedMs = $now
    }
}

function Get-CtsG1bMedian {
    param([double[]]$Values)
    $sorted = @($Values | Sort-Object)
    $count = $sorted.Count
    if ($count -eq 0) { return $null }
    if (($count % 2) -eq 1) { return [double]$sorted[[int](($count - 1) / 2)] }
    return ([double]$sorted[($count / 2) - 1] + [double]$sorted[$count / 2]) / 2.0
}

function Get-CtsG1bOlsSlope {
    param([double[]]$Values)
    $count = $Values.Count
    if ($count -lt 2) { return $null }
    $meanX = ($count - 1) / 2.0
    [double]$sumY = 0.0
    for ($i = 0; $i -lt $count; $i++) { $sumY += $Values[$i] }
    $meanY = $sumY / $count
    [double]$num = 0.0
    [double]$den = 0.0
    for ($i = 0; $i -lt $count; $i++) {
        $dx = $i - $meanX
        $num += $dx * ($Values[$i] - $meanY)
        $den += $dx * $dx
    }
    if ($den -eq 0.0) { return $null }
    return $num / $den
}

function Get-CtsG1bExactMapValue {
    param($Map, [string]$Key)
    if (-not (Test-CtsEvidenceMap $Map)) { return $null }
    if ($Map -is [System.Collections.IDictionary]) {
        foreach ($entry in $Map.GetEnumerator()) {
            if ($entry.Key -is [string] -and $entry.Key -ceq $Key) {
                return , $entry.Value
            }
        }
        return $null
    }
    foreach ($prop in $Map.PSObject.Properties) {
        if ($prop.Name -ceq $Key) {
            return , $prop.Value
        }
    }
    return $null
}

function Assert-CtsG1bThresholdOverrideKey {
    param([Parameter(Mandatory)][string]$Key)
    if ([string]::IsNullOrWhiteSpace($Key)) {
        throw "Invalid G1B threshold override key '$Key': key must be a full metric name or unit-qualified '<Tag>.bytes'/'<Tag>.counts'."
    }
    $knownStandardMetrics = @(
        'poolTotals.pagedBytes', 'poolTotals.nonPagedBytes',
        'systemMemory.committedBytes', 'systemMemory.availableBytes',
        'systemObjects.handleCount',
        'serverProcess.privateBytes', 'serverProcess.workingSetBytes',
        'serverProcess.handleCount', 'serverProcess.threadCount',
        'clientProcess.privateBytes.steadyState', 'clientProcess.privateBytes.peak',
        'clientProcess.handleCount.steadyState', 'clientProcess.handleCount.peak',
        'clientProcess.threadCount.steadyState', 'clientProcess.threadCount.peak'
    )
    if ($Key -cin $knownStandardMetrics) { return }
    if ($Key -cmatch '\ApoolTag\.([^\s].*)\.(?:pagedUsed|nonPagedUsed|pagedDiff|nonPagedDiff)\z') { return }
    if ($Key -cmatch '\A([^\s].*)\.(?:bytes|counts)\z' -and -not [string]::IsNullOrWhiteSpace($Matches[1])) { return }
    throw "Invalid G1B threshold override key '$Key': overrides must use an exact metric name or unit-qualified '<Tag>.bytes'/'<Tag>.counts' key."
}

function Resolve-CtsG1bThresholdClass {
    param($Thresholds, [string]$MetricName, [string[]]$ClassCandidates, [string]$Tag = $null)
    if ($null -eq $Thresholds) { return $null }
    $overrides = Get-CtsPropValue $Thresholds 'overrides'
    if (Test-CtsEvidenceMap $overrides) {
        $exactOv = Get-CtsG1bExactMapValue -Map $overrides -Key $MetricName
        if (Test-CtsEvidenceMap $exactOv) { return $exactOv }
        if ($null -ne $Tag) {
            $unitKey = if ($MetricName -cmatch '(?:pagedUsed|nonPagedUsed)\z') { "$Tag.bytes" }
                elseif ($MetricName -cmatch '(?:pagedDiff|nonPagedDiff)\z') { "$Tag.counts" }
                else { $null }
            if ($null -ne $unitKey) {
                $unitOv = Get-CtsG1bExactMapValue -Map $overrides -Key $unitKey
                if (Test-CtsEvidenceMap $unitOv) { return $unitOv }
            }
        }
    }
    $classes = Get-CtsPropValue $Thresholds 'classes'
    if (-not (Test-CtsEvidenceMap $classes)) { return $null }
    $direct = Get-CtsPropValue $classes $MetricName
    if (Test-CtsEvidenceMap $direct) { return $direct }
    foreach ($candidate in $ClassCandidates) {
        $entry = Get-CtsPropValue $classes $candidate
        if (Test-CtsEvidenceMap $entry) { return $entry }
    }
    return $null
}

function Assert-CtsG1bThresholdEntry {
    param($Entry, [string]$Name, [switch]$IsOverride)
    if ($IsOverride) {
        Assert-CtsG1bThresholdOverrideKey -Key $Name
    }
    if (-not (Test-CtsEvidenceMap $Entry)) {
        throw "Invalid G1B threshold definition for '$Name'."
    }
    $nm = Get-CtsPropValue $Entry 'noiseMultiple'
    $af = Get-CtsPropValue $Entry 'absoluteFloor'
    $rf = Get-CtsPropValue $Entry 'relativeFloor'
    if (-not (Test-CtsG1bFiniteNumber $nm) -or [double]$nm -lt 2.0 -or
        -not (Test-CtsG1bFiniteNumber $af) -or [double]$af -lt 0.0 -or
        -not (Test-CtsG1bFiniteNumber $rf) -or [double]$rf -lt 0.0) {
        throw "Invalid G1B threshold parameters for '$Name'."
    }
}

function Get-CtsG1bNoiseSpreadNested {
    param([object[]]$NoiseSnapshots, [string]$Category, [string]$Field)
    if ($NoiseSnapshots.Count -lt 2) { return $null }
    $vals = [System.Collections.Generic.List[double]]::new()
    foreach ($ns in $NoiseSnapshots) {
        $v = Get-CtsG1bNestedNumeric $ns $Category $Field
        if ($null -eq $v) { return $null }
        $vals.Add([double]$v)
    }
    [double]$min = $vals[0]
    [double]$max = $vals[0]
    foreach ($v in $vals) {
        if ($v -lt $min) { $min = $v }
        if ($v -gt $max) { $max = $v }
    }
    return $max - $min
}

function Get-CtsG1bNoiseSpreadPoolTag {
    param([object[]]$NoiseSnapshots, [string]$Tag, [string]$Field)
    if ($NoiseSnapshots.Count -lt 2) { return $null }
    $vals = [System.Collections.Generic.List[double]]::new()
    foreach ($ns in $NoiseSnapshots) {
        $v = Get-CtsG1bPoolTagField $ns $Tag $Field
        if ($null -eq $v) { return $null }
        $vals.Add([double]$v)
    }
    [double]$min = $vals[0]
    [double]$max = $vals[0]
    foreach ($v in $vals) {
        if ($v -lt $min) { $min = $v }
        if ($v -gt $max) { $max = $v }
    }
    return $max - $min
}

function Get-CtsG1bNestedNumeric {
    param($Snapshot, [string]$Category, [string]$Field)
    $cat = Get-CtsPropValue $Snapshot $Category
    if (-not (Test-CtsEvidenceMap $cat)) { return $null }
    $val = Get-CtsPropValue $cat $Field
    if ($null -eq $val -or -not (Test-CtsG1bFiniteNumber $val)) { return $null }
    return [double]$val
}

function Get-CtsG1bPoolTagField {
    param($Snapshot, [string]$Tag, [string]$Field)
    $rows = Get-CtsPropValue $Snapshot 'poolTags'
    if ($null -eq $rows) { return $null }
    foreach ($row in @($rows)) {
        if ((Get-CtsPropValue $row 'Tag') -ceq $Tag) {
            $val = Get-CtsPropValue $row $Field
            if ($null -ne $val -and (Test-CtsG1bFiniteNumber $val)) { return [double]$val }
            return $null
        }
    }
    return $null
}

function New-CtsG1bMetricRecord {
    param(
        [string]$Name,
        [string]$Criterion,
        [string[]]$ClassCandidates,
        [string]$Direction,
        [object[]]$Values,
        $NoiseSpread,
        $ConnDelta,
        $BytesDelta,
        [string]$FirstSeenCapturePoint = $null,
        [string]$Tag = $null,
        [bool]$RequireNoiseSpread = $true
    )
    $count = $Values.Count
    $intervals = $count - 1
    $deltas = [object[]]::new($intervals)
    $missingCount = 0
    for ($i = 0; $i -lt $count; $i++) {
        if ($null -eq $Values[$i]) { $missingCount++ }
    }
    $growingIntervals = 0
    for ($i = 1; $i -lt $count; $i++) {
        if ($null -eq $Values[$i - 1] -or $null -eq $Values[$i]) {
            $deltas[$i - 1] = $null
        } else {
            $d = if ($Direction -ceq 'Decrease') { [double]$Values[$i - 1] - [double]$Values[$i] }
                else { [double]$Values[$i] - [double]$Values[$i - 1] }
            $deltas[$i - 1] = $d
            if ($d -gt 0.0) { $growingIntervals++ }
        }
    }
    $complete = ($missingCount -eq 0)
    $totalGrowth = $null
    $slope = $null
    $per1000 = $null
    $perGiB = $null
    if ($complete) {
        $s0 = [double]$Values[0]
        $sN = [double]$Values[$count - 1]
        $totalGrowth = if ($Direction -ceq 'Decrease') { $s0 - $sN } else { $sN - $s0 }
        $oriented = [double[]]::new($count)
        for ($i = 0; $i -lt $count; $i++) {
            $oriented[$i] = if ($Direction -ceq 'Decrease') { -[double]$Values[$i] } else { [double]$Values[$i] }
        }
        $slope = Get-CtsG1bOlsSlope -Values $oriented
        if ($null -ne $ConnDelta -and $ConnDelta -gt 0) {
            $per1000 = $totalGrowth * 1000.0 / [double]$ConnDelta
        }
        if ($null -ne $BytesDelta -and $BytesDelta -gt 0) {
            $perGiB = $totalGrowth * 1073741824.0 / [double]$BytesDelta
        }
    }
    return [pscustomobject][ordered]@{
        name                  = $Name
        criterion             = $Criterion
        metricClass           = $ClassCandidates[0]
        classCandidates       = $ClassCandidates
        tag                   = $Tag
        direction             = $Direction
        values                = @($Values)
        deltas                = @($deltas)
        intervalCount         = $intervals
        growingIntervals      = $growingIntervals
        totalGrowth           = $totalGrowth
        slope                 = $slope
        per1000Connections    = $per1000
        perGiB                = $perGiB
        noiseSpread           = $NoiseSpread
        requireNoiseSpread    = $RequireNoiseSpread
        thresholdLimit        = $null
        firstSeenCapturePoint = $FirstSeenCapturePoint
        complete              = $complete
        missingCount          = $missingCount
        flagState             = 'CharacterizationOnly'
    }
}

function Test-CtsG1bPoolTagsCaptureComplete {
    param($Snapshot)
    if (-not (Test-CtsEvidenceMap $Snapshot)) { return $false }
    $snapStatus = Get-CtsPropValue $Snapshot 'status'
    if ($snapStatus -isnot [string] -or $snapStatus -cne 'Complete') { return $false }
    $rows = Get-CtsPropValue $Snapshot 'poolTags'
    if ($null -eq $rows -or $rows -is [string] -or $rows -isnot [System.Collections.IEnumerable]) { return $false }
    $catStat = Get-CtsPropValue $Snapshot 'categoryStatus'
    if (-not (Test-CtsEvidenceMap $catStat)) { return $false }
    $ptStatus = Get-CtsPropValue $catStat 'poolTags'
    if ($ptStatus -isnot [string] -or $ptStatus -cne 'Complete') { return $false }
    $errs = Get-CtsPropValue $Snapshot 'errors'
    if ($null -eq $errs -or $errs -is [string] -or $errs -isnot [System.Collections.IEnumerable]) { return $false }
    return (@($errs).Count -eq 0)
}

function Get-CtsG1bLeakSeriesAnalysis {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Snapshots,
        [object[]]$NoiseSnapshots = @(),
        $NoiseScheduleValid = $null,
        [object[]]$IterationSummaries = @(),
        [int]$MinSteadyStateSamples = 3,
        $Thresholds = $null,
        [switch]$TreatAbsentTagInCompleteSnapshotAsZero
    )

    if ($Snapshots.Count -lt 3) {
        throw 'G1B leak analysis requires at least 3 snapshots (S0..S2).'
    }
    if ($MinSteadyStateSamples -lt 1) {
        throw 'MinSteadyStateSamples must be at least 1.'
    }

    $thresholdsApproved = $false
    if ($null -ne $Thresholds) {
        if (-not (Test-CtsEvidenceMap $Thresholds)) {
            throw 'G1B thresholds must be an object or hashtable.'
        }
        $approvedVal = Get-CtsPropValue $Thresholds 'approved'
        if ($approvedVal -is [bool] -and $approvedVal) {
            $thresholdsApproved = $true
            $classes = Get-CtsPropValue $Thresholds 'classes'
            if (-not (Test-CtsEvidenceMap $classes)) {
                throw 'Approved G1B thresholds must provide a classes map.'
            }
            [object[]]$classKeys = if ($classes -is [System.Collections.IDictionary]) { @($classes.Keys) }
                else { @($classes.PSObject.Properties | ForEach-Object { $_.Name }) }
            foreach ($ck in $classKeys) {
                Assert-CtsG1bThresholdEntry (Get-CtsPropValue $classes $ck) ([string]$ck)
            }
            $overrides = Get-CtsPropValue $Thresholds 'overrides'
            if ($null -ne $overrides) {
                if (-not (Test-CtsEvidenceMap $overrides)) { throw 'G1B threshold overrides must be a map.' }
                [object[]]$ovKeys = if ($overrides -is [System.Collections.IDictionary]) { @($overrides.Keys) }
                    else { @($overrides.PSObject.Properties | ForEach-Object { $_.Name }) }
                foreach ($ok in $ovKeys) {
                    Assert-CtsG1bThresholdEntry (Get-CtsG1bExactMapValue -Map $overrides -Key ([string]$ok)) ([string]$ok) -IsOverride
                }
            }
        }
    }

    $reasons = [System.Collections.Generic.List[string]]::new()
    $addReason = {
        param([string]$r)
        if (-not $reasons.Contains($r)) { $reasons.Add($r) }
    }

    $first = $Snapshots[0]
    if (-not (Test-CtsEvidenceMap $first)) { throw 'Each G1B snapshot must be an object.' }
    $deviceId = Get-CtsPropValue $first 'deviceId'
    $role = Get-CtsPropValue $first 'role'
    if ($deviceId -isnot [string] -or [string]::IsNullOrWhiteSpace($deviceId)) {
        throw 'G1B snapshots must include a non-empty deviceId.'
    }
    if ($role -isnot [string] -or $role -cnotin @('server', 'client')) {
        throw 'G1B snapshots must include a valid role (server or client).'
    }

    $expectedBootId = $null
    $expectedPid = $null
    $prevElapsed = -1L

    for ($i = 0; $i -lt $Snapshots.Count; $i++) {
        $snap = $Snapshots[$i]
        if (-not (Test-CtsEvidenceMap $snap)) { throw "Snapshot at index $i must be an object." }
        $cp = Get-CtsPropValue $snap 'capturePoint'
        if ($cp -isnot [string] -or $cp -cne "S$i") {
            throw "Snapshot at index $i must have capturePoint 'S$i'."
        }
        $el = Get-CtsPropValue $snap 'elapsedMs'
        if (-not (Test-CtsG1bNonnegativeInteger $el) -or [long]$el -lt $prevElapsed) {
            throw "Snapshot S$i elapsedMs must be nonnegative and non-decreasing."
        }
        $prevElapsed = [long]$el
        if ((Get-CtsPropValue $snap 'deviceId') -cne $deviceId -or (Get-CtsPropValue $snap 'role') -cne $role) {
            throw "Snapshot S$i deviceId or role does not match S0."
        }

        $bid = Get-CtsPropValue $snap 'bootId'
        if ($bid -isnot [string] -or [string]::IsNullOrWhiteSpace($bid)) {
            & $addReason 'MissingBootId'
        } elseif ($null -eq $expectedBootId) {
            $expectedBootId = $bid
        } elseif ($bid -cne $expectedBootId) {
            & $addReason 'RebootDetected'
        }

        if ($role -ceq 'server') {
            $pidVal = Get-CtsG1bNestedNumeric $snap 'serverProcess' 'pid'
            if ($null -eq $pidVal) {
                & $addReason 'MissingServerPid'
            } elseif ($null -eq $expectedPid) {
                $expectedPid = $pidVal
            } elseif ($pidVal -ne $expectedPid) {
                & $addReason 'ServerRestartDetected'
            }
        }

        if ((Get-CtsPropValue $snap 'status') -cne 'Complete') {
            & $addReason 'IncompleteSnapshot'
        }
        $q = Get-CtsPropValue $snap 'quiescent'
        if ($q -isnot [bool] -or -not $q) {
            & $addReason 'NonQuiescentSnapshot'
        }
    }

    # Validate noise snapshots against series identity and explicit schedule validity.
    $noiseValid = ($NoiseScheduleValid -is [bool] -and $NoiseScheduleValid -and $NoiseSnapshots.Count -ge 2)
    if ($noiseValid) {
        $prevNoiseElapsed = -1L
        $seenNoisePoints = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $noiseBootAnchor = $expectedBootId
        $noisePidAnchor = $expectedPid
        foreach ($ns in $NoiseSnapshots) {
            if (-not (Test-CtsEvidenceMap $ns)) {
                $noiseValid = $false
                continue
            }
            if ((Get-CtsPropValue $ns 'status') -cne 'Complete' -or
                (Get-CtsPropValue $ns 'deviceId') -cne $deviceId -or
                (Get-CtsPropValue $ns 'role') -cne $role) {
                $noiseValid = $false
            }
            $ncp = Get-CtsPropValue $ns 'capturePoint'
            if ($ncp -isnot [string] -or $ncp -cnotmatch '\ANoise[0-9]+\z' -or -not $seenNoisePoints.Add($ncp)) {
                $noiseValid = $false
            }
            $nel = Get-CtsPropValue $ns 'elapsedMs'
            if (-not (Test-CtsG1bNonnegativeInteger $nel) -or [long]$nel -lt $prevNoiseElapsed) {
                $noiseValid = $false
            } else {
                $prevNoiseElapsed = [long]$nel
            }
            $nbid = Get-CtsPropValue $ns 'bootId'
            if ($nbid -isnot [string] -or [string]::IsNullOrWhiteSpace($nbid)) {
                $noiseValid = $false
            } elseif ($null -eq $noiseBootAnchor) {
                $noiseBootAnchor = $nbid
            } elseif ($nbid -cne $noiseBootAnchor) {
                $noiseValid = $false
                & $addReason 'RebootDetected'
            }
            if ($role -ceq 'server') {
                $npid = Get-CtsG1bNestedNumeric $ns 'serverProcess' 'pid'
                if ($null -eq $npid -or $npid -le 0) {
                    $noiseValid = $false
                    & $addReason 'MissingNoiseFloor'
                } elseif ($null -eq $noisePidAnchor) {
                    $noisePidAnchor = $npid
                } elseif ($npid -ne $noisePidAnchor) {
                    $noiseValid = $false
                    & $addReason 'ServerRestartDetected'
                    & $addReason 'MissingNoiseFloor'
                }
            }
        }
    }
    $validNoiseList = @(if ($noiseValid) { $NoiseSnapshots })

    # Work normalization from S0..SN cumulativeWork.
    $s0Work = Get-CtsPropValue $Snapshots[0] 'cumulativeWork'
    $sNWork = Get-CtsPropValue $Snapshots[$Snapshots.Count - 1] 'cumulativeWork'
    $connDelta = $null
    $bytesDelta = $null
    if ((Test-CtsEvidenceMap $s0Work) -and (Test-CtsEvidenceMap $sNWork)) {
        $c0 = Get-CtsPropValue $s0Work 'completedConnections'
        $cN = Get-CtsPropValue $sNWork 'completedConnections'
        $s0Sent = Get-CtsPropValue $s0Work 'bytesSent'
        $s0Recv = Get-CtsPropValue $s0Work 'bytesRecv'
        $sNSent = Get-CtsPropValue $sNWork 'bytesSent'
        $sNRecv = Get-CtsPropValue $sNWork 'bytesRecv'
        if ((Test-CtsG1bNonnegativeInteger $c0) -and (Test-CtsG1bNonnegativeInteger $cN) -and
            (Test-CtsG1bNonnegativeInteger $s0Sent) -and (Test-CtsG1bNonnegativeInteger $s0Recv) -and
            (Test-CtsG1bNonnegativeInteger $sNSent) -and (Test-CtsG1bNonnegativeInteger $sNRecv)) {
            $cd = [long]$cN - [long]$c0
            $bd = ([long]$sNSent + [long]$sNRecv) - ([long]$s0Sent + [long]$s0Recv)
            if ($cd -lt 0 -or $bd -lt 0) {
                & $addReason 'NonMonotonicWorkCounters'
            } else {
                $connDelta = $cd
                $bytesDelta = $bd
            }
        } else {
            & $addReason 'MissingWorkCounters'
        }
    } else {
        & $addReason 'MissingWorkCounters'
    }

    $metricList = [System.Collections.Generic.List[object]]::new()

    $standardSpecs = @(
        @{ name = 'poolTotals.pagedBytes'; criterion = 'G1B-05'; classes = @('G1B-05.poolTotals', 'poolTotals', 'G1B-05.bytes', 'G1B-05'); category = 'poolTotals'; field = 'pagedBytes'; direction = 'Increase' }
        @{ name = 'poolTotals.nonPagedBytes'; criterion = 'G1B-05'; classes = @('G1B-05.poolTotals', 'poolTotals', 'G1B-05.bytes', 'G1B-05'); category = 'poolTotals'; field = 'nonPagedBytes'; direction = 'Increase' }
        @{ name = 'systemMemory.committedBytes'; criterion = 'G1B-05'; classes = @('G1B-05.systemMemory', 'systemMemory', 'G1B-05.bytes', 'G1B-05'); category = 'systemMemory'; field = 'committedBytes'; direction = 'Increase' }
        @{ name = 'systemMemory.availableBytes'; criterion = 'G1B-05'; classes = @('G1B-05.systemMemory', 'systemMemory', 'G1B-05.bytes', 'G1B-05'); category = 'systemMemory'; field = 'availableBytes'; direction = 'Decrease' }
        @{ name = 'systemObjects.handleCount'; criterion = 'G1B-05'; classes = @('G1B-05.handles', 'systemHandles', 'G1B-05.counts', 'G1B-05'); category = 'systemObjects'; field = 'handleCount'; direction = 'Increase' }
    )
    if ($role -ceq 'server') {
        $standardSpecs += @(
            @{ name = 'serverProcess.privateBytes'; criterion = 'G1B-04'; classes = @('G1B-04.bytes', 'serverBytes', 'G1B-04'); category = 'serverProcess'; field = 'privateBytes'; direction = 'Increase' }
            @{ name = 'serverProcess.workingSetBytes'; criterion = 'G1B-04'; classes = @('G1B-04.bytes', 'serverBytes', 'G1B-04'); category = 'serverProcess'; field = 'workingSetBytes'; direction = 'Increase' }
            @{ name = 'serverProcess.handleCount'; criterion = 'G1B-04'; classes = @('G1B-04.counts', 'serverCounts', 'G1B-04'); category = 'serverProcess'; field = 'handleCount'; direction = 'Increase' }
            @{ name = 'serverProcess.threadCount'; criterion = 'G1B-04'; classes = @('G1B-04.counts', 'serverCounts', 'G1B-04'); category = 'serverProcess'; field = 'threadCount'; direction = 'Increase' }
        )
    }

    foreach ($spec in $standardSpecs) {
        $cat = $spec.category
        $fld = $spec.field
        $vals = @(foreach ($s in $Snapshots) { Get-CtsG1bNestedNumeric $s $cat $fld })
        $ns = if ($noiseValid) {
            Get-CtsG1bNoiseSpreadNested -NoiseSnapshots $validNoiseList -Category $cat -Field $fld
        } else { $null }
        $metricList.Add((New-CtsG1bMetricRecord -Name $spec.name -Criterion $spec.criterion `
            -ClassCandidates $spec.classes -Direction $spec.direction -Values $vals `
            -NoiseSpread $ns -ConnDelta $connDelta -BytesDelta $bytesDelta))
    }

    # G1B-06 per-tag metrics across all tags observed in S0..SN.
    $observedTags = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $firstSeenByTag = [System.Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    $snapshotTagMaps = [System.Collections.Generic.Dictionary[string, object[]][]]::new($Snapshots.Count)
    $snapshotPoolTagsComplete = [bool[]]::new($Snapshots.Count)
    $tagFieldNames = @('PagedUsed', 'NonPagedUsed', 'PagedDiff', 'NonPagedDiff')
    for ($sIdx = 0; $sIdx -lt $Snapshots.Count; $sIdx++) {
        $s = $Snapshots[$sIdx]
        $snapshotPoolTagsComplete[$sIdx] = Test-CtsG1bPoolTagsCaptureComplete $s
        $cp = Get-CtsPropValue $s 'capturePoint'
        $tagMap = [System.Collections.Generic.Dictionary[string, object[]]]::new([StringComparer]::Ordinal)
        $snapshotTagMaps[$sIdx] = $tagMap
        $rows = Get-CtsPropValue $s 'poolTags'
        if ($null -eq $rows) { continue }
        foreach ($row in @($rows)) {
            if ($null -eq $row) { continue }
            $isDict = $row -is [System.Collections.IDictionary]
            $tag = if ($isDict) {
                if ($row.Contains('Tag')) { $row['Tag'] } else { $null }
            } else {
                $tp = $row.PSObject.Properties['Tag']
                if ($null -ne $tp) { $tp.Value } else { $null }
            }
            if ($tag -is [string] -and -not [string]::IsNullOrWhiteSpace($tag)) {
                if ($observedTags.Add($tag)) { $firstSeenByTag[$tag] = $cp }
                if (-not $tagMap.ContainsKey($tag)) {
                    $vals4 = [object[]]::new(4)
                    for ($fi = 0; $fi -lt 4; $fi++) {
                        $fn = $tagFieldNames[$fi]
                        $fv = if ($isDict) {
                            if ($row.Contains($fn)) { $row[$fn] } else { $null }
                        } else {
                            $fp = $row.PSObject.Properties[$fn]
                            if ($null -ne $fp) { $fp.Value } else { $null }
                        }
                        if ($fv -is [int] -or $fv -is [long] -or $fv -is [decimal]) {
                            $vals4[$fi] = [double]$fv
                        } elseif (($fv -is [double] -or $fv -is [single]) -and -not [double]::IsNaN([double]$fv) -and -not [double]::IsInfinity([double]$fv)) {
                            $vals4[$fi] = [double]$fv
                        }
                    }
                    $tagMap[$tag] = $vals4
                }
            }
        }
    }
    $noisePoolTagsComplete = if ($noiseValid) { [bool[]]::new($validNoiseList.Count) } else { $null }
    $noiseTagMaps = if ($noiseValid) {
        $arr = [System.Collections.Generic.Dictionary[string, object[]][]]::new($validNoiseList.Count)
        for ($nIdx = 0; $nIdx -lt $validNoiseList.Count; $nIdx++) {
            $noisePoolTagsComplete[$nIdx] = Test-CtsG1bPoolTagsCaptureComplete $validNoiseList[$nIdx]
            $nMap = [System.Collections.Generic.Dictionary[string, object[]]]::new([StringComparer]::Ordinal)
            $arr[$nIdx] = $nMap
            $nRows = Get-CtsPropValue $validNoiseList[$nIdx] 'poolTags'
            if ($null -eq $nRows) { continue }
            foreach ($row in @($nRows)) {
                if ($null -eq $row) { continue }
                $isDict = $row -is [System.Collections.IDictionary]
                $tag = if ($isDict) {
                    if ($row.Contains('Tag')) { $row['Tag'] } else { $null }
                } else {
                    $tp = $row.PSObject.Properties['Tag']
                    if ($null -ne $tp) { $tp.Value } else { $null }
                }
                if ($tag -is [string] -and -not [string]::IsNullOrWhiteSpace($tag)) {
                    if (-not $nMap.ContainsKey($tag)) {
                        $vals4 = [object[]]::new(4)
                        for ($fi = 0; $fi -lt 4; $fi++) {
                            $fn = $tagFieldNames[$fi]
                            $fv = if ($isDict) {
                                if ($row.Contains($fn)) { $row[$fn] } else { $null }
                            } else {
                                $fp = $row.PSObject.Properties[$fn]
                                if ($null -ne $fp) { $fp.Value } else { $null }
                            }
                            if ($fv -is [int] -or $fv -is [long] -or $fv -is [decimal]) {
                                $vals4[$fi] = [double]$fv
                            } elseif (($fv -is [double] -or $fv -is [single]) -and -not [double]::IsNaN([double]$fv) -and -not [double]::IsInfinity([double]$fv)) {
                                $vals4[$fi] = [double]$fv
                            }
                        }
                        $nMap[$tag] = $vals4
                    }
                }
            }
        }
        $arr
    } else { $null }
    $tagSpecs = @(
        @{ fieldIndex = 0; suffix = 'pagedUsed'; classes = @('G1B-06.bytes', 'poolTagBytes', 'G1B-06') }
        @{ fieldIndex = 1; suffix = 'nonPagedUsed'; classes = @('G1B-06.bytes', 'poolTagBytes', 'G1B-06') }
        @{ fieldIndex = 2; suffix = 'pagedDiff'; classes = @('G1B-06.counts', 'poolTagCounts', 'G1B-06') }
        @{ fieldIndex = 3; suffix = 'nonPagedDiff'; classes = @('G1B-06.counts', 'poolTagCounts', 'G1B-06') }
    )
    $zeroTagValues = [object[]]@([double]0.0, [double]0.0, [double]0.0, [double]0.0)
    foreach ($tag in @($observedTags | Sort-Object -CaseSensitive)) {
        $tagName = $tag
        $firstSeen = $firstSeenByTag[$tagName]
        $snapRowsForTag = [object[]]::new($Snapshots.Count)
        for ($sIdx = 0; $sIdx -lt $Snapshots.Count; $sIdx++) {
            $sMap = $snapshotTagMaps[$sIdx]
            if ($sMap.ContainsKey($tagName)) { $snapRowsForTag[$sIdx] = $sMap[$tagName] }
            elseif ($TreatAbsentTagInCompleteSnapshotAsZero -and $snapshotPoolTagsComplete[$sIdx]) { $snapRowsForTag[$sIdx] = $zeroTagValues }
        }
        $noiseRowsForTag = $null
        if ($noiseValid -and $validNoiseList.Count -ge 2) {
            $noiseRowsForTag = [object[]]::new($validNoiseList.Count)
            for ($nIdx = 0; $nIdx -lt $validNoiseList.Count; $nIdx++) {
                $nMap = $noiseTagMaps[$nIdx]
                if ($nMap.ContainsKey($tagName)) { $noiseRowsForTag[$nIdx] = $nMap[$tagName] }
                elseif ($TreatAbsentTagInCompleteSnapshotAsZero -and $noisePoolTagsComplete[$nIdx]) { $noiseRowsForTag[$nIdx] = $zeroTagValues }
                else { $noiseRowsForTag = $null; break }
            }
        }
        foreach ($ts in $tagSpecs) {
            $fi = $ts.fieldIndex
            $vals = [object[]]::new($Snapshots.Count)
            for ($sIdx = 0; $sIdx -lt $Snapshots.Count; $sIdx++) {
                $r = $snapRowsForTag[$sIdx]
                if ($null -ne $r) { $vals[$sIdx] = $r[$fi] }
            }
            $ns = $null
            if ($null -ne $noiseRowsForTag) {
                $hasAllNoise = $true
                [double]$nMin = 0.0
                [double]$nMax = 0.0
                for ($nIdx = 0; $nIdx -lt $noiseRowsForTag.Count; $nIdx++) {
                    $nvRaw = $noiseRowsForTag[$nIdx][$fi]
                    if ($null -eq $nvRaw) {
                        $hasAllNoise = $false
                        break
                    }
                    [double]$nv = $nvRaw
                    if ($nIdx -eq 0) { $nMin = $nv; $nMax = $nv }
                    else {
                        if ($nv -lt $nMin) { $nMin = $nv }
                        if ($nv -gt $nMax) { $nMax = $nv }
                    }
                }
                if ($hasAllNoise) { $ns = $nMax - $nMin }
            }
            $metricList.Add((New-CtsG1bMetricRecord -Name "poolTag.$tagName.$($ts.suffix)" -Criterion 'G1B-06' `
                -ClassCandidates $ts.classes -Direction 'Increase' -Values $vals `
                -NoiseSpread $ns -ConnDelta $connDelta -BytesDelta $bytesDelta `
                -FirstSeenCapturePoint $firstSeen -Tag $tagName))
        }
    }

    # Client G1B-04 steady-state and peak trends across measured iterations.
    $clientIterationMetrics = @()
    $expectedIterations = $Snapshots.Count - 1
    if ($role -ceq 'client') {
        if ($IterationSummaries.Count -eq 0) {
            & $addReason 'MissingIterationSummaries'
            & $addReason 'IncompleteIterationSampling'
        } else {
            if ($IterationSummaries.Count -ne $expectedIterations) {
                & $addReason 'IncompleteIterationSampling'
            }
            if ($IterationSummaries.Count -ge 2) {
                $clientSpecs = @(
                    @{ field = 'privateBytes'; classes = @('G1B-04.clientBytes', 'clientBytes', 'G1B-04.bytes', 'G1B-04') }
                    @{ field = 'handleCount'; classes = @('G1B-04.clientCounts', 'clientCounts', 'G1B-04.counts', 'G1B-04') }
                    @{ field = 'threadCount'; classes = @('G1B-04.clientCounts', 'clientCounts', 'G1B-04.counts', 'G1B-04') }
                )
                foreach ($cs in $clientSpecs) {
                    $steadyVals = [System.Collections.Generic.List[object]]::new()
                    $peakVals = [System.Collections.Generic.List[object]]::new()
                    foreach ($iter in $IterationSummaries) {
                        if (-not (Test-CtsEvidenceMap $iter)) {
                            & $addReason 'IncompleteIterationSampling'
                            $steadyVals.Add($null)
                            $peakVals.Add($null)
                            continue
                        }
                        $rawMissing = Get-CtsPropValue $iter 'missingSampleCount'
                        $iterMissing = if (Test-CtsG1bNonnegativeInteger $rawMissing) { [int]$rawMissing } else { 0 }
                        $rawSamples = Get-CtsPropValue $iter 'samples'
                        $samples = @(if ($null -ne $rawSamples) { $rawSamples })
                        $validVals = [System.Collections.Generic.List[double]]::new()
                        foreach ($sample in $samples) {
                            if (-not (Test-CtsEvidenceMap $sample) -or (Get-CtsPropValue $sample 'status') -ceq 'Missing') {
                                $iterMissing++
                                continue
                            }
                            $cpObj = Get-CtsPropValue $sample 'clientProcess'
                            $v = if (Test-CtsEvidenceMap $cpObj) { Get-CtsPropValue $cpObj $cs.field } else { Get-CtsPropValue $sample $cs.field }
                            if ($null -ne $v -and (Test-CtsG1bNonnegativeInteger $v)) {
                                $validVals.Add([double]$v)
                            } else {
                                $iterMissing++
                            }
                        }
                        if ($validVals.Count -eq 0) {
                            & $addReason 'IncompleteIterationSampling'
                            $steadyVals.Add($null)
                            $peakVals.Add($null)
                            continue
                        }
                        [double]$peak = $validVals[0]
                        foreach ($vv in $validVals) { if ($vv -gt $peak) { $peak = $vv } }
                        $peakVals.Add($peak)

                        $halfStart = [int][Math]::Floor($validVals.Count / 2)
                        $secondHalfCount = $validVals.Count - $halfStart
                        if ($iterMissing -eq 0 -and $secondHalfCount -ge $MinSteadyStateSamples) {
                            $secondHalf = [double[]]::new($secondHalfCount)
                            for ($k = 0; $k -lt $secondHalfCount; $k++) { $secondHalf[$k] = $validVals[$halfStart + $k] }
                            $steadyVals.Add((Get-CtsG1bMedian -Values $secondHalf))
                        } else {
                            & $addReason 'IncompleteIterationSampling'
                            $steadyVals.Add($null)
                        }
                    }
                    $sRec = New-CtsG1bMetricRecord -Name "clientProcess.$($cs.field).steadyState" -Criterion 'G1B-04' `
                        -ClassCandidates $cs.classes -Direction 'Increase' -Values @($steadyVals.ToArray()) `
                        -NoiseSpread $null -ConnDelta $connDelta -BytesDelta $bytesDelta -RequireNoiseSpread $false
                    $pRec = New-CtsG1bMetricRecord -Name "clientProcess.$($cs.field).peak" -Criterion 'G1B-04' `
                        -ClassCandidates $cs.classes -Direction 'Increase' -Values @($peakVals.ToArray()) `
                        -NoiseSpread $null -ConnDelta $connDelta -BytesDelta $bytesDelta -RequireNoiseSpread $false
                    $metricList.Add($sRec)
                    $metricList.Add($pRec)
                    $clientIterationMetrics += @($sRec, $pRec)
                }
            }
        }
    } elseif ($IterationSummaries.Count -gt 0 -and $IterationSummaries.Count -ne $expectedIterations) {
        & $addReason 'IncompleteIterationSampling'
    }

    # Evaluate outcomes and flag states.
    $characterizationOnly = -not $thresholdsApproved
    $acceptanceEligible = $false
    $outcome = 'Inconclusive'

    if (-not $noiseValid) { & $addReason 'InvalidNoiseFloor' }
    if ($null -eq $connDelta -or $connDelta -le 0 -or $null -eq $bytesDelta -or $bytesDelta -le 0) {
        & $addReason 'UnusableWorkNormalization'
    }

    if (-not $thresholdsApproved) {
        & $addReason 'UnapprovedThresholds'
        foreach ($m in $metricList) {
            if (-not $m.complete) { & $addReason 'MissingMetricData' }
            if ($m.requireNoiseSpread -and $null -eq $m.noiseSpread) { & $addReason 'MissingNoiseFloor' }
            $m.flagState = 'CharacterizationOnly'
        }
    } else {
        $anyMetricInconclusive = $false
        $anyMetricFlagged = $false
        foreach ($m in $metricList) {
            $tDef = Resolve-CtsG1bThresholdClass -Thresholds $Thresholds -MetricName $m.name `
                -ClassCandidates $m.classCandidates -Tag $m.tag
            if ($null -eq $tDef) {
                $m.flagState = 'Inconclusive'
                $anyMetricInconclusive = $true
                & $addReason 'MissingThresholdClass'
                continue
            }
            if (-not $m.complete) {
                $m.flagState = 'Inconclusive'
                $anyMetricInconclusive = $true
                & $addReason 'MissingMetricData'
                continue
            }
            if ($m.requireNoiseSpread -and $null -eq $m.noiseSpread) {
                $m.flagState = 'Inconclusive'
                $anyMetricInconclusive = $true
                & $addReason 'MissingNoiseFloor'
                continue
            }
            $noiseTerm = if ($null -ne $m.noiseSpread) { [double](Get-CtsPropValue $tDef 'noiseMultiple') * [double]$m.noiseSpread } else { 0.0 }
            $absTerm = [double](Get-CtsPropValue $tDef 'absoluteFloor')
            $s0Val = [double]$m.values[0]
            $relTerm = if ($s0Val -gt 0.0) { [double](Get-CtsPropValue $tDef 'relativeFloor') * $s0Val } else { 0.0 }
            $limit = [Math]::Max($noiseTerm, [Math]::Max($absTerm, $relTerm))
            $m.thresholdLimit = $limit

            if ($m.growingIntervals -ge ($m.intervalCount - 1) -and [double]$m.totalGrowth -gt $limit) {
                $m.flagState = 'SuspectedLeak'
                $anyMetricFlagged = $true
            } else {
                $m.flagState = 'NotFlagged'
            }
        }

        if ($reasons.Count -gt 0 -or $anyMetricInconclusive) {
            $outcome = 'Inconclusive'
            $acceptanceEligible = $false
        } elseif ($anyMetricFlagged) {
            $outcome = 'SuspectedLeak'
            $acceptanceEligible = $false
        } else {
            $outcome = 'NoLeakDetected'
            $acceptanceEligible = $true
        }
    }

    # Remove internal helper fields before returning and sort descending by perGiB, then totalGrowth (nulls last).
    $publicMetrics = @(foreach ($m in $metricList) {
        [pscustomobject][ordered]@{
            name                  = $m.name
            criterion             = $m.criterion
            metricClass           = $m.metricClass
            tag                   = $m.tag
            direction             = $m.direction
            values                = $m.values
            deltas                = $m.deltas
            intervalCount         = $m.intervalCount
            growingIntervals      = $m.growingIntervals
            totalGrowth           = $m.totalGrowth
            slope                 = $m.slope
            per1000Connections    = $m.per1000Connections
            perGiB                = $m.perGiB
            noiseSpread           = $m.noiseSpread
            thresholdLimit        = $m.thresholdLimit
            firstSeenCapturePoint = $m.firstSeenCapturePoint
            complete              = $m.complete
            missingCount          = $m.missingCount
            flagState             = $m.flagState
        }
    })

    $sortedMetrics = @($publicMetrics | Sort-Object `
        @{ Expression = { if ($null -eq $_.perGiB) { 1 } else { 0 } }; Ascending = $true }, `
        @{ Expression = { if ($null -eq $_.perGiB) { 0.0 } else { -$_.perGiB } }; Ascending = $true }, `
        @{ Expression = { if ($null -eq $_.totalGrowth) { 1 } else { 0 } }; Ascending = $true }, `
        @{ Expression = { if ($null -eq $_.totalGrowth) { 0.0 } else { -$_.totalGrowth } }; Ascending = $true }, `
        @{ Expression = { $_.name }; Ascending = $true })

    return [pscustomobject][ordered]@{
        deviceId                  = $deviceId
        role                      = $role
        bootId                    = $expectedBootId
        snapshotCount             = $Snapshots.Count
        intervalCount             = $Snapshots.Count - 1
        noiseScheduleValid        = $noiseValid
        completedConnectionsDelta = $connDelta
        bytesTransferredDelta     = $bytesDelta
        characterizationOnly      = $characterizationOnly
        acceptanceEligible        = $acceptanceEligible
        outcome                   = $outcome
        inconclusiveReasons       = @($reasons.ToArray())
        flaggedMetrics            = @($sortedMetrics | Where-Object { $_.flagState -ceq 'SuspectedLeak' } | ForEach-Object { $_.name })
        metrics                   = $sortedMetrics
    }
}
