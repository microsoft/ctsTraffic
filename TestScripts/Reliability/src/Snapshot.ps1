<#
Purpose:
    Dot-sourced library (loaded by CtsReliability.psm1) for system snapshots:
    capture, validation, drift comparison, and readable report.

Preconditions:
    - PowerShell 7.5 or later (Core) on the Windows host; CtsReliability.psm1
      enforces this. Script blocks sent to guests run on their Windows
      PowerShell 5.1.
    - Sibling module functions loaded (Lab.ps1, Inventory.ps1, Transport.ps1).
    - Capture needs the Hyper-V module and rights; guest capture also needs a
      guest credential and reachable guests.

Post-conditions:
    - Dot-sourcing defines functions and script constants only.
    - New-CtsSnapshot writes snapshot.json, report.md and manifest.json under
      <OutputRoot>\<snapshotId>, removes the guest sessions it opened, and
      throws rather than overwrite an existing snapshot directory.
#>


# Schema 2 adds interfaceIndex to every ipAddresses item. Schema 1 snapshots stay valid and comparable;
# Compare-CtsSnapshot warns and leaves the schema 2 only property out when the two sides differ.
$script:CtsSnapshotSchemaVersion = 2
$script:CtsSupportedSnapshotSchemaVersions = 1, 2
$script:CtsSchema2OnlyPathPattern = '\.sections\.ipAddresses\.data\[[^\]]*\]\.interfaceIndex$'
$script:CtsDeviceStatuses = 'complete', 'partial', 'failed', 'notCaptured', 'notProvisioned'
$script:CtsDefaultDriftIgnore = @(
    '*.capturedUtc'
    '*.availableMemoryBytes'
    '*.freeBytes'
    '*.sections.neighbors.*'
    '*.lastBootUtc'
    '*.reason'
)

function Get-CtsProp {
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { if ($Object.Contains($Name)) { return $Object[$Name] } return $null }
    $p = $Object.PSObject.Properties[$Name]
    if ($p) { return $p.Value }
    return $null
}

function Test-CtsHasProp {
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $false }
    if ($Object -is [System.Collections.IDictionary]) { return $Object.Contains($Name) }
    return $null -ne $Object.PSObject.Properties[$Name]
}

function New-CtsSnapshot {
    <#
    .SYNOPSIS
    Captures a read-only system snapshot of the Hyper-V host and every lab guest.
    .DESCRIPTION
    Writes snapshot.json (authoritative), report.md, and manifest.json (SHA-256 of each file) into
    <OutputRoot>\<snapshotId>. Returns an object with the path, snapshot, and validation errors.
    Throws instead of overwriting when that directory already exists (same second and computer).
    .PARAMETER HostOnly
    Capture the host and Hyper-V configuration only; guests are recorded as notCaptured.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Definition,
        [int]$VmCount = $Definition.vm.count,
        [ValidateSet('Direct', 'WinRM')][string]$Channel = 'Direct',
        [pscredential]$Credential,
        [string]$OutputRoot = (Join-Path $Definition.labRoot 'snapshots'),
        [switch]$HostOnly,
        [string]$LogPath
    )
    $start = [DateTime]::UtcNow
    $topology = Get-CtsLabTopology -Definition $Definition -VmCount $VmCount
    $snapshotId = 'snap-{0}-{1}' -f $start.ToString('yyyyMMddTHHmmssZ'), ($env:COMPUTERNAME -replace '[^\w-]', '')
    $errors = [System.Collections.Generic.List[string]]::new()

    $hostInventory = Get-CtsDeviceInventory -RootPath $Definition.labRoot -RouteDetailInterface @("vEthernet ($($Definition.namePrefix)*")
    $hyperV = Get-CtsHyperVInventory -VMName @($topology.Vms.Name)
    $hostInventory.sections['hyperV'] = $hyperV
    $hostStatus = if (@($hostInventory.sections.Values | Where-Object { $_.status -ne 'ok' }).Count -eq 0) { 'complete' } else { 'partial' }
    $devices = [System.Collections.Generic.List[object]]::new()
    $devices.Add([ordered]@{ deviceId = $env:COMPUTERNAME; role = 'host'; vmName = $null; channel = 'local'; status = $hostStatus; reason = $null; inventory = $hostInventory })

    $missing = if ($hyperV.status -eq 'ok') { @($hyperV.data.missingVms) } else { @() }
    foreach ($vm in $topology.Vms) {
        $device = [ordered]@{ deviceId = $vm.ComputerName; role = 'guest'; vmName = $vm.Name; channel = $Channel; status = $null; reason = $null; inventory = $null }
        if ($HostOnly) {
            $device.status = 'notCaptured'; $device.reason = 'host-only snapshot'
        }
        elseif ($missing -contains $vm.Name) {
            $device.status = 'notProvisioned'; $device.reason = 'VM does not exist'
        }
        elseif ($null -eq $Credential) {
            $device.status = 'failed'; $device.reason = 'no guest credential supplied'
        }
        else {
            $guestSession = $null
            try {
                $address = if ($Channel -eq 'WinRM') { $vm.MgmtNic.IPv4Address } else { $null }
                $guestSession = New-CtsGuestSession -VMName $vm.Name -Channel $Channel -Credential $Credential -ComputerName $address -LogPath $LogPath
                $inventory = Invoke-CtsGuestCommand -GuestSession $guestSession -ScriptBlock (Get-CtsDeviceInventoryScript) -ArgumentList $Definition.guest.rootPath -Operation 'SnapshotInventory'
                $device.inventory = $inventory
                $unavailable = @($inventory.sections.Values | Where-Object { $_.status -ne 'ok' })
                $device.status = if ($unavailable.Count -eq 0) { 'complete' } else { 'partial' }
            }
            catch {
                $device.status = 'failed'; $device.reason = $_.Exception.Message
            }
            finally {
                if ($guestSession) { Remove-PSSession -Session $guestSession.Session -ErrorAction SilentlyContinue }
            }
        }
        if ($device.status -ne 'complete') { $errors.Add("$($vm.Name): $($device.status) ($($device.reason))") }
        $devices.Add($device)
    }
    if ($hostStatus -ne 'complete') {
        $bad = @($hostInventory.sections.GetEnumerator() | Where-Object { $_.Value.status -ne 'ok' } | ForEach-Object { "$($_.Key): $($_.Value.reason)" })
        $errors.Add("host: partial ($($bad -join '; '))")
    }

    $snapshot = [ordered]@{
        schemaVersion   = $script:CtsSnapshotSchemaVersion
        snapshotId      = $snapshotId
        labId           = $Definition.labId
        captureStartUtc = $start.ToString('o')
        captureEndUtc   = [DateTime]::UtcNow.ToString('o')
        hostOnly        = [bool]$HostOnly
        complete        = (@($devices | Where-Object { $_.status -ne 'complete' }).Count -eq 0)
        topology        = $topology
        devices         = $devices
        errors          = $errors
    }
    # Round-trip so the returned object has the same shape as one read back from disk.
    $json = $snapshot | ConvertTo-Json -Depth 30
    $snapshotObject = $json | ConvertFrom-Json

    $directory = Join-Path $OutputRoot $snapshotId
    if (Test-Path -LiteralPath $directory) {
        throw "Snapshot directory already exists: '$directory'. Earlier evidence is not overwritten; capture again."
    }
    $null = New-Item -ItemType Directory -Path $directory -Force
    $utf8 = [System.Text.UTF8Encoding]::new($false)
    # CreateNew also refuses a concurrent capture that created the same directory after the check above.
    $stream = [System.IO.File]::Open((Join-Path $directory 'snapshot.json'), [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write)
    try {
        $bytes = $utf8.GetBytes($json)
        $stream.Write($bytes, 0, $bytes.Length)
    }
    finally { $stream.Dispose() }
    [System.IO.File]::WriteAllText((Join-Path $directory 'report.md'), (ConvertTo-CtsSnapshotReport -Snapshot $snapshotObject), $utf8)
    Write-CtsManifest -Directory $directory

    return [pscustomobject]@{
        Path             = $directory
        Snapshot         = $snapshotObject
        ValidationErrors = @(Test-CtsSnapshot -Snapshot $snapshotObject)
    }
}

function Write-CtsManifest {
    param([Parameter(Mandatory)][string]$Directory)
    $files = @(Get-ChildItem -LiteralPath $Directory -File | Where-Object Name -ne 'manifest.json' | Sort-Object Name | ForEach-Object {
            [ordered]@{ name = $_.Name; bytes = $_.Length; sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash }
        })
    $manifest = [ordered]@{ createdUtc = [DateTime]::UtcNow.ToString('o'); files = $files }
    [System.IO.File]::WriteAllText((Join-Path $Directory 'manifest.json'), ($manifest | ConvertTo-Json -Depth 5), [System.Text.UTF8Encoding]::new($false))
}

function Test-CtsSnapshotManifest {
    <#
    .SYNOPSIS
    Returns errors for missing or invalid manifest entries and mismatched files.
    #>
    param([Parameter(Mandatory)][string]$Directory)
    $manifest = Get-Content -LiteralPath (Join-Path $Directory 'manifest.json') -Raw | ConvertFrom-Json
    $files = @(Get-CtsProp $manifest 'files')
    $seen = @{}
    foreach ($f in $files) {
        $name = Get-CtsProp $f 'name'
        if ($name -isnot [string] -or $name -notmatch '^[^\\/:*?"<>|\x00-\x1f]+$' -or
            $name -in '.', '..' -or $name -ieq 'manifest.json') {
            'manifest contains an invalid file name'
            continue
        }
        if ($seen.ContainsKey($name)) { "duplicate manifest entry $name"; continue }
        $seen[$name] = $true
        $hash = Get-CtsProp $f 'sha256'
        $bytes = Get-CtsProp $f 'bytes'
        if ($hash -isnot [string] -or $hash -notmatch '^[0-9a-fA-F]{64}$' -or
            ($bytes -isnot [int] -and $bytes -isnot [long]) -or $bytes -lt 0) {
            "invalid manifest metadata $name"
            continue
        }
        $path = Join-Path $Directory $name
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { "missing file $name"; continue }
        if ((Get-Item -LiteralPath $path -ErrorAction Stop).Length -ne $bytes) { "size mismatch $name" }
        if ((Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash -ne $hash) { "hash mismatch $name" }
    }
    if (-not $seen.ContainsKey('snapshot.json')) { 'manifest must contain snapshot.json' }
}

function Test-CtsSnapshot {
    <#
    .SYNOPSIS
    Validates a snapshot object (or snapshot directory) against schema versions 1 and 2. Returns error strings; none means valid.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Object')]$Snapshot,
        [Parameter(Mandatory, ParameterSetName = 'Path')][string]$Path
    )
    if ($PSCmdlet.ParameterSetName -eq 'Path') {
        foreach ($e in @(Test-CtsSnapshotManifest -Directory $Path)) { $e }
        $Snapshot = Get-Content -LiteralPath (Join-Path $Path 'snapshot.json') -Raw | ConvertFrom-Json
    }

    foreach ($name in 'schemaVersion', 'snapshotId', 'labId', 'captureStartUtc', 'captureEndUtc', 'complete', 'topology', 'devices') {
        if (-not (Test-CtsHasProp $Snapshot $name)) { "missing field '$name'" }
    }
    if (-not (Test-CtsHasProp $Snapshot 'devices')) { return }

    $schemaVersion = Get-CtsProp $Snapshot 'schemaVersion'
    if (($schemaVersion -isnot [int] -and $schemaVersion -isnot [long]) -or $schemaVersion -notin $script:CtsSupportedSnapshotSchemaVersions) { "unsupported schemaVersion '$(Format-CtsMessageValue $schemaVersion)'" }
    if ([string](Get-CtsProp $Snapshot 'snapshotId') -notmatch '^snap-\d{8}T\d{6}Z-[\w-]+$') { "malformed snapshotId '$(Get-CtsProp $Snapshot 'snapshotId')'" }
    $times = @{}
    foreach ($name in 'captureStartUtc', 'captureEndUtc') {
        $parsed = [DateTime]::MinValue
        $raw = Get-CtsProp $Snapshot $name
        if ($raw -is [DateTime]) { $times[$name] = $raw }
        elseif ([DateTime]::TryParse([string]$raw, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind, [ref]$parsed)) { $times[$name] = $parsed }
        else { "malformed $name '$raw'" }
    }
    if ($times.Count -eq 2 -and $times.captureEndUtc -lt $times.captureStartUtc) { 'captureEndUtc is before captureStartUtc' }

    $devices = @(Get-CtsProp $Snapshot 'devices')
    if ($devices.Count -eq 0) { 'no devices' }
    $ids = @($devices | ForEach-Object { Get-CtsProp $_ 'deviceId' })
    foreach ($dup in @($ids | Group-Object | Where-Object Count -gt 1)) { "duplicate deviceId '$($dup.Name)'" }
    if (@($devices | Where-Object { (Get-CtsProp $_ 'role') -eq 'host' }).Count -ne 1) { 'snapshot must contain exactly one host device' }

    $topologyVms = @((Get-CtsProp (Get-CtsProp $Snapshot 'topology') 'Vms') | ForEach-Object { Get-CtsProp $_ 'Name' })
    $guestVmNames = @($devices | Where-Object { (Get-CtsProp $_ 'role') -eq 'guest' } | ForEach-Object { Get-CtsProp $_ 'vmName' })
    foreach ($vm in $topologyVms) { if ($guestVmNames -notcontains $vm) { "topology VM '$vm' has no device record" } }
    foreach ($vm in $guestVmNames) { if ($topologyVms -notcontains $vm) { "device vmName '$vm' is not in the topology" } }
    foreach ($link in @(Get-CtsProp (Get-CtsProp $Snapshot 'topology') 'Links')) {
        foreach ($end in @(Get-CtsProp $link 'Vms')) {
            if ($topologyVms -notcontains $end) { "link '$(Get-CtsProp $link 'Pair')' references unknown VM '$end'" }
        }
    }

    foreach ($d in $devices) {
        $id = Get-CtsProp $d 'deviceId'
        $role = Get-CtsProp $d 'role'
        $status = Get-CtsProp $d 'status'
        if ([string]::IsNullOrWhiteSpace([string]$id)) { 'device with empty deviceId' }
        if ($role -notin 'host', 'guest') { "device '$id' has invalid role '$role'" }
        if ($status -notin $script:CtsDeviceStatuses) { "device '$id' has invalid status '$status'" }
        if ($status -in 'failed', 'notCaptured', 'notProvisioned' -and [string]::IsNullOrWhiteSpace([string](Get-CtsProp $d 'reason'))) {
            "device '$id' has status '$status' without a reason"
        }
        $inventory = Get-CtsProp $d 'inventory'
        if ($status -in 'complete', 'partial') {
            $sections = Get-CtsProp $inventory 'sections'
            if ($null -eq $sections) { "device '$id' has status '$status' but no inventory sections"; continue }
            $sectionPairs = if ($sections -is [System.Collections.IDictionary]) { $sections.GetEnumerator() } else { $sections.PSObject.Properties }
            $anyUnavailable = $false
            foreach ($s in $sectionPairs) {
                $sv = $s.Value
                $ss = Get-CtsProp $sv 'status'
                if ($ss -notin 'ok', 'unavailable') { "device '$id' section '$($s.Name)' has invalid status '$ss'" }
                if ([string]::IsNullOrWhiteSpace([string](Get-CtsProp $sv 'source'))) { "device '$id' section '$($s.Name)' has no source" }
                if ([string]::IsNullOrWhiteSpace([string](Get-CtsProp $sv 'capturedUtc'))) { "device '$id' section '$($s.Name)' has no capturedUtc" }
                if ($ss -eq 'unavailable') {
                    $anyUnavailable = $true
                    if ([string]::IsNullOrWhiteSpace([string](Get-CtsProp $sv 'reason'))) { "device '$id' section '$($s.Name)' is unavailable without a reason" }
                }
            }
            if ($status -eq 'complete' -and $anyUnavailable) { "device '$id' is marked complete but has unavailable sections" }
            if ($role -eq 'host' -and -not (Test-CtsHasProp $sections 'hyperV')) { "host device '$id' has no hyperV section" }
        }
    }
    $allComplete = @($devices | Where-Object { (Get-CtsProp $_ 'status') -ne 'complete' }).Count -eq 0
    if ([bool](Get-CtsProp $Snapshot 'complete') -ne $allComplete) { "snapshot 'complete' flag does not match device statuses" }
}

function ConvertTo-CtsFlatMap {
    param($Value, [string]$Prefix, [System.Collections.IDictionary]$Map)
    if ($null -eq $Value) { $Map[$Prefix] = $null; return }
    if ($Value -is [string] -or $Value -is [ValueType]) { $Map[$Prefix] = [string]$Value; return }
    if ($Value -is [System.Collections.IDictionary]) {
        foreach ($k in $Value.Keys) { ConvertTo-CtsFlatMap -Value $Value[$k] -Prefix "$Prefix.$k" -Map $Map }
        return
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $i = 0
        $used = @{}
        foreach ($item in $Value) {
            $key = $null
            $alias = Get-CtsProp $item 'interfaceAlias'
            $displayName = Get-CtsProp $item 'displayName'
            if ($Prefix -like '*.sections.firewall.data.labRules' -and
                $displayName -is [string] -and -not [string]::IsNullOrWhiteSpace($displayName)) {
                $key = "[$displayName]"
            }
            elseif ($alias -and (Get-CtsProp $item 'destinationPrefix')) {
                $key = "[$alias|$(Get-CtsProp $item 'destinationPrefix')|$(Get-CtsProp $item 'nextHop')]"
            }
            elseif ($alias -and (Get-CtsProp $item 'ipAddress')) {
                $key = "[$alias|$(Get-CtsProp $item 'ipAddress')]"
            }
            elseif ($alias -and (Get-CtsProp $item 'addressFamily')) {
                $key = "[$alias|$(Get-CtsProp $item 'addressFamily')]"
            }
            if (-not $key) {
                foreach ($keyName in 'name', 'Name', 'interfaceAlias', 'image', 'drive', 'path') {
                    $candidate = Get-CtsProp $item $keyName
                    if ($candidate -and ($candidate -is [string])) { $key = "[$candidate]"; break }
                }
            }
            if (-not $key) { $key = "[$i]" }
            # Disambiguate items that share a key (for example, several addresses on one interface).
            $suffix = $key; $n = 1
            while ($used.ContainsKey($suffix)) { $n++; $suffix = "$key#$n" }
            $used[$suffix] = $true
            ConvertTo-CtsFlatMap -Value $item -Prefix "$Prefix$suffix" -Map $Map
            $i++
        }
        return
    }
    foreach ($p in $Value.PSObject.Properties) { ConvertTo-CtsFlatMap -Value $p.Value -Prefix "$Prefix.$($p.Name)" -Map $Map }
}

function Compare-CtsSnapshot {
    <#
    .SYNOPSIS
    Reports configuration drift between two snapshots, per device and per value path.
    .PARAMETER IgnorePath
    Wildcard patterns of flattened paths to ignore. Defaults ignore capture times and volatile values
    (available memory, free disk, neighbor cache, boot time) and top-level
    remoting RunspaceId metadata. Specifying IgnorePath replaces that policy.
    .PARAMETER NotesVariable
    Name of a caller variable that receives the comparison notes (string[], empty when there are none). The same
    notes are on every returned drift object as Notes, but a comparison with no drift returns no objects. A note
    is recorded when the two snapshots have different schemaVersion values: the schema 2 only ipAddresses
    interfaceIndex property is then left out of the comparison ("interfaceIndex comparison skipped: v1 vs v2").
    A warning is written as well.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Reference,
        [Parameter(Mandatory)]$Difference,
        [string[]]$IgnorePath = $script:CtsDefaultDriftIgnore,
        [string]$NotesVariable
    )
    $refMap = [ordered]@{}; $difMap = [ordered]@{}
    $referenceVersion = Get-CtsProp $Reference 'schemaVersion'
    $differenceVersion = Get-CtsProp $Difference 'schemaVersion'
    $mixedSchema = "$referenceVersion" -ne "$differenceVersion"
    $notes = [System.Collections.Generic.List[string]]::new()
    if ($mixedSchema) {
        $notes.Add("interfaceIndex comparison skipped: v$(Format-CtsMessageValue $referenceVersion) vs v$(Format-CtsMessageValue $differenceVersion)")
        Write-Warning ("Comparing snapshot schemaVersion '$(Format-CtsMessageValue $referenceVersion)' (reference) with '$(Format-CtsMessageValue $differenceVersion)' (difference). " +
            "The older schema has no ipAddresses interfaceIndex, so that property is left out of the comparison; capture a new reference to compare it.")
    }
    if ($NotesVariable) { $PSCmdlet.SessionState.PSVariable.Set($NotesVariable, [string[]]$notes.ToArray()) }
    $transportPaths = @{}
    foreach ($pair in @(@{ s = $Reference; m = $refMap }, @{ s = $Difference; m = $difMap })) {
        foreach ($d in @(Get-CtsProp $pair.s 'devices')) {
            $deviceId = Get-CtsProp $d 'deviceId'
            ConvertTo-CtsFlatMap -Value (Get-CtsProp $d 'inventory') -Prefix ("{0}" -f $deviceId) -Map $pair.m
            $pair.m["$deviceId.status"] = [string](Get-CtsProp $d 'status')
            $transportPaths["$deviceId.RunspaceId"] = $true
        }
    }
    $keys = @($refMap.Keys) + @($difMap.Keys) | Sort-Object -Unique
    foreach ($k in $keys) {
        $ignored = -not $PSBoundParameters.ContainsKey('IgnorePath') -and $transportPaths.ContainsKey($k)
        foreach ($pattern in $IgnorePath) { if ($k -like $pattern) { $ignored = $true; break } }
        if ($mixedSchema -and $k -match $script:CtsSchema2OnlyPathPattern) { $ignored = $true }
        if ($ignored) { continue }
        $inRef = $refMap.Contains($k); $inDif = $difMap.Contains($k)
        $change = if (-not $inRef) { 'added' } elseif (-not $inDif) { 'removed' } elseif ($refMap[$k] -ne $difMap[$k]) { 'changed' } else { $null }
        if ($change) {
            [pscustomobject]@{
                DeviceId   = $k.Split('.')[0]
                Path       = $k
                Change     = $change
                Reference  = if ($inRef) { $refMap[$k] } else { $null }
                Difference = if ($inDif) { $difMap[$k] } else { $null }
                Notes      = [string[]]$notes.ToArray()
            }
        }
    }
}

# Returns a property value without unrolling arrays (Get-CtsProp unrolls one-element and empty arrays).
function Get-CtsPropValue {
    param($Object, [string]$Name)
    if (-not (Test-CtsHasProp $Object $Name)) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { return , $Object[$Name] }
    return , $Object.PSObject.Properties[$Name].Value
}

function Test-CtsEvidenceMap($Value) {
    return $Value -is [System.Collections.IDictionary] -or $Value -is [System.Management.Automation.PSCustomObject]
}

function Test-CtsEvidenceInteger($Value) {
    return $Value -is [int] -or $Value -is [long] -or $Value -is [uint32]
}

function Get-CtsSettingsEvidenceFindings {
    <#
    .SYNOPSIS
    Read-only check that a snapshot's crash, page-file, WER, Defender, debugger and Windows Update settings
    evidence is readable for each named guest VM. Returns finding strings; none means all evidence is readable.
    .DESCRIPTION
    Compare-CtsSnapshot compares flattened values only, so two unreadable captures compare equal. Run this on both
    captures first and never compare or proceed when it returns findings.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]$Snapshot,
        [Parameter(Mandatory)][string[]]$VmName
    )
    foreach ($vm in $VmName) {
        $devices = @(@(Get-CtsProp $Snapshot 'devices') | Where-Object {
                (Get-CtsProp $_ 'role') -ceq 'guest' -and (Get-CtsProp $_ 'vmName') -ieq $vm })
        if ($devices.Count -ne 1) { "${vm}: expected exactly one guest device, found $($devices.Count)"; continue }
        $deviceStatus = Get-CtsProp $devices[0] 'status'
        if ($deviceStatus -cne 'complete') { "${vm}: guest device status is '$deviceStatus', not 'complete'" }
        $sections = Get-CtsProp (Get-CtsProp $devices[0] 'inventory') 'sections'
        $data = @{}
        foreach ($name in 'crashControl', 'defender', 'debuggers', 'windowsUpdate') {
            $section = Get-CtsProp $sections $name
            $sectionStatus = Get-CtsProp $section 'status'
            if ($sectionStatus -cne 'ok') { "${vm}: section '$name' is not readable (status '$sectionStatus')"; continue }
            $data[$name] = Get-CtsPropValue $section 'data'
        }

        if ($data.ContainsKey('crashControl')) {
            $crash = $data.crashControl
            $cc = Get-CtsPropValue $crash 'crashControl'
            if (-not (Test-CtsEvidenceMap $cc) -or $null -eq (Get-CtsProp $cc 'CrashDumpEnabled')) {
                "${vm}: crashControl values are not readable (CrashDumpEnabled missing)"
            }
            $automatic = Get-CtsPropValue $crash 'automaticManagedPagefile'
            if ($automatic -isnot [bool]) { "${vm}: automaticManagedPagefile is not readable" }
            $pageFiles = Get-CtsPropValue $crash 'pageFiles'
            if ($pageFiles -isnot [System.Collections.IList]) { "${vm}: page-file settings are not readable" }
            else {
                if ($automatic -eq $false -and $pageFiles.Count -eq 0) { "${vm}: page file is manual but no page-file setting was read" }
                foreach ($pf in $pageFiles) {
                    $pfName = Get-CtsProp $pf 'name'
                    $initial = Get-CtsPropValue $pf 'initialMB'
                    $maximum = Get-CtsPropValue $pf 'maximumMB'
                    if ($pfName -isnot [string] -or [string]::IsNullOrWhiteSpace($pfName) -or
                        -not (Test-CtsEvidenceInteger $initial) -or $initial -lt 0 -or
                        -not (Test-CtsEvidenceInteger $maximum) -or $maximum -lt 0) {
                        "${vm}: a page-file setting record is incomplete"
                    }
                }
            }
            $wer = Get-CtsPropValue $crash 'werLocalDumps'
            if ($wer -isnot [System.Collections.IList]) { "${vm}: WER LocalDumps entries are not readable" }
            else {
                $cts = @($wer | Where-Object { (Get-CtsProp $_ 'image') -ceq 'ctsTraffic.exe' })
                if ($cts.Count -ne 1) { "${vm}: expected exactly one WER LocalDumps entry for ctsTraffic.exe, found $($cts.Count)" }
                else {
                    $values = Get-CtsPropValue $cts[0] 'values'
                    $folder = Get-CtsPropValue $values 'DumpFolder'
                    if (-not (Test-CtsEvidenceMap $values) -or $folder -isnot [string] -or [string]::IsNullOrWhiteSpace($folder) -or
                        -not (Test-CtsEvidenceInteger (Get-CtsPropValue $values 'DumpType')) -or
                        -not (Test-CtsEvidenceInteger (Get-CtsPropValue $values 'DumpCount'))) {
                        "${vm}: WER LocalDumps values for ctsTraffic.exe are not readable"
                    }
                }
                foreach ($entry in $wer) {
                    if ($null -eq $entry) { "${vm}: a WER LocalDumps entry is not readable"; continue }
                    if ((Get-CtsProp $entry 'image') -ceq 'ctsTraffic.exe') { continue }
                    if (-not (Test-CtsEvidenceMap (Get-CtsPropValue $entry 'values'))) {
                        "${vm}: WER LocalDumps values for '$(Get-CtsProp $entry 'image')' are not readable"
                    }
                }
            }
        }

        if ($data.ContainsKey('defender')) {
            $defender = $data.defender
            if ((Get-CtsProp (Get-CtsProp $defender 'exclusions') 'readStatus') -cne 'ok') { "${vm}: Defender exclusions are not readable" }
            foreach ($flag in 'realTimeProtectionEnabled', 'antivirusEnabled', 'isTamperProtected') {
                if ((Get-CtsPropValue $defender $flag) -isnot [bool]) { "${vm}: Defender $flag is not readable" }
            }
            $product = Get-CtsProp $defender 'amProductVersion'
            if ($product -isnot [string] -or [string]::IsNullOrWhiteSpace($product)) { "${vm}: Defender amProductVersion is not readable" }
        }

        if ($data.ContainsKey('debuggers')) {
            $records = $data.debuggers
            if ($records -isnot [System.Collections.IList]) { "${vm}: debugger records are not readable" }
            else {
                foreach ($tool in 'cdb.exe', 'ntsd.exe', 'appverif.exe') {
                    $matched = @($records | Where-Object {
                            $p = Get-CtsProp $_ 'path'
                            $p -is [string] -and [IO.Path]::GetFileName($p) -ieq $tool })
                    if ($matched.Count -ne 1) { "${vm}: expected exactly one debugger record for $tool, found $($matched.Count)"; continue }
                    $present = Get-CtsPropValue $matched[0] 'present'
                    if ($present -isnot [bool]) { "${vm}: debugger record for $tool is not readable"; continue }
                    if ($present) {
                        $sha = Get-CtsProp $matched[0] 'sha256'
                        $version = Get-CtsProp $matched[0] 'fileVersion'
                        if ($sha -isnot [string] -or [string]::IsNullOrWhiteSpace($sha) -or
                            $version -isnot [string] -or [string]::IsNullOrWhiteSpace($version)) {
                            "${vm}: debugger record for $tool is missing its hash or version"
                        }
                    }
                    elseif ($tool -ceq 'cdb.exe') { "${vm}: cdb.exe is not present" }
                }
            }
        }
    }
}

# Guest-only, read-only BCD debugger capture. Raw bcdedit output, stderr, suppressed and unclassified values never
# leave this script (not in results or errors). bcdedit /dbgsettings is never run.
$script:CtsBcdDebugStateScript = {
    $ErrorActionPreference = 'Stop'
    $capturedNames = @('debug', 'bootdebug', 'debugtype', 'debugport', 'baudrate', 'hostip', 'port', 'busparams', 'dhcp',
        'noumex', 'hypervisordebug', 'hypervisordebugtype', 'hypervisordebugport', 'hypervisorbaudrate',
        'hypervisorhostip', 'hypervisorhostport', 'inherit')
    $secretNames = @('key', 'hypervisorusekey')
    $irrelevantNames = @('identifier', 'device', 'path', 'description', 'locale', 'osdevice', 'systemroot', 'resumeobject',
        'recoverysequence', 'recoveryenabled', 'displaymessageoverride', 'isolatedcontext', 'allowedinmemorysettings',
        'nx', 'bootmenupolicy', 'hypervisorlaunchtype', 'testsigning', 'flightsigning', 'bootstatuspolicy', 'bootems',
        'ems', 'emsport', 'emsbaudrate', 'badmemoryaccess', 'badmemorylist', 'quietboot', 'bootux', 'bootlog', 'sos',
        'vsmlaunchtype', 'loadoptions')
    $maxObjects = 16
    $maxDepth = 8
    $state = @{
        objects = [System.Collections.Generic.List[object]]::new()
        resolved = [System.Collections.Generic.List[object]]::new()
        unclassified = [System.Collections.Generic.List[object]]::new()
        visited = @{}
        unreadable = $false; cycle = $false; bound = $false
    }

    function Read-BcdObject([string]$Id) {
        $record = [ordered]@{ id = $Id; readable = $false; exitCode = $null }
        if ($Id -notmatch '^\{[0-9A-Za-z-]+\}$') { return @{ record = $record; elements = $null; inherit = @() } }
        $lines = @()
        $previous = $ErrorActionPreference
        $ErrorActionPreference = 'SilentlyContinue'
        try {
            $global:LASTEXITCODE = -1
            $lines = @(& bcdedit.exe /enum $Id 2>&1 | ForEach-Object { [string]$_ })
            $record.exitCode = $global:LASTEXITCODE
        }
        catch { $record.exitCode = $null }
        finally { $ErrorActionPreference = $previous }
        if ($record.exitCode -ne 0) { return @{ record = $record; elements = $null; inherit = @() } }

        $names = [System.Collections.Generic.List[string]]::new()
        $values = @{}
        $inherit = [System.Collections.Generic.List[string]]::new()
        $identifier = $null
        $inBody = $false
        $current = $null
        foreach ($line in $lines) {
            if (-not $inBody) { if ($line -match '^-{3,}\s*$') { $inBody = $true }; continue }
            if ([string]::IsNullOrWhiteSpace($line)) { continue }
            if ($line -match '^\s+(\S+)') {
                if ($current -ceq 'inherit') { $inherit.Add($Matches[1]) }
                continue
            }
            if ($line -notmatch '^(\S+)\s*(.*)$') { continue }
            $name = $Matches[1].ToLowerInvariant()
            $value = $Matches[2].Trim()
            $current = $name
            $names.Add($name)
            if ($name -ceq 'identifier') { $identifier = $value }
            if ($name -ceq 'inherit') { if ($value) { $inherit.Add($value) } }
            elseif ($capturedNames -contains $name) { $values[$name] = $value }
            elseif ($secretNames -notcontains $name -and $irrelevantNames -notcontains $name) {
                $state.unclassified.Add([ordered]@{ id = $Id; name = $name })
            }
        }
        if (-not $inBody -or $identifier -ine $Id) { return @{ record = $record; elements = $null; inherit = @() } }
        $record.readable = $true
        $record.elementNames = @($names)
        $record.inherit = @($inherit)
        return @{ record = $record; elements = $values; inherit = @($inherit) }
    }

    function Search-BcdObject([string]$Id, [int]$Depth, [string[]]$Path) {
        $key = $Id.ToLowerInvariant()
        if ($Path -contains $key) { $state.cycle = $true; return }
        if ($state.visited.ContainsKey($key)) { return }
        if ($state.objects.Count -ge $maxObjects -or $Depth -gt $maxDepth) { $state.bound = $true; return }
        $state.visited[$key] = $true
        $read = Read-BcdObject $Id
        $state.objects.Add($read.record)
        $state.resolved.Add(@{ id = $Id; elements = $read.elements })
        if ($null -eq $read.elements) { $state.unreadable = $true; return }
        foreach ($child in $read.inherit) {
            if ($state.bound) { return }
            Search-BcdObject $child ($Depth + 1) (@($Path) + $key)
        }
    }

    try {
        Search-BcdObject '{current}' 1 @()
        $status = if ($state.unreadable) { 'unreadable' } elseif ($state.cycle) { 'cycle' } elseif ($state.bound) { 'bound' }
        elseif ($state.unclassified.Count -gt 0) { 'unclassified' } else { 'ok' }
        $fields = [ordered]@{}
        foreach ($name in $capturedNames) {
            if ($name -ceq 'inherit') { continue }
            $field = [ordered]@{ state = 'unknown'; value = $null; source = $null }
            foreach ($entry in $state.resolved) {
                # First object in visit order wins; an unreadable object hides everything after it.
                if ($null -eq $entry.elements) { break }
                if ($entry.elements.ContainsKey($name)) {
                    $field.state = if ($entry.id -ceq '{current}') { 'explicit' } else { 'inherited' }
                    $field.value = $entry.elements[$name]
                    $field.source = $entry.id
                    break
                }
            }
            if ($field.state -ceq 'unknown' -and $status -ceq 'ok') { $field.state = 'notSet' }
            $fields[$name] = $field
        }
        [pscustomobject]@{
            status = $status
            objects = @($state.objects)
            unclassifiedElements = @($state.unclassified)
            fields = $fields
        }
    }
    catch { throw 'BCD debug state capture failed.' }
}

function Get-CtsGuestBcdDebugState {
    <#
    .SYNOPSIS
    Read-only capture of the guest's kernel-debugger boot state from {current} and every object it inherits.
    .DESCRIPTION
    Each captured field is explicit, inherited (with source), notSet (whole tree read) or unknown.
    status is 'ok' only when every visited object was readable with no cycle, bound hit or unclassified element.
    The debugger key and raw bcdedit output never leave the guest.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$GuestSession)
    Invoke-CtsGuestCommand -GuestSession $GuestSession -ScriptBlock $script:CtsBcdDebugStateScript -Operation 'BcdDebugState'
}

function ConvertTo-CtsMarkdownCell {
    # Renders a captured value as inert text for one Markdown table cell or list item. Control, format (bidi,
    # zero-width), line and paragraph separator characters become \uXXXX escapes (Format-CtsMessageValue), so a
    # value can never start a new row, heading or line; the text is cut to MaxLength characters plus '...'
    # (default 512, well above any real alias, name or reason). Then backslash, pipe, backtick, angle brackets,
    # square brackets and ampersand get a backslash, so links, images, HTML, code spans and entities stay literal.
    param([AllowNull()]$Value, [int]$MaxLength = 512)
    $text = Format-CtsMessageValue -Value $Value -MaxLength $MaxLength
    return [regex]::Replace($text, '[\\|`<>\[\]&]', '\$0')
}

function ConvertTo-CtsSnapshotReport {
    <#
    .SYNOPSIS
    Renders a human-readable Markdown report of a snapshot.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Snapshot)
    # The report renders whatever was captured; partial or unavailable sections leave fields missing.
    Set-StrictMode -Off
    # Every captured string reaches the report through $cell (ConvertTo-CtsMarkdownCell).
    $cell = { param($Value) ConvertTo-CtsMarkdownCell -Value $Value }
    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.AppendLine("# System snapshot $(& $cell $Snapshot.snapshotId)").AppendLine()
    $null = $sb.AppendLine("- Lab: $(& $cell $Snapshot.labId)")
    $null = $sb.AppendLine("- Captured (UTC): $(& $cell $Snapshot.captureStartUtc) to $(& $cell $Snapshot.captureEndUtc)")
    $null = $sb.AppendLine("- Complete: **$(& $cell $Snapshot.complete)**$(if ($Snapshot.hostOnly) { ' (host-only)' })").AppendLine()

    $null = $sb.AppendLine('## Devices').AppendLine()
    $null = $sb.AppendLine('| Device | Role | VM | Channel | Status | OS | Build | Architecture | Note |')
    $null = $sb.AppendLine('| --- | --- | --- | --- | --- | --- | --- | --- | --- |')
    foreach ($d in $Snapshot.devices) {
        $identity = if ($d.inventory) { $d.inventory.sections.identity.data } else { $null }
        $os = if ($identity) { $identity.osCaption } else { '' }
        $build = if ($identity) { "$($identity.osBuild).$($identity.ubr)" } else { '' }
        $arch = if ($identity) { $identity.processorArchitecture } else { '' }
        $null = $sb.AppendLine("| $(& $cell $d.deviceId) | $(& $cell $d.role) | $(& $cell $d.vmName) | $(& $cell $d.channel) | $(& $cell $d.status) | $(& $cell $os) | $(& $cell $build) | $(& $cell $arch) | $(& $cell $d.reason) |")
    }
    $null = $sb.AppendLine()

    $null = $sb.AppendLine('## Expected topology').AppendLine()
    $null = $sb.AppendLine('| VM | NIC | Switch | Peer | IPv4 | IPv6 | MAC |')
    $null = $sb.AppendLine('| --- | --- | --- | --- | --- | --- | --- |')
    foreach ($vm in $Snapshot.topology.Vms) {
        $m = $vm.MgmtNic
        $null = $sb.AppendLine("| $(& $cell $vm.Name) | $(& $cell $m.Name) | $(& $cell $m.SwitchName) | (management) | $(& $cell "$($m.IPv4Address)/$($m.IPv4Prefix)") | | $(& $cell $m.MacAddress) |")
        foreach ($n in $vm.TestNics) {
            $null = $sb.AppendLine("| $(& $cell $vm.Name) | $(& $cell $n.Name) | $(& $cell $n.SwitchName) | $(& $cell $n.PeerVm) | $(& $cell "$($n.IPv4Address)/$($n.IPv4Prefix)") | $(& $cell "$($n.IPv6Address)/$($n.IPv6Prefix)") | $(& $cell $n.MacAddress) |")
        }
    }
    $null = $sb.AppendLine()

    $null = $sb.AppendLine('## Planned test NIC addresses').AppendLine()
    $null = $sb.AppendLine('| VM | NIC | Index | Family | Address | Prefix | Source |')
    $null = $sb.AppendLine('| --- | --- | --- | --- | --- | --- | --- |')
    foreach ($vm in $Snapshot.topology.Vms) {
        foreach ($n in $vm.TestNics) {
            $planned = @($n.Addresses | Where-Object { $null -ne $_ })
            if ($planned.Count -gt 0) {
                foreach ($a in $planned) { $null = $sb.AppendLine("| $(& $cell $vm.Name) | $(& $cell $n.Name) | $(& $cell $a.Index) | $(& $cell $a.Family) | $(& $cell $a.Address) | $(& $cell $a.PrefixLength) | $(& $cell $a.Source) |") }
            }
            else {
                # Topologies recorded before the address plan carry one scalar address per family.
                $null = $sb.AppendLine("| $(& $cell $vm.Name) | $(& $cell $n.Name) | 0 | IPv4 | $(& $cell $n.IPv4Address) | $(& $cell $n.IPv4Prefix) | |")
                $null = $sb.AppendLine("| $(& $cell $vm.Name) | $(& $cell $n.Name) | 0 | IPv6 | $(& $cell $n.IPv6Address) | $(& $cell $n.IPv6Prefix) | |")
            }
        }
    }
    $null = $sb.AppendLine()

    $null = $sb.AppendLine('## Captured addresses').AppendLine()
    $null = $sb.AppendLine('| Device | Interface | ifIndex | Family | Address | Prefix | Origin | State |')
    $null = $sb.AppendLine('| --- | --- | --- | --- | --- | --- | --- | --- |')
    foreach ($d in $Snapshot.devices) {
        $section = if ($d.inventory) { $d.inventory.sections.ipAddresses } else { $null }
        if (-not $section -or $section.status -ne 'ok') { continue }
        foreach ($a in @($section.data)) {
            $null = $sb.AppendLine("| $(& $cell $d.deviceId) | $(& $cell $a.interfaceAlias) | $(& $cell $a.interfaceIndex) | $(& $cell $a.addressFamily) | $(& $cell $a.ipAddress) | $(& $cell $a.prefixLength) | $(& $cell "$($a.prefixOrigin)/$($a.suffixOrigin)") | $(& $cell $a.addressState) |")
        }
    }
    $null = $sb.AppendLine()

    $hostDevice = $Snapshot.devices | Where-Object role -eq 'host' | Select-Object -First 1
    $hv = if ($hostDevice -and $hostDevice.inventory) { $hostDevice.inventory.sections.hyperV } else { $null }
    $null = $sb.AppendLine('## Hyper-V').AppendLine()
    if ($hv -and $hv.status -eq 'ok') {
        $null = $sb.AppendLine('| Switch | Type | Physical adapter | Extensions |')
        $null = $sb.AppendLine('| --- | --- | --- | --- |')
        foreach ($s in $hv.data.switches) {
            $null = $sb.AppendLine("| $(& $cell $s.name) | $(& $cell $s.switchType) | $(if ($s.physicalAdapterBound) { & $cell $s.netAdapterInterfaceDescription } else { 'none' }) | $(& $cell (@($s.enabledExtensions) -join ', ')) |")
        }
        $null = $sb.AppendLine()
        $null = $sb.AppendLine('| VM | State | Gen | vCPU | Memory (GiB) | Dynamic memory | Auto checkpoints | Adapters | Checkpoints |')
        $null = $sb.AppendLine('| --- | --- | --- | --- | --- | --- | --- | --- | --- |')
        foreach ($v in $hv.data.vms) {
            $adapters = @($v.networkAdapters | ForEach-Object { "$($_.name)->$($_.switchName)" }) -join '; '
            $null = $sb.AppendLine("| $(& $cell $v.name) | $(& $cell $v.state) | $(& $cell $v.generation) | $(& $cell $v.processorCount) | $([math]::Round($v.memoryStartupBytes / 1GB, 1)) | $(& $cell $v.dynamicMemoryEnabled) | $(& $cell $v.automaticCheckpointsEnabled) | $(& $cell $adapters) | $(@($v.checkpoints).Count) |")
        }
        if (@($hv.data.missingVms).Count -gt 0) { $null = $sb.AppendLine().AppendLine("Not provisioned: $(& $cell (@($hv.data.missingVms) -join ', '))") }
    }
    else {
        $null = $sb.AppendLine("Unavailable: $(& $cell $(if ($hv) { $hv.reason } else { 'not captured' }))")
    }
    $null = $sb.AppendLine()

    $null = $sb.AppendLine('## Unavailable sections and errors').AppendLine()
    $count = 0
    foreach ($d in $Snapshot.devices) {
        if (-not $d.inventory) { continue }
        foreach ($p in $d.inventory.sections.PSObject.Properties) {
            if ($p.Value.status -ne 'ok') { $null = $sb.AppendLine("- $(& $cell $d.deviceId) / $(& $cell $p.Name): $(& $cell $p.Value.reason)"); $count++ }
        }
    }
    foreach ($e in @($Snapshot.errors)) { if ($e) { $null = $sb.AppendLine("- $(& $cell $e)"); $count++ } }
    if ($count -eq 0) { $null = $sb.AppendLine('None.') }
    return $sb.ToString()
}
