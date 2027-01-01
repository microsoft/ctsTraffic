<#
Purpose:
    Dot-sourced library (loaded by CtsReliability.psm1) that resolves the draft
    G1B baseline presets into an in-memory plan for offline inspection.

Preconditions:
    - PowerShell 7.5 or later (Core) on the Windows host; CtsReliability.psm1
      enforces this.
    - Sibling module functions loaded (Lab.ps1, Snapshot.ps1 and the scenario
      and watchdog helpers).

Post-conditions:
    - Dot-sourcing defines functions only.
    - Planning returns objects or throws; it writes no file and contacts no
      host or guest.
#>

function Assert-CtsG1bPresetFields($Object, [System.Collections.IDictionary]$Expected, [string]$Path, [int]$Version = 1) {
    if ($Version -eq 2 -and -not (Test-CtsEvidenceMap $Object)) {
        throw "$Path must be an object in the G1B v2 draft preset."
    }
    foreach ($name in $Expected.Keys) {
        $want = $Expected[$name]
        $value = if ($Version -eq 2) { ,(Get-CtsPropValue $Object $name) } else { Get-CtsProp $Object $name }
        $valid = if ($want -is [string]) {
            $value -is [string] -and $value -ceq $want
        } elseif ($want -is [bool]) {
            $value -is [bool] -and $value -eq $want
        } else {
            ($value -is [int] -or $value -is [long]) -and $value -eq $want
        }
        if (-not $valid) { throw "$Path.$name does not match the G1B v$Version draft preset." }
    }
}

function Assert-CtsG1bPresetArray([object[]]$Actual, [string[]]$Expected, [string]$Path, [int]$Version = 1) {
    if ($Actual.Count -ne $Expected.Count) { throw "$Path does not match the G1B v$Version draft preset." }
    for ($i = 0; $i -lt $Expected.Count; $i++) {
        if ($Actual[$i] -isnot [string] -or $Actual[$i] -cne $Expected[$i]) {
            throw "$Path does not match the G1B v$Version draft preset at index $i."
        }
    }
}

function Read-CtsG1bSnapshot([byte[]]$Bytes) {
    $offset = 0
    if ($Bytes.Length -ge 3 -and $Bytes[0] -eq 239 -and $Bytes[1] -eq 187 -and $Bytes[2] -eq 191) { $offset = 3 }
    $utf8 = [System.Text.UTF8Encoding]::new($false, $true)
    $length = $Bytes.Length - $offset
    $text = $utf8.GetString($Bytes, $offset, $length)
    # The native decoders disagree on trailing commas; ignore commas inside strings.
    if ([regex]::Replace($text, '"(?>[^"\\]+|\\[\s\S])*"', '""') -match ',[ \t\r\n]*[}\]]') {
        throw 'Snapshot JSON has a trailing comma.'
    }
    if ($PSVersionTable.PSEdition -eq 'Desktop') { Add-Type -AssemblyName System.Runtime.Serialization -ErrorAction Stop }
    $reader = [System.Runtime.Serialization.Json.JsonReaderWriterFactory]::CreateJsonReader(
        $Bytes, $offset, $length, $utf8, [System.Xml.XmlDictionaryReaderQuotas]::Max, $null)
    try {
        # ConvertFrom-Json overwrites duplicate keys before returning an object.
        # The framework reader exposes each decoded member, including escaped names.
        $objects = @{}
        $numberDepth = -1
        while ($reader.Read()) {
            if ($reader.NodeType -eq [System.Xml.XmlNodeType]::Text -and $reader.Depth -eq $numberDepth -and
                $reader.Value -notmatch '\A-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?\z') {
                throw 'Snapshot JSON has a non-JSON number.'
            }
            if ($reader.NodeType -ne [System.Xml.XmlNodeType]::Element) { continue }
            $depth = $reader.Depth
            if ($depth -gt 64) { throw 'Snapshot JSON exceeds the supported depth.' }
            $type = $reader.GetAttribute('type')
            $numberDepth = if ($type -ceq 'number') { $depth + 1 } else { -1 }
            if ($depth -eq 0 -and $type -cne 'object') { throw 'Snapshot JSON must contain one object.' }
            $parent = $objects[$depth - 1]
            if ($null -ne $parent) {
                $name = if ($reader.NamespaceURI -ceq 'item') { $reader.GetAttribute('item') } else { $reader.LocalName }
                if (-not $parent.Add($name)) { throw "Snapshot JSON has a duplicate member '$name'." }
            }
            $objects[$depth] = if ($type -ceq 'object') {
                # Keep an empty HashSet as an object rather than enumerating it.
                ,([System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase))
            } else { $null }
        }
    } finally {
        $reader.Dispose()
    }
    $text | ConvertFrom-Json -ErrorAction Stop
}

function Get-CtsG1bGuid($Value) {
    $guid = [guid]::Empty
    if ($Value -is [string] -and [guid]::TryParse($Value, [ref]$guid) -and $guid -ne [guid]::Empty) {
        $guid.ToString('D')
    }
}

function Get-CtsG1bMac($Value) {
    if ($Value -is [string] -and $Value -cmatch '\A(?:[0-9A-Fa-f]{12}|(?:[0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2})\z') {
        ($Value -replace '-').ToUpperInvariant()
    }
}

function Get-CtsG1bInventoryData($Device, [string]$Name) {
    $section = Get-CtsProp (Get-CtsProp (Get-CtsProp $Device 'inventory') 'sections') $Name
    $data = Get-CtsProp $section 'data'
    if ((Get-CtsProp $section 'status') -cne 'ok' -or $null -eq $data) { throw "Snapshot section '$Name' is unavailable." }
    $data
}

function Assert-CtsG1bVerifierDisabled($Guest, [string]$Letter) {
    $verifier = Get-CtsG1bInventoryData $Guest 'verifier'
    $scanComplete = Get-CtsPropValue $verifier 'applicationVerifierScanComplete'
    if ($scanComplete -isnot [bool] -or -not $scanComplete) {
        throw "Snapshot VM-$Letter lacks evidence of a completed Application Verifier scan. Recapture the snapshot with the current inventory tool."
    }
    $images = $verifier.PSObject.Properties['applicationVerifierImages']
    if ($null -eq $images -or $images.Value -isnot [array] -or $images.Value.Count -ne 0) {
        throw "Snapshot VM-$Letter does not establish that Application Verifier is disabled."
    }
    $drivers = $verifier.PSObject.Properties['driverVerifierDrivers']
    $level = $verifier.PSObject.Properties['driverVerifierLevel']
    if ($null -eq $drivers -or $null -eq $level -or
        ($null -ne $drivers.Value -and ($drivers.Value -isnot [string] -or $drivers.Value -ne '')) -or
        ($null -ne $level.Value -and (($level.Value -isnot [int] -and $level.Value -isnot [long]) -or $level.Value -ne 0))) {
        throw "Snapshot VM-$Letter has missing or incompatible Driver Verifier registry evidence."
    }

    # The registry is not evidence of runtime state; require explicit results from both queries.
    $idle = 'No drivers are currently verified\.'
    $settingsOff = '\AVerifier Flags: 0x0+\n' +
        '(?:(?:Standard|Additional|Internal) Flags:\n|\[ \] 0x[0-9a-f]+ [^\n]+\n|\[X\] Indicates flag is enabled\.\n)*' +
        '(?:Active Rule Classes:\nNone\n)?(?:Boot Mode:\n[^\n]+\n)?(?:Rules:\nAll rules are using default settings\n)?' +
        "(?:Verified Drivers:\nNone|$idle)\z"
    foreach ($name in 'driverVerifierSettings', 'driverVerifierActive') {
        $query = $verifier.PSObject.Properties[$name]
        if ($null -eq $query -or $query.Value -isnot [array] -or
            @($query.Value | Where-Object { $_ -isnot [string] -or $_ -match '[\r\n]' }).Count -ne 0) {
            throw "Snapshot VM-$Letter lacks valid Driver Verifier evidence ($name)."
        }
        $text = ($query.Value | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' }) -join "`n"
        if ($text -notmatch "\A$idle\z" -and ($name -ne 'driverVerifierSettings' -or $text -notmatch $settingsOff)) {
            throw "Snapshot VM-$Letter does not establish that Driver Verifier is disabled ($name)."
        }
    }
}

function Get-CtsG1bParticipants($Snapshot, [string[]]$Addresses, [string]$Architecture = 'arm64') {
    $topology = $Snapshot.topology
    $vms = @($topology.Vms)
    $links = @($topology.Links)
    if (($topology.VmCount -isnot [int] -and $topology.VmCount -isnot [long]) -or
        $topology.VmCount -ne 2 -or $vms.Count -ne 2 -or $links.Count -ne 1 -or
        $topology.LabId -isnot [string] -or $Snapshot.labId -isnot [string] -or
        $topology.LabId -ne $Snapshot.labId -or [string]::IsNullOrWhiteSpace($Snapshot.labId) -or
        $links[0].Pair -isnot [string] -or $links[0].Pair -cne 'AB') { throw 'Snapshot must declare the two-VM AB topology.' }

    $link = $links[0]
    $switchName = Get-CtsProp $link 'SwitchName'
    $managementSwitchName = Get-CtsProp (Get-CtsProp $topology 'Management') 'SwitchName'
    if ($switchName -isnot [string] -or [string]::IsNullOrWhiteSpace($switchName) -or
        $managementSwitchName -isnot [string] -or [string]::IsNullOrWhiteSpace($managementSwitchName) -or
        $switchName -eq $managementSwitchName -or
        @($link.Vms).Count -ne 2 -or @($link.Vms | Where-Object { $_ -isnot [string] }).Count -ne 0) {
        throw 'Snapshot AB link declaration is invalid.'
    }

    $devices = @($Snapshot.devices)
    if ($devices.Count -ne 3 -or @($devices | Where-Object { $_.status -isnot [string] -or $_.status -cne 'complete' }).Count -ne 0) {
        throw 'Snapshot must contain one host and two guests with complete inventories.'
    }
    $hostDevices = @($devices | Where-Object role -CEQ 'host')
    if ($hostDevices.Count -ne 1) { throw 'Snapshot must contain exactly one host inventory.' }
    $hyperV = Get-CtsG1bInventoryData $hostDevices[0] 'hyperV'
    if ($hyperV.missingVms -isnot [array] -or $hyperV.missingVms.Count -ne 0 -or
        @($hyperV.vms).Count -ne 2) { throw 'Snapshot Hyper-V inventory must contain both VMs with none missing.' }
    $switches = @($hyperV.switches | Where-Object name -EQ $switchName)
    if ($switches.Count -ne 1) { throw 'Snapshot AB switch name is missing or ambiguous.' }
    $switch = $switches[0]
    $switchId = Get-CtsG1bGuid $switch.id
    if (-not $switchId -or $switch.name -isnot [string] -or $switch.switchType -isnot [string] -or
        @($hyperV.switches | Where-Object { (Get-CtsG1bGuid $_.id) -eq $switchId }).Count -ne 1 -or
        $switch.switchType -ne 'Private' -or $switch.physicalAdapterBound -isnot [bool] -or $switch.physicalAdapterBound -or
        -not (Test-CtsHasProp $switch 'netAdapterInterfaceDescription') -or
        ($null -ne $switch.netAdapterInterfaceDescription -and $switch.netAdapterInterfaceDescription -isnot [string]) -or
        $switch.netAdapterInterfaceDescription -or $hyperV.hostVnics -isnot [array] -or
        @($hyperV.hostVnics | Where-Object switchName -EQ $switchName).Count -ne 0) {
        throw 'Snapshot AB switch must have a unique ID, be Private, and have no physical or host adapter bound.'
    }

    $guestDevices = @($devices | Where-Object role -CEQ 'guest')
    $allGuestAddresses = @(foreach ($guestDevice in $guestDevices) { Get-CtsG1bInventoryData $guestDevice 'ipAddresses' })
    $firstVlanMode = $null
    $firstVlanId = $null
    $participants = @(
        for ($i = 0; $i -lt 2; $i++) {
            $letter = @('A', 'B')[$i]
            $role = @('server', 'client')[$i]
            $address = $Addresses[$i]
            $vmMatches = @($vms | Where-Object Letter -CEQ $letter)
            if ($vmMatches.Count -ne 1) { throw "Snapshot topology must identify VM-$letter exactly once." }
            $vm = $vmMatches[0]
            if ($vm.Letter -isnot [string] -or $vm.Name -isnot [string] -or [string]::IsNullOrWhiteSpace($vm.Name) -or
                $vm.ComputerName -isnot [string] -or [string]::IsNullOrWhiteSpace($vm.ComputerName) -or
                @($link.Vms | Where-Object { $_ -eq $vm.Name }).Count -ne 1) {
                throw "Snapshot AB link must identify VM-$letter exactly once."
            }
            $guests = @($guestDevices | Where-Object vmName -EQ $vm.Name)
            $hostVms = @($hyperV.vms | Where-Object name -EQ $vm.Name)
            if ($guests.Count -ne 1 -or $hostVms.Count -ne 1 -or $hostVms[0].name -isnot [string] -or
                $guests[0].vmName -isnot [string] -or $guests[0].deviceId -isnot [string] -or $guests[0].deviceId -ne $vm.ComputerName) {
                throw "Snapshot VM-$letter host or guest identity is missing, ambiguous, or inconsistent."
            }
            $guest = $guests[0]
            $vmId = Get-CtsG1bGuid $hostVms[0].id
            $identity = Get-CtsG1bInventoryData $guest 'identity'
            if (-not $vmId -or $identity.computerName -isnot [string] -or $identity.computerName -ne $guest.deviceId) {
                throw "Snapshot VM-$letter identity does not bind."
            }
            if ($identity.processorArchitecture -isnot [string] -or $identity.editionId -isnot [string] -or
                $identity.osCaption -isnot [string] -or $identity.osBuild -isnot [string] -or
                $identity.processorArchitecture -ne $Architecture -or $identity.editionId -ne 'Professional' -or
                $identity.osCaption -notmatch '\A(?:Microsoft )?Windows 11 Pro\z' -or
                $identity.osBuild -notmatch '\A[1-9][0-9]*\z') {
                throw "Snapshot VM-$letter must be Windows 11 Pro $($Architecture.ToUpperInvariant()) with a recorded build."
            }

            $nics = @($vm.TestNics)
            $peer = @($link.Vms | Where-Object { $_ -ne $vm.Name })
            if ($nics.Count -ne 1 -or $peer.Count -ne 1) {
                throw "Snapshot VM-$letter must declare one test NIC and one peer."
            }
            $nic = $nics[0]
            if ($nic.PeerVm -isnot [string] -or $nic.Link -isnot [string] -or $nic.SwitchName -isnot [string] -or
                $nic.IPv4Address -isnot [string] -or ($nic.IPv4Prefix -isnot [int] -and $nic.IPv4Prefix -isnot [long]) -or
                $nic.PeerVm -ne $peer[0] -or $nic.Link -cne 'AB' -or $nic.SwitchName -ne $switchName -or
                $nic.IPv4Address -cne $address -or $nic.IPv4Prefix -ne 24) {
                throw "Snapshot VM-$letter declared test NIC does not match the AB IPv4 preset."
            }
            $mac = Get-CtsG1bMac $nic.MacAddress
            $hostNics = @($hostVms[0].networkAdapters)
            $attached = @($hostNics | Where-Object { (Get-CtsG1bGuid $_.switchId) -eq $switchId -or $_.switchName -eq $switchName })
            if (-not $mac -or $nic.Name -isnot [string] -or [string]::IsNullOrWhiteSpace($nic.Name) -or $attached.Count -ne 1 -or
                @($hostNics | Where-Object { (Get-CtsG1bMac $_.macAddress) -eq $mac }).Count -ne 1 -or
                @($hostNics | Where-Object name -EQ $nic.Name).Count -ne 1 -or
                $attached[0].switchName -isnot [string] -or $attached[0].name -isnot [string] -or
                (Get-CtsG1bGuid $attached[0].switchId) -ne $switchId -or $attached[0].switchName -ne $switchName -or
                $attached[0].name -ne $nic.Name -or (Get-CtsG1bMac $attached[0].macAddress) -ne $mac) {
                throw "Snapshot VM-$letter test NIC attachment does not bind to the AB switch."
            }
            $vlanMode = Get-CtsPropValue $attached[0] 'vlanMode'
            $vlanId = Get-CtsPropValue $attached[0] 'accessVlanId'
            if ($vlanMode -isnot [string] -or $vlanMode -notin @('Untagged', 'Access') -or
                ($vlanMode -eq 'Access' -and (
                    ($vlanId -isnot [int] -and $vlanId -isnot [long]) -or $vlanId -lt 1 -or $vlanId -gt 4094))) {
                throw "Snapshot VM-$letter AB adapter lacks supported VLAN evidence. Recapture the snapshot with the current inventory tool."
            }
            if ($i -eq 0) {
                $firstVlanMode = $vlanMode
                $firstVlanId = $vlanId
            } elseif ($vlanMode -ne $firstVlanMode -or ($vlanMode -eq 'Access' -and $vlanId -ne $firstVlanId)) {
                throw 'Snapshot AB adapters have incompatible VLAN settings. Both must be untagged or use the same access VLAN ID.'
            }
            $adapters = @(Get-CtsG1bInventoryData $guest 'adapters')
            $testNic = @($adapters | Where-Object { (Get-CtsG1bMac $_.macAddress) -eq $mac })
            $guestAddresses = @(Get-CtsG1bInventoryData $guest 'ipAddresses')
            $ips = @($guestAddresses | Where-Object ipAddress -CEQ $address)
            if ($testNic.Count -ne 1 -or $testNic[0].name -isnot [string] -or [string]::IsNullOrWhiteSpace($testNic[0].name) -or
                @($adapters | Where-Object name -EQ $testNic[0].name).Count -ne 1 -or $ips.Count -ne 1 -or
                $ips[0].ipAddress -isnot [string] -or $ips[0].interfaceAlias -isnot [string] -or $ips[0].addressFamily -isnot [string] -or
                ($ips[0].prefixLength -isnot [int] -and $ips[0].prefixLength -isnot [long]) -or
                $ips[0].interfaceAlias -ne $testNic[0].name -or $ips[0].addressFamily -ne 'IPv4' -or $ips[0].prefixLength -ne 24 -or
                -not (Test-CtsHasProp $ips[0] 'addressState') -or
                $ips[0].addressState -isnot [string] -or $ips[0].addressState -ne 'Preferred' -or
                @($allGuestAddresses | Where-Object { Test-CtsSameAddress (Get-CtsProp $_ 'ipAddress') $address }).Count -ne 1) {
                throw "Snapshot VM-$letter IPv4 endpoint $address must be Preferred exactly once, on the AB guest adapter."
            }
            Assert-CtsG1bVerifierDisabled $guest $letter
            [pscustomobject][ordered]@{
                role = $role; deviceId = $guest.deviceId; vmName = $vm.Name; vmId = $vmId; address = $address
                osBuild = [string]$identity.osBuild; architecture = $Architecture; macAddress = $mac
                switchName = $switchName; switchId = $switchId
            }
        }
    )
    if ($participants[0].vmId -eq $participants[1].vmId -or $participants[0].macAddress -eq $participants[1].macAddress) {
        throw 'Snapshot AB participants share a VM ID or test NIC MAC.'
    }
    $participants
}

function Get-CtsG1bV2Layout {
    [ordered]@{
        hostRunDirectory = '{hostLabRoot}\runs\baseline-{runId}'
        guestRunDirectory = 'C:\ctsReliability\runs\baseline-{runId}'
        hostArtifactDirectory = 'evidence'
        measurementDirectory = 'measurements/{measurementId}/{deviceId}'
        snapshotDirectory = 'snapshots/{snapshotId}'
        closeoutManifest = 'closeout.json'
    }
}

function ConvertTo-CtsG1bHostLabRoot($Path) {
    $errorText = 'HostLabRoot must be a canonical drive-letter lab directory, such as D:\ctsReliability.'
    if ($Path -isnot [string] -or $Path -cnotmatch '\A[A-Z]:\\[A-Za-z0-9_][A-Za-z0-9_. -]*(?:\\[A-Za-z0-9_][A-Za-z0-9_. -]*)*\z') {
        throw $errorText
    }
    $segments = $Path.Substring(3).Split('\')
    foreach ($segment in $segments) {
        if ($segment.Length -gt 255 -or $segment -match '[. ]\z' -or
            $segment -match '\A(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9]) *(?:\.|\z)') {
            throw $errorText
        }
    }
    if ($segments[0] -in $script:CtsGuestRootPathReserved) { throw $errorText }
    $Path
}

function New-CtsG1bProcessSlot($Participant, [string]$Stem, [string]$HostRunDirectory, [string]$GuestRunDirectory) {
    $hostStem = "$HostRunDirectory\evidence\$Stem"
    $guestStem = "$GuestRunDirectory\$Stem"
    [pscustomobject][ordered]@{
        role = $Participant.role; vmId = $Participant.vmId; executable = 'ctsTraffic.exe'; arguments = @()
        artifacts = [pscustomobject][ordered]@{
            guestConnectionCsv = "$guestStem-connection.csv"; guestStatusCsv = "$guestStem-status.csv"
            commandRecord = "$hostStem-command.json"; stdout = "$hostStem-stdout.txt"; stderr = "$hostStem-stderr.txt"
            connectionCsv = "$hostStem-connection.csv"; statusCsv = "$hostStem-status.csv"; result = "$hostStem-result.json"
        }
        summary = $null
    }
}

function Get-CtsG1bBaselinePlan {
    <#
    .SYNOPSIS
    Resolves the draft IPv4 G1B baseline for offline inspection only.
    .DESCRIPTION
    Returns an in-memory plan, not execution readiness. SnapshotBytes is the
    exact UTF-8 snapshot.json input. The binary hash and architecture are declarations.
    GuestRootPath is the lab definition's guest.rootPath; v1 also uses it for the host run directory.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Scenario,
        [Parameter(Mandatory)][byte[]]$SnapshotBytes,
        [Parameter(Mandatory)][ValidatePattern('(?-i:\A[A-Za-z0-9][A-Za-z0-9-]{0,63}\z)')][string]$RunId,
        [Parameter(Mandatory)][ValidateSet('Characterization', 'Acceptance')][string]$Mode,
        [Parameter(Mandatory)][ValidatePattern('(?-i:\A[0-9a-fA-F]{64}\z)')][string]$BinarySha256,
        [Parameter(Mandatory)][ValidateSet('arm64', 'amd64')][string]$BinaryArchitecture,
        $HostLabRoot,
        [string]$GuestRootPath = 'C:\ctsReliability'
    )

    $version = Get-CtsPropValue $Scenario 'scenarioVersion'
    if (($version -isnot [int] -and $version -isnot [long]) -or $version -notin 1, 2) {
        throw 'scenario.scenarioVersion does not match a supported G1B draft preset.'
    }
    $architecture = if ($version -eq 1) { 'arm64' } else { 'amd64' }
    if ($BinaryArchitecture -ne $architecture) { throw "G1B v$version requires a $architecture binary declaration." }
    $budget = $null
    $guestRunDirectory = "$(ConvertTo-CtsGuestRootPath $GuestRootPath)\runs\baseline-$RunId"
    $hostRunDirectory = $guestRunDirectory
    Assert-CtsG1bPresetFields $Scenario ([ordered]@{
        schemaVersion = 1; scenarioId = 'G1B-CLEAN-BASELINE'; scenarioVersion = $version; status = 'draft'
    }) 'scenario' $version
    if ($version -eq 2) {
        $HostLabRoot = ConvertTo-CtsG1bHostLabRoot $HostLabRoot
        $hostRunDirectory = "$HostLabRoot\runs\baseline-$RunId"
        $paths = Get-CtsPropValue (Get-CtsPropValue $Scenario 'artifacts') 'paths'
        Assert-CtsG1bPresetFields $paths (Get-CtsG1bV2Layout) 'artifacts.paths' $version
        $budget = Get-CtsG1bWatchdogBudget -Timing (Get-CtsPropValue $Scenario 'watchdog')
    } elseif ($PSBoundParameters.ContainsKey('HostLabRoot')) {
        throw 'HostLabRoot is supported only by the G1B v2 draft preset.'
    }
    $scope = Get-CtsPropValue $Scenario 'scope'
    Assert-CtsG1bPresetFields $scope ([ordered]@{
        goal = '1B'; systemClass = 'desktop'; topology = 'two-vm-private-ab'; guestOs = 'Windows 11 Pro'; architecture = $architecture
    }) 'scope' $version
    Assert-CtsG1bPresetFields (Get-CtsPropValue $scope 'roles') ([ordered]@{ server = 'VM-A'; client = 'VM-B' }) 'scope.roles' $version
    $workload = Get-CtsPropValue $Scenario 'workload'
    Assert-CtsG1bPresetFields $workload ([ordered]@{
        executable = 'ctsTraffic.exe'; protocol = 'tcp'; io = 'iocp'; pattern = 'duplex'; addressFamily = 'ipv4'
        serverAddress = '192.168.1.1'; clientAddress = '192.168.1.2'; connections = 8; transferBytesPerConnection = 1073741824
        measuredTimeLimitMs = 300000; warmupIterations = 1; measuredIterations = 5; statusUpdateMs = 5000
        verification = 'data'; persistentServer = $true
    }) 'workload' $version
    if ($version -eq 2) { Assert-CtsG1bPresetFields $workload ([ordered]@{ pilotTimeLimitMs = 300000 }) 'workload' $version }
    $instrumentation = Get-CtsPropValue $Scenario 'instrumentation'
    Assert-CtsG1bPresetFields $instrumentation ([ordered]@{
        applicationVerifier = 'disabled'; driverVerifier = 'disabled'; faultInjection = 'none'
        sampleIntervalMs = 5000; noiseFloorSnapshotCount = 3; noiseFloorIntervalMs = 60000
    }) 'instrumentation' $version
    $quiescence = Get-CtsPropValue $instrumentation 'quiescence'
    Assert-CtsG1bPresetFields $quiescence ([ordered]@{
        clientsExited = $true; testPortConnectionsRemaining = 0; cpuBelowPercent = 5; settleSeconds = 60; timeoutSeconds = 300
        onTimeout = 'capture-not-quiescent-and-mark-leak-analysis-inconclusive'
    }) 'instrumentation.quiescence' $version
    $warmups = Get-CtsProp $workload 'warmupIterations'
    $measured = Get-CtsProp $workload 'measuredIterations'
    $timeLimitMs = Get-CtsProp $workload 'measuredTimeLimitMs'
    $lastSlot = $warmups + $measured - 1
    $snapshots = @(0..$lastSlot | ForEach-Object { "S$_" })
    if ($version -eq 2 -and ((Get-CtsPropValue $instrumentation 'leakSnapshots') -isnot [array] -or
        (Get-CtsPropValue $workload 'serverArguments') -isnot [array] -or
        (Get-CtsPropValue $workload 'clientArguments') -isnot [array])) {
        throw 'G1B v2 snapshot points and argument vectors must be arrays.'
    }
    Assert-CtsG1bPresetArray @(Get-CtsProp $instrumentation 'leakSnapshots') $snapshots 'instrumentation.leakSnapshots' $version
    $serverTemplate = @(
        '-Listen:{serverAddress}', '-Pattern:duplex', '-IO:iocp', '-Transfer:1073741824', '-Verify:data'
        '-ConnectionFilename:{serverConnectionCsv}', '-StatusFilename:{serverStatusCsv}', '-StatusUpdate:5000'
    )
    if ($version -eq 2) { $serverTemplate += "-TimeLimit:$($budget.watchdogMs)" }
    Assert-CtsG1bPresetArray @(Get-CtsProp $workload 'serverArguments') $serverTemplate 'workload.serverArguments' $version
    Assert-CtsG1bPresetArray @(Get-CtsProp $workload 'clientArguments') @(
        '-Target:{serverAddress}', '-Bind:{clientAddress}', '-Pattern:duplex', '-IO:iocp', '-Transfer:1073741824'
        '-Connections:8', '-Verify:data', '-TimeLimit:{timeLimitMs}', '-ConnectionFilename:{clientConnectionCsv}'
        '-StatusFilename:{clientStatusCsv}', '-StatusUpdate:5000'
    ) 'workload.clientArguments' $version

    $bytes = [byte[]]$SnapshotBytes.Clone()
    $snapshot = Read-CtsG1bSnapshot $bytes
    $errors = @(Test-CtsSnapshot -Snapshot $snapshot)
    if ($errors.Count -gt 0) { throw "Invalid snapshot: $($errors -join '; ')" }
    if (($snapshot.schemaVersion -isnot [int] -and $snapshot.schemaVersion -isnot [long]) -or $snapshot.snapshotId -isnot [string] -or
        $snapshot.complete -isnot [bool] -or -not $snapshot.complete -or
        -not (Test-CtsHasProp $snapshot 'hostOnly') -or $snapshot.hostOnly -isnot [bool] -or $snapshot.hostOnly) {
        throw 'Expected a complete, non-host-only snapshot.'
    }
    $participants = @(Get-CtsG1bParticipants $snapshot @((Get-CtsProp $workload 'serverAddress'), (Get-CtsProp $workload 'clientAddress')) $architecture)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $snapshotHash = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '') }
    finally { $sha.Dispose() }

    $server = New-CtsG1bProcessSlot $participants[0] 'server' $hostRunDirectory $guestRunDirectory
    $server.arguments = @(
        "-Listen:$($participants[0].address)", '-Pattern:duplex', '-IO:iocp', '-Transfer:1073741824', '-Verify:data'
        "-ConnectionFilename:$($server.artifacts.guestConnectionCsv)", "-StatusFilename:$($server.artifacts.guestStatusCsv)", '-StatusUpdate:5000'
    )
    if ($version -eq 2) { $server.arguments += "-TimeLimit:$($budget.watchdogMs)" }
    $clients = @(
        for ($i = 0; $i -le $lastSlot; $i++) {
            $client = New-CtsG1bProcessSlot $participants[1] "client-$i" $hostRunDirectory $guestRunDirectory
            $client.arguments = @(
                "-Target:$($participants[0].address)", "-Bind:$($participants[1].address)", '-Pattern:duplex', '-IO:iocp'
                '-Transfer:1073741824', '-Connections:8', '-Verify:data', "-TimeLimit:$timeLimitMs"
                "-ConnectionFilename:$($client.artifacts.guestConnectionCsv)", "-StatusFilename:$($client.artifacts.guestStatusCsv)", '-StatusUpdate:5000'
            )
            [pscustomobject][ordered]@{ index = $i; warmup = $i -lt $warmups; process = $client; snapshotAfterQuiescence = $snapshots[$i] }
        }
    )
    $blockers = @('ExecutionUnsupported')
    if ($version -eq 1) { $blockers += @('ServerWatchdogUnresolved', 'ServerStopProcedureUnresolved') }
    if ($Mode -eq 'Acceptance') {
        $blockers += @('G1B-03.WorkTarget', 'G1B-03.WorkRateTolerance', 'G1B-04.LeakThresholds', 'G1B-05.LeakThresholds', 'G1B-06.LeakThresholds')
    }
    $plan = [ordered]@{
        schemaVersion = 1; scenarioId = 'G1B-CLEAN-BASELINE'; scenarioVersion = [int]$version
        snapshotId = $snapshot.snapshotId; snapshotSha256 = $snapshotHash
        binaryDeclaration = [pscustomobject][ordered]@{ sha256 = $BinarySha256.ToUpperInvariant(); architecture = $BinaryArchitecture.ToLowerInvariant() }
        runId = $RunId; mode = if ($Mode -eq 'Acceptance') { 'Acceptance' } else { 'Characterization' }
        addressFamily = 'IPv4'; participants = $participants; hostRunDirectory = $hostRunDirectory; guestRunDirectory = $guestRunDirectory
        server = $server
        noiseFloor = [pscustomobject][ordered]@{ afterServerListening = $true; snapshotCount = 3; intervalMs = 60000 }
        clients = $clients
        sampleIntervalMs = 5000
        quiescence = [pscustomobject][ordered]@{
            clientsExited = $true; testPortConnectionsRemaining = 0; excludeServerListeners = $true; includeTimeWait = $true
            cpuBelowPercent = 5; settleSeconds = 60; timeoutSeconds = 300
            onTimeout = 'capture-not-quiescent-and-mark-leak-analysis-inconclusive'
        }
        timingSubtotalMs = 2 * 60000 + $clients.Count * ($timeLimitMs + 300000)
        executionBlockers = $blockers
    }
    if ($version -eq 2) {
        $plan['hostLabRoot'] = $HostLabRoot
        $plan['hostArtifactDirectory'] = "$hostRunDirectory\evidence"
        $plan['timingSubtotalMs'] = $budget.timingSubtotalMs
        $plan['watchdog'] = $budget
        $plan['stopPolicy'] = [pscustomobject][ordered]@{
            normalLadder = @('GracefulStop', 'ForcedStop', 'StopUnknown')
            watchdogLadder = @('WatchdogExpired', 'ForcedStop', 'StopUnknown')
            clock = 'ServerLaunchMonotonicElapsedMs'; exitProofRequired = $true; retryUnknown = $false
        }
    }
    [pscustomobject]$plan
}
