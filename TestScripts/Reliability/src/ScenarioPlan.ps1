<#
Purpose:
    Dot-sourced library (loaded by CtsReliability.psm1) with the G1B snapshot,
    participant, host lab root and checked-in scenario checks used by the G1B
    live series. Plans come from Resolve-CtsScenarioPlan (ScenarioTranslator.ps1).

Preconditions:
    - PowerShell 7.5 or later (Core) on the Windows host; CtsReliability.psm1
      enforces this.
    - Sibling module functions loaded (Lab.ps1, Snapshot.ps1 and the scenario
      and watchdog helpers).

Post-conditions:
    - Dot-sourcing defines functions only.
    - The functions return objects or throw; they write no file and contact no
      host or guest.
#>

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

function Get-CtsG1bScenarioContract {
    # Reads the checked-in G1B scenario: its exact bytes (for the planner), scenarioVersion and watchdogMs, which must
    # equal the approved watchdog budget.
    param([string]$ScenarioPath = (Join-Path (Split-Path -Parent $PSScriptRoot) 'scenarios\g1b-clean-baseline.v3.json'))

    if (-not (Test-Path -LiteralPath $ScenarioPath -PathType Leaf)) { throw "G1B scenario file not found: '$ScenarioPath'." }
    $bytes = [IO.File]::ReadAllBytes((Convert-Path -LiteralPath $ScenarioPath))
    $scenario = [Text.UTF8Encoding]::new($false, $true).GetString($bytes).TrimStart([char]0xFEFF) | ConvertFrom-Json -ErrorAction Stop
    $version = Get-CtsPropValue $scenario 'scenarioVersion'
    $watchdogMs = Get-CtsPropValue (Get-CtsPropValue $scenario 'watchdog') 'watchdogMs'
    if ((Get-CtsPropValue $scenario 'schemaVersion') -ne 2 -or
        (Get-CtsPropValue $scenario 'scenarioId') -cne 'G1B-CLEAN-BASELINE' -or
        ($version -isnot [int] -and $version -isnot [long]) -or $version -lt 1 -or
        ($watchdogMs -isnot [int] -and $watchdogMs -isnot [long]) -or $watchdogMs -ne (Get-CtsG1bWatchdogBudget).watchdogMs) {
        throw "'$ScenarioPath' is not a schemaVersion 2 G1B-CLEAN-BASELINE scenario with the approved watchdog."
    }
    return @{ Bytes = $bytes; Version = [int]$version; WatchdogMs = [long]$watchdogMs }
}
