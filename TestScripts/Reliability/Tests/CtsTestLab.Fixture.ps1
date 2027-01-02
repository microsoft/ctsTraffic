#Requires -Version 7.5
<#
.SYNOPSIS
    Dot-sourced Pester fixture helpers that build in-memory lab definitions, lab bytes and synthetic snapshots.

.DESCRIPTION
    Purpose:
        Dot-sourced helper library (not a runner) used by the Pester suites. It provides
        New-CtsTestLab, which builds an in-memory lab definition from the checked-in lab.v1.json
        with a chosen VM count and optional test.addresses, so a test that needs a 2-VM lab never
        depends on the VM count of the checked-in file (which is 3). It also provides
        New-CtsTestLabBytes and New-CtsTestSnapshot / ConvertTo-CtsTestSnapshotBytes for
        translator-style tests that take bytes. No alternate lab JSON file exists or is written.

    Preconditions:
        - Windows PowerShell 5.1 or PowerShell 7+ on Windows.
        - ..\CtsReliability.psm1 already imported by the caller (Get-CtsLabDefinition and
          Get-CtsLabTopology must be available in the caller's scope).
        - ..\lab.v1.json readable. The local override file (lab.local.json) is deliberately never
          read: a nonexistent -LocalPath is passed.

    Post-conditions:
        - Dot-sourcing defines functions and, when the CtsReliability module is loaded, adds the current
          user to the module's trusted lab root SIDs (test seam: TestDrive lab roots belong to the test user).
          New-CtsTestLab does the same. Nothing is written to disk and no host or VM state is touched.
        - Every returned object is a fresh deep copy; mutating it cannot affect any other call.
#>

function Enable-CtsTestLabRootTrust {
    $module = Get-Module CtsReliability
    if ($module) { & $module { param($sid) $script:CtsLabExtraTrustedSids = @($sid) } ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value) }
}
Enable-CtsTestLabRootTrust


function New-CtsTestLab {
    <#
    .SYNOPSIS
    Returns an in-memory lab definition (no file) with vm.count = VmCount.
    .DESCRIPTION
    Built from the loaded lab.v1.json definition, with the local override file ignored. -Ipv4Count,
    -Ipv6Count and -Overrides populate test.addresses directly in memory, bypassing the loader's
    address cap, so derivation tests can exercise N > 1. -Mutate receives the finished definition
    for any further edit.
    #>
    [CmdletBinding()]
    param(
        [ValidateRange(2, 5)][int]$VmCount = 2,
        [int]$Ipv4Count,
        [int]$Ipv6Count,
        [object[]]$Overrides,
        [scriptblock]$Mutate
    )
    Enable-CtsTestLabRootTrust
    $none = Join-Path ([IO.Path]::GetTempPath()) ('cts-no-local-{0}.json' -f [guid]::NewGuid())
    $definition = Get-CtsLabDefinition -LocalPath $none
    $definition = $definition | ConvertTo-Json -Depth 20 | ConvertFrom-Json
    $definition.vm.count = $VmCount
    if ($PSBoundParameters.ContainsKey('Ipv4Count') -or $PSBoundParameters.ContainsKey('Ipv6Count') -or $PSBoundParameters.ContainsKey('Overrides')) {
        $addresses = [ordered]@{}
        if ($PSBoundParameters.ContainsKey('Ipv4Count')) { $addresses['ipv4Count'] = $Ipv4Count }
        if ($PSBoundParameters.ContainsKey('Ipv6Count')) { $addresses['ipv6Count'] = $Ipv6Count }
        if ($PSBoundParameters.ContainsKey('Overrides')) { $addresses['overrides'] = @($Overrides) }
        $definition.test | Add-Member -NotePropertyName addresses -NotePropertyValue ([pscustomobject]$addresses) -Force
    }
    if ($Mutate) { & $Mutate $definition }
    return $definition
}

function New-CtsTestLabBytes {
    # UTF-8 (no BOM) bytes of the checked-in lab.v1.json with only vm.count replaced (no file is written).
    # Without -VmCount the file's exact bytes are returned. lab.local.json is never read.
    param([ValidateRange(2, 5)][int]$VmCount)
    $path = Join-Path $PSScriptRoot '..\lab.v1.json'
    if (-not $PSBoundParameters.ContainsKey('VmCount')) { return , ([IO.File]::ReadAllBytes($path)) }
    $raw = [IO.File]::ReadAllText($path)
    $patched = [regex]::Replace($raw, '("count"\s*:\s*)\d+', ('${1}' + $VmCount), 1)
    return , ([Text.UTF8Encoding]::new($false).GetBytes($patched))
}

function New-CtsTestSnapshot {
    <#
    .SYNOPSIS
    Builds a synthetic complete snapshot object for every VM, link and test NIC of a lab definition.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Definition,
        [ValidateSet('AMD64', 'ARM64')][string]$ProcessorArchitecture = 'AMD64',
        [hashtable]$ArchitectureByVm = @{}
    )
    $topology = Get-CtsLabTopology -Definition $Definition -VmCount ([int]$Definition.vm.count)
    $managementId = '10000000-0000-4000-8000-000000000001'
    $linkIds = @{}
    foreach ($link in $topology.Links) { $linkIds[$link.Pair] = '10000000-0000-4000-8000-0000000001{0:x2}' -f $link.Number }
    $section = {
        param($Data)
        [ordered]@{ status = 'ok'; source = 'synthetic inventory'; capturedUtc = '2026-01-01T00:00:01Z'; data = $Data }
    }
    $hostVms = @(
        foreach ($vm in $topology.Vms) {
            [ordered]@{
                name = $vm.Name; id = '20000000-0000-4000-8000-0000000000{0:x2}' -f $vm.Number; state = 'Running'
                networkAdapters = @(
                    [ordered]@{ name = $vm.MgmtNic.Name; macAddress = $vm.MgmtNic.MacAddress; switchName = $vm.MgmtNic.SwitchName; switchId = $managementId; vlanMode = 'Untagged'; accessVlanId = 0 }
                    foreach ($nic in $vm.TestNics) {
                        [ordered]@{ name = $nic.Name; macAddress = $nic.MacAddress; switchName = $nic.SwitchName; switchId = $linkIds[$nic.Link]; vlanMode = 'Untagged'; accessVlanId = 0 }
                    }
                )
            }
        }
    )
    $devices = @(
        [ordered]@{
            deviceId = 'FIXTURE-HOST'; role = 'host'; vmName = $null; channel = 'local'; status = 'complete'; reason = $null
            inventory = @{ sections = @{ hyperV = (& $section ([ordered]@{
                            switches = @(
                                [ordered]@{ name = $topology.Management.SwitchName; id = $managementId; switchType = 'Internal'; netAdapterInterfaceDescription = ''; physicalAdapterBound = $false }
                                foreach ($link in $topology.Links) { [ordered]@{ name = $link.SwitchName; id = $linkIds[$link.Pair]; switchType = 'Private'; netAdapterInterfaceDescription = $null; physicalAdapterBound = $false } }
                            )
                            hostVnics = @(@{ name = 'Management'; switchName = $topology.Management.SwitchName; macAddress = '00155DCE00FE' })
                            vms = $hostVms; missingVms = @(); otherVmNames = @()
                        })) } }
        }
        foreach ($vm in $topology.Vms) {
            $arch = $ProcessorArchitecture
            if ($ArchitectureByVm.ContainsKey($vm.Letter)) { $arch = [string]$ArchitectureByVm[$vm.Letter] }
            $adapters = @([ordered]@{ name = 'Ethernet'; macAddress = ($vm.MgmtNic.MacAddress -replace '(..)(?!$)', '$1-'); ifIndex = 4 })
            $ips = @([ordered]@{ interfaceAlias = 'Ethernet'; addressFamily = 'IPv4'; ipAddress = $vm.MgmtNic.IPv4Address; prefixLength = $vm.MgmtNic.IPv4Prefix; addressState = 'Preferred' })
            $ifIndex = 5
            foreach ($nic in $vm.TestNics) {
                $alias = 'Ethernet {0}' -f ($ifIndex - 3)
                $adapters += [ordered]@{ name = $alias; macAddress = ($nic.MacAddress -replace '(..)(?!$)', '$1-'); ifIndex = $ifIndex }
                $ips += [ordered]@{ interfaceAlias = $alias; addressFamily = 'IPv4'; ipAddress = $nic.IPv4Address; prefixLength = $nic.IPv4Prefix; addressState = 'Preferred' }
                $ifIndex++
            }
            [ordered]@{
                deviceId = $vm.ComputerName; role = 'guest'; vmName = $vm.Name; channel = 'Direct'; status = 'complete'; reason = $null
                inventory = @{ sections = [ordered]@{
                        identity = & $section @{
                            computerName = $vm.ComputerName; osCaption = 'Microsoft Windows 11 Pro'; osBuild = '26300'
                            processorArchitecture = $arch; osArchitecture = '64-bit'; editionId = 'Professional'
                        }
                        adapters = & $section $adapters
                        ipAddresses = & $section $ips
                        verifier = & $section ([ordered]@{
                                applicationVerifierScanComplete = $true
                                applicationVerifierImages = @(); driverVerifierDrivers = $null; driverVerifierLevel = $null
                                driverVerifierSettings = @('Verifier Flags: 0x00000000', '', 'No drivers are currently verified.')
                                driverVerifierActive = @('No drivers are currently verified.')
                            })
                    } }
            }
        }
    )
    return [ordered]@{
        schemaVersion = 1; snapshotId = 'snap-20260101T000000Z-FIXTURE-HOST'; labId = $topology.LabId
        captureStartUtc = '2026-01-01T00:00:00Z'; captureEndUtc = '2026-01-01T00:00:02Z'
        hostOnly = $false; complete = $true; topology = $topology; devices = $devices; errors = @()
    }
}

function ConvertTo-CtsTestSnapshotBytes {
    param([Parameter(Mandatory)]$Snapshot)
    return , ([Text.UTF8Encoding]::new($false).GetBytes(($Snapshot | ConvertTo-Json -Depth 30)))
}

function Get-CtsTestSha256 {
    # Upper-case hex SHA-256 of a byte array, for fixtures that need a byte digest without files.
    param([Parameter(Mandatory)][byte[]]$Bytes)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($Bytes)) -replace '-', '') } finally { $sha.Dispose() }
}
