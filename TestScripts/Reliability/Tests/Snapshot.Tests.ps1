#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
# Tests for src\Snapshot.ps1. Unit tests use synthetic snapshots; the 'Live' test captures a host-only
# snapshot of this machine into TestDrive.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force
    . (Join-Path $PSScriptRoot 'CtsTestLab.Fixture.ps1')
    $script:Definition = New-CtsTestLab -VmCount 2

    function New-Section([object]$Data, [string]$Status = 'ok', [string]$Reason) {
        $s = [ordered]@{ status = $Status; source = 'synthetic'; capturedUtc = '2026-01-01T00:00:00.0000000Z'; data = $Data }
        if ($Reason) { $s.reason = $Reason }
        $s
    }

    # Builds a valid snapshot (round-tripped through JSON, like one read from disk). $Mutate edits the
    # ordered-dictionary form before serialization.
    function New-SyntheticSnapshot {
        param([scriptblock]$Mutate)
        $topology = Get-CtsLabTopology -Definition $script:Definition -VmCount 2
        $hostSections = [ordered]@{
            identity = New-Section ([ordered]@{ computerName = 'HOST1'; lastBootUtc = '2026-01-01T00:00:00Z' })
            routes   = New-Section ([ordered]@{
                    detailInterfaceFilter = @('vEthernet (ctsRel*')
                    routes = @(
                        [ordered]@{ interfaceAlias = 'vEthernet (ctsRel-Mgmt)'; destinationPrefix = '192.168.250.0/24'; nextHop = '0.0.0.0'; routeMetric = 256 }
                        [ordered]@{ interfaceAlias = 'vEthernet (ctsRel-Mgmt)'; destinationPrefix = '192.168.250.254/32'; nextHop = '0.0.0.0'; routeMetric = 256 }
                    )
                    otherInterfaceRouteCounts = @([ordered]@{ name = 'Wi-Fi'; routeCount = 1549 })
                })
            hyperV   = New-Section ([ordered]@{ missingVms = @() })
        }
        $devices = @([ordered]@{ deviceId = 'HOST1'; role = 'host'; vmName = $null; channel = 'local'; status = 'complete'; reason = $null; inventory = [ordered]@{ schema = 'ctsReliability.deviceInventory/1'; sections = $hostSections } })
        foreach ($vm in $topology.Vms) {
            $devices += [ordered]@{ deviceId = $vm.ComputerName; role = 'guest'; vmName = $vm.Name; channel = 'Direct'; status = 'complete'; reason = $null
                inventory = [ordered]@{ schema = 'ctsReliability.deviceInventory/1'; sections = [ordered]@{ identity = New-Section ([ordered]@{ computerName = $vm.ComputerName }) } } }
        }
        $snapshot = [ordered]@{
            schemaVersion = 1; snapshotId = 'snap-20260101T000000Z-HOST1'; labId = 'ctsrel-v1'
            captureStartUtc = '2026-01-01T00:00:00.0000000Z'; captureEndUtc = '2026-01-01T00:01:00.0000000Z'
            hostOnly = $false; complete = $true; topology = $topology; devices = $devices; errors = @()
        }
        if ($Mutate) { & $Mutate $snapshot }
        return ($snapshot | ConvertTo-Json -Depth 30 | ConvertFrom-Json)
    }
}

Describe 'Test-CtsSnapshot' {
    It 'accepts a valid snapshot' {
        @(Test-CtsSnapshot -Snapshot (New-SyntheticSnapshot)) | Should -BeNullOrEmpty
    }

    It 'reports <Case>' -ForEach @(
        @{ Case = 'a missing required field'; Expected = "missing field 'labId'"; Mutate = { param($s) $s.Remove('labId') } }
        @{ Case = 'an unsupported schema version'; Expected = "unsupported schemaVersion*"; Mutate = { param($s) $s.schemaVersion = 3 } }
        @{ Case = 'a malformed snapshotId'; Expected = 'malformed snapshotId*'; Mutate = { param($s) $s.snapshotId = 'snapshot-1' } }
        @{ Case = 'an end time before the start time'; Expected = 'captureEndUtc is before captureStartUtc'; Mutate = { param($s) $s.captureEndUtc = '2025-12-31T00:00:00Z' } }
        @{ Case = 'a malformed time'; Expected = 'malformed captureStartUtc*'; Mutate = { param($s) $s.captureStartUtc = 'yesterday-ish' } }
        @{ Case = 'two host devices'; Expected = 'snapshot must contain exactly one host device'; Mutate = { param($s) $s.devices[1].role = 'host' } }
        @{ Case = 'a duplicate deviceId'; Expected = "duplicate deviceId 'CTSREL-A'"; Mutate = { param($s) $s.devices[2].deviceId = 'CTSREL-A' } }
        @{ Case = 'an invalid role'; Expected = "*invalid role 'router'"; Mutate = { param($s) $s.devices[1].role = 'router' } }
        @{ Case = 'an invalid status'; Expected = "*invalid status 'done'"; Mutate = { param($s) $s.devices[1].status = 'done'; $s.complete = $false } }
        @{ Case = 'a topology VM without a device'; Expected = "topology VM 'ctsRel-B' has no device record"; Mutate = { param($s) $s.devices = @($s.devices[0], $s.devices[1]) } }
        @{ Case = 'a device that is not in the topology'; Expected = "device vmName 'ctsRel-Z' is not in the topology"; Mutate = { param($s) $s.devices[2].vmName = 'ctsRel-Z' } }
        @{ Case = 'a failed device without a reason'; Expected = "*status 'failed' without a reason"; Mutate = { param($s) $s.devices[1].status = 'failed'; $s.devices[1].inventory = $null; $s.complete = $false } }
        @{ Case = 'a complete device with no sections'; Expected = "*no inventory sections"; Mutate = { param($s) $s.devices[1].inventory = $null } }
        @{ Case = 'an unavailable section without a reason'; Expected = "*section 'identity' is unavailable without a reason"; Mutate = { param($s) $s.devices[1].status = 'partial'; $s.devices[1].inventory.sections.identity.status = 'unavailable'; $s.complete = $false } }
        @{ Case = 'a complete device with an unavailable section'; Expected = "*marked complete but has unavailable sections"; Mutate = { param($s) $s.devices[1].inventory.sections.identity.status = 'unavailable'; $s.devices[1].inventory.sections.identity.reason = 'x' } }
        @{ Case = 'a section without a source'; Expected = "*section 'identity' has no source"; Mutate = { param($s) $s.devices[1].inventory.sections.identity.source = '' } }
        @{ Case = 'a complete flag that contradicts device statuses'; Expected = "snapshot 'complete' flag does not match device statuses"; Mutate = { param($s) $s.devices[1].status = 'notCaptured'; $s.devices[1].reason = 'host-only'; $s.devices[1].inventory = $null } }
        @{ Case = 'a host without a hyperV section'; Expected = "host device 'HOST1' has no hyperV section"; Mutate = { param($s) $s.devices[0].inventory.sections.Remove('hyperV') } }
    ) {
        $errors = @(Test-CtsSnapshot -Snapshot (New-SyntheticSnapshot -Mutate $Mutate))
        $errors | Where-Object { $_ -like $Expected } | Should -Not -BeNullOrEmpty -Because ($errors -join ' | ')
    }
}

Describe 'Snapshot files and manifest' {
    BeforeAll {
        $script:Dir = Join-Path $TestDrive 'snap'
        $null = New-Item -ItemType Directory -Path $script:Dir
        $snapshot = New-SyntheticSnapshot
        Set-Content -LiteralPath (Join-Path $script:Dir 'snapshot.json') -Value ($snapshot | ConvertTo-Json -Depth 30) -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $script:Dir 'report.md') -Value (ConvertTo-CtsSnapshotReport -Snapshot $snapshot) -Encoding UTF8
        InModuleScope CtsReliability -Parameters @{ Dir = $script:Dir } { param($Dir) Write-CtsManifest -Directory $Dir }
    }

    It 'validates a directory whose manifest matches' {
        @(Test-CtsSnapshot -Path $script:Dir) | Should -BeNullOrEmpty
        $manifest = Get-Content (Join-Path $script:Dir 'manifest.json') -Raw | ConvertFrom-Json
        @($manifest.files.name) | Should -Be @('report.md', 'snapshot.json')
    }

    It 'reports a modified file as a hash mismatch' {
        Add-Content -LiteralPath (Join-Path $script:Dir 'report.md') -Value 'tampered'
        @(Test-CtsSnapshot -Path $script:Dir) | Should -Contain 'hash mismatch report.md'
    }

    It 'reports a deleted file' {
        Remove-Item -LiteralPath (Join-Path $script:Dir 'report.md')
        @(Test-CtsSnapshot -Path $script:Dir) | Should -Contain 'missing file report.md'
    }

    It 'renders a report with the snapshot id and device table' {
        $report = ConvertTo-CtsSnapshotReport -Snapshot (New-SyntheticSnapshot)
        $report | Should -BeLike '*snap-20260101T000000Z-HOST1*'
        $report | Should -BeLike '*CTSREL-A*'
    }
}

Describe 'Snapshot manifest integrity' {
    BeforeEach {
        $script:IntegrityDir = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $script:IntegrityDir
        $snapshotPath = Join-Path $script:IntegrityDir 'snapshot.json'
        (New-SyntheticSnapshot | ConvertTo-Json -Depth 30) | Set-Content -LiteralPath $snapshotPath -Encoding UTF8
        InModuleScope CtsReliability -Parameters @{ Dir = $script:IntegrityDir } { param($Dir) Write-CtsManifest -Directory $Dir }
    }

    It 'rejects a manifest that omits snapshot.json' {
        '{"files":[]}' | Set-Content -LiteralPath (Join-Path $script:IntegrityDir 'manifest.json')
        @(Test-CtsSnapshot -Path $script:IntegrityDir) | Should -Contain 'manifest must contain snapshot.json'
    }

    It 'rejects a mismatched size even when the hash is correct' {
        $path = Join-Path $script:IntegrityDir 'manifest.json'
        $manifest = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
        $manifest.files[0].bytes++
        $manifest | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $path
        @(Test-CtsSnapshot -Path $script:IntegrityDir) | Should -Contain 'size mismatch snapshot.json'
    }

    It 'rejects duplicate and unsafe manifest file names' {
        $path = Join-Path $script:IntegrityDir 'manifest.json'
        $manifest = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
        $manifest.files = @($manifest.files[0], $manifest.files[0], [pscustomobject]@{ name = '..\outside'; bytes = 0; sha256 = ('A' * 64) })
        $manifest | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $path
        $errors = @(Test-CtsSnapshot -Path $script:IntegrityDir)
        $errors | Should -Contain 'duplicate manifest entry snapshot.json'
        $errors | Should -Contain 'manifest contains an invalid file name'
    }
}

Describe 'Compare-CtsSnapshot' {
    It 'reports no drift between identical snapshots' {
        @(Compare-CtsSnapshot -Reference (New-SyntheticSnapshot) -Difference (New-SyntheticSnapshot)) | Should -BeNullOrEmpty
    }

    It 'reports a changed value with both sides' {
        $b = New-SyntheticSnapshot -Mutate { param($s) $s.devices[1].inventory.sections.identity.data.computerName = 'RENAMED' }
        $drift = @(Compare-CtsSnapshot -Reference (New-SyntheticSnapshot) -Difference $b)
        $drift.Count | Should -Be 1
        $drift[0].DeviceId | Should -Be 'CTSREL-A'
        $drift[0].Change | Should -Be 'changed'
        $drift[0].Reference | Should -Be 'CTSREL-A'
        $drift[0].Difference | Should -Be 'RENAMED'
    }

    It 'reports only the inserted route, not every route after it' {
        $b = New-SyntheticSnapshot -Mutate {
            param($s)
            $r = $s.devices[0].inventory.sections.routes.data
            $r.routes = @([ordered]@{ interfaceAlias = 'vEthernet (ctsRel-Mgmt)'; destinationPrefix = '10.0.0.0/8'; nextHop = '192.168.250.1'; routeMetric = 1 }) + $r.routes
        }
        $drift = @(Compare-CtsSnapshot -Reference (New-SyntheticSnapshot) -Difference $b)
        @($drift | Where-Object Change -ne 'added') | Should -BeNullOrEmpty
        @($drift.Path | ForEach-Object { $_ -replace '\]\..*$', ']' } | Sort-Object -Unique) |
            Should -Be @('HOST1.sections.routes.data.routes[vEthernet (ctsRel-Mgmt)|10.0.0.0/8|192.168.250.1]')
    }

    It 'matches firewall rules by display name and reports changed filters and added rules' {
        $reference = New-SyntheticSnapshot -Mutate {
            param($s)
            $s.devices[1].inventory.sections['firewall'] = New-Section ([ordered]@{
                    labRules = @([ordered]@{
                            displayName = 'ctsTraffic TCP'; interfaceAlias = @('NIC-AB')
                            program = 'C:\ctsReliability\tools\ctsTraffic.exe'; protocol = 'TCP'
                        })
                })
        }
        $difference = New-SyntheticSnapshot -Mutate {
            param($s)
            $s.devices[1].inventory.sections['firewall'] = New-Section ([ordered]@{
                    labRules = @(
                        [ordered]@{ displayName = 'New rule'; interfaceAlias = @('Any'); program = 'Any'; protocol = 'TCP' }
                        [ordered]@{ displayName = 'ctsTraffic TCP'; interfaceAlias = @('Any'); program = 'Any'; protocol = 'TCP' }
                    )
                })
        }
        $drift = @(Compare-CtsSnapshot -Reference $reference -Difference $difference)
        $existing = @($drift | Where-Object { $_.Path -like '*ctsTraffic TCP*' })
        $existing.Count | Should -Be 2
        @($existing | Where-Object Change -ne 'changed').Count | Should -Be 0
        ($existing | Where-Object { $_.Path -like '*.program' }).Difference | Should -Be 'Any'
        @($drift | Where-Object { $_.Path -like '*New rule*' -and $_.Change -eq 'added' }).Count | Should -BeGreaterThan 0
    }

    It 'ignores only the default top-level remoting RunspaceId and honors an explicit ignore policy' {
        $reference = New-SyntheticSnapshot -Mutate {
            param($s)
            $s.devices[1].inventory['RunspaceId'] = 'first'
            $s.devices[1].inventory.sections.identity.data['RunspaceId'] = 'one'
        }
        $difference = New-SyntheticSnapshot -Mutate {
            param($s)
            $s.devices[1].inventory['RunspaceId'] = 'second'
            $s.devices[1].inventory.sections.identity.data['RunspaceId'] = 'two'
        }
        $defaultDrift = @(Compare-CtsSnapshot -Reference $reference -Difference $difference)
        $defaultDrift.Count | Should -Be 1
        $defaultDrift[0].Path | Should -Be 'CTSREL-A.sections.identity.data.RunspaceId'
        $allDrift = @(Compare-CtsSnapshot -Reference $reference -Difference $difference -IgnorePath @())
        @($allDrift | Where-Object Path -eq 'CTSREL-A.RunspaceId').Count | Should -Be 1
    }

    It 'reports a removed section and a device status change' {
        $b = New-SyntheticSnapshot -Mutate { param($s) $s.devices[0].inventory.sections.Remove('identity'); $s.devices[2].status = 'partial'; $s.complete = $false }
        $drift = @(Compare-CtsSnapshot -Reference (New-SyntheticSnapshot) -Difference $b)
        $drift | Where-Object { $_.Path -like 'HOST1.sections.identity.*' -and $_.Change -eq 'removed' } | Should -Not -BeNullOrEmpty
        ($drift | Where-Object Path -eq 'CTSREL-B.status').Difference | Should -Be 'partial'
    }

    It 'ignores volatile values by default and honors -IgnorePath' {
        $b = New-SyntheticSnapshot -Mutate {
            param($s)
            $s.devices[0].inventory.sections.identity.data.lastBootUtc = '2026-02-02T00:00:00Z'
            $s.devices[0].inventory.sections.identity.capturedUtc = '2026-02-02T00:00:00Z'
            $s.devices[0].inventory.sections.routes.data.otherInterfaceRouteCounts[0].routeCount = 1600
        }
        $drift = @(Compare-CtsSnapshot -Reference (New-SyntheticSnapshot) -Difference $b)
        @($drift.Path) | Should -Be @('HOST1.sections.routes.data.otherInterfaceRouteCounts[Wi-Fi].routeCount')
        @(Compare-CtsSnapshot -Reference (New-SyntheticSnapshot) -Difference $b -IgnorePath '*.capturedUtc', '*.lastBootUtc', '*.otherInterfaceRouteCounts*') | Should -BeNullOrEmpty
    }
}

Describe 'Compare-CtsSnapshot: Defender exclusion visibility' {
    BeforeAll {
        # Builds the defender section with the real inventory code (only that section runs) and mocked Defender.
        $ast = (Get-CtsDeviceInventoryScript).Ast
        $sectionFn = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Section' }, $true)
        $assignment = $ast.Find({ param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$sections.defender' }, $true)
        $script:SnapDefender = [scriptblock]::Create(
            "param([string]`$RootPath)`n`$ErrorActionPreference = 'Stop'`n$($sectionFn.Extent.Text)`n`$sections = [ordered]@{}`n$($assignment.Extent.Text)`n`$sections.defender")
        $script:NotReadable = @('N/A: Must be an administrator to view exclusions')
        function New-DefenderSection($Paths, $Processes, [string]$Throw) {
            $script:SnapMp = [pscustomobject]@{ ExclusionPath = $Paths; ExclusionProcess = $Processes }
            $script:SnapMpThrow = $Throw
            $s = & $script:SnapDefender 'C:\ctsReliability'
            $s.capturedUtc = '2026-01-01T00:00:00.0000000Z'
            $s
        }
        # Snapshot whose device at $Index has the given defender section.
        function New-DefenderSnapshot([int]$Index, $Section) {
            New-SyntheticSnapshot -Mutate { param($s) $s.devices[$Index].inventory.sections['defender'] = $Section }.GetNewClosure()
        }
        $script:Lab = @('C:\ctsReliability\tools', 'C:\ctsReliability\dumps', 'C:\ctsReliability\runs')
        $script:LabProcess = @('C:\ctsReliability\tools\ctsTraffic.exe')
    }

    BeforeEach {
        Mock Get-MpComputerStatus { [pscustomobject]@{ RealTimeProtectionEnabled = $true; AntivirusEnabled = $true; IsTamperProtected = $true; AMProductVersion = '4.18.1' } }
        Mock Get-MpPreference { if ($script:SnapMpThrow) { throw $script:SnapMpThrow }; $script:SnapMp }
    }

    It 'reports no drift when two hosts differ only in unrelated exclusions' {
        $a = New-DefenderSnapshot 0 (New-DefenderSection ($script:Lab + 'D:\first-unrelated') ($script:LabProcess + 'first.exe'))
        $b = New-DefenderSnapshot 0 (New-DefenderSection (@('C:\ctsReliabilityOther', 'E:\second-unrelated') + $script:Lab) (@('second.exe') + $script:LabProcess))
        @(Compare-CtsSnapshot -Reference $a -Difference $b) | Should -BeNullOrEmpty
    }

    It 'reports a host that became unreadable (mixed privilege) as drift on readStatus and both lists' {
        $a = New-DefenderSnapshot 0 (New-DefenderSection @() @())
        $b = New-DefenderSnapshot 0 (New-DefenderSection $script:NotReadable $script:NotReadable)
        $drift = @(Compare-CtsSnapshot -Reference $a -Difference $b)
        @($drift | Sort-Object Path | ForEach-Object { "$($_.Path) $($_.Change)" }) | Should -Be @(
            'HOST1.sections.defender.data.exclusions.labPaths added'
            'HOST1.sections.defender.data.exclusions.labProcesses added'
            'HOST1.sections.defender.data.exclusions.readStatus changed')
        ($drift | Where-Object { $_.Path -like '*.readStatus' }).Difference | Should -Be 'notReadable'
    }

    It 'reports a guest that became unreadable as drift, including each lab entry it no longer shows' {
        $a = New-DefenderSnapshot 1 (New-DefenderSection $script:Lab $script:LabProcess)
        $b = New-DefenderSnapshot 1 (New-DefenderSection $script:NotReadable $script:NotReadable)
        $drift = @(Compare-CtsSnapshot -Reference $a -Difference $b)
        @($drift | ForEach-Object DeviceId | Sort-Object -Unique) | Should -Be @('CTSREL-A')
        @($drift | Sort-Object Path | ForEach-Object { "$($_.Path) $($_.Change)" }) | Should -Be @(
            'CTSREL-A.sections.defender.data.exclusions.labPaths added'
            'CTSREL-A.sections.defender.data.exclusions.labPaths[0] removed'
            'CTSREL-A.sections.defender.data.exclusions.labPaths[1] removed'
            'CTSREL-A.sections.defender.data.exclusions.labPaths[2] removed'
            'CTSREL-A.sections.defender.data.exclusions.labProcesses added'
            'CTSREL-A.sections.defender.data.exclusions.labProcesses[0] removed'
            'CTSREL-A.sections.defender.data.exclusions.readStatus changed')
    }

    It 'ignores a difference only in the reason text' {
        $a = New-DefenderSnapshot 0 (New-DefenderSection @() @() 'first failure text')
        $b = New-DefenderSnapshot 0 (New-DefenderSection @() @() 'second failure text')
        $a.devices[0].inventory.sections.defender.data.exclusions.reason | Should -Be 'first failure text'
        @(Compare-CtsSnapshot -Reference $a -Difference $b) | Should -BeNullOrEmpty
    }
}
Describe 'Get-CtsSettingsEvidenceFindings' {
    BeforeAll {
        # Adds a complete, readable set of settings-evidence sections to a guest device (ordered-dictionary form).
        function Add-EvidenceSections($Device) {
            $sections = $Device.inventory.sections
            $sections.crashControl = New-Section ([ordered]@{
                    crashControl             = [ordered]@{ AlwaysKeepMemoryDump = 1; CrashDumpEnabled = 1; NMICrashDump = 1 }
                    automaticManagedPagefile = $false
                    pageFiles                = @([ordered]@{ name = 'C:\pagefile.sys'; initialMB = 5120; maximumMB = 5120 })
                    werLocalDumps            = @(
                        [ordered]@{ image = 'ctsTraffic.exe'; values = [ordered]@{ DumpCount = 10; DumpFolder = 'C:\ctsReliability\dumps'; DumpType = 2 } }
                        [ordered]@{ image = 'other.exe'; values = [ordered]@{ DumpType = 1 } }
                    )
                })
            $sections.defender = New-Section ([ordered]@{
                    realTimeProtectionEnabled = $true; antivirusEnabled = $true; isTamperProtected = $true; amProductVersion = '4.18.1'
                    exclusions = [ordered]@{ readStatus = 'ok'; reason = $null; labPaths = @('C:\ctsReliability\dumps'); labProcesses = @('C:\ctsReliability\tools\ctsTraffic.exe') }
                })
            $sections.debuggers = New-Section @(
                [ordered]@{ path = 'C:\Debuggers\cdb.exe'; present = $true; sha256 = 'AA11'; fileVersion = '10.0.26100.1' }
                [ordered]@{ path = 'C:\Debuggers\ntsd.exe'; present = $true; sha256 = 'BB22'; fileVersion = '10.0.26100.1' }
                [ordered]@{ path = 'appverif.exe'; present = $false }
            )
            $sections.windowsUpdate = New-Section ([ordered]@{
                    policy = [ordered]@{ NoAutoUpdate = 1 }; updatePolicy = $null
                    deliveryOptimizationPolicy = [ordered]@{ DODownloadMode = 99 }; wuauservStartMode = 'Manual'
                })
        }
        # Host plus two readable guests (ctsRel-A is devices[1]). Returns the in-memory form, or with -Json the form
        # read back from disk.
        function New-EvidenceSnapshot([scriptblock]$Mutate, [switch]$Json) {
            $devices = @([ordered]@{ deviceId = 'HOST1'; role = 'host'; vmName = $null; status = 'complete'; inventory = [ordered]@{ sections = [ordered]@{} } })
            foreach ($vm in 'ctsRel-A', 'ctsRel-B') {
                $d = [ordered]@{ deviceId = $vm.ToUpperInvariant(); role = 'guest'; vmName = $vm; status = 'complete'; inventory = [ordered]@{ sections = [ordered]@{} } }
                Add-EvidenceSections $d
                $devices += $d
            }
            $s = [ordered]@{ snapshotId = 'snap-1'; devices = $devices }
            if ($Mutate) { & $Mutate $s }
            if ($Json) { return ($s | ConvertTo-Json -Depth 30 | ConvertFrom-Json) }
            return $s
        }
        # Findings for the given mutation, from both forms; the two forms must agree.
        function Get-EvidenceFindings([scriptblock]$Mutate, [string[]]$VmName = @('ctsRel-A', 'ctsRel-B')) {
            $memory = @(Get-CtsSettingsEvidenceFindings -Snapshot (New-EvidenceSnapshot $Mutate) -VmName $VmName)
            $json = @(Get-CtsSettingsEvidenceFindings -Snapshot (New-EvidenceSnapshot $Mutate -Json) -VmName $VmName)
            $json | Should -Be $memory -Because 'a snapshot read from disk must give the same findings as the in-memory form'
            , $memory
        }
    }

    # S1
    It 'returns no finding for fully readable guests' {
        $f = Get-EvidenceFindings $null
        $f.Count | Should -Be 0
    }

    # S2
    It 'reports an unreadable <Name> section by name' -ForEach @(
        @{ Name = 'crashControl' }, @{ Name = 'defender' }, @{ Name = 'debuggers' }, @{ Name = 'windowsUpdate' }
    ) {
        $section = New-Section $null 'unavailable' 'access denied'
        $f = Get-EvidenceFindings { param($s) $s.devices[1].inventory.sections[$Name] = $section }.GetNewClosure()
        $f | Should -Be @("ctsRel-A: section '$Name' is not readable (status 'unavailable')")
    }

    It 'reports a missing <Name> section by name' -ForEach @(
        @{ Name = 'crashControl' }, @{ Name = 'windowsUpdate' }
    ) {
        $f = Get-EvidenceFindings { param($s) $s.devices[1].inventory.sections.Remove($Name) }.GetNewClosure()
        $f | Should -Be @("ctsRel-A: section '$Name' is not readable (status '')")
    }

    # S3
    It 'reports Defender exclusions with readStatus <ReadStatus>' -ForEach @(
        @{ ReadStatus = 'unavailable' }, @{ ReadStatus = 'notReadable' }
    ) {
        $f = Get-EvidenceFindings { param($s) $s.devices[1].inventory.sections.defender.data.exclusions.readStatus = $ReadStatus }.GetNewClosure()
        $f | Should -Be @('ctsRel-A: Defender exclusions are not readable')
    }

    # S4
    It 'reports crash, page-file or WER evidence that is not readable: <Case>' -ForEach @(
        @{ Case = 'crashControl map null'; Expected = 'crashControl values are not readable (CrashDumpEnabled missing)'
            Mutate = { param($c) $c.crashControl = $null } }
        @{ Case = 'crashControl map without CrashDumpEnabled'; Expected = 'crashControl values are not readable (CrashDumpEnabled missing)'
            Mutate = { param($c) $c.crashControl.Remove('CrashDumpEnabled') } }
        @{ Case = 'no ctsTraffic.exe entry'; Expected = 'expected exactly one WER LocalDumps entry for ctsTraffic.exe, found 0'
            Mutate = { param($c) $c.werLocalDumps = @($c.werLocalDumps[1]) } }
        @{ Case = 'ctsTraffic.exe values null'; Expected = 'WER LocalDumps values for ctsTraffic.exe are not readable'
            Mutate = { param($c) $c.werLocalDumps[0].values = $null } }
        @{ Case = 'ctsTraffic.exe DumpCount missing'; Expected = 'WER LocalDumps values for ctsTraffic.exe are not readable'
            Mutate = { param($c) $c.werLocalDumps[0].values.Remove('DumpCount') } }
        @{ Case = 'ctsTraffic.exe DumpFolder empty'; Expected = 'WER LocalDumps values for ctsTraffic.exe are not readable'
            Mutate = { param($c) $c.werLocalDumps[0].values.DumpFolder = '' } }
        @{ Case = 'ctsTraffic.exe DumpType null'; Expected = 'WER LocalDumps values for ctsTraffic.exe are not readable'
            Mutate = { param($c) $c.werLocalDumps[0].values.DumpType = $null } }
        @{ Case = 'other WER entry values null'; Expected = "WER LocalDumps values for 'other.exe' are not readable"
            Mutate = { param($c) $c.werLocalDumps[1].values = $null } }
        @{ Case = 'manual page file with no setting'; Expected = 'page file is manual but no page-file setting was read'
            Mutate = { param($c) $c.pageFiles = @() } }
        @{ Case = 'page-file maximumMB null'; Expected = 'a page-file setting record is incomplete'
            Mutate = { param($c) $c.pageFiles[0].maximumMB = $null } }
        @{ Case = 'page-file name empty'; Expected = 'a page-file setting record is incomplete'
            Mutate = { param($c) $c.pageFiles[0].name = '' } }
        @{ Case = 'page-file record null'; Expected = 'a page-file setting record is incomplete'
            Mutate = { param($c) $c.pageFiles = @($null) } }
        @{ Case = 'automaticManagedPagefile null'; Expected = 'automaticManagedPagefile is not readable'
            Mutate = { param($c) $c.automaticManagedPagefile = $null } }
    ) {
        $change = $Mutate
        $f = Get-EvidenceFindings { param($s) & $change $s.devices[1].inventory.sections.crashControl.data }.GetNewClosure()
        $f | Should -Be @("ctsRel-A: $Expected")
    }

    It 'accepts another WER entry whose values are readable but empty (control)' {
        $f = Get-EvidenceFindings { param($s) $s.devices[1].inventory.sections.crashControl.data.werLocalDumps[1].values = @{} }
        $f.Count | Should -Be 0
    }

    # S5
    It 'reports debugger evidence that is missing or incomplete: <Case>' -ForEach @(
        @{ Case = 'no ntsd.exe record'; Expected = 'expected exactly one debugger record for ntsd.exe, found 0'
            Mutate = { param($d) $d.data = @($d.data[0], $d.data[2]) } }
        @{ Case = 'cdb.exe not present'; Expected = 'cdb.exe is not present'
            Mutate = { param($d) $d.data[0] = [ordered]@{ path = 'cdb.exe'; present = $false } } }
        @{ Case = 'present record with empty sha256'; Expected = 'debugger record for cdb.exe is missing its hash or version'
            Mutate = { param($d) $d.data[0].sha256 = '' } }
    ) {
        $change = $Mutate
        $f = Get-EvidenceFindings { param($s) & $change $s.devices[1].inventory.sections.debuggers }.GetNewClosure()
        $f | Should -Be @("ctsRel-A: $Expected")
    }

    # S6
    It 'reports a partial guest device' {
        $f = Get-EvidenceFindings { param($s) $s.devices[1].status = 'partial' }
        $f | Should -Be @("ctsRel-A: guest device status is 'partial', not 'complete'")
    }

    It 'reports a requested VM with no guest device, and one with two' {
        $f = Get-EvidenceFindings $null @('ctsRel-A', 'ctsRel-C')
        $f | Should -Be @('ctsRel-C: expected exactly one guest device, found 0')
        $f = Get-EvidenceFindings { param($s) $s.devices += $s.devices[1] }
        $f | Should -Be @('ctsRel-A: expected exactly one guest device, found 2')
    }

    # S7
    It 'reports evidence that Compare-CtsSnapshot cannot see when both captures are unreadable' {
        $unreadable = {
            param($s)
            foreach ($d in @($s.devices | Where-Object { $_.role -eq 'guest' })) {
                Add-EvidenceSections $d
                foreach ($name in 'crashControl', 'defender', 'debuggers', 'windowsUpdate') {
                    $d.inventory.sections[$name] = New-Section $null 'unavailable' 'access denied'
                }
            }
        }
        $reference = New-SyntheticSnapshot -Mutate $unreadable
        $difference = New-SyntheticSnapshot -Mutate $unreadable
        @(Compare-CtsSnapshot -Reference $reference -Difference $difference) | Should -BeNullOrEmpty
        $expected = foreach ($vm in 'ctsRel-A', 'ctsRel-B') {
            foreach ($name in 'crashControl', 'defender', 'debuggers', 'windowsUpdate') { "${vm}: section '$name' is not readable (status 'unavailable')" }
        }
        foreach ($snapshot in $reference, $difference) {
            @(Get-CtsSettingsEvidenceFindings -Snapshot $snapshot -VmName 'ctsRel-A', 'ctsRel-B') | Should -Be @($expected)
        }
    }
}

Describe 'BCD debug state capture (simulated bcdedit)' {
    BeforeAll {
        $script:Sentinel = 'SENTINEL-7f3a9c'
        $script:Sentinel2 = 'SENTINEL2-41d8e2'
        $script:Sentinel3 = 'SENTINEL3-b06c51'
        $script:FieldNames = @('debug', 'bootdebug', 'debugtype', 'debugport', 'baudrate', 'hostip', 'port', 'busparams', 'dhcp',
            'noumex', 'hypervisordebug', 'hypervisordebugtype', 'hypervisordebugport', 'hypervisorbaudrate',
            'hypervisorhostip', 'hypervisorhostport')

        # A realistic default tree: id -> @{ header; exit; stderr; elements = ordered name -> value (an array value
        # renders as continuation lines, as bcdedit prints a multi-valued inherit) }.
        function New-BcdTree {
            $t = [ordered]@{}
            $t['{current}'] = @{ header = 'Windows Boot Loader'; elements = [ordered]@{
                    identifier = '{current}'; device = 'partition=C:'; path = '\Windows\system32\winload.efi'
                    description = 'Windows 11'; locale = 'en-US'; inherit = '{bootloadersettings}'
                    recoverysequence = '{2b6a1f0e-0000-0000-0000-000000000001}'; displaymessageoverride = 'Recovery'
                    recoveryenabled = 'Yes'; isolatedcontext = 'Yes'; allowedinmemorysettings = '0x15000075'
                    osdevice = 'partition=C:'; systemroot = '\Windows'; resumeobject = '{2b6a1f0e-0000-0000-0000-000000000002}'
                    nx = 'OptIn'; bootmenupolicy = 'Standard'
                } }
            $t['{bootloadersettings}'] = @{ header = 'Windows Boot Loader'; elements = [ordered]@{
                    identifier = '{bootloadersettings}'; inherit = @('{globalsettings}', '{hypervisorsettings}') } }
            $t['{globalsettings}'] = @{ header = 'Global Settings'; elements = [ordered]@{
                    identifier = '{globalsettings}'; locale = 'en-US'; inherit = @('{dbgsettings}', '{emssettings}', '{badmemory}') } }
            $t['{dbgsettings}'] = @{ header = 'Debugger Settings'; elements = [ordered]@{
                    identifier = '{dbgsettings}'; debugtype = 'Serial'; debugport = '1'; baudrate = '115200' } }
            $t['{emssettings}'] = @{ header = 'EMS Settings'; elements = [ordered]@{ identifier = '{emssettings}'; bootems = 'No' } }
            $t['{badmemory}'] = @{ header = 'RAM Defects'; elements = [ordered]@{ identifier = '{badmemory}' } }
            $t['{hypervisorsettings}'] = @{ header = 'Hypervisor Settings'; elements = [ordered]@{
                    identifier = '{hypervisorsettings}'; hypervisordebugtype = 'Serial'; hypervisordebugport = '1'; hypervisorbaudrate = '115200' } }
            $t
        }

        function ConvertTo-BcdLines($Object) {
            $Object.header
            '-' * $Object.header.Length
            foreach ($name in $Object.elements.Keys) {
                $values = @($Object.elements[$name])
                '{0,-24}{1}' -f $name, $values[0]
                foreach ($more in @($values | Select-Object -Skip 1)) { '{0,-24}{1}' -f '', $more }
            }
        }

        # Runs the capture script locally; a module-scope function named bcdedit.exe shadows the native command.
        # Returns the result plus everything else written to any stream, and the bcdedit calls made.
        function Invoke-BcdCapture($Tree) {
            $rendered = @{}
            foreach ($id in $Tree.Keys) {
                $o = $Tree[$id]
                $rendered[$id] = @{
                    lines  = if ($o.Contains('lines')) { @($o.lines) } else { @(ConvertTo-BcdLines $o) }
                    exit   = if ($o.Contains('exit')) { $o.exit } else { 0 }
                    stderr = $o['stderr']
                }
            }
            $calls = [System.Collections.Generic.List[string]]::new()
            $threw = $null
            $savedExitCode = $global:LASTEXITCODE
            $output = try {
                & (Get-Module CtsReliability) {
                    param($Rendered, $Calls)
                    function bcdedit.exe {
                        $Calls.Add(($args -join ' '))
                        $o = $Rendered[[string]$args[1]]
                        if ($null -eq $o) {
                            Write-Error "The requested system device cannot be found: $($args[1])" -ErrorAction Continue
                            $global:LASTEXITCODE = 1
                            return
                        }
                        if ($o.stderr) { Write-Error $o.stderr -ErrorAction Continue }
                        $o.lines
                        $global:LASTEXITCODE = $o.exit
                    }
                    & $script:CtsBcdDebugStateScript
                } $rendered $calls *>&1
            }
            catch { $threw = $_ }
            finally { $global:LASTEXITCODE = $savedExitCode }
            $result = @($output | Where-Object { $_ -is [pscustomobject] -and $_.PSObject.Properties['status'] })
            $other = @($output | Where-Object { -not ($_ -is [pscustomobject] -and $_.PSObject.Properties['status']) })
            [pscustomobject]@{
                Result = if ($result.Count -eq 1) { $result[0] } else { $null }
                ResultCount = $result.Count
                OtherText = (@($other | ForEach-Object { [string]$_ }) + @(if ($threw) { [string]$threw })) -join "`n"
                Threw = $threw
                Calls = @($calls)
                Json = if ($result.Count -eq 1) { $result[0] | ConvertTo-Json -Depth 10 } else { '' }
            }
        }

        function Assert-NoLeak($Capture, [string[]]$Text) {
            foreach ($t in $Text) {
                $Capture.Json | Should -Not -Match ([regex]::Escape($t))
                $Capture.OtherText | Should -Not -Match ([regex]::Escape($t))
            }
            foreach ($call in $Capture.Calls) { $call | Should -Match '^/enum \{[0-9A-Za-z-]+\}$' }
        }

        function Get-Field($Capture, $Name) { $Capture.Result.fields[$Name] }
    }

    It 'leaves the caller''s LASTEXITCODE unchanged after a simulated capture (T13)' {
        $saved = $global:LASTEXITCODE
        try {
            $global:LASTEXITCODE = 12345
            $capture = Invoke-BcdCapture @{}
            $capture.Calls.Count | Should -BeGreaterThan 0
            $global:LASTEXITCODE | Should -Be 12345
        }
        finally { $global:LASTEXITCODE = $saved }
    }

    # D1
    It 'reads the whole default tree, resolves inherited values and reports unset fields as notSet' {
        $c = Invoke-BcdCapture (New-BcdTree)
        $c.Threw | Should -BeNullOrEmpty
        $c.ResultCount | Should -Be 1
        $r = $c.Result
        $r.status | Should -Be 'ok'
        @($r.objects.id) | Should -Be @('{current}', '{bootloadersettings}', '{globalsettings}', '{dbgsettings}', '{emssettings}', '{badmemory}', '{hypervisorsettings}')
        @($r.objects | Where-Object { -not $_.readable }).Count | Should -Be 0
        @($r.objects | Where-Object { $_.exitCode -ne 0 }).Count | Should -Be 0
        @($r.unclassifiedElements).Count | Should -Be 0
        @($r.objects[1].inherit) | Should -Be @('{globalsettings}', '{hypervisorsettings}')
        foreach ($name in 'debug', 'bootdebug', 'hostip', 'port', 'busparams') {
            (Get-Field $c $name).state | Should -Be 'notSet' -Because $name
            (Get-Field $c $name).value | Should -BeNullOrEmpty
        }
        (Get-Field $c 'debugtype').state | Should -Be 'inherited'
        (Get-Field $c 'debugtype').value | Should -Be 'Serial'
        (Get-Field $c 'debugtype').source | Should -Be '{dbgsettings}'
        (Get-Field $c 'baudrate').value | Should -Be '115200'
        (Get-Field $c 'hypervisordebugtype').state | Should -Be 'inherited'
        (Get-Field $c 'hypervisordebugtype').source | Should -Be '{hypervisorsettings}'
        @($r.fields.Keys) | Should -Be $script:FieldNames
        @($c.Calls) | Should -Be @($r.objects.id | ForEach-Object { "/enum $_" })
        Assert-NoLeak $c @()
    }

    # D2
    It 'reports explicit and inherited network debugging without returning the key' {
        $tree = New-BcdTree
        $tree['{current}'].elements.debug = 'Yes'
        $tree['{dbgsettings}'].elements = [ordered]@{
            identifier = '{dbgsettings}'; key = $script:Sentinel; debugtype = 'NET'; hostip = '192.168.250.254'; port = '50000'
        }
        $c = Invoke-BcdCapture $tree
        $c.Result.status | Should -Be 'ok'
        (Get-Field $c 'debug').state | Should -Be 'explicit'
        (Get-Field $c 'debug').value | Should -Be 'Yes'
        (Get-Field $c 'debug').source | Should -Be '{current}'
        (Get-Field $c 'debugtype').state | Should -Be 'inherited'
        (Get-Field $c 'debugtype').value | Should -Be 'NET'
        (Get-Field $c 'hostip').value | Should -Be '192.168.250.254'
        (Get-Field $c 'port').value | Should -Be '50000'
        $dbg = @($c.Result.objects | Where-Object id -eq '{dbgsettings}')[0]
        @($dbg.elementNames) | Should -Contain 'key'
        Assert-NoLeak $c @($script:Sentinel)
    }

    # D3
    It 'reports unreadable, never notSet, when {dbgsettings} cannot be read, without returning its stderr' {
        $tree = New-BcdTree
        $tree['{dbgsettings}'].exit = 1
        $tree['{dbgsettings}'].stderr = "An error occurred while attempting to read: $script:Sentinel"
        $tree['{dbgsettings}'].lines = @("partial $script:Sentinel")
        $c = Invoke-BcdCapture $tree
        $c.Threw | Should -BeNullOrEmpty
        $c.Result.status | Should -Be 'unreadable'
        $dbg = @($c.Result.objects | Where-Object id -eq '{dbgsettings}')[0]
        $dbg.readable | Should -BeFalse
        $dbg.exitCode | Should -Be 1
        foreach ($name in $script:FieldNames) {
            (Get-Field $c $name).state | Should -Be 'unknown' -Because "$name is not found before {dbgsettings}"
        }
        Assert-NoLeak $c @($script:Sentinel)
    }

    It 'keeps values read before an unreadable {badmemory} and reports the rest unknown' {
        $tree = New-BcdTree
        $tree['{badmemory}'].exit = 1
        $tree['{badmemory}'].stderr = "access denied $script:Sentinel"
        $c = Invoke-BcdCapture $tree
        $c.Result.status | Should -Be 'unreadable'
        (Get-Field $c 'debugtype').state | Should -Be 'inherited'
        (Get-Field $c 'debugtype').value | Should -Be 'Serial'
        foreach ($name in 'debug', 'hostip', 'hypervisordebugtype') {
            (Get-Field $c $name).state | Should -Be 'unknown' -Because $name
        }
        @($c.Result.fields.Values | Where-Object { $_.state -eq 'notSet' }).Count | Should -Be 0
        Assert-NoLeak $c @($script:Sentinel)
    }

    # D4
    It 'reports unreadable when {current} output <Case>' -ForEach @(
        @{ Case = 'has no identifier line'; Identifier = $null }
        @{ Case = 'shows a different identifier'; Identifier = '{2b6a1f0e-0000-0000-0000-000000000009}' }
    ) {
        $tree = New-BcdTree
        if ($Identifier) { $tree['{current}'].elements.identifier = $Identifier } else { $tree['{current}'].elements.Remove('identifier') }
        $c = Invoke-BcdCapture $tree
        $c.Result.status | Should -Be 'unreadable'
        $c.Result.objects[0].readable | Should -BeFalse
        @($c.Result.fields.Values | Where-Object { $_.state -ne 'unknown' }).Count | Should -Be 0
    }

    It 'reports unreadable when the output has no separator line' {
        $tree = New-BcdTree
        $tree['{current}'].lines = @('identifier              {current}', 'debug                   Yes')
        $c = Invoke-BcdCapture $tree
        $c.Result.status | Should -Be 'unreadable'
        (Get-Field $c 'debug').state | Should -Be 'unknown'
    }

    # D5
    It 'reports a cycle and leaves unresolved fields unknown' {
        $tree = New-BcdTree
        $tree['{globalsettings}'].elements.inherit = @('{dbgsettings}', '{emssettings}', '{badmemory}', '{bootloadersettings}')
        $c = Invoke-BcdCapture $tree
        $c.Result.status | Should -Be 'cycle'
        (Get-Field $c 'debug').state | Should -Be 'unknown'
        (Get-Field $c 'hostip').state | Should -Be 'unknown'
        (Get-Field $c 'debugtype').state | Should -Be 'inherited'
        @($c.Calls | Where-Object { $_ -eq '/enum {bootloadersettings}' }).Count | Should -Be 1
    }

    It 'stops at the depth or object bound on a long inherit chain' {
        $tree = New-BcdTree
        $tree['{current}'].elements.inherit = '{chain-1}'
        for ($i = 1; $i -le 17; $i++) {
            $el = [ordered]@{ identifier = "{chain-$i}" }
            if ($i -lt 17) { $el.inherit = "{chain-$($i + 1)}" }
            $tree["{chain-$i}"] = @{ header = 'Inherit Settings'; elements = $el }
        }
        $c = Invoke-BcdCapture $tree
        $c.Result.status | Should -Be 'bound'
        @($c.Result.objects).Count | Should -BeLessOrEqual 16
        $c.Calls.Count | Should -BeLessOrEqual 16
        @($c.Calls) | Should -Not -Contain '/enum {chain-17}'
        (Get-Field $c 'debug').state | Should -Be 'unknown'
    }

    It 'stops at the object bound on a wide inherit list' {
        $tree = New-BcdTree
        $tree['{current}'].elements.inherit = @(for ($i = 1; $i -le 16; $i++) { "{wide-$i}" })
        for ($i = 1; $i -le 16; $i++) { $tree["{wide-$i}"] = @{ header = 'Inherit Settings'; elements = [ordered]@{ identifier = "{wide-$i}" } } }
        $c = Invoke-BcdCapture $tree
        $c.Result.status | Should -Be 'bound'
        @($c.Result.objects).Count | Should -Be 16
        @($c.Calls) | Should -Not -Contain '/enum {wide-16}'
    }

    # D6
    It 'reports an unlisted element in <Id> as unclassified, never notSet, without returning its value' -ForEach @(
        @{ Id = '{dbgsettings}'; Name = 'hostipv6' }
        @{ Id = '{current}'; Name = 'safeboot' }
    ) {
        $tree = New-BcdTree
        $tree[$Id].elements[$Name] = $script:Sentinel2
        $c = Invoke-BcdCapture $tree
        $c.Result.status | Should -Be 'unclassified'
        @($c.Result.unclassifiedElements | ForEach-Object { "$($_.id)/$($_.name)" }) | Should -Be @("$Id/$Name")
        foreach ($name in 'debug', 'bootdebug', 'hostip', 'port', 'busparams') {
            (Get-Field $c $name).state | Should -Be 'unknown' -Because "$name is notSet in DEFAULT"
        }
        (Get-Field $c 'debugtype').state | Should -Be 'inherited'
        Assert-NoLeak $c @($script:Sentinel2)
    }

    # D7
    It 'accepts known irrelevant elements, lists their names, and does not return their values' {
        $tree = New-BcdTree
        $tree['{current}'].elements.testsigning = 'Yes'
        $tree['{current}'].elements.loadoptions = $script:Sentinel3
        $c = Invoke-BcdCapture $tree
        $c.Result.status | Should -Be 'ok'
        @($c.Result.objects[0].elementNames) | Should -Contain 'testsigning'
        @($c.Result.objects[0].elementNames) | Should -Contain 'loadoptions'
        (Get-Field $c 'debug').state | Should -Be 'notSet'
        Assert-NoLeak $c @($script:Sentinel3)
    }
}

Describe 'New-CtsSnapshot evidence preservation (BS32)' {
    BeforeEach {
        Mock -ModuleName CtsReliability Get-CtsDeviceInventory {
            @{ schema = 'ctsReliability.deviceInventory/1'; sections = [ordered]@{ identity = [ordered]@{ status = 'ok'; source = 'test'; capturedUtc = '2026-01-01T00:00:00Z'; data = @{ computerName = 'HOST1' } } } }
        }
        Mock -ModuleName CtsReliability Get-CtsHyperVInventory {
            [ordered]@{ status = 'ok'; source = 'test'; capturedUtc = '2026-01-01T00:00:00Z'; data = [ordered]@{ missingVms = @() } }
        }
    }

    It 'never overwrites an existing snapshot that has the same second and computer name' {
        $root = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $computer = $env:COMPUTERNAME -replace '[^\w-]', ''
        # Seed every id the capture could choose during the next two minutes.
        $now = [DateTime]::UtcNow
        $seeded = foreach ($offset in -2..120) {
            $directory = Join-Path $root ('snap-{0}-{1}' -f $now.AddSeconds($offset).ToString('yyyyMMddTHHmmssZ'), $computer)
            $null = New-Item -ItemType Directory -Path $directory -Force
            foreach ($name in 'snapshot.json', 'report.md', 'manifest.json') {
                [IO.File]::WriteAllText((Join-Path $directory $name), "earlier evidence $name")
            }
            $directory
        }

        $result = $null
        # Refusing the capture is also an acceptable way to preserve the earlier one.
        try { $result = New-CtsSnapshot -Definition $script:Definition -VmCount 2 -HostOnly -OutputRoot $root } catch { Write-Verbose "$_" }

        $overwritten = @(foreach ($directory in $seeded) {
                foreach ($name in 'snapshot.json', 'report.md', 'manifest.json') {
                    $path = Join-Path $directory $name
                    if ([IO.File]::ReadAllText($path) -cne "earlier evidence $name") { $path }
                }
            })
        $overwritten | Should -BeNullOrEmpty
        if ($result) {
            $result.Path | Should -Not -BeIn $seeded
            Split-Path -Leaf $result.Path | Should -BeExactly $result.Snapshot.snapshotId
            @($result.ValidationErrors | Where-Object { $_ -match 'snapshotId' }) | Should -BeNullOrEmpty
        }
    }
}

Describe 'New-CtsSnapshot -HostOnly (this machine)' -Tag 'Live' {
    BeforeAll {
        $script:Out = Join-Path $TestDrive 'snapshots'
        $script:First = New-CtsSnapshot -Definition $script:Definition -HostOnly -OutputRoot $script:Out
        Start-Sleep -Seconds 1
        $script:Second = New-CtsSnapshot -Definition $script:Definition -HostOnly -OutputRoot $script:Out
    }

    It 'writes snapshot.json, report.md, and manifest.json into a snapshot-id directory' {
        Split-Path -Leaf $script:First.Path | Should -Match '^snap-\d{8}T\d{6}Z-'
        @(Get-ChildItem -LiteralPath $script:First.Path -File).Name | Sort-Object | Should -Be @('manifest.json', 'report.md', 'snapshot.json')
    }

    It 'passes validation in memory and on disk' {
        @($script:First.ValidationErrors) | Should -BeNullOrEmpty
        @(Test-CtsSnapshot -Path $script:First.Path) | Should -BeNullOrEmpty
    }

    It 'records guests as notCaptured with a reason and the snapshot as incomplete' {
        $guests = @($script:First.Snapshot.devices | Where-Object role -eq 'guest')
        $guests.Count | Should -Be $script:Definition.vm.count
        foreach ($g in $guests) { $g.status | Should -Be 'notCaptured'; $g.reason | Should -Not -BeNullOrEmpty }
        $script:First.Snapshot.complete | Should -BeFalse
        $script:First.Snapshot.hostOnly | Should -BeTrue
    }

    It 'includes a hyperV section on the host (ok, or unavailable with a reason)' {
        $hv = ($script:First.Snapshot.devices | Where-Object role -eq 'host').inventory.sections.hyperV
        $hv.status | Should -BeIn 'ok', 'unavailable'
        if ($hv.status -eq 'unavailable') { $hv.reason | Should -Not -BeNullOrEmpty }
    }

    It 'shows no drift between two back-to-back snapshots of an unchanged host' {
        $drift = @(Compare-CtsSnapshot -Reference $script:First.Snapshot -Difference $script:Second.Snapshot)
        $drift | Should -BeNullOrEmpty -Because (($drift | ForEach-Object { "$($_.Path): $($_.Reference) -> $($_.Difference)" }) -join '; ')
    }
}
