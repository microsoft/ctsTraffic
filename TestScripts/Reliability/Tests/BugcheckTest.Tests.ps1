#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
# Tests for src\BugcheckTest.ps1 (deliberate bugcheck and MEMORY.DMP capture). Everything is mocked: no VM,
# guest, Defender, event log, debugger or process is touched. Host files live in TestDrive.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force
    . (Join-Path $PSScriptRoot 'CtsTestLab.Fixture.ps1')

    $script:Cred = New-Object System.Management.Automation.PSCredential('ctsadmin', (ConvertTo-SecureString 'unused-Pw1' -AsPlainText -Force))
    $script:P = @('0xffffd38b5a3c1000', '0x2', '0x0', '0xfffff8001234abcd')
    $script:PValues = [uint64[]]@([uint64]::Parse('ffffd38b5a3c1000', 'AllowHexSpecifier'), 2, 0, [uint64]::Parse('fffff8001234abcd', 'AllowHexSpecifier'))
    $script:Text1001 = '0x000000d1 (0xffffd38b5a3c1000, 0x0000000000000002, 0x0000000000000000, 0xfffff8001234abcd)'
    $script:TriggerUtc = '2026-01-01T00:00:00.0000000Z'
    $script:EventUtc = '2026-01-01T00:00:30.0000000Z'

    function New-BugcheckEventXml {
        param([int]$Id, [hashtable]$Data, [string]$Time = $script:EventUtc, [string]$Provider)
        if (-not $Provider) { $Provider = if ($Id -eq 41) { 'Microsoft-Windows-Kernel-Power' } else { 'Microsoft-Windows-WER-SystemErrorReporting' } }
        $d = (@($Data.GetEnumerator() | Sort-Object Name | ForEach-Object { "<Data Name='$($_.Name)'>$($_.Value)</Data>" })) -join ''
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='$Provider'/><EventID>$Id</EventID>" +
        "<TimeCreated SystemTime='$Time'/><EventRecordID>7</EventRecordID></System><EventData>$d</EventData></Event>"
    }
    function New-Event41([string]$Code = '209', [string[]]$Parameters = $script:P, [string]$Time = $script:EventUtc) {
        New-BugcheckEventXml -Id 41 -Time $Time -Data @{
            BugcheckCode = $Code; BugcheckParameter1 = $Parameters[0]; BugcheckParameter2 = $Parameters[1]
            BugcheckParameter3 = $Parameters[2]; BugcheckParameter4 = $Parameters[3]; SleepInProgress = '0'
        }
    }
    function New-Event1001([string]$Text = $script:Text1001, [string]$Time = $script:EventUtc) {
        New-BugcheckEventXml -Id 1001 -Time $Time -Data @{ param1 = $Text; param2 = 'C:\Windows\MEMORY.DMP'; param3 = 'id' }
    }
    # BitmapHeaderSize defaults to the real dump's 0x44000; pass $null for a result whose header size is unknown.
    function New-DebuggerResult([uint64]$Code = 0xD1, [uint64[]]$Parameters = $script:PValues, [string]$Kind = 'Complete', $BitmapPages = $null, $BitmapHeaderSize = [uint64]0x44000) {
        [pscustomobject]@{ Kind = $Kind; Code = $Code; Parameters = $Parameters; BitmapHeaderSize = $BitmapHeaderSize; BitmapPages = $BitmapPages; Findings = @() }
    }

    # Real cdb 10.0.26100.6584 output of ".bugcheck; .dumpdebug; q" and the guest's reboot-events-Server.json, captured
    # byte-for-byte from the 2026-12-08 lab run on ctsRel-A (bugcheck 0xD1, full-address-space Bitmap MEMORY.DMP of
    # 8,584,873,160 bytes, guest memory 8,584,425,472 bytes). Other dump shapes are derived from it with Edit-Cdb.
    $fixtures = Join-Path $PSScriptRoot 'Fixtures'
    # Normalized to LF so the Edit-Cdb search strings match however Git checked the fixture out; RealCdbCrlf keeps
    # CRLF parser coverage independent of the checkout.
    $script:RealCdb = [IO.File]::ReadAllText((Join-Path $fixtures 'cdb-output-20261208-ctsRel-A.txt')).Replace("`r`n", "`n")
    $script:RealCdbCrlf = $script:RealCdb.Replace("`n", "`r`n")
    $script:RealEvents = @(([IO.File]::ReadAllText((Join-Path $fixtures 'reboot-events-Server-20261208-ctsRel-A.json')) | ConvertFrom-Json).Events)
    $script:RealPValues = [uint64[]]@([uint64]::Parse('ffffe08eefbd95a0', 'AllowHexSpecifier'), 2, 0, [uint64]::Parse('fffff80262401e35', 'AllowHexSpecifier'))
    $script:RealTriggerUtc = '2026-12-08T07:32:39.0517175Z'
    $script:RealPages = [uint64]0x1FFA7B
    $script:RealDumpBytes = 8584873160
    $script:RealMemoryBytes = 8584425472

    # Derives a variant of the real cdb output. Replace is old/new pairs; Remove names DUMP_HEADER64 or BITMAP_DUMP blocks.
    # Each edit must change the text, so a variant cannot silently stay the real output.
    function Edit-Cdb {
        param([string[]]$Replace = @(), [string[]]$Remove = @(), [switch]$NoBugcheck)
        $text = $script:RealCdb
        for ($i = 0; $i -lt $Replace.Count; $i += 2) {
            if (-not $text.Contains($Replace[$i])) { throw "Edit-Cdb: '$($Replace[$i])' not in the real output" }
            $text = $text.Replace($Replace[$i], $Replace[$i + 1])
        }
        $edits = @($Remove | Where-Object { $_ } | ForEach-Object { "(?ms)^$_`:\r?\n.*?\r?\n\r?\n" })
        if ($NoBugcheck) { $edits += '(?m)^(?:Bugcheck code|Arguments) .*\n' }
        foreach ($pattern in $edits) {
            $edited = [regex]::Replace($text, $pattern, '')
            if ($edited -ceq $text) { throw "Edit-Cdb: '$pattern' removed nothing" }
            $text = $edited
        }
        $text
    }

    # Defender state as returned by the guest state script (round-tripped like remoting output).
    function New-DefenderState([scriptblock]$Mutate) {
        $anchorTime = '2025-12-31T23:59:00.0000000Z'
        $s = [ordered]@{
            NowUtc = '2026-01-01T00:00:00.0000000Z'; TotalMemoryBytes = 4GB
            Defender = [ordered]@{ RealTimeProtection = $true; MissingPaths = @(); MissingProcesses = @() }
            DefenderError = $null
            DefenderLogState = [ordered]@{
                IsEnabled = $true; NewestRecordId = 500; NewestTimeCreatedUtc = $anchorTime; NewestId = 1150; OldestRecordId = 1
                Anchor = [ordered]@{ RecordId = 500; TimeCreatedUtc = $anchorTime; Id = 1150 }
            }
            DefenderLogError = $null; NewDefenderRecords = @()
            Threats = @([ordered]@{ DetectionID = 'D1'; LastThreatStatusChangeTimeUtc = '2025-06-01T00:00:00.0000000Z' })
            ThreatsError = $null; ClearedChannels = @(); ClearedError = $null
            Sysinternals = @(); ExeSha256 = 'AB' * 32
        }
        if ($Mutate) { & $Mutate $s }
        ConvertTo-TestObject $s
    }
    # Dictionaries to objects, keeping time strings as strings (remoting output does not parse them).
    function ConvertTo-TestObject($Value) {
        if ($Value -is [Collections.IDictionary]) {
            $o = [ordered]@{}
            foreach ($k in $Value.Keys) { $o[$k] = ConvertTo-TestObject $Value[$k] }
            return [pscustomobject]$o
        }
        if ($Value -is [array]) { return , @($Value | ForEach-Object { ConvertTo-TestObject $_ }) }
        $Value
    }

    # Stands in for the Process object from Start-Process; Kill() is counted so tests can see a kill through the handle.
    function New-FakeProcess([bool[]]$Exits, [int]$Id = 4242, [string]$Path) {
        $p = [pscustomobject]@{ Id = $Id; Path = $Path; ExitCode = 0; Exits = [Collections.Generic.Queue[bool]]::new([bool[]]$Exits); WaitCalls = [Collections.Generic.List[long]]::new(); KillCalls = 0 }
        $p | Add-Member -MemberType ScriptMethod -Name WaitForExit -Value {
            param($Milliseconds)
            $this.WaitCalls.Add([long]$Milliseconds)
            if ($this.Exits.Count -gt 0) { $this.Exits.Dequeue() } else { $false }
        }
        $p | Add-Member -MemberType ScriptMethod -Name Kill -Value { $this.KillCalls++ }
        $p
    }

    function New-TestSession([string]$VMName = 'ctsRel-A') {
        [pscustomobject]@{ VMName = $VMName; Target = $VMName; Channel = 'Direct'; Session = (New-MockObject -Type ([System.Management.Automation.Runspaces.PSSession])) }
    }

    # Debugger trust seams. SIDs and FileSystemRights bits are written out literally so that a wrong list or mask in the
    # product code cannot be mirrored here. The ACL read is Get-CtsBugcheckPathAcl: $script:AclMap maps a path to the ACL
    # it returns (any other path gets the trusted ACL).
    $script:Sids = @{
        System = 'S-1-5-18'; Admins = 'S-1-5-32-544'; TrustedInstaller = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
        Users = 'S-1-5-32-545'; AuthUsers = 'S-1-5-11'; Everyone = 'S-1-1-0'; Other = 'S-1-5-21-1111111111-2222222222-3333333333-1001'
        CurrentUser = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    }
    $script:Rights = @{
        ReadAndExecute = 0x1200A9; WriteData = 0x2; AppendData = 0x4; DeleteChild = 0x40; Delete = 0x10000; ChangePermissions = 0x40000
        TakeOwnership = 0x80000; Modify = 0x1301BF; FullControl = 0x1F01FF; GenericAll = 0x10000000; GenericWrite = 0x40000000
    }
    function New-AclRule([string]$Sid, [int]$Rights, [bool]$Allow = $true, [bool]$InheritOnly = $false) {
        [pscustomobject]@{ Sid = $Sid; Allow = $Allow; Rights = $Rights; InheritOnly = $InheritOnly }
    }
    function New-Acl([string]$Owner = 'S-1-5-32-544', [object[]]$Rules) {
        [pscustomobject]@{ OwnerSid = $Owner; Rules = @($Rules) }
    }
    # What a protected Program Files tree looks like: trusted owner, trusted full control, read access for users.
    function New-TrustedAcl {
        New-Acl -Rules @(
            (New-AclRule 'S-1-5-18' 0x1F01FF), (New-AclRule 'S-1-5-32-544' 0x1F01FF)
            (New-AclRule 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464' 0x1F01FF)
            (New-AclRule 'S-1-5-32-545' 0x1200A9), (New-AclRule 'S-1-5-11' 0x1200A9)
        )
    }
    # Host-architecture and ACL mocks for anything that qualifies a debugger. -HostArch is read through $script:HostArch
    # ('unsupported' makes Get-CtsHostArchitecture throw, as it does for an unknown processor architecture).
    function Use-DebuggerSeams([string]$HostArch = 'amd64') {
        $script:HostArch = $HostArch
        $script:AclMap = @{}
        $script:AclCalls = [Collections.Generic.List[string]]::new()
        Mock -ModuleName CtsReliability Get-CtsHostArchitecture { if ($script:HostArch -eq 'unsupported') { throw "Unsupported host architecture 'X86'." }; $script:HostArch }
        Mock -ModuleName CtsReliability Get-CtsBugcheckPathAcl {
            $script:AclCalls.Add($Path)
            if ($script:AclMap.ContainsKey($Path)) { if ($script:AclMap[$Path] -is [string]) { throw $script:AclMap[$Path] }; $script:AclMap[$Path] } else { New-TrustedAcl }
        }
    }
    function New-SyntheticPe([string]$Path, [uint16]$Machine, [byte]$Filler = 0) {
        $bytes = New-Object byte[] 0x90
        $bytes[0] = 0x4D; $bytes[1] = 0x5A
        [BitConverter]::GetBytes([int]0x80).CopyTo($bytes, 0x3C)
        $bytes[0x80] = 0x50; $bytes[0x81] = 0x45
        [BitConverter]::GetBytes($Machine).CopyTo($bytes, 0x84)
        $bytes[0x8F] = $Filler
        $null = New-Item -ItemType Directory -Path (Split-Path -Parent $Path) -Force
        [IO.File]::WriteAllBytes($Path, $bytes)
    }
}

Describe 'Bugcheck event parsing' {
    It 'reads event 41 BugcheckCode as decimal and hex parameters as the same UInt64 values as event 1001' {
        InModuleScope CtsReliability -Parameters @{ X41 = (New-Event41); X1001 = (New-Event1001); Expected = $script:PValues } {
            param($X41, $X1001, $Expected)
            $e41 = ConvertFrom-CtsBugcheckEvent -Xml $X41
            $e1001 = ConvertFrom-CtsBugcheckEvent -Xml $X1001
            $e41.Parseable | Should -BeTrue
            $e41.Code | Should -Be ([uint64]0xD1)
            @($e41.Parameters) | Should -Be $Expected
            $e1001.Parseable | Should -BeTrue
            $e1001.Code | Should -Be ([uint64]0xD1)
            @($e1001.Parameters) | Should -Be @($e41.Parameters)
        }
    }

    It 'accepts a decimal event 41 parameter' {
        InModuleScope CtsReliability -Parameters @{ X = (New-Event41 -Parameters @('0xffffd38b5a3c1000', '2', '0', '0xfffff8001234abcd')); Expected = $script:PValues } {
            param($X, $Expected)
            $e = ConvertFrom-CtsBugcheckEvent -Xml $X
            $e.Parseable | Should -BeTrue
            @($e.Parameters) | Should -Be $Expected
        }
    }

    It 'makes event 41 unparseable for parameter <Value>' -ForEach @(
        @{ Value = '0xZZ' }, @{ Value = '-1' }, @{ Value = '18446744073709551616' }, @{ Value = '0x1ffffffffffffffff' }
    ) {
        InModuleScope CtsReliability -Parameters @{ X = (New-Event41 -Parameters @('0x1', $Value, '0x0', '0x0')) } {
            param($X)
            $e = ConvertFrom-CtsBugcheckEvent -Xml $X
            $e.Parseable | Should -BeFalse
            $e.Error | Should -Be 'Event 41 bugcheck values are not recognized.'
        }
    }

    It 'does not read a hex event 41 BugcheckCode' {
        InModuleScope CtsReliability -Parameters @{ X = (New-Event41 -Code '0xD1') } {
            param($X)
            (ConvertFrom-CtsBugcheckEvent -Xml $X).Parseable | Should -BeFalse
        }
    }

    It 'rejects a DTD in the event XML' {
        $xml = '<?xml version="1.0"?><!DOCTYPE Event [<!ENTITY x "209">]>' + (New-Event41 -Code '&x;')
        InModuleScope CtsReliability -Parameters @{ X = $xml } {
            param($X)
            { ConvertFrom-CtsBugcheckEvent -Xml $X } | Should -Throw '*DTD*'
        }
    }
}

Describe 'Debugger output parser (real cdb 10.0.26100.6584 output, 2026-12-08 lab run)' {
    It 'reads the real full-address-space Bitmap dump (<Endings> line endings) as complete with bugcheck 0xD1 and its four parameters' -ForEach @(
        @{ Endings = 'LF' }
        @{ Endings = 'CRLF' }
    ) {
        $text = if ($Endings -eq 'CRLF') { $script:RealCdbCrlf } else { $script:RealCdb }
        $text.Contains("`r`n") | Should -Be ($Endings -eq 'CRLF')
        InModuleScope CtsReliability -Parameters @{ T = $text; Expected = $script:RealPValues; Pages = $script:RealPages } {
            param($T, $Expected, $Pages)
            $r = ConvertFrom-CtsBugcheckDebuggerOutput -Text $T
            @($r.Findings) | Should -BeNullOrEmpty
            $r.Complete | Should -BeTrue
            $r.Kind | Should -BeExactly 'Bitmap'
            $r.Coverage | Should -BeExactly 'Full address space is available'
            $r.Code | Should -Be ([uint64]0xD1)
            @($r.Parameters) | Should -Be $Expected
            $r.HeaderCode | Should -Be ([uint64]0xD1)
            @($r.HeaderParameters) | Should -Be $Expected
            $r.DumpOptions | Should -Be 0
            $r.BitmapHeaderSize | Should -Be ([uint64]0x44000)
            $r.BitmapPages | Should -Be $Pages
        }
    }

    It 'passes <Name>' -ForEach @(
        @{ Name = 'a legacy Complete dump (Complete banner, Full analysis line, DUMP_HEADER64, no BITMAP_DUMP)'; Kind = 'Complete'
            Replace = @('Kernel Bitmap Dump File:', 'Kernel Complete Dump File:', '----- 64 bit Kernel Bitmap Dump Analysis - full address space is available', '----- 64 bit Kernel Full Dump Analysis')
            Remove = @('BITMAP_DUMP')
        }
        @{ Name = 'a legacy Complete dump whose Full analysis line also states full address space'; Kind = 'Complete'
            Replace = @('Kernel Bitmap Dump File:', 'Kernel Complete Dump File:', '64 bit Kernel Bitmap Dump Analysis', '64 bit Kernel Full Dump Analysis')
            Remove = @('BITMAP_DUMP')
        }
        @{ Name = 'the real Bitmap dump without .bugcheck output, from DUMP_HEADER64 alone'; Kind = 'Bitmap'; NoBugcheck = $true }
    ) {
        $text = Edit-Cdb -Replace $Replace -Remove $Remove -NoBugcheck:([bool]$NoBugcheck)
        InModuleScope CtsReliability -Parameters @{ T = $text; Expected = $script:RealPValues; K = $Kind } {
            param($T, $Expected, $K)
            $r = ConvertFrom-CtsBugcheckDebuggerOutput -Text $T
            @($r.Findings) | Should -BeNullOrEmpty
            $r.Complete | Should -BeTrue
            $r.Kind | Should -BeExactly $K
            $r.Code | Should -Be ([uint64]0xD1)
            @($r.Parameters) | Should -Be $Expected
        }
    }

    It 'reports <Finding> for <Name>' -ForEach @(
        @{ Name = 'a kernel-only Bitmap dump'; Finding = 'Failed: not a complete memory dump (Bitmap dump: Kernel address space is available)'
            Replace = @('Dump File: Full address space', 'Dump File: Kernel address space', 'Analysis - full address space', 'Analysis - kernel address space')
        }
        @{ Name = 'a Summary dump'; Finding = 'Failed: not a complete memory dump (Summary dump: Only kernel address space is available)'
            Replace = @('Kernel Bitmap Dump File: Full address space is available', 'Kernel Summary Dump File: Only kernel address space is available', '----- 64 bit Kernel Bitmap Dump Analysis - full address space is available', '----- 64 bit Kernel Summary Dump Analysis')
        }
        @{ Name = 'a Mini (triage) dump'; Finding = 'Failed: not a complete memory dump (Mini dump: Only registers and stack trace are available)'
            Replace = @('Kernel Bitmap Dump File: Full address space is available', 'Mini Kernel Dump File: Only registers and stack trace are available', '----- 64 bit Kernel Bitmap Dump Analysis - full address space is available', '----- 64 bit Kernel Mini Dump Analysis')
            Remove = @('BITMAP_DUMP')
        }
        @{ Name = 'a DUMP_HEADER64 code that differs from .bugcheck'; Finding = 'Failed: .bugcheck and DUMP_HEADER64 disagree'
            Replace = @('BugCheckCode        000000d1', 'BugCheckCode        00000050')
        }
        @{ Name = 'a DUMP_HEADER64 parameter that differs from .bugcheck'; Finding = 'Failed: .bugcheck and DUMP_HEADER64 disagree'
            Replace = @('BugCheckParameter2  00000000`00000002', 'BugCheckParameter2  00000000`00000003')
        }
        @{ Name = 'Bitmap DumpOptions 1'; Finding = 'Failed: bitmap dump options 0x1 are not a proven complete dump'
            Replace = @('DumpOptions         00000000', 'DumpOptions         00000001')
        }
        @{ Name = 'Bitmap DumpOptions 0x80000000'; Finding = 'Failed: bitmap dump options 0x80000000 are not a proven complete dump'
            Replace = @('DumpOptions         00000000', 'DumpOptions         80000000')
        }
        @{ Name = 'Bitmap Pages 0'; Finding = 'Failed: bitmap page count 0x0 is not a proven complete dump'
            Replace = @('Pages               1ffa7b', 'Pages               0')
        }
        @{ Name = 'Bitmap Pages 00000000'; Finding = 'Failed: bitmap page count 0x0 is not a proven complete dump'
            Replace = @('Pages               1ffa7b', 'Pages               00000000')
        }
        @{ Name = 'a legacy Complete banner with a Summary analysis line'; Finding = 'Failed: dump kind inconsistent'
            Replace = @('Kernel Bitmap Dump File:', 'Kernel Complete Dump File:', '----- 64 bit Kernel Bitmap Dump Analysis - full address space is available', '----- 64 bit Kernel Summary Dump Analysis')
            Remove = @('BITMAP_DUMP')
        }
        @{ Name = 'a legacy Complete banner with a Mini analysis line'; Finding = 'Failed: dump kind inconsistent'
            Replace = @('Kernel Bitmap Dump File:', 'Kernel Complete Dump File:', '----- 64 bit Kernel Bitmap Dump Analysis - full address space is available', '----- 64 bit Kernel Mini Dump Analysis')
            Remove = @('BITMAP_DUMP')
        }
        @{ Name = 'a legacy Complete banner with a Full analysis line stating kernel address space'; Finding = 'Failed: dump kind inconsistent'
            Replace = @('Kernel Bitmap Dump File:', 'Kernel Complete Dump File:', '64 bit Kernel Bitmap Dump Analysis - full address space', '64 bit Kernel Full Dump Analysis - kernel address space')
            Remove = @('BITMAP_DUMP')
        }
        @{ Name = 'a legacy Complete banner with no analysis line'; Finding = 'Failed: DumpReaderOutputUnrecognized'
            Replace = @('Kernel Bitmap Dump File:', 'Kernel Complete Dump File:', '----- 64 bit Kernel Bitmap Dump Analysis - full address space is available', '')
            Remove = @('BITMAP_DUMP')
        }
        @{ Name = 'a BITMAP_DUMP DumpOptions repeated (1, then 0)'; Finding = 'Failed: DumpReaderOutputUnrecognized'
            Replace = @("DumpOptions         00000000`n", "DumpOptions         00000001`nDumpOptions         00000000`n")
        }
        @{ Name = 'a BITMAP_DUMP Pages repeated (1, then the real count)'; Finding = 'Failed: DumpReaderOutputUnrecognized'
            Replace = @("Pages               1ffa7b`n", "Pages               1`nPages               1ffa7b`n")
        }
        @{ Name = 'a DUMP_HEADER64 BugCheckCode repeated with the same value'; Finding = 'Failed: DumpReaderOutputUnrecognized'
            Replace = @("BugCheckCode        000000d1`n", "BugCheckCode        000000d1`nBugCheckCode        000000d1`n")
        }
        @{ Name = 'a second dump banner that agrees with the first'; Finding = 'Failed: dump kind inconsistent'
            Replace = @("Kernel Bitmap Dump File: Full address space is available`n", "Kernel Bitmap Dump File: Full address space is available`nKernel Bitmap Dump File: Full address space is available`n")
        }
        @{ Name = 'a second dump banner stating a Summary dump'; Finding = 'Failed: dump kind inconsistent'
            Replace = @("Kernel Bitmap Dump File: Full address space is available`n", "Kernel Bitmap Dump File: Full address space is available`nKernel Summary Dump File: Only kernel address space is available`n")
        }
        @{ Name = 'a second analysis line stating a Summary dump'; Finding = 'Failed: dump kind inconsistent'
            Replace = @("----- 64 bit Kernel Bitmap Dump Analysis - full address space is available`n", "----- 64 bit Kernel Bitmap Dump Analysis - full address space is available`n----- 64 bit Kernel Summary Dump Analysis`n")
        }
        @{ Name = 'a second BITMAP_DUMP block after the first (DumpOptions 1, Pages 1)'; Finding = 'Failed: DumpReaderOutputUnrecognized'
            Replace = @("Pages               1ffa7b`n", "Pages               1ffa7b`n`nBITMAP_DUMP:`nDumpOptions         00000001`nPages               1`n")
        }
        @{ Name = 'an identical BITMAP_DUMP block before the first'; Finding = 'Failed: DumpReaderOutputUnrecognized'
            Replace = @("BITMAP_DUMP:`n", "BITMAP_DUMP:`nDumpOptions         00000000`nPages               1ffa7b`n`nBITMAP_DUMP:`n")
        }
        @{ Name = 'a second DUMP_HEADER64 block (BugCheckCode 0x50)'; Finding = 'Failed: DumpReaderOutputUnrecognized'
            Replace = @("Pages               1ffa7b`n", "Pages               1ffa7b`n`nDUMP_HEADER64:`nBugCheckCode        00000050`n")
        }
        @{ Name = 'a value-less Pages line followed by a valid one'; Finding = 'Failed: DumpReaderOutputUnrecognized'
            Replace = @("Pages               1ffa7b`n", "Pages`nPages               1ffa7b`n")
        }
        @{ Name = 'a repeated Bugcheck code line with the same value'; Finding = 'Failed: DumpReaderOutputUnrecognized'
            Replace = @("Bugcheck code 000000D1`n", "Bugcheck code 000000D1`nBugcheck code 000000D1`n")
        }
        @{ Name = 'a second Bugcheck code line with a different value'; Finding = 'Failed: DumpReaderOutputUnrecognized'
            Replace = @("Bugcheck code 000000D1`n", "Bugcheck code 000000D1`nBugcheck code 00000050`n")
        }
        @{ Name = 'a repeated Arguments line with the same values'; Finding = 'Failed: DumpReaderOutputUnrecognized'
            Replace = @('Arguments ffffe08e`efbd95a0 00000000`00000002 00000000`00000000 fffff802`62401e35', ('Arguments ffffe08e`efbd95a0 00000000`00000002 00000000`00000000 fffff802`62401e35' + "`n" + 'Arguments ffffe08e`efbd95a0 00000000`00000002 00000000`00000000 fffff802`62401e35'))
        }
        @{ Name = 'a malformed Arguments line followed by a valid one'; Finding = 'Failed: DumpReaderOutputUnrecognized'
            Replace = @('Arguments ffffe08e', ('Arguments 1 2' + "`n" + 'Arguments ffffe08e'))
        }
        @{ Name = 'a Bitmap dump without DUMP_HEADER64'; Finding = 'Failed: DumpReaderOutputUnrecognized'; Remove = @('DUMP_HEADER64') }
        @{ Name = 'a Bitmap dump without BITMAP_DUMP'; Finding = 'Failed: DumpReaderOutputUnrecognized'; Remove = @('BITMAP_DUMP') }
        @{ Name = 'a full Bitmap banner with a kernel-only analysis line'; Finding = 'Failed: DumpReaderOutputUnrecognized'
            Replace = @('Analysis - full address space', 'Analysis - kernel address space')
        }
        @{ Name = 'a legacy Complete banner with a BITMAP_DUMP block'; Finding = 'Failed: dump kind inconsistent'
            Replace = @('Kernel Bitmap Dump File:', 'Kernel Complete Dump File:', '----- 64 bit Kernel Bitmap Dump Analysis - full address space is available', '----- 64 bit Kernel Full Dump Analysis')
        }
        @{ Name = 'no .bugcheck output and no DUMP_HEADER64'; Finding = 'Failed: DumpReaderOutputUnrecognized'; NoBugcheck = $true; Remove = @('DUMP_HEADER64') }
        @{ Name = 'no dump banner'; Finding = 'Failed: DumpReaderOutputUnrecognized'; Replace = @('Kernel Bitmap Dump File: Full address space is available', '') }
        # A printed .bugcheck line that does not parse must not fall back to DUMP_HEADER64 (which would read 0xD1 here).
        @{ Name = 'Bugcheck code 00000050 with three Arguments values'; Finding = 'Failed: DumpReaderOutputUnrecognized'
            Replace = @('Bugcheck code 000000D1', 'Bugcheck code 00000050', 'Arguments ffffe08e`efbd95a0 00000000`00000002 00000000`00000000 fffff802`62401e35', 'Arguments ffffe08e`efbd95a0 00000000`00000002 00000000`00000000')
        }
        @{ Name = 'Bugcheck code 0xZZ'; Finding = 'Failed: DumpReaderOutputUnrecognized'; Replace = @('Bugcheck code 000000D1', 'Bugcheck code 0xZZ') }
        @{ Name = 'three Arguments values'; Finding = 'Failed: DumpReaderOutputUnrecognized'
            Replace = @('Arguments ffffe08e`efbd95a0 00000000`00000002 00000000`00000000 fffff802`62401e35', 'Arguments ffffe08e`efbd95a0 00000000`00000002 00000000`00000000')
        }
        @{ Name = 'an Arguments line without a Bugcheck code line'; Finding = 'Failed: DumpReaderOutputUnrecognized'; Replace = @("Bugcheck code 000000D1`n", '') }
        @{ Name = 'a Bugcheck code line without an Arguments line'; Finding = 'Failed: DumpReaderOutputUnrecognized'
            Replace = @(('Arguments ffffe08e`efbd95a0 00000000`00000002 00000000`00000000 fffff802`62401e35' + "`n"), '')
        }
        @{ Name = 'a Bitmap dump without BITMAP_DUMP HeaderSize'; Finding = 'Failed: DumpReaderOutputUnrecognized'; Replace = @("HeaderSize          44000`n", '') }
        @{ Name = 'a Bitmap dump with a non-hex HeaderSize'; Finding = 'Failed: DumpReaderOutputUnrecognized'; Replace = @('HeaderSize          44000', 'HeaderSize          zz') }
        @{ Name = 'a cdb truncation warning'; Finding = 'Failed: cdb reports a truncated or corrupt dump'
            Replace = @("Kernel Bitmap Dump File: Full address space is available`n", "Kernel Bitmap Dump File: Full address space is available`nWARNING: The dump file has been truncated.  Data may be missing.`n")
        }
        @{ Name = 'a cdb truncation warning in upper case'; Finding = 'Failed: cdb reports a truncated or corrupt dump'
            Replace = @("Kernel Bitmap Dump File: Full address space is available`n", "Kernel Bitmap Dump File: Full address space is available`nWARNING: DUMP FILE HAS BEEN TRUNCATED`n")
        }
        @{ Name = 'a cdb partial corruption warning'; Finding = 'Failed: cdb reports a truncated or corrupt dump'
            Replace = @("Kernel Bitmap Dump File: Full address space is available`n", "Kernel Bitmap Dump File: Full address space is available`nThis dump file is Partially Corrupt.`n")
        }
        # Same banner format as the real gallery lines (both blocks), with one non-local repository added.
        @{ Name = 'a gallery banner listing a remote repository'; Finding = 'Failed: debugger extension repository RemoteGallery is not local'
            Replace = @("      ----> Repository : UserExtensions, Enabled: true`n", "      ----> Repository : UserExtensions, Enabled: true`n      ----> Repository : RemoteGallery, Enabled: true`n")
        }
        @{ Name = 'a gallery initialization line listing a remote repository'; Finding = 'Failed: debugger extension repository RemoteGallery is not local'
            Replace = @("   ----> Repository : LocalInstalled, Enabled: true, Packages count: 29`n", "   ----> Repository : LocalInstalled, Enabled: true, Packages count: 29`n   ----> Repository : RemoteGallery, Enabled: true, Packages count: 3`n")
        }
    ) {
        $text = Edit-Cdb -Replace $Replace -Remove $Remove -NoBugcheck:([bool]$NoBugcheck)
        InModuleScope CtsReliability -Parameters @{ T = $text; F = $Finding } {
            param($T, $F)
            $r = ConvertFrom-CtsBugcheckDebuggerOutput -Text $T
            $r.Complete | Should -BeFalse
            @($r.Findings) | Should -Be @($F)
        }
    }

    It 'stops a debugger that does not finish through its process handle and reports a timeout' {
        # A real, trusted, signed (mocked) debugger file: the launch re-validates it before Start-Process.
        Use-DebuggerSeams 'amd64'
        Mock -ModuleName CtsReliability Get-AuthenticodeSignature {
            [pscustomobject]@{ Status = 'Valid'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US' } }
        }
        $cdb = Join-Path $TestDrive 'timeout-dbg\cdb.exe'
        New-SyntheticPe -Path $cdb -Machine 0x8664
        $script:DbgProcess = $null
        Mock -ModuleName CtsReliability Start-Process { $script:DbgProcess = New-FakeProcess -Exits @($false) -Id 5150; $script:DbgProcess }
        Mock -ModuleName CtsReliability Stop-Process { }
        InModuleScope CtsReliability -Parameters @{ E = $TestDrive; D = $cdb } {
            param($E, $D)
            $r = Invoke-CtsBugcheckDebugger -DebuggerPath $D -DumpPath 'C:\x y\MEMORY.DMP' -EvidenceDirectory $E -TimeoutSeconds 5
            $r.TimedOut | Should -BeTrue
            $r.Parsed | Should -BeNullOrEmpty
        }
        # Kill() on the object from Start-Process holds the handle, so a reused PID is never hit; no stop by Id.
        $script:DbgProcess.KillCalls | Should -Be 1
        Should -Invoke -ModuleName CtsReliability Stop-Process -Times 0
        # One command line in which the dump path with a space and the -c command stay single arguments.
        Should -Invoke -ModuleName CtsReliability Start-Process -Times 1 -Exactly -ParameterFilter {
            @($ArgumentList).Count -eq 1 -and $ArgumentList[0] -like '-z "C:\x y\MEMORY.DMP" -y * -c ".bugcheck; .dumpdebug; q"'
        }
    }
    # BS33: after Kill() the exit must be awaited, and the no-write handle must stay held until then.
    It 'waits for the debugger to exit after Kill and keeps the file handle held during that wait' {
        Use-DebuggerSeams 'amd64'
        Mock -ModuleName CtsReliability Get-AuthenticodeSignature {
            [pscustomobject]@{ Status = 'Valid'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US' } }
        }
        $cdb = Join-Path $TestDrive 'kill-wait-dbg\cdb.exe'
        New-SyntheticPe -Path $cdb -Machine 0x8664
        $script:KillWaitState = [pscustomobject]@{ Calls = [Collections.Generic.List[long]]::new(); KillSeen = $false; WritableAfterKill = $null; Kills = 0 }
        Mock -ModuleName CtsReliability Start-Process {
            $p = [pscustomobject]@{ Id = 5151; ExitCode = 0; State = $script:KillWaitState; Path = $script:KillWaitPath }
            $p | Add-Member -MemberType ScriptMethod -Name Kill -Value { $this.State.Kills++; $this.State.KillSeen = $true }
            $p | Add-Member -MemberType ScriptMethod -Name WaitForExit -Value {
                param($Ms)
                $this.State.Calls.Add([long]$Ms)
                if ($this.State.KillSeen) {
                    try { $h = [IO.File]::Open($this.Path, [IO.FileMode]::Open, [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite); $h.Dispose(); $this.State.WritableAfterKill = $true }
                    catch [System.IO.IOException] { $this.State.WritableAfterKill = $false }
                }
                $false
            }
            $p
        }
        $script:KillWaitPath = $cdb
        InModuleScope CtsReliability -Parameters @{ E = $TestDrive; D = $cdb } {
            param($E, $D)
            Invoke-CtsBugcheckDebugger -DebuggerPath $D -DumpPath 'C:\x\MEMORY.DMP' -EvidenceDirectory $E -TimeoutSeconds 5 | Out-Null
        }
        $script:KillWaitState.Kills | Should -Be 1
        $script:KillWaitState.Calls.Count | Should -Be 2
        $script:KillWaitState.WritableAfterKill | Should -BeFalse
    }

    It 'returns KillUnconfirmed=<Expected> when the wait after Kill returns <Exited>' -ForEach @(
        @{ Exited = $false; Expected = $true }
        @{ Exited = $true; Expected = $false }
    ) {
        Use-DebuggerSeams 'amd64'
        Mock -ModuleName CtsReliability Get-AuthenticodeSignature {
            [pscustomobject]@{ Status = 'Valid'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US' } }
        }
        $cdb = Join-Path $TestDrive "kill-result-$Exited\cdb.exe"
        New-SyntheticPe -Path $cdb -Machine 0x8664
        # The first wait is the debugger timeout; the second is the wait after Kill.
        $script:KillResultExits = @($false, $Exited)
        Mock -ModuleName CtsReliability Start-Process { New-FakeProcess -Exits $script:KillResultExits -Id 5152 }
        $r = InModuleScope CtsReliability -Parameters @{ E = $TestDrive; D = $cdb } {
            param($E, $D)
            Invoke-CtsBugcheckDebugger -DebuggerPath $D -DumpPath 'C:\x\MEMORY.DMP' -EvidenceDirectory $E -TimeoutSeconds 5
        }
        $r.TimedOut | Should -BeTrue
        $r.KillUnconfirmed | Should -BeOfType [bool]
        $r.KillUnconfirmed | Should -Be $Expected
    }
}

Describe 'Command-line quoting and evidence-path containment' {
    It 'quotes each argument by the CommandLineToArgvW rules' {
        InModuleScope CtsReliability {
            ConvertTo-CtsBugcheckCommandLine @('plain', 'C:\dir\', 'a b', 'x"y', 'a\"b', 'C:\p q\', ' ') |
                Should -BeExactly 'plain C:\dir\ "a b" "x\"y" "a\\\"b" "C:\p q\\" " "'
        }
    }

    It 'passes the evidence directory with a space to the supervisor child as one argument' {
        Mock -ModuleName CtsReliability Start-Process { New-FakeProcess -Exits @($true) }
        $dir = Join-Path $TestDrive 'evidence with space'
        $null = New-Item -ItemType Directory -Path $dir
        InModuleScope CtsReliability -Parameters @{ E = $dir } { param($E) $null = Start-CtsBugcheckSupervisor -EvidenceDirectory $E -SupervisorInput ([pscustomobject]@{ WaitSeconds = 1 }) }
        Should -Invoke -ModuleName CtsReliability Start-Process -Times 1 -Exactly -ParameterFilter {
            @($ArgumentList).Count -eq 1 -and $ArgumentList[0].EndsWith("-SupervisedRecovery -EvidenceDirectory `"$dir`"")
        }
    }

    It 'treats <Case> as <Expected> for the evidence folder' -ForEach @(
        @{ Case = 'a file inside'; Path = 'C:\lab\ev\pilot-x\MEMORY.DMP'; Expected = $true }
        @{ Case = 'a file inside, different case'; Path = 'c:\LAB\EV\x.json'; Expected = $true }
        @{ Case = 'the folder itself'; Path = 'C:\lab\ev'; Expected = $false }
        @{ Case = 'a file outside'; Path = 'C:\Windows\MEMORY.DMP'; Expected = $false }
        @{ Case = 'a .. traversal out of the folder'; Path = 'C:\lab\ev\..\other\x.json'; Expected = $false }
        @{ Case = 'a sibling folder sharing the prefix'; Path = 'C:\lab\ev2\x.json'; Expected = $false }
        @{ Case = 'a UNC path'; Path = '\\server\share\x.json'; Expected = $false }
    ) {
        InModuleScope CtsReliability -Parameters @{ P = $Path; X = $Expected } {
            param($P, $X)
            Test-CtsBugcheckEvidencePath -Path $P -EvidenceDirectory 'C:\lab\ev\' | Should -Be $X
        }
    }
}

Describe 'Dump and event cross-check' {
    It '<Name>' -ForEach @(
        @{ Name = 'passes when both events match'; Events = @('41', '1001'); Findings = @() }
        @{ Name = 'passes with only a matching event 41'; Events = @('41'); Findings = @() }
        @{ Name = 'passes with only a matching event 1001'; Events = @('1001'); Findings = @() }
        @{ Name = 'fails when event 1001 shows 0x50'; Events = @('41', '1001-0x50'); Findings = @('Failed: dump/event mismatch (event 1001)') }
        @{ Name = 'fails when an event 41 argument differs'; Events = @('41-arg', '1001'); Findings = @('Failed: dump/event mismatch (event 41)') }
        @{ Name = 'fails when an event 1001 argument differs'; Events = @('1001-arg'); Findings = @('Failed: dump/event mismatch (event 1001)') }
        @{ Name = 'fails with no event newer than the trigger'; Events = @('41-old', '1001-old'); Findings = @('Failed: no bugcheck event') }
        @{ Name = 'fails when the only event is unparseable'; Events = @('41-bad'); Findings = @('Failed: no bugcheck event'); Unparseable = 1 }
    ) {
        $xml = @(foreach ($e in $Events) {
                switch ($e) {
                    '41' { New-Event41 }
                    '1001' { New-Event1001 }
                    '1001-0x50' { New-Event1001 -Text ($script:Text1001 -replace '^0x000000d1', '0x00000050') }
                    '41-arg' { New-Event41 -Parameters @($script:P[0], '0x3', $script:P[2], $script:P[3]) }
                    '1001-arg' { New-Event1001 -Text ($script:Text1001 -replace '0x0000000000000002', '0x0000000000000003') }
                    '41-old' { New-Event41 -Time '2025-12-31T23:59:59.0000000Z' }
                    '1001-old' { New-Event1001 -Time '2025-12-31T23:59:59.0000000Z' }
                    '41-bad' { New-Event41 -Parameters @($script:P[0], '0xZZ', $script:P[2], $script:P[3]) }
                }
            })
        InModuleScope CtsReliability -Parameters @{ D = (New-DebuggerResult); X = $xml; T = $script:TriggerUtc; F = $Findings; U = [int]$Unparseable } {
            param($D, $X, $T, $F, $U)
            $r = Compare-CtsBugcheckEvidence -Debugger $D -EventXml $X -TriggerUtc $T
            @($r.Findings) | Should -Be @($F)
            @($r.Events | Where-Object { -not $_.Parseable }).Count | Should -Be $U
        }
    }

    It 'fails a debugger code other than 0xD1 even when the events agree with it' {
        $xml = @((New-Event41 -Code '80'), (New-Event1001 -Text ($script:Text1001 -replace '^0x000000d1', '0x00000050')))
        InModuleScope CtsReliability -Parameters @{ D = (New-DebuggerResult -Code 0x50); X = $xml; T = $script:TriggerUtc } {
            param($D, $X, $T)
            @((Compare-CtsBugcheckEvidence -Debugger $D -EventXml $X -TriggerUtc $T).Findings) | Should -Be @('Failed: bugcheck code 0x50')
        }
    }

    It 'finds no mismatch between the real 2026-12-08 cdb reading and its reboot-events-Server.json' {
        InModuleScope CtsReliability -Parameters @{ C = $script:RealCdb; X = $script:RealEvents; T = $script:RealTriggerUtc } {
            param($C, $X, $T)
            $d = ConvertFrom-CtsBugcheckDebuggerOutput -Text $C
            @($d.Findings) | Should -BeNullOrEmpty
            $r = Compare-CtsBugcheckEvidence -Debugger $d -EventXml $X -TriggerUtc $T
            @($r.Findings) | Should -BeNullOrEmpty
            # The 41 and 1001 after the trigger; the earlier 41 (code 0, 2026-12-07) is not counted.
            @($r.Events | ForEach-Object { "$($_.Id):$($_.Parseable)" }) | Should -Be @('1001:True', '41:True')
        }
    }
}

Describe 'Defender comparison' {
    It '<Name>' -ForEach @(
        @{ Name = 'passes with only old, unchanged detections'; Case = 'none'; Failed = @(); Unknown = @() }
        @{ Name = 'fails a new DetectionID even with the same count'; Case = 'new-id'; Failed = @('Failed: new Defender detection D2'); Unknown = @() }
        @{ Name = 'fails an old detection whose status changed after the trigger'; Case = 'status-change'; Failed = @('Failed: Defender detection D1 changed after the trigger'); Unknown = @() }
        @{ Name = 'fails a 1116 record after the anchor'; Case = '1116'; Failed = @('Failed: Defender event 1116 (record 501)'); Unknown = @() }
        @{ Name = 'fails a 5007 that removes a required exclusion'; Case = '5007'; Failed = @('Failed: Defender event 5007 removed exclusion C:\ctsReliability\dumps'); Unknown = @() }
        @{ Name = 'fails real-time protection off after the reboot'; Case = 'rtp'; Failed = @('Failed: Defender real-time protection off or exclusions missing after the reboot'); Unknown = @() }
        @{ Name = 'reports a missing anchor as continuity lost'; Case = 'no-anchor'; Failed = @(); Unknown = @('Unknown: DefenderLogContinuityLost') }
        @{ Name = 'reports an oldest record newer than the anchor as continuity lost'; Case = 'oldest'; Failed = @(); Unknown = @('Unknown: DefenderLogContinuityLost') }
        @{ Name = 'reports a cleared System log after the trigger as continuity lost'; Case = 'cleared'; Failed = @(); Unknown = @('Unknown: DefenderLogContinuityLost') }
        @{ Name = 'reports a Defender log query failure'; Case = 'log-error'; Failed = @(); Unknown = @('Unknown: DefenderQueryFailed') }
        @{ Name = 'reports a detection query failure'; Case = 'threats-error'; Failed = @(); Unknown = @('Unknown: DefenderQueryFailed') }
    ) {
        $baseline = New-DefenderState
        $after = New-DefenderState -Mutate {
            param($s)
            switch ($Case) {
                'new-id' { $s.Threats = @([ordered]@{ DetectionID = 'D2'; LastThreatStatusChangeTimeUtc = '2025-06-01T00:00:00.0000000Z' }) }
                'status-change' { $s.Threats[0].LastThreatStatusChangeTimeUtc = '2026-01-01T00:05:00.0000000Z' }
                '1116' { $s.NewDefenderRecords = @([ordered]@{ RecordId = 501; Id = 1116; TimeCreatedUtc = '2026-01-01T00:05:00.0000000Z'; Message = $null }) }
                '5007' {
                    $s.NewDefenderRecords = @([ordered]@{ RecordId = 502; Id = 5007; TimeCreatedUtc = '2026-01-01T00:05:00.0000000Z'
                            Message = "Microsoft Defender Antivirus Configuration has changed.`r`n Old value: HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\ctsReliability\dumps = 0x0`r`n New value: " })
                }
                'rtp' { $s.Defender.RealTimeProtection = $false }
                'no-anchor' { $s.DefenderLogState.Anchor = $null }
                'oldest' { $s.DefenderLogState.OldestRecordId = 501 }
                'cleared' { $s.ClearedChannels = @('System') }
                'log-error' { $s.DefenderLogState = $null; $s.DefenderLogError = 'The specified channel could not be found.' }
                'threats-error' { $s.ThreatsError = 'Access denied' }
            }
        }
        InModuleScope CtsReliability -Parameters @{ B = $baseline; A = $after; T = $script:TriggerUtc; Fd = $Failed; Un = $Unknown } {
            param($B, $A, $T, $Fd, $Un)
            $r = Compare-CtsBugcheckDefender -Baseline $B -After $A -TriggerUtc $T `
                -RequiredExclusions @('C:\ctsReliability\tools', 'C:\ctsReliability\dumps', 'C:\ctsReliability\runs', 'C:\ctsReliability\tools\ctsTraffic.exe')
            @($r.Failed) | Should -Be @($Fd)
            @($r.Unknown) | Should -Be @($Un)
        }
    }

    It 'compares the whole detection identity: <Name>' -ForEach @(
        @{ Name = 'a changed ThreatID fails'; Field = 'ThreatID'; Value = 2147735505; Failed = @('Failed: Defender detection D1 changed after the trigger') }
        @{ Name = 'a changed InitialDetectionTimeUtc fails'; Field = 'InitialDetectionTimeUtc'; Value = '2025-06-02T00:00:00.0000000Z'; Failed = @('Failed: Defender detection D1 changed after the trigger') }
        @{ Name = 'a changed ActionSuccess fails'; Field = 'ActionSuccess'; Value = $false; Failed = @('Failed: Defender detection D1 changed after the trigger') }
        @{ Name = 'an added resource fails'; Field = 'Resources'; Value = @('file:_C:\a.exe', 'file:_C:\b.exe', 'file:_C:\c.exe'); Failed = @('Failed: Defender detection D1 changed after the trigger') }
        @{ Name = 'reordered resources pass'; Field = 'Resources'; Value = @('file:_C:\b.exe', 'file:_C:\a.exe'); Failed = @() }
    ) {
        $threat = { param($s) $s.Threats = @([ordered]@{
                    DetectionID = 'D1'; ThreatID = 2147735503; InitialDetectionTimeUtc = '2025-06-01T00:00:00.0000000Z'
                    LastThreatStatusChangeTimeUtc = '2025-06-01T00:00:00.0000000Z'; ActionSuccess = $true; Resources = @('file:_C:\a.exe', 'file:_C:\b.exe')
                }) }
        $baseline = New-DefenderState -Mutate $threat
        $after = New-DefenderState -Mutate { param($s) & $threat $s; $s.Threats[0][$Field] = $Value }
        InModuleScope CtsReliability -Parameters @{ B = $baseline; A = $after; T = $script:TriggerUtc; Fd = $Failed } {
            param($B, $A, $T, $Fd)
            $r = Compare-CtsBugcheckDefender -Baseline $B -After $A -TriggerUtc $T
            @($r.Failed) | Should -Be @($Fd)
            @($r.Unknown) | Should -BeNullOrEmpty
        }
    }
}

Describe 'Space admission' {
    BeforeEach {
        $script:Free = @{}
        Mock -ModuleName CtsReliability Get-VMHardDiskDrive { [pscustomobject]@{ ControllerType = 'SCSI'; ControllerNumber = 0; ControllerLocation = 0; Path = $script:DiskPath } }
        Mock -ModuleName CtsReliability Get-Item { [pscustomobject]@{ FullName = $LiteralPath } }
        Mock -ModuleName CtsReliability Get-CtsPilotCrashCaptureHostFreeBytes {
            if ($script:Free[$OutputDirectory] -is [string]) { throw $script:Free[$OutputDirectory] }
            $script:Free[$OutputDirectory]
        }
        function Invoke-Space {
            InModuleScope CtsReliability { Get-CtsBugcheckSpaceAdmission -VMName 'ctsRel-A' -EvidenceRoot 'C:\lab\lab' -MemoryBytes 1GB }
        }
    }

    It 'sums the disk and evidence requirements when they share a volume' {
        $script:DiskPath = 'C:\vms\ctsRel-A\disk_A1B2.avhdx'
        $script:Free['C:\vms\ctsRel-A'] = 10GB + 4GB; $script:Free['C:\lab\lab'] = 10GB + 4GB
        $r = Invoke-Space
        @($r.Findings) | Should -BeNullOrEmpty
        @($r.Volumes).Count | Should -Be 1
        $r.Volumes[0].RequiredBytes | Should -Be (10GB + 4GB)
        @($r.Volumes[0].Uses) | Should -Be @('VmDisk', 'Evidence')

        $script:Free['C:\vms\ctsRel-A'] = 10GB + 4GB - 1; $script:Free['C:\lab\lab'] = 10GB + 4GB - 1
        @((Invoke-Space).Findings) | Should -Be @("Space admission: C:\ has $(10GB + 4GB - 1) free bytes; $(10GB + 4GB) required")
    }

    It 'checks each volume separately when the disk and evidence are on different volumes' {
        $script:DiskPath = 'D:\vms\ctsRel-A\disk_A1B2.avhdx'
        $script:Free['D:\vms\ctsRel-A'] = 10GB + 3GB; $script:Free['C:\lab\lab'] = 10GB + 1GB
        $r = Invoke-Space
        @($r.Findings) | Should -BeNullOrEmpty
        @($r.Volumes | ForEach-Object { "$($_.Volume)=$($_.RequiredBytes)" }) | Should -Be @("D:\=$(10GB + 3GB)", "C:\=$(10GB + 1GB)")
    }

    It 'blocks free space below 3 x M plus the margin on the disk volume' {
        $script:DiskPath = 'D:\vms\ctsRel-A\disk_A1B2.avhdx'
        $script:Free['D:\vms\ctsRel-A'] = 10GB + 3GB - 1; $script:Free['C:\lab\lab'] = 100GB
        @((Invoke-Space).Findings) | Should -Be @("Space admission: D:\ has $(10GB + 3GB - 1) free bytes; $(10GB + 3GB) required")
    }

    It 'blocks an evidence path that traverses a reparse point' {
        $script:DiskPath = 'D:\vms\ctsRel-A\disk_A1B2.avhdx'
        $script:Free['D:\vms\ctsRel-A'] = 100GB; $script:Free['C:\lab\lab'] = 'Host evidence directory cannot traverse a reparse point.'
        @((Invoke-Space).Findings) | Should -Be @('Space admission for Evidence: Host evidence directory cannot traverse a reparse point.')
    }

    It 'blocks a VM with <Count> virtual disks instead of guessing which one grows' -ForEach @(@{ Count = 0 }, @{ Count = 2 }) {
        $script:DiskCount = $Count
        Mock -ModuleName CtsReliability Get-VMHardDiskDrive {
            if ($script:DiskCount -eq 2) {
                [pscustomobject]@{ ControllerType = 'SCSI'; ControllerNumber = 0; ControllerLocation = 0; Path = 'C:\vms\ctsRel-A\disk_A1B2.avhdx' }
                [pscustomobject]@{ ControllerType = 'SCSI'; ControllerNumber = 0; ControllerLocation = 1; Path = 'D:\vms\ctsRel-A\data.vhdx' }
            }
        }
        $script:Free['C:\vms\ctsRel-A'] = 100GB; $script:Free['D:\vms\ctsRel-A'] = 100GB; $script:Free['C:\lab\lab'] = 100GB
        $r = Invoke-Space
        @($r.Findings) | Should -Be @("Space admission: the VM has $Count virtual disks; exactly one with a path is required")
        @($r.Volumes | ForEach-Object { @($_.Uses) -join ',' }) | Should -Be @('Evidence')
        $r.DiskPath | Should -BeNullOrEmpty
    }
}

Describe 'Attempt markers and acknowledgement' {
    BeforeEach {
        $script:Lab = Join-Path $TestDrive ([guid]::NewGuid().ToString('n'))
        $null = New-Item -ItemType Directory -Path $script:Lab
        function New-AttemptFolder([string]$Name, [hashtable]$Files) {
            $f = Join-Path $script:Lab $Name
            $null = New-Item -ItemType Directory -Path $f
            foreach ($k in $Files.Keys) { [IO.File]::WriteAllText((Join-Path $f $k), $Files[$k]) }
            $f
        }
    }

    It 'refuses to create a marker that already exists' {
        $marker = Join-Path $TestDrive 'trigger.attempted'
        InModuleScope CtsReliability -Parameters @{ M = $marker } {
            param($M)
            Write-CtsBugcheckFile -Path $M -InputObject 'first'
            { Write-CtsBugcheckFile -Path $M -InputObject 'second' } | Should -Throw '*exists*'
        }
        Get-Content -LiteralPath $marker -Raw | Should -Be 'first'
    }

    It 'treats a marker without a final result as unresolved until a later folder acknowledges it' {
        Mock -ModuleName CtsReliability Assert-CtsPilotGuardianDirectory { }
        $done = New-AttemptFolder 'bugcheck-20260101T000000Z-ctsRel-A' @{ 'prepare.attempted' = 'x'; 'prepare-result.json' = '{"outcome":"EulaVerified"}' }
        $open = New-AttemptFolder 'bugcheck-20260102T000000Z-ctsRel-A' @{ 'trigger.attempted' = 'x'; 'bugcheck-result.json' = '{"outcome":"Unknown"}' }
        $null = New-AttemptFolder 'bugcheck-20260103T000000Z-ctsRel-AB' @{ 'trigger.attempted' = 'x' }
        $null = New-AttemptFolder 'bugcheck-20260104T000000Z-ctsRel-A' @{ }
        InModuleScope CtsReliability -Parameters @{ L = $script:Lab; Done = $done; Open = $open } {
            param($L, $Done, $Open)
            $attempts = @(Get-CtsBugcheckAttempt -LabDirectory $L -VMName 'ctsRel-A')
            @($attempts | Where-Object Unresolved | ForEach-Object Folder) | Should -Be @($Open)
            ($attempts | Where-Object Folder -eq $Done).Unresolved | Should -BeFalse

            $new = New-CtsBugcheckEvidenceDirectory -LabDirectory $L -VMName 'ctsRel-A' -PreviousAttemptReviewed "$Open\"
            (Get-Content -LiteralPath (Join-Path $new 'previous-attempt-reviewed.json') -Raw | ConvertFrom-Json).reviewedFolder | Should -Be $Open
            @(Get-CtsBugcheckAttempt -LabDirectory $L -VMName 'ctsRel-A' | Where-Object Unresolved) | Should -BeNullOrEmpty
        }
    }
}

Describe 'Supervisor process, baseline hand-off and phase timing' {
    It 'returns <Expected> and kills the child through its handle only after the deadline' -ForEach @(
        @{ Exits = @($true); Expected = 'Completed'; Kills = 0 }
        @{ Exits = @($false, $true); Expected = 'Killed'; Kills = 1 }
        @{ Exits = @($false, $false); Expected = 'KillUnconfirmed'; Kills = 1 }
    ) {
        Mock -ModuleName CtsReliability Stop-Process { }
        $process = New-FakeProcess -Exits $Exits -Id 6060
        InModuleScope CtsReliability -Parameters @{ Pr = $process } { param($Pr) Wait-CtsBugcheckSupervisor -Process $Pr -DeadlineSeconds 4200 } | Should -Be $Expected
        $process.WaitCalls[0] | Should -Be 4200000
        $process.KillCalls | Should -Be $Kills
        Should -Invoke -ModuleName CtsReliability Stop-Process -Times 0
    }

    It 'hands the reboot baseline to the child with string time, long record Id and guid VM Id' {
        Mock -ModuleName CtsReliability Start-Process { New-FakeProcess -Exits @($true) }
        $anchor = '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>' +
        '<Provider Name="Microsoft-Windows-Kernel-General"/><EventID>12</EventID>' +
        '<EventRecordID>100</EventRecordID><Channel>System</Channel><Computer>CTSREL-A</Computer></System></Event>'
        $sample = [pscustomobject]@{ Guest = 'CTSREL-A'; ObservedUtc = '2026-11-30T21:15:00.0000000Z'; LatestXml = $anchor; AnchorXml = $anchor }
        $vmId = [guid]::NewGuid()
        InModuleScope CtsReliability -Parameters @{ S = $sample; V = $vmId; E = $TestDrive } {
            param($S, $V, $E)
            $baseline = New-CtsPilotRebootBaseline -Target 'ctsRel-A' -ExpectedGuest 'CTSREL-A' -Sample $S -VMId $V
            $null = Start-CtsBugcheckSupervisor -EvidenceDirectory $E -SupervisorInput ([pscustomobject]@{ Baseline = $baseline; WaitSeconds = 600 })
            $read = (Import-Clixml -LiteralPath (Join-Path $E 'supervisor-input.clixml')).Baseline
            $read.ObservedUtc | Should -BeOfType [string]
            $read.ObservedUtc | Should -Match 'Z$'
            $read.RecordId | Should -BeOfType [long]
            $read.VMId | Should -BeOfType [guid]
            $read.VMId | Should -Be $V
            (Test-CtsPilotRebootSample -Baseline $read -Target 'ctsRel-A' -Sample $S).Outcome | Should -Be 'NotObserved'
        }
        Should -Invoke -ModuleName CtsReliability Start-Process -Times 1 -Exactly -ParameterFilter { ($ArgumentList -join ' ') -like '*-SupervisedRecovery*' }
    }

    It 'derives timings only from phase-log stamps' {
        InModuleScope CtsReliability -Parameters @{ E = $TestDrive } {
            param($E)
            [IO.File]::WriteAllLines((Join-Path $E 'supervisor-phases.log'), [string[]]@(
                    'Trigger 2026-01-01T00:00:00.0000000Z', 'WaitStart 2026-01-01T00:00:01.0000000Z', 'WaitEnd 2026-01-01T00:02:00.0000000Z'
                    'RecoveryStart 2026-01-01T00:02:05.0000000Z', 'not a phase line', 'RecoveryEnd 2026-01-01T00:07:05.0000000Z'))
            Add-CtsBugcheckPhase -EvidenceDirectory $E -Phase 'Extra'
            $t = Get-CtsBugcheckPhases -EvidenceDirectory $E
            $t.TriggerToRebootConfirmedSeconds | Should -Be 120
            $t.RecoverySeconds | Should -Be 300
            @($t.Phases.Keys) | Should -Be @('Trigger', 'WaitStart', 'WaitEnd', 'RecoveryStart', 'RecoveryEnd', 'Extra')
            @($t.PSObject.Properties.Name) | Should -Be @('Phases', 'TriggerToRebootConfirmedSeconds', 'RecoverySeconds')
        }
    }
}

Describe 'Guest scripts (run locally with mocks)' {
    It 'stops a tool call that does not finish through its process handle' {
        $sb = [scriptblock]::Create((InModuleScope CtsReliability { $script:CtsBugcheckToolCallScript.ToString() }))
        $script:ToolProcess = $null
        Mock Start-Process { $script:ToolProcess = New-FakeProcess -Exits @($false, $true) -Id 777; $script:ToolProcess }
        Mock Stop-Process { }
        $exe = Join-Path $TestDrive 'notmyfaultc64.exe'
        $r = & $sb $exe @('-accepteula') 'acceptance' 30
        $r.Exited | Should -BeFalse
        $r.StoppedAfterTimeout | Should -BeTrue
        $r.ExitCode | Should -BeNullOrEmpty
        $script:ToolProcess.KillCalls | Should -Be 1
        Should -Invoke Stop-Process -Times 0
        Should -Invoke Start-Process -Times 1 -Exactly -ParameterFilter { $RedirectStandardInput -like '*stdin-empty.txt' -and ($ArgumentList -join ' ') -eq '-accepteula' }
    }

    It 'reports StoppedAfterTimeout=$false when the tool survives Kill and still holds its output files open' {
        $sb = [scriptblock]::Create((InModuleScope CtsReliability { $script:CtsBugcheckToolCallScript.ToString() }))
        $script:Writers = [Collections.Generic.List[IDisposable]]::new()
        Mock Start-Process {
            # A live child keeps its redirected files open for write.
            foreach ($path in $RedirectStandardOutput, $RedirectStandardError) {
                $script:Writers.Add([IO.File]::Open($path, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::Read))
            }
            $script:ToolProcess = New-FakeProcess -Exits @($false, $false) -Id 778; $script:ToolProcess
        }
        $exe = Join-Path $TestDrive 'notmyfaultc64.exe'
        try {
            $r = & $sb $exe @('-accepteula') 'survivor' 30
        }
        finally {
            foreach ($writer in $script:Writers) { $writer.Dispose() }
        }
        $script:ToolProcess.KillCalls | Should -Be 1
        $r.Exited | Should -BeFalse
        $r.StoppedAfterTimeout | Should -BeOfType [bool]
        $r.StoppedAfterTimeout | Should -BeFalse
    }

    It 'cleanup after no reboot kills only processes still running the staged exe, through a reopened handle (<Case>)' -ForEach @(
        @{ Case = 'path still matches'; LivePath = 'C:\CTSRELIABILITY\runs\t\notmyfaultc64.exe'; Kills = 1; Stopped = 'True' }
        @{ Case = 'PID reused by another exe'; LivePath = 'C:\Tools\other.exe'; Kills = 0; Stopped = 'False' }
    ) {
        $sb = [scriptblock]::Create((InModuleScope CtsReliability { $script:CtsBugcheckCleanupScript.ToString() }))
        Mock Get-CimInstance {
            [pscustomobject]@{ ProcessId = 11; ExecutablePath = 'C:\ctsReliability\runs\t\NotMyFaultC64.exe' }
            [pscustomobject]@{ ProcessId = 12; ExecutablePath = 'C:\Tools\notmyfaultc64.exe' }
            [pscustomobject]@{ ProcessId = 13; ExecutablePath = $null }
        }
        $script:Live = New-FakeProcess -Exits @() -Id 11 -Path $LivePath
        Mock Stop-Process { }
        # The process is gone once killed; a different exe on the reused PID keeps running.
        Mock Get-Process { if ($script:Live.KillCalls -eq 0) { $script:Live } }
        Mock Start-Sleep { }
        $r = & $sb 'C:\ctsReliability\runs\t\notmyfaultc64.exe' 'param() [pscustomobject]@{ DriverState = ''sample'' }'
        @($r.Stopped | ForEach-Object { "$($_.Pid)=$($_.Stopped)" }) | Should -Be @("11=$Stopped")
        $r.DriverStateBefore | Should -Be 'sample'
        $script:Live.KillCalls | Should -Be $Kills
        Should -Invoke Stop-Process -Times 0
        Should -Invoke Get-Process -Times 0 -ParameterFilter { $Id -ne 11 }
    }

    It 'the read-only guest state script calls only read commands' {
        $sb = InModuleScope CtsReliability { $script:CtsBugcheckGuestStateScript }
        $commands = @($sb.Ast.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] }, $true))
        $names = @($commands | ForEach-Object { $_.GetCommandName() } | Sort-Object -Unique)
        @($names | Where-Object { $_ -notmatch '^(Get|Test|Join|Split|Where|ForEach|Select|Out|ConvertFrom)-' -and $_ -ne 'sc.exe' }) | Should -BeNullOrEmpty
        @($commands | Where-Object { $_.GetCommandName() -eq 'sc.exe' } | ForEach-Object { $_.CommandElements[1].Extent.Text }) | Should -Be @('query')
    }

    It 'turns the trigger time <TriggerUtc> into the event-log XPath time <Expected> (milliseconds, rounded down)' -ForEach @(
        @{ TriggerUtc = '2026-01-01T00:00:00.1239999Z'; Expected = '2026-01-01T00:00:00.123Z' }
        @{ TriggerUtc = '2026-01-01T01:00:00.0000000+01:00'; Expected = '2026-01-01T00:00:00.000Z' }
    ) {
        # Runs the guest script's own $since expression; the System log XPath accepts at most millisecond precision.
        $sb = InModuleScope CtsReliability { $script:CtsBugcheckGuestStateScript }
        $assign = @($sb.Ast.FindAll({ param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$since' }, $true))
        $assign.Count | Should -Be 1
        $since = & ([scriptblock]::Create("param(`$TriggerUtc) $($assign[0].Right.Extent.Text)")) $TriggerUtc
        $since | Should -BeExactly $Expected
    }
}

Describe 'Test-CtsBugcheckPlan and plan-only runs' {
    BeforeEach {
        $script:Def = New-CtsTestLab -VmCount 2
        $script:Def.labRoot = Join-Path $TestDrive ([guid]::NewGuid().ToString('n'))
        $script:LabDir = Join-Path $script:Def.labRoot 'lab'
        $null = New-Item -ItemType Directory -Path $script:LabDir -Force
        $toolDir = Join-Path $script:Def.labRoot 'cache\notmyfault\18.0'
        $null = New-Item -ItemType Directory -Path $toolDir -Force
        $script:Exe = Join-Path $toolDir 'notmyfaultc64.exe'
        [IO.File]::WriteAllBytes($script:Exe, [byte[]](77, 90, 1, 2, 3))
        $script:ExeHash = (Get-FileHash -LiteralPath $script:Exe -Algorithm SHA256).Hash
        $script:Metadata = [ordered]@{ exeName = 'notmyfaultc64.exe'; exeSha256 = $script:ExeHash; peMachine = '0x8664' }
        $script:Metadata | ConvertTo-Json | Set-Content -LiteralPath (Join-Path (Split-Path -Parent $toolDir) 'metadata.json')
        $script:Cdb = Join-Path $script:Def.labRoot 'dbg\cdb.exe'
        $null = New-Item -ItemType Directory -Path (Split-Path -Parent $script:Cdb) -Force
        [IO.File]::WriteAllBytes($script:Cdb, [byte[]](77, 90))

        $script:Elevated = $true
        $script:VmState = 'Running'
        $script:Signature = @{}
        $script:PeMachine = @{}
        $script:CaptureFindings = @()
        $script:SpaceFindings = @()
        $script:Sysinternals = @([pscustomobject]@{ Key = 'HKEY_CURRENT_USER\Software\Sysinternals\NotMyFault'; Name = 'EulaAccepted'; Value = '1' })
        $script:GuestState = [pscustomobject]@{
            Guest = 'CTSREL-A'; TotalMemoryBytes = 4GB; SystemStartOptions = ' NOEXECUTE=OPTIN  NODEBUG'
            Defender = [pscustomobject]@{ RealTimeProtection = $true; MissingPaths = @(); MissingProcesses = @() }; DefenderError = $null
            DefenderLogState = [pscustomobject]@{ IsEnabled = $true; NewestRecordId = 500 }; DefenderLogError = $null; ThreatsError = $null
            Sysinternals = $script:Sysinternals; ExeSha256 = $script:ExeHash; ProcessorArchitecture = 'amd64'
        }
        Use-DebuggerSeams 'amd64'
        $script:Prepared = [pscustomobject]@{
            Folder = (Join-Path $script:LabDir 'bugcheck-20260101T000000Z-ctsRel-A')
            Result = [pscustomobject]@{ guestExePath = 'C:\ctsReliability\runs\t\notmyfaultc64.exe' }
            Receipt = [pscustomobject]@{ outcome = 'EulaVerified'; exeSha256 = $script:ExeHash; account = 'ctsadmin'; sysinternalsAfter = $script:Sysinternals }
        }

        Mock -ModuleName CtsReliability Test-CtsElevated { $script:Elevated }
        Mock -ModuleName CtsReliability Get-VM { [pscustomobject]@{ Id = [guid]'11111111-2222-3333-4444-555555555555'; State = $script:VmState; Heartbeat = 'OkApplicationsHealthy' } }
        Mock -ModuleName CtsReliability Get-AuthenticodeSignature {
            $k = [string]@($LiteralPath)[0]
            $s = if ($script:Signature.ContainsKey($k)) { $script:Signature[$k] } else { @{} }
            [pscustomobject]@{
                Status = if ($s.Status) { $s.Status } else { 'Valid' }
                SignerCertificate = [pscustomobject]@{ Subject = if ($s.Subject) { $s.Subject } else { 'CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US' } }
            }
        }
        Mock -ModuleName CtsReliability Get-CtsPeMachine { if ($script:PeMachine.ContainsKey($Path)) { $script:PeMachine[$Path] } else { 0x8664 } }
        Mock -ModuleName CtsReliability New-CtsGuestSession { New-TestSession }
        Mock -ModuleName CtsReliability Remove-PSSession { }
        Mock -ModuleName CtsReliability Get-CtsPilotCrashCaptureSample { [pscustomobject]@{ Guest = 'CTSREL-A'; BootBeforeUtc = '2026-01-01T00:00:00Z' } }
        Mock -ModuleName CtsReliability Test-CtsPilotCrashCaptureSample { $script:CaptureFindings }
        Mock -ModuleName CtsReliability Get-CtsBugcheckGuestState { $script:GuestState }
        Mock -ModuleName CtsReliability Get-CtsBugcheckSpaceAdmission { [pscustomobject]@{ Findings = @($script:SpaceFindings) } }
        Mock -ModuleName CtsReliability Get-CtsBugcheckPreparedRun { $script:Prepared }
        $script:CheckpointId = [guid]'7b57352f-7d03-4484-b057-a5f5bee986cc'
        $script:JournalError = $null
        $script:SnapshotError = $null
        $script:JournalResources = @([pscustomobject]@{ kind = 'Checkpoint'; name = 'ctsRel-A/ctsReliability-clean'; id = $script:CheckpointId.ToString() })
        $script:Snapshots = @([pscustomobject]@{ Name = 'ctsReliability-clean'; Id = $script:CheckpointId })
        Mock -ModuleName CtsReliability Get-CtsOwnershipJournal { if ($script:JournalError) { throw $script:JournalError }; [pscustomobject]@{ resources = $script:JournalResources } }
        Mock -ModuleName CtsReliability Get-VMSnapshot { if ($script:SnapshotError) { throw $script:SnapshotError }; $script:Snapshots }

        function Invoke-Plan([string]$Stage = 'Prepare', [string]$Reviewed) {
            InModuleScope CtsReliability -Parameters @{ D = $script:Def; C = $script:Cred; N = $script:Exe; S = $Stage; Dbg = $script:Cdb; R = $Reviewed } {
                param($D, $C, $N, $S, $Dbg, $R)
                Test-CtsBugcheckPlan -Definition $D -Credential $C -VMName 'ctsRel-A' -NotMyFaultPath $N -Stage $S -DebuggerPath $Dbg -PreviousAttemptReviewed $R
            }
        }
        function New-UnresolvedAttempt {
            $f = Join-Path $script:LabDir 'bugcheck-20260102T000000Z-ctsRel-A'
            $null = New-Item -ItemType Directory -Path $f
            [IO.File]::WriteAllText((Join-Path $f 'trigger.attempted'), 'x')
            $f
        }
    }

    It 'is Ready for <Stage> with NODEBUG, required exclusions, a signed tool and debugger and a valid receipt' -ForEach @(@{ Stage = 'Prepare' }, @{ Stage = 'Crash' }) {
        $plan = Invoke-Plan $Stage
        @($plan.Findings) | Should -BeNullOrEmpty
        $plan.Status | Should -Be 'Ready'
        $plan.Context.MemoryBytes | Should -Be 4GB
        $plan.Context.Debugger.Path | Should -Be $script:Cdb
        @($plan.Context.Required.Paths) | Should -Be @('C:\ctsReliability\tools', 'C:\ctsReliability\dumps', 'C:\ctsReliability\runs')
        @($plan.Context.Required.Processes) | Should -Be @('C:\ctsReliability\tools\ctsTraffic.exe')
        Should -Invoke -ModuleName CtsReliability Get-VMSnapshot -Times 1 -Exactly -ParameterFilter { $VMName -eq 'ctsRel-A' }
    }

    It 'blocks <Stage> when <Case>' -ForEach @(
        @{ Stage = 'Prepare'; Case = 'the host is not elevated'; Expected = 'Host session is not elevated' }
        @{ Stage = 'Prepare'; Case = 'the VM is not Running'; Expected = "VM 'ctsRel-A' is not Running" }
        @{ Stage = 'Prepare'; Case = 'the tool signature is not Valid'; Expected = 'NotMyFault signature is NotSigned' }
        @{ Stage = 'Prepare'; Case = 'the tool signer is not Microsoft'; Expected = 'NotMyFault is not signed by Microsoft' }
        @{ Stage = 'Prepare'; Case = 'the tool hash differs from metadata'; Expected = 'NotMyFault SHA-256 does not match metadata.json' }
        @{ Stage = 'Prepare'; Case = 'the tool is not AMD64'; Expected = 'NotMyFault is not AMD64' }
        @{ Stage = 'Prepare'; Case = 'crash capture has a finding'; Expected = 'Guest crash dump is not enabled' }
        @{ Stage = 'Prepare'; Case = 'SystemStartOptions has DEBUG'; Expected = 'Kernel debugging is enabled in the guest (SystemStartOptions DEBUG)' }
        @{ Stage = 'Prepare'; Case = 'real-time protection is off'; Expected = 'Defender real-time protection is off' }
        @{ Stage = 'Prepare'; Case = 'an exclusion is missing'; Expected = 'Defender exclusions missing: C:\ctsReliability\dumps' }
        @{ Stage = 'Prepare'; Case = 'the Defender log is disabled'; Expected = 'Blocked: DefenderLogUnavailable ' }
        @{ Stage = 'Prepare'; Case = 'the Defender log is unreadable'; Expected = 'Blocked: DefenderLogUnavailable Attempted to perform an unauthorized operation.' }
        @{ Stage = 'Prepare'; Case = 'the debugger is unsigned'; Expected = 'Blocked: DebuggerUnavailable' }
        @{ Stage = 'Crash'; Case = 'the debugger is unsigned'; Expected = 'Blocked: DebuggerUnavailable' }
        @{ Stage = 'Prepare'; Case = 'the debugger is not found'; Expected = 'Blocked: DebuggerUnavailable' }
        @{ Stage = 'Crash'; Case = 'the debugger is not found'; Expected = 'Blocked: DebuggerUnavailable' }
        @{ Stage = 'Prepare'; Case = 'an earlier attempt is unresolved'; Expected = 'Blocked: UnresolvedAttempt <folder>' }
        @{ Stage = 'Crash'; Case = 'an earlier attempt is unresolved'; Expected = 'Blocked: UnresolvedAttempt <folder>' }
        @{ Stage = 'Prepare'; Case = 'space is low'; Expected = 'Space admission: C:\ has 1 free bytes; 2 required' }
        @{ Stage = 'Crash'; Case = 'space is low'; Expected = 'Space admission: C:\ has 1 free bytes; 2 required' }
        @{ Stage = 'Crash'; Case = 'there is no EULA receipt'; Expected = 'Blocked: EulaNotVerified' }
        @{ Stage = 'Crash'; Case = 'the receipt is for another exe hash'; Expected = 'Blocked: EulaNotVerified (receipt, staged exe and host exe hashes differ)' }
        @{ Stage = 'Crash'; Case = 'the staged exe hash differs'; Expected = 'Blocked: EulaNotVerified (receipt, staged exe and host exe hashes differ)' }
        @{ Stage = 'Crash'; Case = 'the receipt is for another account'; Expected = 'Blocked: EulaNotVerified (receipt account differs from the credential)' }
        @{ Stage = 'Crash'; Case = 'HKCU changed since the receipt'; Expected = 'Blocked: EulaNotVerified (HKCU Sysinternals state changed since the receipt)' }
    ) {
        $folder = $null
        switch ($Case) {
            'the host is not elevated' { $script:Elevated = $false }
            'the VM is not Running' { $script:VmState = 'Off' }
            'the tool signature is not Valid' { $script:Signature[$script:Exe] = @{ Status = 'NotSigned' } }
            'the tool signer is not Microsoft' { $script:Signature[$script:Exe] = @{ Subject = 'CN=Contoso, O=Contoso Ltd' } }
            'the tool hash differs from metadata' {
                $script:Metadata.exeSha256 = '0' * 64
                $script:Metadata | ConvertTo-Json | Set-Content -LiteralPath (Join-Path (Split-Path -Parent (Split-Path -Parent $script:Exe)) 'metadata.json')
            }
            'the tool is not AMD64' { $script:PeMachine[$script:Exe] = 0xAA64 }
            'crash capture has a finding' { $script:CaptureFindings = @('Guest crash dump is not enabled') }
            'SystemStartOptions has DEBUG' { $script:GuestState.SystemStartOptions = ' NOEXECUTE=OPTIN  DEBUG  NODEBUG' }
            'real-time protection is off' { $script:GuestState.Defender.RealTimeProtection = $false }
            'an exclusion is missing' { $script:GuestState.Defender.MissingPaths = @('C:\ctsReliability\dumps') }
            'the Defender log is disabled' { $script:GuestState.DefenderLogState.IsEnabled = $false }
            'the Defender log is unreadable' { $script:GuestState.DefenderLogState = $null; $script:GuestState.DefenderLogError = 'Attempted to perform an unauthorized operation.' }
            'the debugger is unsigned' { $script:Signature[$script:Cdb] = @{ Status = 'HashMismatch' } }
            'the debugger is not found' { $script:Cdb = Join-Path $TestDrive 'missing\cdb.exe' }
            'an earlier attempt is unresolved' { $folder = New-UnresolvedAttempt }
            'space is low' { $script:SpaceFindings = @('Space admission: C:\ has 1 free bytes; 2 required') }
            'there is no EULA receipt' { $script:Prepared = $null }
            'the receipt is for another exe hash' { $script:Prepared.Receipt.exeSha256 = '0' * 64 }
            'the staged exe hash differs' { $script:GuestState.ExeSha256 = '0' * 64 }
            'the receipt is for another account' { $script:Prepared.Receipt.account = 'someoneelse' }
            'HKCU changed since the receipt' { $script:GuestState.Sysinternals = @([pscustomobject]@{ Key = 'HKEY_CURRENT_USER\Software\Sysinternals\NotMyFault'; Name = 'EulaAccepted'; Value = '0' }) }
        }
        $plan = Invoke-Plan $Stage
        $plan.Status | Should -Be 'Blocked'
        $plan.Findings | Should -Contain ($Expected -replace '<folder>', $folder)
    }

    It 'blocks <Stage> and -Apply when the clean checkpoint <Case>' -ForEach @(
        foreach ($stage in 'Prepare', 'Crash') {
            @{ Stage = $stage; Case = 'is not in the ownership journal'; Expected = 'Blocked: CleanCheckpointNotRecorded ctsRel-A/ctsReliability-clean' }
            @{ Stage = $stage; Case = 'is recorded only for another VM'; Expected = 'Blocked: CleanCheckpointNotRecorded ctsRel-A/ctsReliability-clean' }
            @{ Stage = $stage; Case = 'is no longer on the VM'; Expected = 'Blocked: CleanCheckpointMissing ctsRel-A/ctsReliability-clean (recorded Id 7b57352f-7d03-4484-b057-a5f5bee986cc)' }
            @{ Stage = $stage; Case = 'was recreated with another Id'; Expected = 'Blocked: CleanCheckpointMissing ctsRel-A/ctsReliability-clean (recorded Id 7b57352f-7d03-4484-b057-a5f5bee986cc)' }
            @{ Stage = $stage; Case = 'journal is unreadable'; Expected = 'Blocked: CleanCheckpointUnreadable Ownership journal belongs to another lab.' }
            @{ Stage = $stage; Case = 'checkpoint list is unreadable'; Expected = 'Blocked: CleanCheckpointUnreadable Hyper-V is not reachable.' }
        }
    ) {
        switch ($Case) {
            'is not in the ownership journal' { $script:JournalResources = @([pscustomobject]@{ kind = 'VM'; name = 'ctsRel-A'; id = 'x' }) }
            'is recorded only for another VM' { $script:JournalResources[0].name = 'ctsRel-B/ctsReliability-clean' }
            'is no longer on the VM' { $script:Snapshots = @([pscustomobject]@{ Name = 'other'; Id = $script:CheckpointId }) }
            'was recreated with another Id' { $script:Snapshots[0].Id = [guid]::NewGuid() }
            'journal is unreadable' { $script:JournalError = 'Ownership journal belongs to another lab.' }
            'checkpoint list is unreadable' { $script:SnapshotError = 'Hyper-V is not reachable.' }
        }
        $plan = Invoke-Plan $Stage
        $plan.Status | Should -Be 'Blocked'
        @($plan.Findings) | Should -Be @($Expected)

        Mock -ModuleName CtsReliability Invoke-CtsBugcheckPrepare { }
        Mock -ModuleName CtsReliability Invoke-CtsBugcheckCrash { }
        Mock -ModuleName CtsReliability New-CtsBugcheckEvidenceDirectory { }
        $r = Invoke-CtsBugcheckCaptureTest -Definition $script:Def -Credential $script:Cred -VMName 'ctsRel-A' -NotMyFaultPath $script:Exe -Stage $Stage -DebuggerPath $script:Cdb -Apply
        $r.Status | Should -Be 'Blocked'
        $r.Applied | Should -BeFalse
        foreach ($command in 'Invoke-CtsBugcheckPrepare', 'Invoke-CtsBugcheckCrash', 'New-CtsBugcheckEvidenceDirectory') {
            Should -Invoke -ModuleName CtsReliability $command -Times 0 -Because $command
        }
    }

    It 'blocks <Stage> before any guest or host query when guest.rootPath is <Root>' -ForEach @(
        @{ Stage = 'Prepare'; Root = 'C:\Windows' }
        @{ Stage = 'Crash'; Root = 'C:\' }
        @{ Stage = 'Prepare'; Root = '\\server\share\cts' }
    ) {
        # The definition is validated when loaded; the plan rechecks it because it derives the required exclusions.
        $script:Def.guest.rootPath = $Root
        $plan = Invoke-Plan $Stage
        $plan.Status | Should -Be 'Blocked'
        @($plan.Findings).Count | Should -Be 1
        $plan.Findings[0] | Should -BeLike "Blocked: guest.rootPath '$([WildcardPattern]::Escape($Root))' must be a dedicated folder*"
        $plan.Context | Should -BeNullOrEmpty
        Should -Invoke -ModuleName CtsReliability New-CtsGuestSession -Times 0
        Should -Invoke -ModuleName CtsReliability Get-VM -Times 0
    }

    It 'accepts an unresolved attempt that -PreviousAttemptReviewed names' {
        $folder = New-UnresolvedAttempt
        (Invoke-Plan 'Crash' "$folder\").Status | Should -Be 'Ready'
    }

    It 'plans without -Apply, and refuses -Apply when Blocked, without any write' {
        Mock -ModuleName CtsReliability Write-CtsBugcheckFile { }
        Mock -ModuleName CtsReliability New-CtsBugcheckEvidenceDirectory { }
        Mock -ModuleName CtsReliability Copy-CtsToGuest { }
        Mock -ModuleName CtsReliability New-CtsPilotRunDirectory { }
        Mock -ModuleName CtsReliability Invoke-CtsBugcheckGuestJob { }
        Mock -ModuleName CtsReliability Invoke-CtsGuestCommand { }
        Mock -ModuleName CtsReliability Start-Process { }
        Mock -ModuleName CtsReliability Invoke-CtsBugcheckPrepare { }
        Mock -ModuleName CtsReliability Invoke-CtsBugcheckCrash { }
        foreach ($stage in 'Prepare', 'Crash') {
            $r = Invoke-CtsBugcheckCaptureTest -Definition $script:Def -Credential $script:Cred -VMName 'ctsRel-A' -NotMyFaultPath $script:Exe -Stage $stage -DebuggerPath $script:Cdb
            $r.Status | Should -Be 'Ready'
            $r.Applied | Should -BeFalse
        }
        $script:Elevated = $false
        $r = Invoke-CtsBugcheckCaptureTest -Definition $script:Def -Credential $script:Cred -VMName 'ctsRel-A' -NotMyFaultPath $script:Exe -Stage Prepare -DebuggerPath $script:Cdb -Apply
        $r.Status | Should -Be 'Blocked'
        $r.Applied | Should -BeFalse
        foreach ($command in 'Write-CtsBugcheckFile', 'New-CtsBugcheckEvidenceDirectory', 'Copy-CtsToGuest', 'New-CtsPilotRunDirectory',
            'Invoke-CtsBugcheckGuestJob', 'Invoke-CtsGuestCommand', 'Start-Process', 'Invoke-CtsBugcheckPrepare', 'Invoke-CtsBugcheckCrash') {
            Should -Invoke -ModuleName CtsReliability $command -Times 0 -Because $command
        }
        @(Get-ChildItem -LiteralPath $script:LabDir -Force) | Should -BeNullOrEmpty
    }
}

Describe 'Prepare stage' {
    BeforeEach {
        $script:Lab = Join-Path $TestDrive ([guid]::NewGuid().ToString('n'))
        $script:Def = New-CtsTestLab -VmCount 2
        $script:StateCalls = 0
        $script:RebootOutcomes = [Collections.Generic.Queue[string]]::new()
        $script:SampleThrows = $false
        $script:DriverAfterAcceptance = 'Stopped'
        $script:Calls = @{
            acceptance = [pscustomobject]@{ Completed = $true; Value = [pscustomobject]@{ Exited = $true; ExitCode = 0; StdOut = ''; StdErr = '' }; Error = $null }
            probe = [pscustomobject]@{ Completed = $true; Value = [pscustomobject]@{ Exited = $true; ExitCode = 1; StdOut = 'Usage: notmyfault [crash <0x01|...>] [hang <0x01|0x02>]'; StdErr = '' }; Error = $null }
        }
        $script:Plan = [pscustomobject]@{ Context = [pscustomobject]@{
                LabDirectory = $script:Lab; VMName = 'ctsRel-A'; VMId = [guid]::NewGuid(); Tool = [pscustomobject]@{ Sha256 = 'AB' * 32 }
                CrashCapture = [pscustomobject]@{ Guest = 'CTSREL-A' }
                Required = [pscustomobject]@{ Paths = @('C:\ctsReliability\tools'); Processes = @('C:\ctsReliability\tools\ctsTraffic.exe') }
            }
        }
        Mock -ModuleName CtsReliability Assert-CtsPilotGuardianDirectory { }
        Mock -ModuleName CtsReliability New-CtsGuestSession { New-TestSession }
        Mock -ModuleName CtsReliability Remove-PSSession { }
        Mock -ModuleName CtsReliability New-CtsBugcheckBaseline { [pscustomobject]@{ Reboot = [pscustomobject]@{ RecordId = 100 }; DumpInventory = $null } }
        Mock -ModuleName CtsReliability New-CtsPilotRunDirectory { 'C:\ctsReliability\runs\tok' }
        Mock -ModuleName CtsReliability Copy-CtsToGuest { }
        Mock -ModuleName CtsReliability Invoke-CtsGuestCommand { }
        Mock -ModuleName CtsReliability Get-CtsBugcheckGuestState {
            $script:StateCalls++
            $accepted = $script:StateCalls -gt 1
            [pscustomobject]@{
                ExeSha256 = 'AB' * 32
                Sysinternals = @(if ($accepted) { [pscustomobject]@{ Key = 'HKEY_CURRENT_USER\Software\Sysinternals\NotMyFault'; Name = 'EulaAccepted'; Value = '1' } })
                DriverState = [pscustomobject]@{ ScExitCode = 1060; ScOutput = 'sample'; Drivers = @(if ($accepted) { [pscustomobject]@{ Name = 'myfault'; State = $script:DriverAfterAcceptance } }) }
            }
        }
        Mock -ModuleName CtsReliability Get-CtsPilotRebootSample { if ($script:SampleThrows) { throw 'Reboot observation timed out.' }; [pscustomobject]@{} }
        Mock -ModuleName CtsReliability Test-CtsPilotRebootSample {
            [pscustomobject]@{ Outcome = if ($script:RebootOutcomes.Count -gt 0) { $script:RebootOutcomes.Dequeue() } else { 'NotObserved' } }
        }
        Mock -ModuleName CtsReliability Invoke-CtsBugcheckGuestJob { $script:Calls[$ArgumentList[2]] }
        Mock -ModuleName CtsReliability Invoke-CtsBugcheckSupervision { [pscustomobject]@{ Exit = 'Completed' } }
        Mock -ModuleName CtsReliability Remove-Item { }

        function Invoke-Prepare {
            InModuleScope CtsReliability -Parameters @{ D = $script:Def; C = $script:Cred; P = $script:Plan } {
                param($D, $C, $P)
                Invoke-CtsBugcheckPrepare -Definition $D -Credential $C -Plan $P -NotMyFaultPath 'C:\cache\notmyfaultc64.exe' -WaitSeconds 600 -StepTimeoutSeconds 60 -RecoveryDeadlineSeconds 3600
            }
        }
        function Get-Evidence { (Get-ChildItem -LiteralPath $script:Lab -Directory | Select-Object -First 1).FullName }
        function Get-Attempt { InModuleScope CtsReliability -Parameters @{ L = $script:Lab } { param($L) Get-CtsBugcheckAttempt -LabDirectory $L -VMName 'ctsRel-A' } }
    }

    It 'verifies the EULA by observation and records the receipt on host and guest' {
        $r = Invoke-Prepare
        $r.outcome | Should -Be 'EulaVerified'
        $r.driverChanged | Should -BeTrue
        $evidence = Get-Evidence
        Test-Path -LiteralPath (Join-Path $evidence 'prepare.attempted') | Should -BeTrue
        (Get-Content -LiteralPath (Join-Path $evidence 'prepare-result.json') -Raw | ConvertFrom-Json).outcome | Should -Be 'EulaVerified'
        $receipt = Get-Content -LiteralPath (Join-Path $evidence 'eula-receipt.json') -Raw | ConvertFrom-Json
        $receipt.outcome | Should -Be 'EulaVerified'
        $receipt.account | Should -Be 'ctsadmin'
        @($receipt.sysinternalsBefore).Count | Should -Be 0
        @($receipt.sysinternalsAfter | ForEach-Object Name) | Should -Be @('EulaAccepted')
        @($receipt.driverState).Count | Should -Be 3
        Should -Invoke -ModuleName CtsReliability Invoke-CtsGuestCommand -Times 1 -Exactly -ParameterFilter { $Operation -eq 'Bugcheck:EulaReceipt' -and $ArgumentList[0] -eq 'C:\ctsReliability\runs\tok\eula-receipt.json' }
        Should -Invoke -ModuleName CtsReliability Invoke-CtsBugcheckGuestJob -Times 1 -Exactly -ParameterFilter { $ArgumentList[2] -eq 'acceptance' -and ($ArgumentList[1] -join ' ') -eq '-accepteula' }
        Should -Invoke -ModuleName CtsReliability Invoke-CtsBugcheckGuestJob -Times 1 -Exactly -ParameterFilter { $ArgumentList[2] -eq 'probe' -and @($ArgumentList[1]).Count -eq 0 }
        Should -Invoke -ModuleName CtsReliability Invoke-CtsBugcheckSupervision -Times 0
        @(Get-Attempt | Where-Object Unresolved) | Should -BeNullOrEmpty
    }

    It 'records <Outcome> without writing an EulaAccepted value itself' -ForEach @(
        @{ Outcome = 'AcceptanceTimedOut'; Case = 'acceptance' }
        @{ Outcome = 'EulaNotAccepted'; Case = 'prompt' }
        @{ Outcome = 'ProbeTimedOut'; Case = 'probe' }
    ) {
        switch ($Case) {
            'acceptance' { $script:Calls.acceptance.Value.Exited = $false; $script:Calls.acceptance.Value.ExitCode = $null }
            'prompt' { $script:Calls.probe.Value.StdOut = 'You must accept the EULA. Usage: notmyfault crash hang' }
            'probe' { $script:Calls.probe = [pscustomobject]@{ Completed = $false; Value = $null; Error = 'Guest call timed out.' } }
        }
        $r = Invoke-Prepare
        $r.outcome | Should -Be $Outcome
        (Get-Content -LiteralPath (Join-Path (Get-Evidence) 'eula-receipt.json') -Raw | ConvertFrom-Json).outcome | Should -Be $Outcome
        Should -Invoke -ModuleName CtsReliability Invoke-CtsGuestCommand -Times 0 -ParameterFilter { $Operation -ne 'Bugcheck:EulaReceipt' }
        Should -Invoke -ModuleName CtsReliability Invoke-CtsBugcheckGuestJob -Times 0 -ParameterFilter { @($ArgumentList[1]) -contains 'crash' }
        Should -Invoke -ModuleName CtsReliability Invoke-CtsBugcheckGuestJob -Times $(if ($Case -eq 'acceptance') { 0 } else { 1 }) -Exactly -ParameterFilter { $ArgumentList[2] -eq 'probe' }
        @(Get-Attempt | Where-Object Unresolved) | Should -BeNullOrEmpty
    }

    # BS30: a call whose stop after the timeout was not confirmed is Unknown, not a terminal timeout outcome.
    It 'records Unknown with a reason, not <Terminal>, when the <Case> call did not exit and its stop was not confirmed' -ForEach @(
        @{ Case = 'acceptance'; Terminal = 'AcceptanceTimedOut' }
        @{ Case = 'probe'; Terminal = 'ProbeTimedOut' }
    ) {
        $unconfirmed = [pscustomobject]@{ Completed = $true; Value = [pscustomobject]@{ Exited = $false; StoppedAfterTimeout = $false; ExitCode = $null; StdOut = ''; StdErr = '' }; Error = $null }
        $script:Calls[$Case] = $unconfirmed
        $r = Invoke-Prepare
        $r.outcome | Should -Be 'Unknown'
        $r.reason | Should -Not -BeNullOrEmpty
    }

    It 'still records <Terminal> when the <Case> call did not exit and the stop was confirmed' -ForEach @(
        @{ Case = 'acceptance'; Terminal = 'AcceptanceTimedOut' }
        @{ Case = 'probe'; Terminal = 'ProbeTimedOut' }
    ) {
        $script:Calls[$Case] = [pscustomobject]@{ Completed = $true; Value = [pscustomobject]@{ Exited = $false; StoppedAfterTimeout = $true; ExitCode = $null; StdOut = ''; StdErr = '' }; Error = $null }
        (Invoke-Prepare).outcome | Should -Be $Terminal
    }

    It 'reads probe output <Text> as <Outcome>' -ForEach @(
        @{ Text = 'Usage: notmyfault [-accepteula] [crash <0x01|...>] [hang <0x01|0x02>]'; Outcome = 'EulaVerified' }
        @{ Text = 'Usage: notmyfault [/AcceptEula] crash <0x01> | hang <0x01>'; Outcome = 'EulaVerified' }
        @{ Text = 'Usage: notmyfault [-accepteula] crash hang. Do you accept the license?'; Outcome = 'EulaNotAccepted' }
        @{ Text = 'This program requires acceptance of the EULA. Usage: notmyfault crash hang'; Outcome = 'EulaNotAccepted' }
        @{ Text = 'NotMyFault License Agreement: crash hang'; Outcome = 'EulaNotAccepted' }
    ) {
        $script:Calls.probe.Value.StdOut = $Text
        (Invoke-Prepare).outcome | Should -Be $Outcome
    }

    It 'treats a reboot after the acceptance call (<Case>) as UnexpectedReboot, supervises recovery and leaves the attempt unresolved' -ForEach @(
        @{ Case = 'RebootConfirmed sample' }, @{ Case = 'sample error' }
    ) {
        if ($Case -eq 'sample error') { $script:SampleThrows = $true } else { $script:RebootOutcomes.Enqueue('RebootConfirmed') }
        $r = Invoke-Prepare
        $r.outcome | Should -Be 'UnexpectedReboot'
        Should -Invoke -ModuleName CtsReliability Invoke-CtsBugcheckGuestJob -Times 0 -ParameterFilter { $ArgumentList[2] -eq 'probe' }
        Should -Invoke -ModuleName CtsReliability Invoke-CtsBugcheckSupervision -Times 1 -Exactly -ParameterFilter { $GuestRunDirectory -eq 'C:\ctsReliability\runs\tok' }
        Test-Path -LiteralPath (Join-Path (Get-Evidence) 'eula-receipt.json') | Should -BeFalse
        @(Get-Attempt | Where-Object Unresolved | ForEach-Object Folder) | Should -Be @(Get-Evidence)
        Should -Invoke -ModuleName CtsReliability Remove-Item -Times 0
    }
}

Describe 'Crash stage' {
    BeforeAll {
        $script:TriggerJob = Start-Job -ScriptBlock { 1 }
        $null = Wait-Job -Job $script:TriggerJob
    }
    AfterAll { Remove-Job -Job $script:TriggerJob -Force }

    BeforeEach {
        $script:Lab = Join-Path $TestDrive ([guid]::NewGuid().ToString('n'))
        $null = New-Item -ItemType Directory -Path $script:Lab
        $script:Def = New-CtsTestLab -VmCount 2
        $script:Order = [Collections.Generic.List[string]]::new()
        $script:MarkerAtTrigger = $null
        $script:SessionCalls = 0
        $script:ProbeUnreachable = $false
        $script:SpaceFindings = @()
        $script:SupExits = @($true)
        $script:SupWritesResult = $true
        $script:SupPartial = $false
        $script:WaitOutcome = 'RebootConfirmed'
        $script:TriggerOutput = $null
        $script:PostTrigger = [pscustomobject]@{ triggerUtc = $script:TriggerUtc }
        $script:BaseState = New-DefenderState
        $script:PostState = New-DefenderState
        $script:OldDump = [ordered]@{ Path = 'C:\Windows\MEMORY.DMP'; Exists = $true; Bytes = 4GB; CreatedUtc = '2025-12-01T00:00:00.0000000Z'; ModifiedUtc = '2025-12-01T00:00:00.0000000Z' }
        $script:NewDump = [ordered]@{ Path = 'C:\Windows\MEMORY.DMP'; Exists = $true; Bytes = 4GB + 1MB; CreatedUtc = '2025-12-01T00:00:00.0000000Z'; ModifiedUtc = '2026-01-01T00:01:00.0000000Z' }
        $script:EventXml = @((New-Event41), (New-Event1001))
        $script:DebuggerRun = [pscustomobject]@{ TimedOut = $false; Parsed = (New-DebuggerResult); OutputPath = 'x' }
        $script:Plan = [pscustomobject]@{ Context = [pscustomobject]@{
                LabDirectory = $script:Lab; VMName = 'ctsRel-A'; VMId = [guid]::NewGuid(); Tool = [pscustomobject]@{ Sha256 = 'AB' * 32 }
                CrashCapture = [pscustomobject]@{ Guest = 'CTSREL-A' }; MemoryBytes = 4GB; Debugger = [pscustomobject]@{ Path = 'C:\d\cdb.exe'; Length = 1234; Sha256 = 'CD' * 32 }
                Required = [pscustomobject]@{ Paths = @('C:\ctsReliability\tools', 'C:\ctsReliability\dumps', 'C:\ctsReliability\runs'); Processes = @('C:\ctsReliability\tools\ctsTraffic.exe') }
                Prepared = [pscustomobject]@{ Folder = 'prepared'; Result = [pscustomobject]@{ guestExePath = 'C:\ctsReliability\runs\tok\notmyfaultc64.exe'; guestRunDirectory = 'C:\ctsReliability\runs\tok' }
                    Receipt = [pscustomobject]@{ outcome = 'EulaVerified'; sysinternalsAfter = @() } }
            }
        }
        $script:ManifestPathCase = $null
        $script:HostDumpPath = $null
        $script:EventPathCase = $null
        $script:SupProcess = $null

        Mock -ModuleName CtsReliability Assert-CtsPilotGuardianDirectory { }
        Mock -ModuleName CtsReliability New-CtsGuestSession { $script:SessionCalls++; New-TestSession }
        Mock -ModuleName CtsReliability Remove-PSSession { }
        Mock -ModuleName CtsReliability New-CtsBugcheckBaseline {
            $script:Order.Add('Baseline')
            [pscustomobject]@{ Reboot = [pscustomobject]@{ RecordId = 100 }; DumpInventory = [pscustomobject]@{ Files = @([pscustomobject]$script:OldDump) } }
        }
        Mock -ModuleName CtsReliability Get-CtsBugcheckGuestState {
            # Unbound mock parameters fall through to test-scope variables, so check what was passed.
            $t = $PesterBoundParameters['TriggerUtc']
            if ($t -eq 'read') { $script:Order.Add('PostRead'); return [pscustomobject]@{ Trigger = $script:PostTrigger } }
            if ($t) { $script:Order.Add('Post'); return $script:PostState }
            $script:Order.Add('DefenderBaseline'); $script:BaseState
        }
        Mock -ModuleName CtsReliability Get-CtsBugcheckSpaceAdmission { $script:Order.Add('Space'); [pscustomobject]@{ Findings = @($script:SpaceFindings) } }
        Mock -ModuleName CtsReliability Invoke-Command {
            # -VMName ... -AsJob is the post-timeout probe; -Session is the trigger.
            if ($PesterBoundParameters.ContainsKey('VMName')) {
                $script:Order.Add('Probe')
                if ($script:ProbeUnreachable) { throw 'The virtual machine is not reachable.' }
                return $script:TriggerJob
            }
            $script:Order.Add('Trigger')
            $evidence = (Get-ChildItem -LiteralPath $script:Lab -Directory | Select-Object -First 1).FullName
            $script:MarkerAtTrigger = Test-Path -LiteralPath (Join-Path $evidence 'trigger.attempted')
            $script:TriggerJob
        }
        Mock -ModuleName CtsReliability Receive-Job { if ($null -ne $script:TriggerOutput) { $script:TriggerOutput } }
        Mock -ModuleName CtsReliability Stop-Job { }
        Mock -ModuleName CtsReliability Remove-Job { }
        Mock -ModuleName CtsReliability Stop-Process { }
        Mock -ModuleName CtsReliability Remove-Item { }
        Mock -ModuleName CtsReliability Invoke-CtsBugcheckGuestJob { [pscustomobject]@{ Completed = $true; Value = [pscustomobject]@{ Stopped = @() }; Error = $null } }
        Mock -ModuleName CtsReliability Invoke-CtsBugcheckDebugger { $script:Order.Add('Debugger'); $script:DebuggerRun }
        Mock -ModuleName CtsReliability Start-CtsBugcheckSupervisor {
            $script:Order.Add('Supervisor')
            $log = Join-Path $EvidenceDirectory 'supervisor-phases.log'
            if ($script:SupPartial) {
                $null = New-Item -ItemType Directory -Path (Join-Path $EvidenceDirectory 'pilot-x')
                [IO.File]::WriteAllBytes((Join-Path $EvidenceDirectory 'pilot-x\MEMORY.DMP'), [byte[]]::new(1234))
            }
            if ($script:SupWritesResult -and $script:SupExits[0]) {
                [IO.File]::AppendAllText($log, "WaitEnd $([DateTime]::UtcNow.ToString('o'))`r`nRecoveryStart 2026-01-01T00:00:40.0000000Z`r`nRecoveryEnd 2026-01-01T00:01:10.0000000Z`r`n")
                $manifestPath = Join-Path $EvidenceDirectory 'reboot-recovery-Server.json'
                $eventPath = Join-Path $EvidenceDirectory 'reboot-events-Server.json'
                $hostDump = Join-Path $EvidenceDirectory 'pilot-x\MEMORY.DMP'
                # Well-formed files outside the evidence folder: only the containment check can reject them.
                $outside = "$EvidenceDirectory-other"
                if ($script:ManifestPathCase -or $script:EventPathCase) { $null = New-Item -ItemType Directory -Path $outside -Force }
                if ($script:ManifestPathCase) { $manifestPath = Join-Path $outside 'reboot-recovery-Server.json' }
                if ($script:EventPathCase) { $eventPath = Join-Path $outside 'reboot-events-Server.json' }
                if ($script:HostDumpPath) { $hostDump = Join-Path $EvidenceDirectory $script:HostDumpPath }
                [ordered]@{ Guest = 'CTSREL-A'; LimitReached = $false; Events = $script:EventXml } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $eventPath
                [ordered]@{
                    Outcome = 'EvidencePreserved'; DumpVerified = $true; EventError = $null; Error = $null; EventPath = $eventPath
                    DumpInventory = [ordered]@{ Guest = 'CTSREL-A'; Files = @($script:NewDump) }
                    HostCopy = [ordered]@{ Outcome = 'Transferred'; HostPath = $hostDump }
                } | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $manifestPath
                [ordered]@{ WaitOutcome = $script:WaitOutcome; ManifestPath = $manifestPath } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $EvidenceDirectory 'supervisor-result.json')
            }
            $script:SupProcess = New-FakeProcess -Exits $script:SupExits -Id 4242
            $script:SupProcess
        }

        function Invoke-Crash {
            InModuleScope CtsReliability -Parameters @{ D = $script:Def; C = $script:Cred; P = $script:Plan } {
                param($D, $C, $P)
                Invoke-CtsBugcheckCrash -Definition $D -Credential $C -Plan $P -WaitSeconds 600 -StepTimeoutSeconds 60 -RecoveryDeadlineSeconds 3600
            }
        }
        function Get-Evidence { (Get-ChildItem -LiteralPath $script:Lab -Directory | Select-Object -First 1).FullName }
        function Get-Unresolved { @(InModuleScope CtsReliability -Parameters @{ L = $script:Lab } { param($L) Get-CtsBugcheckAttempt -LabDirectory $L -VMName 'ctsRel-A' } | Where-Object Unresolved) }
    }

    It 'passes in order: baselines, marker, trigger, supervised wait, post checks' {
        $r = Invoke-Crash
        @($r.unknown) | Should -BeNullOrEmpty
        @($r.failed) | Should -BeNullOrEmpty
        $r.outcome | Should -Be 'Passed'
        @($script:Order) | Should -Be @('Baseline', 'DefenderBaseline', 'Space', 'Trigger', 'Supervisor', 'PostRead', 'Post', 'Debugger')
        $script:MarkerAtTrigger | Should -BeTrue
        $r.triggerUtc | Should -Be $script:TriggerUtc
        $r.timings.RecoverySeconds | Should -Be 30
        $r.timings.TriggerToRebootConfirmedSeconds | Should -BeGreaterOrEqual 0
        @($r.timings.PSObject.Properties.Name) | Should -Be @('Phases', 'TriggerToRebootConfirmedSeconds', 'RecoverySeconds', 'GuestTriggerToDumpModifiedSeconds')
        (Get-Content -LiteralPath (Join-Path (Get-Evidence) 'bugcheck-result.json') -Raw | ConvertFrom-Json).outcome | Should -Be 'Passed'
        Should -Invoke -ModuleName CtsReliability Invoke-Command -Times 1 -Exactly
        Should -Invoke -ModuleName CtsReliability Remove-Item -Times 0
        Get-Unresolved | Should -BeNullOrEmpty
    }

    It 'measures guest trigger to dump modified time from the UTC manifest times' {
        # The manifest is read back with ConvertFrom-Json; the dump time must stay UTC in both editions.
        $r = Invoke-Crash
        $r.timings.GuestTriggerToDumpModifiedSeconds | Should -Be 60
    }

    It 'adds DumpReaderKillUnconfirmed only when the timed-out dump reader was not seen to exit' {
        $script:DebuggerRun = [pscustomobject]@{ TimedOut = $true; Parsed = $null; OutputPath = 'x'; KillUnconfirmed = $false }
        $confirmed = Invoke-Crash
        @($confirmed.unknown) | Should -Be @('DumpReaderTimedOut')

        # A second lab directory, so the first attempt does not affect the second.
        $script:Lab = Join-Path $TestDrive ([guid]::NewGuid().ToString('n'))
        $null = New-Item -ItemType Directory -Path $script:Lab
        $script:Plan.Context.LabDirectory = $script:Lab
        $script:DebuggerRun.KillUnconfirmed = $true
        $unconfirmed = Invoke-Crash
        @($unconfirmed.unknown) | Should -Be @('DumpReaderTimedOut', 'DumpReaderKillUnconfirmed')
        $unconfirmed.outcome | Should -Be 'Unknown'
    }

    It 'reports <Outcome> <Finding> after the reboot when <Case>' -ForEach @(
        @{ Case = 'the dump is smaller than guest memory'; Outcome = 'Failed'; Finding = 'Failed: MEMORY.DMP smaller than guest memory' }
        @{ Case = 'the dump is older than the trigger'; Outcome = 'Failed'; Finding = 'Failed: stale dump' }
        @{ Case = 'the dump is unchanged from the baseline'; Outcome = 'Failed'; Finding = 'Failed: stale dump' }
        @{ Case = 'the dump reader times out'; Outcome = 'Unknown'; Finding = 'DumpReaderTimedOut' }
        @{ Case = 'event 1001 disagrees with the dump'; Outcome = 'Failed'; Finding = 'Failed: dump/event mismatch (event 1001)' }
        @{ Case = 'Defender has a new detection'; Outcome = 'Failed'; Finding = 'Failed: new Defender detection D2' }
        @{ Case = 'trigger.json is missing'; Outcome = 'Unknown'; Finding = 'TriggerTimeUnknown' }
    ) {
        switch ($Case) {
            'the dump is smaller than guest memory' { $script:NewDump.Bytes = 4GB - 1 }
            'the dump is older than the trigger' { $script:NewDump.ModifiedUtc = '2025-12-31T23:59:00.0000000Z' }
            'the dump is unchanged from the baseline' { $script:OldDump.Bytes = $script:NewDump.Bytes; $script:OldDump.ModifiedUtc = $script:NewDump.ModifiedUtc }
            'the dump reader times out' { $script:DebuggerRun = [pscustomobject]@{ TimedOut = $true; Parsed = $null; OutputPath = 'x' } }
            'event 1001 disagrees with the dump' { $script:EventXml = @((New-Event1001 -Text ($script:Text1001 -replace '^0x000000d1', '0x00000050'))) }
            'Defender has a new detection' { $script:PostState = New-DefenderState -Mutate { param($s) $s.Threats = @([ordered]@{ DetectionID = 'D2'; LastThreatStatusChangeTimeUtc = $null }) } }
            'trigger.json is missing' { $script:PostTrigger = $null }
        }
        $r = Invoke-Crash
        $r.outcome | Should -Be $Outcome
        @($r.failed) + @($r.unknown) | Should -Contain $Finding
    }

    # 0x44000 bytes of header and bitmap are 0x44 pages, so 4 GiB / 4096 - 0x45 pages fill exactly 4 GiB - 4096 bytes.
    It 'accepts a Bitmap dump smaller than guest memory that holds its header and pages (a Complete one of that size fails above)' {
        $script:NewDump.Bytes = 4GB - 4096
        $script:DebuggerRun = [pscustomobject]@{ TimedOut = $false; Parsed = (New-DebuggerResult -Kind 'Bitmap' -BitmapPages ([uint64](4GB / 4096 - 0x45))); OutputPath = 'x' }
        $r = Invoke-Crash
        @($r.failed) + @($r.unknown) | Should -BeNullOrEmpty
        $r.outcome | Should -Be 'Passed'
    }

    It 'passes the real 2026-12-08 run: parsed cdb output, an 8,584,873,160-byte dump of 0x1FFA7B pages, 8,584,425,472 bytes of memory and the real events' {
        $script:BaseState = New-DefenderState -Mutate { param($s) $s.TotalMemoryBytes = 8584425472 }
        $script:PostState = New-DefenderState -Mutate { param($s) $s.TotalMemoryBytes = 8584425472 }
        $script:NewDump.Bytes = $script:RealDumpBytes
        $script:NewDump.ModifiedUtc = '2026-12-08T07:34:49.4735067Z'
        $script:PostTrigger = [pscustomobject]@{ triggerUtc = $script:RealTriggerUtc }
        $script:EventXml = $script:RealEvents
        $parsed = InModuleScope CtsReliability -Parameters @{ C = $script:RealCdb } { param($C) ConvertFrom-CtsBugcheckDebuggerOutput -Text $C }
        $script:DebuggerRun = [pscustomobject]@{ TimedOut = $false; Parsed = $parsed; OutputPath = 'x' }
        $r = Invoke-Crash
        @($r.failed) + @($r.unknown) | Should -BeNullOrEmpty
        $r.outcome | Should -Be 'Passed'
        @($r.events.Findings) | Should -BeNullOrEmpty
        @($r.events.Events | Where-Object Parseable).Count | Should -Be 2
    }

    # HeaderSize 0x44000 (278,528) + 0x1FFA7B pages * 4096 (8,584,146,944) = 8,584,425,472 bytes, the smallest dump that holds them.
    It 'treats a Bitmap dump of <Bytes> bytes (HeaderSize <HeaderSizeText>, 0x1FFA7B pages, guest memory 8,584,425,472) as <Outcome>' -ForEach @(
        @{ Bytes = 8584425471; HeaderSize = [uint64]0x44000; HeaderSizeText = '0x44000'; Outcome = 'Failed'; Failed = @('Failed: MEMORY.DMP smaller than its bitmap page count') }
        @{ Bytes = 8584425472; HeaderSize = [uint64]0x44000; HeaderSizeText = '0x44000'; Outcome = 'Passed'; Failed = @() }
        @{ Bytes = 8584146944; HeaderSize = [uint64]0x44000; HeaderSizeText = '0x44000'; Outcome = 'Failed'; Failed = @('Failed: MEMORY.DMP smaller than its bitmap page count') }
        @{ Bytes = 8584873160; HeaderSize = $null; HeaderSizeText = 'unknown'; Outcome = 'Failed'; Failed = @('Failed: bitmap header size unknown, dump size not proven') }
    ) {
        $script:BaseState = New-DefenderState -Mutate { param($s) $s.TotalMemoryBytes = 8584425472 }
        $script:PostState = New-DefenderState -Mutate { param($s) $s.TotalMemoryBytes = 8584425472 }
        $script:NewDump.Bytes = $Bytes
        $script:DebuggerRun = [pscustomobject]@{ TimedOut = $false; Parsed = (New-DebuggerResult -Kind 'Bitmap' -BitmapPages $script:RealPages -BitmapHeaderSize $HeaderSize); OutputPath = 'x' }
        $r = Invoke-Crash
        @($r.unknown) | Should -BeNullOrEmpty
        @($r.failed) | Should -Be $Failed
        $r.outcome | Should -Be $Outcome
    }

    # Guest memory 8,601,600,000 bytes = 2,100,000 pages, so 99% is exactly 2,079,000 pages.
    It 'checks Bitmap page coverage against guest memory: <Case> is <Outcome>' -ForEach @(
        @{ Case = 'exactly 99% (2,079,000 of 2,100,000 pages)'; Memory = 8601600000; Pages = 2079000; Bytes = 8601600000; Outcome = 'Passed'; Failed = @() }
        @{ Case = 'one page under 99% (2,078,999 of 2,100,000 pages)'; Memory = 8601600000; Pages = 2078999; Bytes = 8601600000; Outcome = 'Failed'
            Failed = @('Failed: bitmap page count 0x1FB917 covers less than 99% of guest memory')
        }
        @{ Case = 'Pages 1 with 8 GiB of guest memory'; Memory = 8GB; Pages = 1; Bytes = 8GB; Outcome = 'Failed'
            Failed = @('Failed: bitmap page count 0x1 covers less than 99% of guest memory')
        }
        @{ Case = 'unknown (null) guest memory'; Memory = $null; Pages = 0x1FFA7B; Bytes = 8584873160; Outcome = 'Failed'
            Failed = @('Failed: guest memory size unknown, bitmap coverage not proven')
        }
        @{ Case = 'zero guest memory'; Memory = 0; Pages = 0x1FFA7B; Bytes = 8584873160; Outcome = 'Failed'
            Failed = @('Failed: guest memory size unknown, bitmap coverage not proven')
        }
    ) {
        $script:BaseState = New-DefenderState -Mutate { param($s) $s.TotalMemoryBytes = $Memory }
        $script:PostState = New-DefenderState -Mutate { param($s) $s.TotalMemoryBytes = $Memory }
        $script:NewDump.Bytes = $Bytes
        $script:DebuggerRun = [pscustomobject]@{ TimedOut = $false; Parsed = (New-DebuggerResult -Kind 'Bitmap' -BitmapPages ([uint64]$Pages)); OutputPath = 'x' }
        $r = Invoke-Crash
        @($r.unknown) | Should -BeNullOrEmpty
        @($r.failed) | Should -Be $Failed
        $r.outcome | Should -Be $Outcome
    }

    It 'passes the real cdb output (0x1FFA7B pages, 8,584,873,160-byte dump) against 8 GiB of guest memory' {
        $script:BaseState = New-DefenderState -Mutate { param($s) $s.TotalMemoryBytes = 8GB }
        $script:PostState = New-DefenderState -Mutate { param($s) $s.TotalMemoryBytes = 8GB }
        $script:NewDump.Bytes = $script:RealDumpBytes
        $script:NewDump.ModifiedUtc = '2026-12-08T07:34:49.4735067Z'
        $script:PostTrigger = [pscustomobject]@{ triggerUtc = $script:RealTriggerUtc }
        $script:EventXml = $script:RealEvents
        $parsed = InModuleScope CtsReliability -Parameters @{ C = $script:RealCdb } { param($C) ConvertFrom-CtsBugcheckDebuggerOutput -Text $C }
        $script:DebuggerRun = [pscustomobject]@{ TimedOut = $false; Parsed = $parsed; OutputPath = 'x' }
        $r = Invoke-Crash
        @($r.failed) + @($r.unknown) | Should -BeNullOrEmpty
        $r.outcome | Should -Be 'Passed'
    }

    It 'fails the real run when the cdb output also reports a truncated dump' {
        $script:BaseState = New-DefenderState -Mutate { param($s) $s.TotalMemoryBytes = 8584425472 }
        $script:PostState = New-DefenderState -Mutate { param($s) $s.TotalMemoryBytes = 8584425472 }
        $script:NewDump.Bytes = $script:RealDumpBytes
        $script:NewDump.ModifiedUtc = '2026-12-08T07:34:49.4735067Z'
        $script:PostTrigger = [pscustomobject]@{ triggerUtc = $script:RealTriggerUtc }
        $script:EventXml = $script:RealEvents
        $text = Edit-Cdb -Replace @("Kernel Bitmap Dump File: Full address space is available`n", "Kernel Bitmap Dump File: Full address space is available`nWARNING: The dump file has been truncated.  Data may be missing.`n")
        $parsed = InModuleScope CtsReliability -Parameters @{ C = $text } { param($C) ConvertFrom-CtsBugcheckDebuggerOutput -Text $C }
        $script:DebuggerRun = [pscustomobject]@{ TimedOut = $false; Parsed = $parsed; OutputPath = 'x' }
        $r = Invoke-Crash
        @($r.unknown) | Should -BeNullOrEmpty
        @($r.failed) | Should -Be @('Failed: cdb reports a truncated or corrupt dump')
        $r.outcome | Should -Be 'Failed'
    }

    It 'rechecks right before the trigger and stays Blocked without a marker when <Case>' -ForEach @(
        @{ Case = 'HKCU Sysinternals changed since the receipt'; Expected = 'Blocked: EulaNotVerified (HKCU Sysinternals state changed since the receipt)' }
        @{ Case = 'the staged exe hash differs from the host exe'; Expected = 'Blocked: EulaNotVerified (staged exe hash differs from the host exe)' }
    ) {
        $script:BaseState = New-DefenderState -Mutate {
            param($s)
            if ($Case -like 'HKCU*') { $s.Sysinternals = @([ordered]@{ Key = 'HKEY_CURRENT_USER\Software\Sysinternals\NotMyFault'; Name = 'EulaAccepted'; Value = '0' }) }
            else { $s.ExeSha256 = '00' * 32 }
        }
        $r = Invoke-Crash
        $r.outcome | Should -Be 'Blocked'
        @($r.failed) | Should -Be @($Expected)
        Test-Path -LiteralPath (Join-Path (Get-Evidence) 'trigger.attempted') | Should -BeFalse
        (Get-Content -LiteralPath (Join-Path (Get-Evidence) 'bugcheck-result.json') -Raw | ConvertFrom-Json).outcome | Should -Be 'Blocked'
        Should -Invoke -ModuleName CtsReliability Invoke-Command -Times 0
        Should -Invoke -ModuleName CtsReliability Start-CtsBugcheckSupervisor -Times 0
    }

    It 'hands the plan-time debugger path, length and SHA-256 to the launch for re-validation' {
        $null = Invoke-Crash
        Should -Invoke -ModuleName CtsReliability Invoke-CtsBugcheckDebugger -Times 1 -Exactly -ParameterFilter {
            $DebuggerPath -eq 'C:\d\cdb.exe' -and $Expected.Path -eq 'C:\d\cdb.exe' -and $Expected.Length -eq 1234 -and $Expected.Sha256 -ceq ('CD' * 32)
        }
    }

    It 'records Failed: debugger rejected: for every finding of a debugger the launch refused, and does not read or time it out' {
        $script:DebuggerRun = [pscustomobject]@{
            Rejected = $true; TimedOut = $false; Parsed = $null; OutputPath = 'x'
            Findings = @('Blocked: DebuggerUntrusted Debugger file ''C:\d\cdb.exe'' is writable by non-administrator S-1-5-11 (Modify)', 'Debugger changed since the plan (length or SHA-256 differs)')
        }
        $r = Invoke-Crash
        $r.outcome | Should -Be 'Failed'
        @($r.failed) | Should -Be @(
            'Failed: debugger rejected: Blocked: DebuggerUntrusted Debugger file ''C:\d\cdb.exe'' is writable by non-administrator S-1-5-11 (Modify)'
            'Failed: debugger rejected: Debugger changed since the plan (length or SHA-256 differs)'
        )
        @($r.unknown) | Should -BeNullOrEmpty
        $r.debugger.Rejected | Should -BeTrue
        $r.events | Should -BeNullOrEmpty
        (Get-Content -LiteralPath (Join-Path (Get-Evidence) 'bugcheck-result.json') -Raw | ConvertFrom-Json).outcome | Should -Be 'Failed'
    }

    It 'fails the run with the rejection when the debugger signature is bad, whatever else passes' {
        $script:DebuggerRun = [pscustomobject]@{ Rejected = $true; TimedOut = $false; Parsed = $null; OutputPath = 'x'; Findings = @('Debugger signature is HashMismatch') }
        $r = Invoke-Crash
        $r.outcome | Should -Be 'Failed'
        @($r.failed) | Should -Be @('Failed: debugger rejected: Debugger signature is HashMismatch')
    }

    It 'reports Failed <Finding> and does not read it when <Case>' -ForEach @(
        @{ Case = 'the recovery manifest is outside the evidence folder'; Finding = 'Failed: recovery manifest is outside the evidence folder'; Debugger = 0 }
        @{ Case = 'the host dump copy escapes the evidence folder with ..'; Finding = 'Failed: host dump copy is outside the evidence folder'; Debugger = 0 }
        @{ Case = 'the event file is in a sibling folder sharing the prefix'; Finding = 'Failed: event file is outside the evidence folder'; Debugger = 1 }
    ) {
        switch -Wildcard ($Case) {
            '*manifest*' { $script:ManifestPathCase = $true }
            '*host dump*' { $script:HostDumpPath = '..\outside\MEMORY.DMP' }
            '*event file*' { $script:EventPathCase = $true }
        }
        $r = Invoke-Crash
        $r.outcome | Should -Be 'Failed'
        @($r.failed) | Should -Contain $Finding
        Should -Invoke -ModuleName CtsReliability Invoke-CtsBugcheckDebugger -Times $Debugger -Exactly
        if ($Case -like '*event file*') { @($r.events.Events) | Should -BeNullOrEmpty }
    }

    It 'stops when space is low right before the trigger, without a trigger marker' {
        $script:SpaceFindings = @('Space admission: C:\ has 1 free bytes; 2 required')
        $r = Invoke-Crash
        $r.outcome | Should -Be 'Blocked'
        Test-Path -LiteralPath (Join-Path (Get-Evidence) 'trigger.attempted') | Should -BeFalse
        (Get-Content -LiteralPath (Join-Path (Get-Evidence) 'bugcheck-result.json') -Raw | ConvertFrom-Json).outcome | Should -Be 'Blocked'
        Should -Invoke -ModuleName CtsReliability Invoke-Command -Times 0
        Should -Invoke -ModuleName CtsReliability Start-CtsBugcheckSupervisor -Times 0
    }

    It 'does not trigger when trigger.attempted already exists' {
        $existing = Join-Path $script:Lab 'bugcheck-20260101T000000Z-ctsRel-A'
        $null = New-Item -ItemType Directory -Path $existing
        [IO.File]::WriteAllText((Join-Path $existing 'trigger.attempted'), 'earlier')
        Mock -ModuleName CtsReliability New-CtsBugcheckEvidenceDirectory { $existing }
        $r = Invoke-Crash
        $r.outcome | Should -Be 'Unknown'
        Should -Invoke -ModuleName CtsReliability Invoke-Command -Times 0
        Should -Invoke -ModuleName CtsReliability Start-CtsBugcheckSupervisor -Times 0
        Get-Content -LiteralPath (Join-Path $existing 'trigger.attempted') -Raw | Should -Be 'earlier'
    }

    It 'reports Unknown <Expected> without retry or deletion when the recovery deadline is reached (<Case>)' -ForEach @(
        @{ Case = 'child killed'; Exits = @($false, $true); Unreachable = $false; Expected = @('RecoveryDeadlineExceeded') }
        @{ Case = 'kill not confirmed'; Exits = @($false, $false); Unreachable = $false; Expected = @('RecoveryDeadlineExceeded', 'KillUnconfirmed') }
        @{ Case = 'probe unreachable'; Exits = @($false, $true); Unreachable = $true; Expected = @('RecoveryDeadlineExceeded', 'CleanupUnreachable') }
    ) {
        $script:SupExits = $Exits
        $script:SupPartial = $true
        $script:ProbeUnreachable = $Unreachable
        $r = Invoke-Crash
        $r.outcome | Should -Be 'Unknown'
        @($r.unknown) | Should -Be $Expected
        @($r.partialFiles | ForEach-Object { "$($_.State) $($_.Bytes) $($_.Contains('Sha256'))" }) | Should -Be @('partial 1234 False')
        $r.supervision.ChildPid | Should -Be 4242
        $r.supervision.ProbeError | Should -Be $(if ($Unreachable) { 'The virtual machine is not reachable.' } else { $null })
        $script:SupProcess.KillCalls | Should -Be 1
        Should -Invoke -ModuleName CtsReliability Stop-Process -Times 0
        # The probe opens its own session inside one bounded job (-VMName -AsJob), not through a prior session.
        Should -Invoke -ModuleName CtsReliability Invoke-Command -Times 1 -Exactly -ParameterFilter {
            $PesterBoundParameters.ContainsKey('VMName') -and $VMName -eq 'ctsRel-A' -and $AsJob -and $ArgumentList[0] -eq 'C:\ctsReliability\runs\tok'
        }
        Should -Invoke -ModuleName CtsReliability Invoke-Command -Times 1 -Exactly -ParameterFilter { $PesterBoundParameters.ContainsKey('Session') }
        Should -Invoke -ModuleName CtsReliability Invoke-CtsBugcheckGuestJob -Times 0
        $script:SessionCalls | Should -Be 1
        Should -Invoke -ModuleName CtsReliability Start-CtsBugcheckSupervisor -Times 1 -Exactly
        Should -Invoke -ModuleName CtsReliability Invoke-CtsBugcheckDebugger -Times 0
        Should -Invoke -ModuleName CtsReliability Remove-Item -Times 0
        Test-Path -LiteralPath (Join-Path (Get-Evidence) 'pilot-x\MEMORY.DMP') | Should -BeTrue
        @(Get-Unresolved | ForEach-Object Folder) | Should -Be @(Get-Evidence)
    }

    It 'bounds the post-timeout probe, session setup included, by one 180 s wait' {
        $script:SupExits = @($false, $true)
        Mock -ModuleName CtsReliability Wait-Job { }
        $r = Invoke-Crash
        @($r.unknown) | Should -Be @('RecoveryDeadlineExceeded', 'CleanupUnreachable')
        $r.supervision.ProbeError | Should -Be 'Post-timeout probe timed out.'
        Should -Invoke -ModuleName CtsReliability Wait-Job -Times 1 -Exactly -ParameterFilter { $Timeout -eq 180 }
        Should -Invoke -ModuleName CtsReliability Stop-Job -Times 1 -Exactly -ParameterFilter { $Job -eq $script:TriggerJob }
    }

    It 'reports Unknown when the child exits without a result' {
        $script:SupWritesResult = $false
        $r = Invoke-Crash
        $r.outcome | Should -Be 'Unknown'
        @($r.unknown) | Should -Be @('Supervisor exited (0) without a result')
    }

    It 'reports <Outcome> when no reboot follows and the trigger <Case>' -ForEach @(
        @{ Case = 'process exited'; Output = $true; Outcome = 'TriggerFailed'; Unknown = @() }
        @{ Case = 'gave no result'; Output = $false; Outcome = 'Unknown'; Unknown = @('NoRebootObserved') }
    ) {
        $script:WaitOutcome = 'NotObserved'
        if ($Output) { $script:TriggerOutput = [pscustomobject]@{ TriggerUtc = $script:TriggerUtc; Pid = 9; Exited = $true; ExitCode = 1 } }
        $r = Invoke-Crash
        $r.outcome | Should -Be $Outcome
        @($r.unknown) | Should -Be $Unknown
        @($r.trigger.Output).Count | Should -Be $(if ($Output) { 1 } else { 0 })
        Should -Invoke -ModuleName CtsReliability Invoke-CtsBugcheckGuestJob -Times 1 -Exactly -ParameterFilter { $ArgumentList[0] -eq 'C:\ctsReliability\runs\tok\notmyfaultc64.exe' }
        Should -Invoke -ModuleName CtsReliability Invoke-Command -Times 1 -Exactly
        Should -Invoke -ModuleName CtsReliability Remove-Item -Times 0
    }
}

# S17: -Architecture (amd64 default | arm64) selects the expected NotMyFault PE machine and metadata.json
# peMachine. Synthetic PE headers in TestDrive; Authenticode is mocked. Real tool hashes appear only as metadata values.
Describe 'NotMyFault architecture (-Architecture amd64|arm64)' {
    BeforeAll {
        function New-SyntheticPe([string]$Path, [uint16]$Machine) {
            $bytes = New-Object byte[] 0x90
            $bytes[0] = 0x4D; $bytes[1] = 0x5A
            [BitConverter]::GetBytes([int]0x80).CopyTo($bytes, 0x3C)
            $bytes[0x80] = 0x50; $bytes[0x81] = 0x45
            [BitConverter]::GetBytes($Machine).CopyTo($bytes, 0x84)
            $null = New-Item -ItemType Directory -Path (Split-Path -Parent $Path) -Force
            [IO.File]::WriteAllBytes($Path, $bytes)
        }

        # Tool in <root>\notmyfault\18.0\<Name> with metadata.json in the parent (the acquisition layout).
        function New-ToolFixture([string]$Name, [uint16]$Machine, [string]$PeMachine, [switch]$NoMetadata, [string]$ExeName, [string]$Sha256) {
            $root = Join-Path $TestDrive ([guid]::NewGuid().ToString('n'))
            $exe = Join-Path $root "notmyfault\18.0\$Name"
            New-SyntheticPe -Path $exe -Machine $Machine
            if (-not $NoMetadata) {
                $metadata = [ordered]@{ exeName = $(if ($ExeName) { $ExeName } else { $Name }); exeSha256 = $(if ($Sha256) { $Sha256 } else { (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash }) }
                if ($PeMachine) { $metadata.peMachine = $PeMachine }
                $metadata | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $root 'notmyfault\metadata.json')
            }
            $exe
        }

        function Get-ToolFindings([string]$Path, $Architecture) {
            InModuleScope CtsReliability -Parameters @{ P = $Path; A = $Architecture } {
                param($P, $A)
                $splat = @{ Path = $P }
                if ($null -ne $A) { $splat.Architecture = $A }
                @((Test-CtsBugcheckToolFile @splat).Findings)
            }
        }
    }

    BeforeEach {
        $script:Sig = @{ Status = 'Valid'; Subject = 'CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US' }
        Mock -ModuleName CtsReliability Get-AuthenticodeSignature {
            [pscustomobject]@{ Status = $script:Sig.Status; SignerCertificate = [pscustomobject]@{ Subject = $script:Sig.Subject } }
        }
    }

    It 'accepts <Case>' -ForEach @(
        @{ Case = 'the default (amd64) with an AMD64 exe and metadata 0x8664'; Arch = $null; Machine = 0x8664; Meta = '0x8664' }
        @{ Case = 'the default (amd64) with metadata AMD64'; Arch = $null; Machine = 0x8664; Meta = 'AMD64' }
        @{ Case = 'amd64 with an AMD64 exe and metadata 0x8664'; Arch = 'amd64'; Machine = 0x8664; Meta = '0x8664' }
        @{ Case = 'arm64 with an ARM64 exe and metadata 0xAA64'; Arch = 'arm64'; Machine = 0xAA64; Meta = '0xAA64' }
        @{ Case = 'arm64 with an ARM64 exe and metadata ARM64'; Arch = 'arm64'; Machine = 0xAA64; Meta = 'ARM64' }
    ) {
        $exe = New-ToolFixture -Name 'notmyfaultc64.exe' -Machine $Machine -PeMachine $Meta
        Get-ToolFindings $exe $Arch | Should -BeNullOrEmpty
    }

    It 'reports <Expected> for <Case>' -ForEach @(
        @{ Case = 'the default with an ARM64 exe (default-amd64 regression)'; Arch = $null; Machine = 0xAA64; Meta = '0x8664'; Expected = @('NotMyFault is not AMD64') }
        @{ Case = 'the default with ARM64 metadata (default-amd64 regression)'; Arch = $null; Machine = 0x8664; Meta = '0xAA64'; Expected = @('NotMyFault metadata.json peMachine is not AMD64') }
        @{ Case = 'amd64 with an ARM64 exe and ARM64 metadata'; Arch = 'amd64'; Machine = 0xAA64; Meta = 'ARM64'; Expected = @('NotMyFault is not AMD64', 'NotMyFault metadata.json peMachine is not AMD64') }
        @{ Case = 'amd64 with metadata AMD64EC'; Arch = 'amd64'; Machine = 0x8664; Meta = 'AMD64EC'; Expected = @('NotMyFault metadata.json peMachine is not AMD64') }
        @{ Case = 'arm64 with an AMD64 exe and ARM64 metadata'; Arch = 'arm64'; Machine = 0x8664; Meta = '0xAA64'; Expected = @('NotMyFault is not ARM64') }
        @{ Case = 'arm64 with an ARM64 exe and metadata 0x8664'; Arch = 'arm64'; Machine = 0xAA64; Meta = '0x8664'; Expected = @('NotMyFault metadata.json peMachine is not ARM64') }
        @{ Case = 'arm64 with an ARM64 exe and metadata AMD64'; Arch = 'arm64'; Machine = 0xAA64; Meta = 'AMD64'; Expected = @('NotMyFault metadata.json peMachine is not ARM64') }
        @{ Case = 'arm64 with an AMD64 exe and AMD64 metadata'; Arch = 'arm64'; Machine = 0x8664; Meta = '0x8664'; Expected = @('NotMyFault is not ARM64', 'NotMyFault metadata.json peMachine is not ARM64') }
        @{ Case = 'arm64 with metadata ARM64EC'; Arch = 'arm64'; Machine = 0xAA64; Meta = 'ARM64EC'; Expected = @('NotMyFault metadata.json peMachine is not ARM64') }
        @{ Case = 'arm64 with metadata 0xAA640'; Arch = 'arm64'; Machine = 0xAA64; Meta = '0xAA640'; Expected = @('NotMyFault metadata.json peMachine is not ARM64') }
        @{ Case = 'arm64 with no peMachine in metadata'; Arch = 'arm64'; Machine = 0xAA64; Meta = ''; Expected = @('NotMyFault metadata.json peMachine is not ARM64') }
    ) {
        $exe = New-ToolFixture -Name 'notmyfaultc64a.exe' -Machine $Machine -PeMachine $Meta
        Get-ToolFindings $exe $Arch | Should -Be $Expected
    }

    It 'keeps the metadata and signature checks for arm64: <Case>' -ForEach @(
        @{ Case = 'metadata.json missing'; Expected = @('NotMyFault metadata.json is missing') }
        @{ Case = 'hash differs (real pinned hash, synthetic file)'; Expected = @('NotMyFault SHA-256 does not match metadata.json') }
        @{ Case = 'exeName differs'; Expected = @('NotMyFault file name does not match metadata.json') }
        @{ Case = 'signature is not Valid'; Expected = @('NotMyFault signature is HashMismatch') }
        @{ Case = 'signer is not Microsoft'; Expected = @('NotMyFault is not signed by Microsoft') }
    ) {
        $exe = switch ($Case) {
            'metadata.json missing' { New-ToolFixture -Name 'notmyfaultc64a.exe' -Machine 0xAA64 -NoMetadata }
            'hash differs (real pinned hash, synthetic file)' { New-ToolFixture -Name 'notmyfaultc64a.exe' -Machine 0xAA64 -PeMachine '0xAA64' -Sha256 'E5D8A99B609BB7B5015A8E1F8CA901E68066EBE73E2C0C1C07B6D0D35821F2D5' }
            'exeName differs' { New-ToolFixture -Name 'notmyfaultc64a.exe' -Machine 0xAA64 -PeMachine '0xAA64' -ExeName 'notmyfault64a.exe' }
            default { New-ToolFixture -Name 'notmyfaultc64a.exe' -Machine 0xAA64 -PeMachine '0xAA64' }
        }
        if ($Case -eq 'signature is not Valid') { $script:Sig.Status = 'HashMismatch' }
        if ($Case -eq 'signer is not Microsoft') { $script:Sig.Subject = 'CN=Contoso, O=Contoso Ltd' }
        Get-ToolFindings $exe 'arm64' | Should -Be $Expected
    }

    # The metadata peMachine must be the whole value ("\n" and other suffixes do not match) and the names are case-sensitive.
    It 'rejects metadata peMachine <Meta> for <Arch>' -ForEach @(
        @{ Arch = 'amd64'; Machine = 0x8664; Meta = "AMD64`n" }
        @{ Arch = 'amd64'; Machine = 0x8664; Meta = "0x8664`n" }
        @{ Arch = 'amd64'; Machine = 0x8664; Meta = "AMD64`r`n" }
        @{ Arch = 'amd64'; Machine = 0x8664; Meta = ' AMD64' }
        @{ Arch = 'amd64'; Machine = 0x8664; Meta = 'amd64' }
        @{ Arch = 'amd64'; Machine = 0x8664; Meta = 'Amd64' }
        @{ Arch = 'arm64'; Machine = 0xAA64; Meta = "ARM64`n" }
        @{ Arch = 'arm64'; Machine = 0xAA64; Meta = "0xAA64`n" }
        @{ Arch = 'arm64'; Machine = 0xAA64; Meta = 'arm64' }
        @{ Arch = 'arm64'; Machine = 0xAA64; Meta = 'Arm64' }
    ) {
        $exe = New-ToolFixture -Name 'notmyfaultc64a.exe' -Machine $Machine -PeMachine $Meta
        Get-ToolFindings $exe $Arch | Should -Be @("NotMyFault metadata.json peMachine is not $($Arch.ToUpperInvariant())")
    }

    It 'accepts metadata peMachine <Meta> for <Arch> (hex digits are case-insensitive)' -ForEach @(
        @{ Arch = 'amd64'; Machine = 0x8664; Meta = '0X8664' }
        @{ Arch = 'arm64'; Machine = 0xAA64; Meta = '0xaa64' }
    ) {
        $exe = New-ToolFixture -Name 'notmyfaultc64a.exe' -Machine $Machine -PeMachine $Meta
        Get-ToolFindings $exe $Arch | Should -BeNullOrEmpty
    }

    # The signer must have an O attribute equal to "Microsoft Corporation": not a prefix, not another attribute, and a
    # quoted comma does not start a new attribute.
    It 'rejects the signer subject <Subject>' -ForEach @(
        @{ Subject = 'CN=Microsoft Corporation, O=Microsoft Corporation Ltd' }
        @{ Subject = 'O=Microsoft Corporation Ltd' }
        @{ Subject = 'CN=Microsoft Corporation, O=Contoso' }
        @{ Subject = 'OU=Microsoft Corporation, O=Contoso' }
        @{ Subject = 'CN=O=Microsoft Corporation' }
        @{ Subject = 'CN="x, O=Microsoft Corporation", O=Contoso' }
        @{ Subject = 'O=microsoft corporation' }
        @{ Subject = 'O=Microsoft Corporation Inc' }
        @{ Subject = '' }
    ) {
        $script:Sig.Subject = $Subject
        $exe = New-ToolFixture -Name 'notmyfaultc64a.exe' -Machine 0xAA64 -PeMachine '0xAA64'
        Get-ToolFindings $exe 'arm64' | Should -Be @('NotMyFault is not signed by Microsoft')
    }

    It 'accepts the signer subject <Subject>' -ForEach @(
        @{ Subject = 'O=Microsoft Corporation' }
        @{ Subject = 'CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US' }
        @{ Subject = 'CN=x, O="Microsoft Corporation", C=US' }
    ) {
        $script:Sig.Subject = $Subject
        $exe = New-ToolFixture -Name 'notmyfaultc64a.exe' -Machine 0xAA64 -PeMachine '0xAA64'
        Get-ToolFindings $exe 'arm64' | Should -BeNullOrEmpty
    }

    It 'accepts the arm64 tool file name <Name> when the metadata matches' -ForEach @(
        @{ Name = 'notmyfault64a.exe' }
        @{ Name = 'notmyfaultc64a.exe' }
    ) {
        Get-ToolFindings (New-ToolFixture -Name $Name -Machine 0xAA64 -PeMachine '0xAA64') 'arm64' | Should -BeNullOrEmpty
    }

    It 'reports a missing arm64 tool and an unreadable PE header' {
        $missing = Join-Path $TestDrive 'nowhere\notmyfaultc64a.exe'
        Get-ToolFindings $missing 'arm64' | Should -Be @("NotMyFault is missing: $missing")
        $root = Join-Path $TestDrive ([guid]::NewGuid().ToString('n'))
        $junk = Join-Path $root 'notmyfault\notmyfaultc64a.exe'
        $null = New-Item -ItemType Directory -Path (Split-Path -Parent $junk) -Force
        [IO.File]::WriteAllBytes($junk, [byte[]](77, 90, 1, 2, 3))
        @{ exeName = 'notmyfaultc64a.exe'; exeSha256 = (Get-FileHash -LiteralPath $junk -Algorithm SHA256).Hash; peMachine = '0xAA64' } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $root 'notmyfault\metadata.json')
        Get-ToolFindings $junk 'arm64' | Should -Be @('NotMyFault PE header is unreadable: Not a PE file.')
    }

    It 'rejects the invalid -Architecture value <Value> on the tool check' -ForEach @(
        @{ Value = 'x86' }, @{ Value = 'arm' }, @{ Value = 'ia64' }, @{ Value = '' }
    ) {
        $exe = New-ToolFixture -Name 'notmyfaultc64.exe' -Machine 0x8664 -PeMachine '0x8664'
        { Get-ToolFindings $exe $Value } | Should -Throw -ExpectedMessage "*'Architecture'*does not belong to the set*amd64,arm64*"
    }
}

Describe 'Plan and capture test -Architecture, with the host debugger checked separately' {
    BeforeAll {
        function New-SyntheticPe([string]$Path, [uint16]$Machine) {
            $bytes = New-Object byte[] 0x90
            $bytes[0] = 0x4D; $bytes[1] = 0x5A
            [BitConverter]::GetBytes([int]0x80).CopyTo($bytes, 0x3C)
            $bytes[0x80] = 0x50; $bytes[0x81] = 0x45
            [BitConverter]::GetBytes($Machine).CopyTo($bytes, 0x84)
            $null = New-Item -ItemType Directory -Path (Split-Path -Parent $Path) -Force
            [IO.File]::WriteAllBytes($Path, $bytes)
        }
    }

    BeforeEach {
        $script:Def = New-CtsTestLab -VmCount 2
        $script:Def.labRoot = Join-Path $TestDrive ([guid]::NewGuid().ToString('n'))
        $script:Exe = Join-Path $script:Def.labRoot 'cache\notmyfault\18.0\notmyfaultc64a.exe'
        $script:Cdb = Join-Path $script:Def.labRoot 'dbg\cdb.exe'
        function Set-Tool([uint16]$Machine, [string]$PeMachine) {
            New-SyntheticPe -Path $script:Exe -Machine $Machine
            @{ exeName = 'notmyfaultc64a.exe'; exeSha256 = (Get-FileHash -LiteralPath $script:Exe -Algorithm SHA256).Hash; peMachine = $PeMachine } |
                ConvertTo-Json | Set-Content -LiteralPath (Join-Path (Split-Path -Parent (Split-Path -Parent $script:Exe)) 'metadata.json')
        }
        function Get-ToolAndDebuggerFindings($Architecture) {
            $plan = InModuleScope CtsReliability -Parameters @{ D = $script:Def; C = $script:Cred; N = $script:Exe; Dbg = $script:Cdb; A = $Architecture } {
                param($D, $C, $N, $Dbg, $A)
                $splat = @{ Definition = $D; Credential = $C; VMName = 'ctsRel-A'; NotMyFaultPath = $N; Stage = 'Prepare'; DebuggerPath = $Dbg }
                if ($null -ne $A) { $splat.Architecture = $A }
                Test-CtsBugcheckPlan @splat
            }
            @($plan.Findings | Where-Object { $_ -match 'NotMyFault|Debugger|-Architecture|host architecture' })
        }
        Use-DebuggerSeams 'amd64'
        Mock -ModuleName CtsReliability Test-CtsElevated { $true }
        Mock -ModuleName CtsReliability Get-VM { $null }
        Mock -ModuleName CtsReliability Get-AuthenticodeSignature {
            [pscustomobject]@{ Status = 'Valid'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=Microsoft Corporation, O=Microsoft Corporation' } }
        }
        New-SyntheticPe -Path $script:Cdb -Machine 0x8664
    }

    It 'plans the default (amd64) for an AMD64 tool and a host debugger' {
        Set-Tool 0x8664 '0x8664'
        Get-ToolAndDebuggerFindings $null | Should -BeNullOrEmpty
    }

    It 'plans amd64 explicitly for an AMD64 tool' {
        Set-Tool 0x8664 'AMD64'
        Get-ToolAndDebuggerFindings 'amd64' | Should -BeNullOrEmpty
    }

    It 'blocks the default plan for an ARM64 tool (default-amd64 regression)' {
        Set-Tool 0xAA64 '0xAA64'
        Get-ToolAndDebuggerFindings $null | Should -Be @('NotMyFault is not AMD64', 'NotMyFault metadata.json peMachine is not AMD64')
    }

    It 'plans arm64 on an ARM64 host for an ARM64 tool with the AMD64 (emulated) host debugger' {
        $script:HostArch = 'arm64'
        Set-Tool 0xAA64 '0xAA64'
        Get-ToolAndDebuggerFindings 'arm64' | Should -BeNullOrEmpty
    }

    It 'blocks an arm64 plan on an ARM64 host for an AMD64 tool' {
        $script:HostArch = 'arm64'
        Set-Tool 0x8664 '0x8664'
        Get-ToolAndDebuggerFindings 'arm64' | Should -Be @('NotMyFault is not ARM64', 'NotMyFault metadata.json peMachine is not ARM64')
    }

    # The debugger runs on the host: it is qualified against the host architecture (native, plus AMD64 emulated on
    # ARM64), separately from the tool, which follows -Architecture (equal to the host here).
    It 'on a <HostArch> host a <Debugger> debugger gives <Expected>' -ForEach @(
        @{ HostArch = 'amd64'; Arch = 'amd64'; Debugger = 'AMD64'; DebuggerMachine = 0x8664; Expected = @() }
        @{ HostArch = 'amd64'; Arch = 'amd64'; Debugger = 'ARM64'; DebuggerMachine = 0xAA64; Expected = @('Blocked: DebuggerUnavailable') }
        @{ HostArch = 'amd64'; Arch = 'amd64'; Debugger = 'x86'; DebuggerMachine = 0x14C; Expected = @('Blocked: DebuggerUnavailable') }
        @{ HostArch = 'arm64'; Arch = 'arm64'; Debugger = 'ARM64'; DebuggerMachine = 0xAA64; Expected = @() }
        @{ HostArch = 'arm64'; Arch = 'arm64'; Debugger = 'AMD64'; DebuggerMachine = 0x8664; Expected = @() }
        @{ HostArch = 'arm64'; Arch = 'arm64'; Debugger = 'x86'; DebuggerMachine = 0x14C; Expected = @('Blocked: DebuggerUnavailable') }
    ) {
        $script:HostArch = $HostArch
        if ($Arch -eq 'arm64') { Set-Tool 0xAA64 '0xAA64' } else { Set-Tool 0x8664 '0x8664' }
        New-SyntheticPe -Path $script:Cdb -Machine $DebuggerMachine
        Get-ToolAndDebuggerFindings $Arch | Should -Be $Expected
    }

    It 'blocks -Architecture <Arch> on a <HostArch> host (Hyper-V guests match the host), whatever the tool and debugger are' -ForEach @(
        @{ HostArch = 'amd64'; Arch = 'arm64'; Default = $false }
        @{ HostArch = 'arm64'; Arch = 'amd64'; Default = $false }
        @{ HostArch = 'arm64'; Arch = 'amd64'; Default = $true }
    ) {
        $script:HostArch = $HostArch
        if ($Arch -eq 'arm64') { Set-Tool 0xAA64 '0xAA64' } else { Set-Tool 0x8664 '0x8664' }
        $found = Get-ToolAndDebuggerFindings $(if ($Default) { $null } else { $Arch })
        $found | Should -Be @("-Architecture $Arch does not match the host architecture $HostArch (Hyper-V guests match the host)")
    }

    It 'blocks the plan with a host architecture finding and DebuggerUnavailable when the host architecture is unsupported' {
        $script:HostArch = 'unsupported'
        Set-Tool 0x8664 '0x8664'
        Get-ToolAndDebuggerFindings 'amd64' | Should -Be @('Host architecture is not supported', 'Blocked: DebuggerUnavailable')
    }

    It 'reports a missing debugger on an ARM64 host as DebuggerUnavailable and still checks the tool' {
        $script:HostArch = 'arm64'
        Set-Tool 0x8664 '0x8664'
        $script:Cdb = Join-Path $TestDrive 'missing\cdb.exe'
        Get-ToolAndDebuggerFindings 'arm64' | Should -Be @('NotMyFault is not ARM64', 'NotMyFault metadata.json peMachine is not ARM64', 'Blocked: DebuggerUnavailable')
    }

    It 'rejects the invalid -Architecture value <Value> on the plan' -ForEach @(@{ Value = 'x86' }, @{ Value = 'arm' }, @{ Value = '' }) {
        Set-Tool 0x8664 '0x8664'
        { Get-ToolAndDebuggerFindings $Value } | Should -Throw -ExpectedMessage "*'Architecture'*does not belong to the set*amd64,arm64*"
    }

    It 'passes -Architecture <Expected> from the capture test to the plan' -ForEach @(
        @{ Arguments = @{}; Expected = 'amd64' }
        @{ Arguments = @{ Architecture = 'amd64' }; Expected = 'amd64' }
        @{ Arguments = @{ Architecture = 'arm64' }; Expected = 'arm64' }
    ) {
        $script:Seen = $null
        Mock -ModuleName CtsReliability Test-CtsBugcheckPlan { $script:Seen = $Architecture; [pscustomobject]@{ Status = 'Blocked'; Findings = @('x'); Context = $null } }
        $r = Invoke-CtsBugcheckCaptureTest -Definition $script:Def -Credential $script:Cred -VMName 'ctsRel-A' -NotMyFaultPath $script:Exe -Stage Prepare -DebuggerPath $script:Cdb @Arguments
        $r.Applied | Should -BeFalse
        $script:Seen | Should -Be $Expected
    }

    It 'rejects the invalid -Architecture value <Value> on the capture test before planning' -ForEach @(@{ Value = 'x86' }, @{ Value = 'arm' }, @{ Value = '' }) {
        Mock -ModuleName CtsReliability Test-CtsBugcheckPlan { [pscustomobject]@{ Status = 'Ready'; Findings = @(); Context = $null } }
        { Invoke-CtsBugcheckCaptureTest -Definition $script:Def -Credential $script:Cred -VMName 'ctsRel-A' -NotMyFaultPath $script:Exe -Stage Prepare -Architecture $Value } |
            Should -Throw -ExpectedMessage "*'Architecture'*does not belong to the set*amd64,arm64*"
        Should -Invoke -ModuleName CtsReliability Test-CtsBugcheckPlan -Times 0 -Exactly
    }
}

Describe 'Default debugger candidates follow the host architecture' {
    BeforeEach {
        Use-DebuggerSeams 'amd64'
        $script:Examined = [Collections.Generic.List[string]]::new()
        $script:SignedProblems = @{}
        $script:PathProblems = @{}
        # Candidate paths do not exist on the test host, so the signature and path-trust checks are mocked per path.
        Mock -ModuleName CtsReliability Test-CtsBugcheckSignedBinary { $script:Examined.Add([string]$Path); if ($script:SignedProblems.ContainsKey($Path)) { $script:SignedProblems[$Path] } else { 'Debugger is not usable' } }
        Mock -ModuleName CtsReliability Test-CtsBugcheckTrustedPath { if ($script:PathProblems.ContainsKey($Path)) { $script:PathProblems[$Path] } }
        Mock -ModuleName CtsReliability Get-Item { [pscustomobject]@{ Length = 1234; VersionInfo = [pscustomobject]@{ FileVersion = '10.0.26100.1' } } }
        Mock -ModuleName CtsReliability Get-FileHash { [pscustomobject]@{ Hash = 'AB' * 32 } }
    }

    It 'a <HostArch> host examines <Expected> in order' -ForEach @(
        @{ HostArch = 'amd64'; Expected = @('C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe', 'C:\Debuggers\cdb.exe') }
        @{ HostArch = 'arm64'; Expected = @('C:\Program Files (x86)\Windows Kits\10\Debuggers\arm64\cdb.exe', 'C:\Debuggers\cdb.exe') }
    ) {
        $script:HostArch = $HostArch
        $found = InModuleScope CtsReliability { Resolve-CtsBugcheckDebugger }
        $found | Should -BeNullOrEmpty
        @($script:Examined) | Should -Be $Expected
    }

    It 'returns the first candidate that qualifies on an ARM64 host, with its length and SHA-256 for the launch-time check' {
        $script:HostArch = 'arm64'
        $kits = 'C:\Program Files (x86)\Windows Kits\10\Debuggers\arm64\cdb.exe'
        $script:SignedProblems[$kits] = @()
        $found = InModuleScope CtsReliability { Resolve-CtsBugcheckDebugger }
        $found.Path | Should -Be $kits
        $found.Length | Should -Be 1234
        $found.Sha256 | Should -Be ('AB' * 32)
        $found.FileVersion | Should -Be '10.0.26100.1'
        @($script:Examined) | Should -Be @($kits)
    }

    # A candidate whose directory or file a non-administrator can write is refused (F1); the next candidate is still tried.
    It 'on a <HostArch> host with <Case> returns <Winner>' -ForEach @(
        @{ HostArch = 'amd64'; Kits = 'qualifying'; Cdb = 'writable'; Case = 'a trusted Windows Kits cdb and a writable C:\Debuggers'; Winner = 'the Windows Kits cdb' }
        @{ HostArch = 'arm64'; Kits = 'qualifying'; Cdb = 'writable'; Case = 'a trusted Windows Kits cdb and a writable C:\Debuggers'; Winner = 'the Windows Kits cdb' }
        @{ HostArch = 'amd64'; Kits = 'missing'; Cdb = 'writable'; Case = 'no Windows Kits cdb and a writable C:\Debuggers'; Winner = 'no debugger' }
        @{ HostArch = 'arm64'; Kits = 'missing'; Cdb = 'writable'; Case = 'no Windows Kits cdb and a writable C:\Debuggers'; Winner = 'no debugger' }
        @{ HostArch = 'amd64'; Kits = 'writable'; Cdb = 'qualifying'; Case = 'a writable Windows Kits cdb and a trusted C:\Debuggers'; Winner = 'C:\Debuggers' }
        @{ HostArch = 'amd64'; Kits = 'writable'; Cdb = 'writable'; Case = 'both candidates writable'; Winner = 'no debugger' }
    ) {
        $script:HostArch = $HostArch
        $root = if ($HostArch -eq 'arm64') { 'arm64' } else { 'x64' }
        $kitsPath = "C:\Program Files (x86)\Windows Kits\10\Debuggers\$root\cdb.exe"
        $cdbPath = 'C:\Debuggers\cdb.exe'
        foreach ($c in @(@($kitsPath, $Kits), @($cdbPath, $Cdb))) {
            if ($c[1] -ne 'missing') { $script:SignedProblems[$c[0]] = @() }
            if ($c[1] -eq 'writable') { $script:PathProblems[$c[0]] = @("Debugger directory '$(Split-Path -Parent $c[0])' is writable by non-administrator S-1-5-11 (Modify)") }
        }
        $result = InModuleScope CtsReliability {
            $findings = [Collections.Generic.List[string]]::new()
            [pscustomobject]@{ Found = (Resolve-CtsBugcheckDebugger -Findings $findings); Findings = @($findings) }
        }
        $expectedPath = switch ($Winner) { 'the Windows Kits cdb' { $kitsPath } 'C:\Debuggers' { $cdbPath } default { $null } }
        $result.Found.Path | Should -Be $expectedPath
        if ($null -eq $expectedPath) {
            $expectedFindings = @(foreach ($c in @(@($kitsPath, $Kits), @($cdbPath, $Cdb))) {
                    if ($c[1] -eq 'writable') { "Blocked: DebuggerUntrusted Debugger directory '$(Split-Path -Parent $c[0])' is writable by non-administrator S-1-5-11 (Modify)" }
                })
            $result.Findings | Should -Be $expectedFindings
        }
        else { $result.Findings | Should -BeNullOrEmpty }
    }

    It 'examines no candidate when the host architecture is unsupported' {
        $script:HostArch = 'unsupported'
        $found = InModuleScope CtsReliability { Resolve-CtsBugcheckDebugger }
        $found | Should -BeNullOrEmpty
        @($script:Examined).Count | Should -Be 0
    }
}

Describe 'Guest architecture check in the plan' {
    BeforeEach {
        $script:Def = New-CtsTestLab -VmCount 2
        $script:Def.labRoot = Join-Path $TestDrive ([guid]::NewGuid().ToString('n'))
        $labDir = Join-Path $script:Def.labRoot 'lab'
        $null = New-Item -ItemType Directory -Path $labDir -Force
        $script:Exe = Join-Path $script:Def.labRoot 'cache\notmyfault\18.0\notmyfaultc64a.exe'
        $null = New-Item -ItemType Directory -Path (Split-Path -Parent $script:Exe) -Force
        $bytes = New-Object byte[] 0x90
        $bytes[0] = 0x4D; $bytes[1] = 0x5A
        [BitConverter]::GetBytes([int]0x80).CopyTo($bytes, 0x3C)
        $bytes[0x80] = 0x50; $bytes[0x81] = 0x45
        [BitConverter]::GetBytes([uint16]0xAA64).CopyTo($bytes, 0x84)
        [IO.File]::WriteAllBytes($script:Exe, $bytes)
        @{ exeName = 'notmyfaultc64a.exe'; exeSha256 = (Get-FileHash -LiteralPath $script:Exe -Algorithm SHA256).Hash; peMachine = '0xAA64' } |
            ConvertTo-Json | Set-Content -LiteralPath (Join-Path (Split-Path -Parent (Split-Path -Parent $script:Exe)) 'metadata.json')
        $script:Cdb = Join-Path $script:Def.labRoot 'dbg\cdb.exe'
        $null = New-Item -ItemType Directory -Path (Split-Path -Parent $script:Cdb) -Force
        $bytes2 = $bytes.Clone(); [BitConverter]::GetBytes([uint16]0x8664).CopyTo($bytes2, 0x84)
        [IO.File]::WriteAllBytes($script:Cdb, $bytes2)

        $script:GuestState = [pscustomobject]@{
            Guest = 'CTSREL-A'; TotalMemoryBytes = 4GB; SystemStartOptions = ' NOEXECUTE=OPTIN  NODEBUG'
            Defender = [pscustomobject]@{ RealTimeProtection = $true; MissingPaths = @(); MissingProcesses = @() }; DefenderError = $null
            DefenderLogState = [pscustomobject]@{ IsEnabled = $true; NewestRecordId = 500 }; DefenderLogError = $null; ThreatsError = $null
            Sysinternals = @(); ExeSha256 = $null
        }
        Use-DebuggerSeams 'arm64'
        Mock -ModuleName CtsReliability Test-CtsElevated { $true }
        Mock -ModuleName CtsReliability Get-VM { [pscustomobject]@{ Id = [guid]::NewGuid(); State = 'Running'; Heartbeat = 'OkApplicationsHealthy' } }
        Mock -ModuleName CtsReliability Test-CtsBugcheckCleanCheckpoint { }
        Mock -ModuleName CtsReliability Get-AuthenticodeSignature {
            [pscustomobject]@{ Status = 'Valid'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=Microsoft Corporation, O=Microsoft Corporation' } }
        }
        Mock -ModuleName CtsReliability New-CtsGuestSession { New-TestSession }
        Mock -ModuleName CtsReliability Remove-PSSession { }
        Mock -ModuleName CtsReliability Get-CtsPilotCrashCaptureSample { [pscustomobject]@{ Guest = 'CTSREL-A'; BootBeforeUtc = '2026-01-01T00:00:00Z' } }
        Mock -ModuleName CtsReliability Test-CtsPilotCrashCaptureSample { @() }
        Mock -ModuleName CtsReliability Get-CtsBugcheckGuestState { $script:GuestState }
        Mock -ModuleName CtsReliability Get-CtsBugcheckSpaceAdmission { [pscustomobject]@{ Findings = @() } }
        function Get-Findings($Architecture) {
            InModuleScope CtsReliability -Parameters @{ D = $script:Def; C = $script:Cred; N = $script:Exe; Dbg = $script:Cdb; A = $Architecture } {
                param($D, $C, $N, $Dbg, $A)
                $splat = @{ Definition = $D; Credential = $C; VMName = 'ctsRel-A'; NotMyFaultPath = $N; Stage = 'Prepare'; DebuggerPath = $Dbg }
                if ($null -ne $A) { $splat.Architecture = $A }
                $plan = Test-CtsBugcheckPlan @splat
                # A null plan must fail here, not read as "no findings".
                if ($null -eq $plan) { throw 'Test-CtsBugcheckPlan returned no plan.' }
                @($plan.Findings)
            }
        }
    }

    It 'is Ready for -Architecture arm64 on an ARM64 host when the guest reports arm64 (AMD64 host debugger)' {
        $script:GuestState | Add-Member -NotePropertyName ProcessorArchitecture -NotePropertyValue 'arm64'
        Get-Findings 'arm64' | Should -BeNullOrEmpty
    }

    # BS10: the ValidateSet is case-insensitive, so an uppercase value binds and must not fail late at the case-sensitive guest check.
    It 'is Ready for -Architecture <Arch> when the guest reports <Guest>' -ForEach @(
        @{ Arch = 'ARM64'; Guest = 'arm64'; HostArch = 'arm64' }
        @{ Arch = 'AMD64'; Guest = 'amd64'; HostArch = 'amd64' }
        @{ Arch = 'Amd64'; Guest = 'amd64'; HostArch = 'amd64' }
    ) {
        Use-DebuggerSeams $HostArch
        $script:GuestState | Add-Member -NotePropertyName ProcessorArchitecture -NotePropertyValue $Guest
        if ($Arch -ne 'ARM64') {
            $bytes = [IO.File]::ReadAllBytes($script:Exe)
            [BitConverter]::GetBytes([uint16]0x8664).CopyTo($bytes, 0x84)
            [IO.File]::WriteAllBytes($script:Exe, $bytes)
            @{ exeName = Split-Path -Leaf $script:Exe; exeSha256 = (Get-FileHash -LiteralPath $script:Exe -Algorithm SHA256).Hash; peMachine = '0x8664' } |
                ConvertTo-Json | Set-Content -LiteralPath (Join-Path (Split-Path -Parent (Split-Path -Parent $script:Exe)) 'metadata.json')
        }
        Get-Findings $Arch | Should -BeNullOrEmpty
    }

    It 'blocks -Architecture <Arch> when the guest reports <Guest>' -ForEach @(
        @{ Arch = 'arm64'; Guest = 'amd64' }
        @{ Arch = 'arm64'; Guest = 'other:5' }
        @{ Arch = 'arm64'; Guest = 'ARM64' }
        @{ Arch = 'arm64'; Guest = 'arm64 ' }
    ) {
        $script:GuestState | Add-Member -NotePropertyName ProcessorArchitecture -NotePropertyValue $Guest
        Get-Findings $Arch | Should -Be @("Guest architecture '$Guest' does not match -Architecture $Arch")
    }

    It 'blocks the default (amd64) plan when the guest reports arm64 (default-amd64 regression)' {
        Use-DebuggerSeams 'amd64'
        $script:GuestState | Add-Member -NotePropertyName ProcessorArchitecture -NotePropertyValue 'arm64'
        Get-Findings $null | Should -Contain "Guest architecture 'arm64' does not match -Architecture amd64"
    }

    It 'blocks with "Guest architecture was not reported" for -Architecture <Arch> when the guest state has no ProcessorArchitecture field' -ForEach @(@{ Arch = 'arm64' }, @{ Arch = 'amd64' }) {
        Use-DebuggerSeams $Arch
        $script:GuestState.PSObject.Properties.Name | Should -Not -Contain 'ProcessorArchitecture'
        Get-Findings $Arch | Should -Contain 'Guest architecture was not reported'
    }

    It 'blocks with "Guest architecture was not reported" when the field is <Case>' -ForEach @(@{ Case = 'null'; Value = $null }, @{ Case = 'empty'; Value = '' }) {
        $script:GuestState | Add-Member -NotePropertyName ProcessorArchitecture -NotePropertyValue $Value
        Get-Findings 'arm64' | Should -Be @('Guest architecture was not reported')
    }

    # The guest is untrusted: its value is rendered through Format-CtsMessageValue, so control, bidi and line-break
    # characters become \uXXXX escapes, and a long value is cut.
    It 'escapes a hostile guest architecture value in the finding' {
        $hostile = "arm64$([char]13)$([char]10)Blocked: none$([char]27)[31m$([char]0x202E)$([char]0x2028)"
        $script:GuestState | Add-Member -NotePropertyName ProcessorArchitecture -NotePropertyValue $hostile
        $found = @(Get-Findings 'arm64')
        $found.Count | Should -Be 1
        $found[0] | Should -BeExactly "Guest architecture 'arm64\u000d\u000aBlocked: none\u001b[31m\u202e\u2028' does not match -Architecture arm64"
        $found[0] | Should -Not -Match '[\x00-\x1F\x7F-\x9F\u2028\u2029\u202E]'
    }

    It 'cuts a very long guest architecture value in the finding' {
        $script:GuestState | Add-Member -NotePropertyName ProcessorArchitecture -NotePropertyValue ('x' * 500)
        $found = @(Get-Findings 'arm64')
        $found.Count | Should -Be 1
        $found[0] | Should -BeExactly "Guest architecture '$('x' * 80)...' does not match -Architecture arm64"
    }
}

Describe 'Guest state script reports the guest processor architecture' {
    BeforeEach {
        Mock Get-CimInstance {
            if ($ClassName -eq 'Win32_Processor') { [pscustomobject]@{ Architecture = $script:CpuArchitecture } }
            elseif ($ClassName -eq 'Win32_ComputerSystem') { [pscustomobject]@{ TotalPhysicalMemory = 4GB } }
        }
        Mock Get-ItemProperty { [pscustomobject]@{ SystemStartOptions = ' NODEBUG' } }
        Mock Get-MpComputerStatus { throw 'unavailable' }
        Mock Get-MpPreference { throw 'unavailable' }
        Mock Get-WinEvent { throw 'unavailable' }
        Mock Get-MpThreatDetection { }
        Mock Test-Path { $false }
    }

    It 'maps Win32_Processor.Architecture <Code> to <Expected>' -ForEach @(
        @{ Code = 9; Expected = 'amd64' }
        @{ Code = 12; Expected = 'arm64' }
    ) {
        $script:CpuArchitecture = $Code
        $sb = InModuleScope CtsReliability { $script:CtsBugcheckGuestStateScript }
        $state = & ([scriptblock]::Create($sb.ToString())) @() @() $null $null $null 'Microsoft-Windows-Windows Defender/Operational'
        $state.ProcessorArchitecture | Should -Be $Expected
    }
}

# S17-F1: the debugger runs elevated on the host, so neither it nor its directory may be changeable by a non-administrator.
# The real files are synthetic PEs in TestDrive; the ACL read (Get-CtsBugcheckPathAcl) is the mocked seam.
Describe 'Debugger path trust (ACL, owner, reparse point)' {
    BeforeAll {
        function New-AclWith([object[]]$Extra = @(), [string]$Owner = 'S-1-5-32-544') {
            New-Acl -Owner $Owner -Rules (@((New-TrustedAcl).Rules) + @($Extra))
        }
        function Get-Verdict([string]$Path) {
            InModuleScope CtsReliability -Parameters @{ P = $Path } {
                param($P)
                $findings = [Collections.Generic.List[string]]::new()
                [pscustomobject]@{ Found = (Resolve-CtsBugcheckDebugger -DebuggerPath $P -Findings $findings); Findings = @($findings) }
            }
        }
    }

    BeforeEach {
        Use-DebuggerSeams 'amd64'
        Mock -ModuleName CtsReliability Get-AuthenticodeSignature {
            [pscustomobject]@{ Status = 'Valid'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US' } }
        }
        $script:Cdb = Join-Path $TestDrive "$([guid]::NewGuid().ToString('n'))\dbg\cdb.exe"
        New-SyntheticPe -Path $script:Cdb -Machine 0x8664
        $script:File = [IO.Path]::GetFullPath($script:Cdb)
        $script:Dir = Split-Path -Parent $script:File
    }

    It 'accepts a debugger whose directory and file are owned and writable only by SYSTEM, Administrators and TrustedInstaller, and checks both' {
        $v = Get-Verdict $script:Cdb
        $v.Findings | Should -BeNullOrEmpty
        $v.Found.Path | Should -Be $script:Cdb
        @($script:AclCalls) | Should -Contain $script:Dir
        @($script:AclCalls) | Should -Contain $script:File
    }

    It 'records the length and SHA-256 of the accepted debugger for the launch-time check' {
        $v = Get-Verdict $script:Cdb
        $v.Found.Length | Should -Be ([IO.FileInfo]::new($script:File).Length)
        $v.Found.Sha256 | Should -Be (Get-FileHash -LiteralPath $script:File -Algorithm SHA256).Hash
    }

    It 'accepts <Owner> as the owner of the directory and the file' -ForEach @(
        @{ Owner = 'S-1-5-18' }, @{ Owner = 'S-1-5-32-544' }, @{ Owner = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464' }
    ) {
        $script:AclMap[$script:Dir] = New-AclWith -Owner $Owner
        $script:AclMap[$script:File] = New-AclWith -Owner $Owner
        (Get-Verdict $script:Cdb).Found.Path | Should -Be $script:Cdb
    }

    It 'accepts read-only, denied and inherit-only access for non-administrators on <Target>' -ForEach @(@{ Target = 'Dir' }, @{ Target = 'File' }) {
        $extra = @(
            (New-AclRule $script:Sids.Users $script:Rights.ReadAndExecute), (New-AclRule $script:Sids.Everyone $script:Rights.ReadAndExecute)
            (New-AclRule $script:Sids.CurrentUser $script:Rights.ReadAndExecute), (New-AclRule $script:Sids.Other 0x1)
            (New-AclRule $script:Sids.Users $script:Rights.FullControl -Allow $false)
            (New-AclRule $script:Sids.AuthUsers $script:Rights.Modify -InheritOnly $true)
        )
        $script:AclMap[$(if ($Target -eq 'Dir') { $script:Dir } else { $script:File })] = New-AclWith $extra
        $v = Get-Verdict $script:Cdb
        $v.Findings | Should -BeNullOrEmpty
        $v.Found.Path | Should -Be $script:Cdb
    }

    It 'refuses a debugger <Kind> that <Principal> can change by <Right>' -ForEach @(
        foreach ($kind in 'directory', 'file') {
            @{ Kind = $kind; Principal = 'Users'; Right = 'Modify'; Bits = 0x1301BF }
            @{ Kind = $kind; Principal = 'AuthUsers'; Right = 'Modify'; Bits = 0x1301BF }
            @{ Kind = $kind; Principal = 'Everyone'; Right = 'FullControl'; Bits = 0x1F01FF }
            @{ Kind = $kind; Principal = 'CurrentUser'; Right = 'FullControl'; Bits = 0x1F01FF }
            @{ Kind = $kind; Principal = 'Other'; Right = 'Modify'; Bits = 0x1301BF }
        }
        foreach ($right in @(@('WriteData', 0x2), @('AppendData', 0x4), @('DeleteSubdirectoriesAndFiles', 0x40), @('Delete', 0x10000), @('ChangePermissions', 0x40000),
                @('TakeOwnership', 0x80000))) {
            @{ Kind = 'directory'; Principal = 'Users'; Right = $right[0]; Bits = $right[1] }
            @{ Kind = 'file'; Principal = 'Users'; Right = $right[0]; Bits = $right[1] }
        }
    ) {
        $sid = $script:Sids[$Principal]
        $script:AclMap[$(if ($Kind -eq 'directory') { $script:Dir } else { $script:File })] = New-AclWith @(New-AclRule $sid $Bits)
        $v = Get-Verdict $script:Cdb
        $v.Found | Should -BeNullOrEmpty
        @($v.Findings).Count | Should -Be 1
        $v.Findings[0] | Should -BeLike "Blocked: DebuggerUntrusted Debugger $Kind '*' is writable by non-administrator $sid *"
    }

    # Generic bits are not FileSystemRights members, so the finding text cannot name them; the debugger must still not qualify.
    It 'never accepts a debugger <Kind> that Users hold <Right> on' -ForEach @(
        @{ Kind = 'directory'; Right = 'GenericAll'; Bits = 0x10000000 }, @{ Kind = 'file'; Right = 'GenericAll'; Bits = 0x10000000 }
        @{ Kind = 'directory'; Right = 'GenericWrite'; Bits = 0x40000000 }, @{ Kind = 'file'; Right = 'GenericWrite'; Bits = 0x40000000 }
    ) {
        $script:AclMap[$(if ($Kind -eq 'directory') { $script:Dir } else { $script:File })] = New-AclWith @(New-AclRule $script:Sids.Users $Bits)
        { $script:Accepted = (Get-Verdict $script:Cdb).Found } | Should -Not -Throw
        $script:Accepted | Should -BeNullOrEmpty
    }

    It 'reports both the directory and the file when each is writable by non-administrators' {
        $script:AclMap[$script:Dir] = New-AclWith @(New-AclRule $script:Sids.Users $script:Rights.Modify)
        $script:AclMap[$script:File] = New-AclWith @(New-AclRule $script:Sids.Everyone $script:Rights.WriteData)
        $v = Get-Verdict $script:Cdb
        $v.Found | Should -BeNullOrEmpty
        @($v.Findings).Count | Should -Be 2
        $v.Findings[0] | Should -BeLike "Blocked: DebuggerUntrusted Debugger directory '*' is writable by non-administrator $($script:Sids.Users) *"
        $v.Findings[1] | Should -BeLike "Blocked: DebuggerUntrusted Debugger file '*' is writable by non-administrator $($script:Sids.Everyone) *"
    }

    It 'refuses a debugger <Kind> owned by <Owner>' -ForEach @(
        foreach ($kind in 'directory', 'file') {
            @{ Kind = $kind; Owner = 'Users' }
            @{ Kind = $kind; Owner = 'CurrentUser' }
            @{ Kind = $kind; Owner = 'Other' }
        }
    ) {
        $sid = $script:Sids[$Owner]
        $script:AclMap[$(if ($Kind -eq 'directory') { $script:Dir } else { $script:File })] = New-AclWith -Owner $sid
        $v = Get-Verdict $script:Cdb
        $v.Found | Should -BeNullOrEmpty
        @($v.Findings).Count | Should -Be 1
        $v.Findings[0] | Should -BeLike "Blocked: DebuggerUntrusted Debugger $Kind '*' is owned by non-administrator '$sid'"
    }

    It 'refuses a debugger <Kind> with no readable owner' -ForEach @(@{ Kind = 'directory' }, @{ Kind = 'file' }) {
        $script:AclMap[$(if ($Kind -eq 'directory') { $script:Dir } else { $script:File })] = New-Acl -Owner '' -Rules (New-TrustedAcl).Rules
        $v = Get-Verdict $script:Cdb
        $v.Found | Should -BeNullOrEmpty
        @($v.Findings) | Should -HaveCount 1
        $v.Findings[0] | Should -BeLike "Blocked: DebuggerUntrusted Debugger $Kind '*' is owned by non-administrator ''"
    }

    It 'fails closed when the ACL of the <Kind> cannot be read' -ForEach @(@{ Kind = 'directory' }, @{ Kind = 'file' }) {
        $script:AclMap[$(if ($Kind -eq 'directory') { $script:Dir } else { $script:File })] = 'Access is denied.'
        $v = Get-Verdict $script:Cdb
        $v.Found | Should -BeNullOrEmpty
        @($v.Findings) | Should -HaveCount 1
        $v.Findings[0] | Should -BeLike "Blocked: DebuggerUntrusted Debugger $Kind '*' ACL is unreadable: Access is denied."
    }

    It 'refuses a debugger reached through a junction (the directory is a reparse point)' {
        $link = Join-Path $TestDrive "link-$([guid]::NewGuid().ToString('n'))"
        $null = New-Item -ItemType Junction -Path $link -Target $script:Dir
        try {
            $v = Get-Verdict (Join-Path $link 'cdb.exe')
            $v.Found | Should -BeNullOrEmpty
            @($v.Findings) | Should -HaveCount 1
            $v.Findings[0] | Should -BeLike "Blocked: DebuggerUntrusted Debugger directory '*' is a reparse point"
        }
        finally { [IO.Directory]::Delete($link) }
    }

    It 'refuses a debugger that is a symbolic link (the file is a reparse point)' {
        $linkDir = Join-Path $TestDrive "linkdir-$([guid]::NewGuid().ToString('n'))"
        $null = New-Item -ItemType Directory -Path $linkDir
        $link = Join-Path $linkDir 'cdb.exe'
        try { $null = New-Item -ItemType SymbolicLink -Path $link -Target $script:File -ErrorAction Stop }
        catch { Set-ItResult -Skipped -Because "symbolic links cannot be created here: $($_.Exception.Message)"; return }
        $v = Get-Verdict $link
        $v.Found | Should -BeNullOrEmpty
        @($v.Findings) | Should -HaveCount 1
        $v.Findings[0] | Should -BeLike "Blocked: DebuggerUntrusted Debugger file '*' is a reparse point"
    }

    It 'blocks the plan with the untrusted finding and DebuggerUnavailable for an explicit -DebuggerPath' {
        $def = New-CtsTestLab -VmCount 2
        $def.labRoot = Join-Path $TestDrive ([guid]::NewGuid().ToString('n'))
        Mock -ModuleName CtsReliability Test-CtsElevated { $true }
        Mock -ModuleName CtsReliability Get-VM { $null }
        $script:AclMap[$script:Dir] = New-AclWith @(New-AclRule $script:Sids.AuthUsers $script:Rights.Modify)
        $plan = InModuleScope CtsReliability -Parameters @{ D = $def; C = $script:Cred; Dbg = $script:Cdb } {
            param($D, $C, $Dbg)
            Test-CtsBugcheckPlan -Definition $D -Credential $C -VMName 'ctsRel-A' -NotMyFaultPath 'C:\nowhere\notmyfault.exe' -Stage Prepare -DebuggerPath $Dbg
        }
        $plan.Status | Should -Be 'Blocked'
        $debuggerFindings = @($plan.Findings | Where-Object { $_ -like '*Debugger*' })
        $debuggerFindings | Should -HaveCount 2
        $debuggerFindings[0] | Should -BeLike "Blocked: DebuggerUntrusted Debugger directory '*' is writable by non-administrator $($script:Sids.AuthUsers) *"
        $debuggerFindings[1] | Should -Be 'Blocked: DebuggerUnavailable'
        $plan.Context.Debugger | Should -BeNullOrEmpty
    }
}

# S17-F2/F3: the launch re-checks the debugger against the plan-time record while holding the file open, and never
# starts a debugger it rejects.
Describe 'Debugger launch re-validation' {
    BeforeEach {
        Use-DebuggerSeams 'amd64'
        $script:Sig = @{ Status = 'Valid'; Subject = 'CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US' }
        Mock -ModuleName CtsReliability Get-AuthenticodeSignature {
            [pscustomobject]@{ Status = $script:Sig.Status; SignerCertificate = [pscustomobject]@{ Subject = $script:Sig.Subject } }
        }
        $script:Probe = $null
        Mock -ModuleName CtsReliability Start-Process {
            # What another process could do to the debugger exe while it runs.
            $probe = [ordered]@{ WriteBlocked = $false; DeleteBlocked = $false; ReadAllowed = $false }
            try { [IO.File]::Open($FilePath, [IO.FileMode]::Open, [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite).Dispose() } catch [IO.IOException] { $probe.WriteBlocked = $true }
            try { [IO.File]::Delete($FilePath) } catch { $probe.DeleteBlocked = $true }
            try { [IO.File]::Open($FilePath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read).Dispose(); $probe.ReadAllowed = $true } catch { }
            $script:Probe = $probe
            [IO.File]::WriteAllText($RedirectStandardOutput, $script:RealCdb)
            New-FakeProcess -Exits @($true)
        }
        $script:Cdb = Join-Path $TestDrive "$([guid]::NewGuid().ToString('n'))\dbg\cdb.exe"
        New-SyntheticPe -Path $script:Cdb -Machine 0x8664
        $script:File = [IO.Path]::GetFullPath($script:Cdb)
        $script:Dir = Split-Path -Parent $script:File
        $script:Evidence = Join-Path $TestDrive "evidence-$([guid]::NewGuid().ToString('n'))"
        $null = New-Item -ItemType Directory -Path $script:Evidence
        # The plan-time record, as Resolve-CtsBugcheckDebugger returns it.
        $script:Expected = InModuleScope CtsReliability -Parameters @{ P = $script:Cdb } { param($P) Resolve-CtsBugcheckDebugger -DebuggerPath $P }
        function Invoke-Launch($Expected = $script:Expected) {
            InModuleScope CtsReliability -Parameters @{ P = $script:Cdb; E = $script:Evidence; X = $Expected } {
                param($P, $E, $X)
                Invoke-CtsBugcheckDebugger -DebuggerPath $P -DumpPath 'C:\x y\MEMORY.DMP' -EvidenceDirectory $E -TimeoutSeconds 5 -Expected $X
            }
        }
    }

    It 'starts the unchanged debugger once, holding it open read-shared (no write, no delete) while it runs, and releases it after' {
        $script:Expected | Should -Not -BeNullOrEmpty
        $r = Invoke-Launch
        $r.Rejected | Should -BeFalse -Because 'a debugger that passes is not rejected'
        $r.TimedOut | Should -BeFalse
        $r.Parsed.Kind | Should -Not -BeNullOrEmpty
        Should -Invoke -ModuleName CtsReliability Start-Process -Times 1 -Exactly -ParameterFilter { $FilePath -eq $script:Cdb }
        $script:Probe.WriteBlocked | Should -BeTrue -Because 'a writer would let the exe be replaced after validation'
        $script:Probe.DeleteBlocked | Should -BeTrue
        $script:Probe.ReadAllowed | Should -BeTrue
        { [IO.File]::Open($script:File, [IO.FileMode]::Open, [IO.FileAccess]::Write, [IO.FileShare]::None).Dispose() } | Should -Not -Throw
    }

    It 'rejects the launch without starting a process when <Case>' -ForEach @(
        @{ Case = 'the file grew after the plan'; Finding = 'Debugger changed since the plan (length or SHA-256 differs)' }
        @{ Case = 'the file was replaced by one of the same length'; Finding = 'Debugger changed since the plan (length or SHA-256 differs)' }
        @{ Case = 'the plan record has another length'; Finding = 'Debugger changed since the plan (length or SHA-256 differs)' }
        @{ Case = 'the plan record has another SHA-256'; Finding = 'Debugger changed since the plan (length or SHA-256 differs)' }
        @{ Case = 'the signature is no longer valid'; Finding = 'Debugger signature is HashMismatch' }
        @{ Case = 'the signer is no longer Microsoft'; Finding = 'Debugger is not signed by Microsoft' }
        @{ Case = 'the PE machine is no longer a host machine'; Finding = 'Debugger is not AMD64' }
        @{ Case = 'the directory became writable by Authenticated Users'; Finding = 'Blocked: DebuggerUntrusted Debugger directory ''*'' is writable by non-administrator S-1-5-11 *' }
        @{ Case = 'the file became writable by Users'; Finding = 'Blocked: DebuggerUntrusted Debugger file ''*'' is writable by non-administrator S-1-5-32-545 *' }
        @{ Case = 'the directory owner changed'; Finding = 'Blocked: DebuggerUntrusted Debugger directory ''*'' is owned by non-administrator *' }
        @{ Case = 'the host architecture is unsupported'; Finding = 'Debugger host architecture is not supported' }
    ) {
        $expected = $script:Expected
        switch ($Case) {
            'the file grew after the plan' { [IO.File]::AppendAllText($script:File, 'x') }
            'the file was replaced by one of the same length' { New-SyntheticPe -Path $script:Cdb -Machine 0x8664 -Filler 1 }
            'the plan record has another length' { $expected = [pscustomobject]@{ Path = $script:Cdb; Length = $script:Expected.Length + 1; Sha256 = $script:Expected.Sha256 } }
            'the plan record has another SHA-256' { $expected = [pscustomobject]@{ Path = $script:Cdb; Length = $script:Expected.Length; Sha256 = '0' * 64 } }
            'the signature is no longer valid' { $script:Sig.Status = 'HashMismatch' }
            'the signer is no longer Microsoft' { $script:Sig.Subject = 'CN=Contoso, O=Contoso Ltd' }
            'the PE machine is no longer a host machine' { New-SyntheticPe -Path $script:Cdb -Machine 0x14C }
            'the directory became writable by Authenticated Users' { $script:AclMap[$script:Dir] = New-Acl -Rules @((New-TrustedAcl).Rules + (New-AclRule $script:Sids.AuthUsers $script:Rights.Modify)) }
            'the file became writable by Users' { $script:AclMap[$script:File] = New-Acl -Rules @((New-TrustedAcl).Rules + (New-AclRule $script:Sids.Users $script:Rights.WriteData)) }
            'the directory owner changed' { $script:AclMap[$script:Dir] = New-Acl -Owner $script:Sids.Other -Rules (New-TrustedAcl).Rules }
            'the host architecture is unsupported' { $script:HostArch = 'unsupported' }
        }
        $r = Invoke-Launch $expected
        $r.Rejected | Should -BeTrue
        $r.TimedOut | Should -BeFalse
        $r.Parsed | Should -BeNullOrEmpty
        $r.OutputPath | Should -BeLike '*cdb-output.txt'
        @($r.Findings) | Should -HaveCount 1
        $r.Findings[0] | Should -BeLike $Finding
        Should -Invoke -ModuleName CtsReliability Start-Process -Times 0 -Exactly
        Test-Path -LiteralPath $r.OutputPath | Should -BeFalse
        { [IO.File]::Open($script:File, [IO.FileMode]::Open, [IO.FileAccess]::Write, [IO.FileShare]::None).Dispose() } | Should -Not -Throw -Because 'a rejected launch releases its handle'
    }

    It 'rejects a debugger that has been deleted since the plan, without starting a process' {
        Remove-Item -LiteralPath $script:File
        $r = Invoke-Launch
        $r.Rejected | Should -BeTrue
        @($r.Findings) | Should -HaveCount 1
        $r.Findings[0] | Should -BeLike 'Debugger cannot be opened for validation: *'
        Should -Invoke -ModuleName CtsReliability Start-Process -Times 0 -Exactly
    }

    It 'rejects a debugger that another handle has open for writing, without starting a process' {
        $writer = [IO.File]::Open($script:File, [IO.FileMode]::Open, [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite)
        try { $r = Invoke-Launch }
        finally { $writer.Dispose() }
        $r.Rejected | Should -BeTrue
        $r.Findings[0] | Should -BeLike 'Debugger cannot be opened for validation: *'
        Should -Invoke -ModuleName CtsReliability Start-Process -Times 0 -Exactly
    }

    It 'rejects a debugger swapped between the plan and the launch for a real plan record (Resolve, then swap, then launch)' {
        $script:Expected.Length | Should -BeGreaterThan 0
        [IO.File]::WriteAllBytes($script:File, [byte[]](77, 90))
        $r = Invoke-Launch
        $r.Rejected | Should -BeTrue
        @($r.Findings) | Should -Contain 'Debugger PE header is unreadable: Not a PE file.'
        Should -Invoke -ModuleName CtsReliability Start-Process -Times 0 -Exactly
    }
}
