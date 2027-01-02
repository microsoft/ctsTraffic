#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
# Fail-closed trust checks for files elevated code reads from the lab root (SEC-FINAL-01) and the MSI re-hash before
# install. ACLs are mocked at Get-CtsBugcheckPathAcl; reparse points are real junctions in TestDrive.

BeforeAll {
    Import-Module (Join-Path (Split-Path $PSScriptRoot -Parent) 'CtsReliability.psm1') -Force
    . (Join-Path $PSScriptRoot 'CtsTestLab.Fixture.ps1')
    $script:LabJson = Get-Content -LiteralPath (Join-Path (Split-Path $PSScriptRoot -Parent) 'lab.v1.json') -Raw
    $script:Arch = InModuleScope CtsReliability { Get-CtsHostArchitecture }

    function New-Root { $p = Join-Path $TestDrive ([guid]::NewGuid().ToString('N')); $null = New-Item -ItemType Directory -Path $p; $p }
    function New-File([string]$Path, [string]$Content = 'x') {
        $null = New-Item -ItemType Directory -Path (Split-Path -Parent $Path) -Force
        [IO.File]::WriteAllText($Path, $Content)
        $Path
    }
    function New-Definition([string]$Root) { $d = New-CtsTestLab -VmCount 2; $d.labRoot = $Root; $d }
    function Invoke-Trust([string]$Root, [string]$Path) {
        InModuleScope CtsReliability -Parameters @{ R = $Root; P = $Path } { param($R, $P) Assert-CtsLabPathTrusted -Root $R -Path $P }
    }
    # Marks one item as untrusted in the mocked ACL read.
    function Set-Untrusted([string]$Path, [string]$How = 'writer') { $script:Bad[$Path] = $How }
    function New-CacheEntry([string]$Cache, [string]$FileName = 'dbg_arm64.msi', [string]$Content = 'msi bytes') {
        $msi = New-File (Join-Path $Cache 'arm64\10.0.1.1\dbg_arm64.msi') $Content
        $sha = (Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash
        $json = @{ productVersion = '10.0.1.1'; fileName = $FileName; sha256 = $sha; productName = 'Debugging Tools (test)' } | ConvertTo-Json
        $pointer = New-File (Join-Path $Cache 'arm64\current.json') $json
        [pscustomobject]@{ Msi = $msi; Pointer = $pointer; Sha256 = $sha }
    }
}

BeforeAll {
    function Use-AclMock {
        $script:Bad = @{}
        $script:Checked = [Collections.Generic.List[string]]::new()
        Mock -ModuleName CtsReliability Get-CtsBugcheckPathAcl {
            $script:Checked.Add($Path)
            $how = $script:Bad[$Path]
            if ($how -ceq 'unreadable') { throw 'access denied (test)' }
            $owner = if ($how -ceq 'owner') { 'S-1-5-21-1-2-3-1001' } else { 'S-1-5-32-544' }
            $rules = @([pscustomobject]@{ Sid = 'S-1-5-32-545'; Allow = $true; Rights = 0x1200A9; InheritOnly = $false })
            if ($how -ceq 'writer') { $rules += [pscustomobject]@{ Sid = 'S-1-5-32-545'; Allow = $true; Rights = 0x2; InheritOnly = $false } }
            [pscustomobject]@{ OwnerSid = $owner; Rules = $rules }
        }
    }
}

Describe 'Assert-CtsLabPathTrusted' {
    BeforeEach {
        Use-AclMock
        $script:Root = New-Root
        $script:File = New-File (Join-Path $script:Root 'sub\f.json')
    }

    It 'accepts a trusted chain and checks the root, each parent and the file' {
        { Invoke-Trust $script:Root $script:File } | Should -Not -Throw
        @($script:Checked) | Should -Be @($script:Root, (Join-Path $script:Root 'sub'), $script:File)
    }

    It 'refuses <How> on the <Level>' -ForEach @(
        foreach ($level in 'root', 'parent directory', 'file') {
            @{ Level = $level; How = 'writer'; Expect = 'is writable by non-administrator S-1-5-32-545' }
            @{ Level = $level; How = 'owner'; Expect = 'is owned by non-administrator' }
        }
        @{ Level = 'file'; How = 'unreadable'; Expect = 'cannot be checked' }
    ) {
        $item = @{ root = $script:Root; 'parent directory' = (Join-Path $script:Root 'sub'); file = $script:File }[$Level]
        Set-Untrusted $item $How
        { Invoke-Trust $script:Root $script:File } | Should -Throw "*Untrusted lab path '$item' $Expect*"
    }

    It 'refuses a reparse point in the parent chain' {
        $target = New-Root
        $null = New-File (Join-Path $target 'f.json')
        $link = Join-Path $script:Root 'link'
        $null = New-Item -ItemType Junction -Path $link -Target $target
        try { { Invoke-Trust $script:Root (Join-Path $link 'f.json') } | Should -Throw "*'$link' is a reparse point*" }
        finally { [IO.Directory]::Delete($link) }
    }

    It 'checks the parent directory of a path outside the root' {
        $other = New-Root
        $file = New-File (Join-Path $other 'f.json')
        Set-Untrusted $other
        { Invoke-Trust $script:Root $file } | Should -Throw "*'$other' is writable*"
    }

    It 'does not create a missing lab root without elevation' {
        $missing = Join-Path (New-Root) 'lab'
        Mock -ModuleName CtsReliability Test-CtsElevated { $false }
        & (Get-Module CtsReliability) { $script:CtsLabExtraTrustedSids = @() }
        try {
            { InModuleScope CtsReliability -Parameters @{ R = $missing } { param($R) Initialize-CtsLabRoot -Root $R } } |
                Should -Throw '*does not exist. Create it from an elevated*'
            Test-Path -LiteralPath $missing | Should -BeFalse
        }
        finally { Enable-CtsTestLabRootTrust }
    }
}

Describe 'Lab root consumers fail closed' {
    BeforeEach {
        Use-AclMock
        $script:Root = New-Root
        $script:Def = New-Definition $script:Root
    }

    It 'Get-CtsLabDefinition refuses an untrusted <Level> for lab.local.json' -ForEach @(
        @{ Level = 'file' }, @{ Level = 'root' }
    ) {
        $labFile = Join-Path (New-Root) 'lab.json'
        $json = $script:LabJson | ConvertFrom-Json
        $json.labRoot = $script:Root
        [IO.File]::WriteAllText($labFile, ($json | ConvertTo-Json -Depth 10))
        $local = New-File (Join-Path $script:Root 'lab.local.json') '{ "vm": { "memoryGB": 4 } }'
        (Get-CtsLabDefinition -Path $labFile).vm.memoryGB | Should -Be 4
        Set-Untrusted $(if ($Level -eq 'root') { $script:Root } else { $local })
        { Get-CtsLabDefinition -Path $labFile } | Should -Throw '*Untrusted lab path*'
    }

    It 'Set-CtsLocalConfig does not read or rewrite an untrusted lab.local.json' {
        $local = New-File (Join-Path $script:Root 'lab.local.json') '{ "vm": { "memoryGB": 4 } }'
        Set-Untrusted $local
        { Set-CtsLocalConfig -Definition $script:Def -LocalPath $local -DebuggerSourceArm64 '\\server.example\s\a.msi' -Apply } |
            Should -Throw '*Untrusted lab path*'
        Get-Content -LiteralPath $local -Raw | Should -BeExactly '{ "vm": { "memoryGB": 4 } }'
    }

    It 'Set-CtsLocalConfig does not write a new file under an untrusted lab root' {
        $local = Join-Path $script:Root 'lab.local.json'
        Set-Untrusted $script:Root
        { Set-CtsLocalConfig -Definition $script:Def -LocalPath $local -DebuggerSourceArm64 '\\server.example\s\a.msi' -Apply } |
            Should -Throw '*Untrusted lab path*'
        Test-Path -LiteralPath $local | Should -BeFalse
    }

    It 'debugger cache refuses an untrusted <Level>' -ForEach @(
        @{ Level = 'pointer' }, @{ Level = 'msi' }, @{ Level = 'version directory' }, @{ Level = 'lab root' }
    ) {
        $entry = New-CacheEntry (Join-Path $script:Root 'cache\dbg')
        (InModuleScope CtsReliability -Parameters @{ D = $script:Def } { param($D) Get-CtsDebuggerCacheEntry -Definition $D -Architecture arm64 }).msiPath | Should -Be $entry.Msi
        Set-Untrusted @{ pointer = $entry.Pointer; msi = $entry.Msi; 'version directory' = (Split-Path $entry.Msi); 'lab root' = $script:Root }[$Level]
        { InModuleScope CtsReliability -Parameters @{ D = $script:Def } { param($D) Get-CtsDebuggerCacheEntry -Definition $D -Architecture arm64 } } |
            Should -Throw '*Untrusted lab path*'
    }

    It 'debugger cache rejects a pointer whose fileName leaves the version directory' {
        $null = New-CacheEntry (Join-Path $script:Root 'cache\dbg') -FileName '..\10.0.1.1\dbg_arm64.msi'
        { InModuleScope CtsReliability -Parameters @{ D = $script:Def } { param($D) Get-CtsDebuggerCacheEntry -Definition $D -Architecture arm64 } } |
            Should -Throw '*invalid productVersion, fileName or sha256*'
    }

    It 'passes the pinned hash to the guest install' {
        $entry = New-CacheEntry (Join-Path $script:Root 'cache\dbg')
        $guest = [pscustomobject]@{ VMName = 'ctsRel-A'; Channel = 'Direct'; Target = 'ctsRel-A'; Session = $null; LogPath = $null }
        Mock -ModuleName CtsReliability Copy-CtsToGuest { }
        Mock -ModuleName CtsReliability Copy-CtsFromGuest { }
        Mock -ModuleName CtsReliability Invoke-CtsGuestCommand { @{ installedVersion = $null; tools = @{}; exitCode = 0 } }
        $null = Install-CtsDebuggerPackage -Definition $script:Def -Architecture arm64 -GuestSession $guest
        Should -Invoke -ModuleName CtsReliability Invoke-CtsGuestCommand -Times 1 -Exactly -ParameterFilter {
            $Operation -eq 'DebuggerInstall' -and $ArgumentList[4] -ceq $entry.Sha256
        }
    }

    It 'the install script does not run msiexec for <Name>' -ForEach @(
        @{ Name = 'a tampered MSI'; Expected = 'pinned' }
        @{ Name = 'a missing expected hash'; Expected = 'none' }
    ) {
        $msi = New-File (Join-Path $script:Root 'dbg.msi') 'original'
        $sha = (Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash
        if ($Expected -eq 'none') { $sha = '' } else { [IO.File]::WriteAllText($msi, 'tampered') }
        Mock -ModuleName CtsReliability Start-Process { [pscustomobject]@{ ExitCode = 0 } }
        { InModuleScope CtsReliability -Parameters @{ M = $msi; S = $sha } {
                param($M, $S) & $script:CtsDebuggerPackageScript -Mode Install -ProductName 'x' -MsiPath $M -InstallLogPath "$M.log" -ExpectedSha256 $S
            } } | Should -Throw '*not installing*'
        Should -Invoke -ModuleName CtsReliability Start-Process -Times 0 -Exactly
    }

    It 'ISO cache refuses an untrusted <Level>' -ForEach @( @{ Level = 'iso' }, @{ Level = 'metadata' } ) {
        $paths = InModuleScope CtsReliability -Parameters @{ D = $script:Def } { param($D) Get-CtsIsoPath -Definition $D }
        $null = New-File $paths.Iso
        $null = New-File $paths.Metadata '{ "sha256": "AA" }'
        Set-Untrusted $paths.$Level
        { InModuleScope CtsReliability -Parameters @{ D = $script:Def } { param($D) Get-CtsIsoCacheEntry -Definition $D } } |
            Should -Throw "*Untrusted lab path '$($paths.$Level)'*"
    }

    It 'ISO download writes nothing under an untrusted lab root' {
        $source = New-File (Join-Path (New-Root) 'src.iso')
        Set-Untrusted $script:Root
        { Get-CtsWindowsIso -Definition $script:Def -Source $source -AllowUnverified -Apply } | Should -Throw '*Untrusted lab path*'
        @(Get-ChildItem -LiteralPath $script:Root -Recurse -Force) | Should -BeNullOrEmpty
    }

    It 'golden image build does nothing under an untrusted lab root' {
        $iso = New-File (Join-Path (New-Root) 'fake.iso')
        Mock -ModuleName CtsReliability Test-CtsElevated { $true }
        Mock -ModuleName CtsReliability Mount-DiskImage { throw 'must not be called' }
        Set-Untrusted $script:Root
        { New-CtsGoldenImage -Definition $script:Def -IsoPath $iso -Apply } | Should -Throw '*Untrusted lab path*'
        Should -Invoke -ModuleName CtsReliability Mount-DiskImage -Times 0 -Exactly
        @(Get-ChildItem -LiteralPath $script:Root -Recurse -Force) | Should -BeNullOrEmpty
    }

    It 'ownership journal is not read when untrusted' {
        $journal = New-File (Join-Path $script:Root 'lab\ownership.json') '{ "schemaVersion": 1, "labId": "ctsrel-v1", "resources": [] }'
        Set-Untrusted $journal
        { InModuleScope CtsReliability -Parameters @{ D = $script:Def } { param($D) Get-CtsOwnershipJournal -Definition $D } } |
            Should -Throw "*Untrusted lab path '$journal'*"
    }

    It 'provisioning changes nothing when the <Level> is untrusted' -ForEach @( @{ Level = 'golden VHDX' }, @{ Level = 'lab root' } ) {
        # Without a golden VHDX, only the lab root check itself can refuse.
        $golden = Join-Path $script:Root "vhdx\golden-win11-$($script:Arch).vhdx"
        if ($Level -eq 'golden VHDX') { $null = New-File $golden }
        Mock -ModuleName CtsReliability Get-CtsHyperVState {
            [pscustomobject]@{
                Switches = @(); Vms = @(); HostAddresses = @(); ExistingFiles = @()
                Journal = [pscustomobject]@{ schemaVersion = 1; labId = 'ctsrel-v1'; resources = @() }
                GoldenImage = [pscustomobject]@{ Path = 'x'; Exists = $true; MetadataExists = $true }
            }
        }
        Mock -ModuleName CtsReliability Test-CtsElevated { $true }
        Mock -ModuleName CtsReliability Get-CtsStoredCredential { throw 'reached past the trust check' }
        Set-Untrusted $(if ($Level -eq 'lab root') { $script:Root } else { $golden })
        { Invoke-CtsLabProvision -Definition $script:Def -Apply } | Should -Throw '*Untrusted lab path*'
        Should -Invoke -ModuleName CtsReliability Get-CtsStoredCredential -Times 0 -Exactly
    }
}
