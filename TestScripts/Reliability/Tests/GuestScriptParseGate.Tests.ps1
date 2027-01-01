#Requires -Version 7.5
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.0'; MaximumVersion = '6.99999.99999' }

<#
Purpose:
    Guards the guest-executed code against 7-only syntax and constructs. Every dual, guest-only and mixed file,
    the bootstrap guard and the standalone device scripts must parse under Windows PowerShell 5.1 (powershell.exe)
    and pass a token/AST scan for 7-only runtime constructs (?. ?? ??= ?: && ||, ConvertFrom-Json -AsHashtable/
    -DateKind, Join-String, -AsByteStream, utf8NoBOM, ForEach-Object -Parallel), proven by mutation tests.
    Fails (does not skip) when powershell.exe is missing.
    Limit: this is a syntax plus pattern check, not execution under 5.1; cmdlets or .NET members new in 7 that are
    not on the list are not caught. The file lists live in GuestScriptParse.ps1; a newly added guest-executed file
    must be added there.
#>

BeforeAll {
    $script:reliabilityRoot = Split-Path -Parent $PSScriptRoot
    $script:helper = Join-Path $PSScriptRoot 'GuestScriptParse.ps1'
    . $script:helper
    $script:set = @(Get-CtsGuestScriptSet -Root $script:reliabilityRoot)
    $ps51 = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $script:ps51Exists = Test-Path -LiteralPath $ps51 -PathType Leaf
    $script:report = $null
    if ($script:ps51Exists) {
        $json = & $ps51 -NoProfile -NonInteractive -File $script:helper -Root $script:reliabilityRoot -EmitParseReport
        $script:report = ($json | Out-String) | ConvertFrom-Json
    }
}

Describe 'Guest script parse gate (Windows PowerShell 5.1)' {
    It 'finds powershell.exe and really parsed under Desktop 5.1' {
        $script:ps51Exists | Should -BeTrue
        $script:report.psEdition | Should -Be 'Desktop'
        ([version]$script:report.psVersion).Major | Should -Be 5
    }

    It 'lists only files that exist' {
        @($script:report.missing) | Should -BeNullOrEmpty
    }

    It 'covers every guest-set file and reports no parse errors under 5.1' {
        $byPath = @{}
        foreach ($f in $script:report.files) { $byPath[$f.path] = @($f.errors) }
        foreach ($item in $script:set) {
            $byPath.ContainsKey($item.Path) | Should -BeTrue -Because "$($item.Relative) must be parsed"
            $byPath[$item.Path] | Should -BeNullOrEmpty -Because "$($item.Relative) must parse on 5.1"
        }
    }

    It 'requires the dual, guest-only and standalone files to declare #Requires -Version 5.1' {
        foreach ($item in $script:set | Where-Object { $_.Kind -in 'Dual', 'GuestOnly', 'Standalone' }) {
            (Get-Content -LiteralPath $item.Path -TotalCount 40) -join "`n" |
                Should -Match '(?m)^#Requires\s+-Version\s+5\.1\s*$' -Because $item.Relative
        }
    }

    It 'never lets a guest-set file require PowerShell 6 or later' {
        foreach ($item in $script:set) {
            $hit = Select-String -LiteralPath $item.Path -Pattern '^#Requires\s+-Version\s+([0-9.]+)' |
                Where-Object { [version]$_.Matches[0].Groups[1].Value -ge [version]'6.0' }
            @($hit) | Should -BeNullOrEmpty -Because $item.Relative
        }
    }

    It 'keeps host-only src and Tests files off #Requires -Version 5.1' {
        $guest = @($script:set.Path)
        $files = @(Get-ChildItem -LiteralPath (Join-Path $script:reliabilityRoot 'src') -Filter '*.ps1') +
            @(Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.ps1')
        $stale = foreach ($file in $files | Where-Object { $guest -notcontains $_.FullName }) {
            Select-String -LiteralPath $file.FullName -Pattern '^#Requires\s+-Version\s+5\.1\s*$' | ForEach-Object { $file.Name }
        }
        @($stale) | Should -BeNullOrEmpty
    }
}

Describe 'Guest script 7-only construct scan (mutation proof)' {
    BeforeAll {
        $script:ps51 = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
        function Invoke-MutantScan([string]$Body, [hashtable]$Allow = @{}) {
            $file = Join-Path $TestDrive ('mutant-' + [guid]::NewGuid().ToString('N') + '.ps1')
            Set-Content -LiteralPath $file -Value $Body
            @((Test-CtsGuestParse -Path $file -Root $TestDrive -Allow $Allow).Errors)
        }
    }

    It 'passes a clean 5.1-safe script' {
        Invoke-MutantScan '$x = ''{}'' | ConvertFrom-Json; Get-Content -LiteralPath $f -Encoding UTF8' | Should -BeNullOrEmpty
    }

    It 'flags <Name>' -ForEach @(
        @{ Name = 'null-conditional member ?.'; Body = '$a = $null; ${a}?.Length' ; Needle = '\?\.' }
        @{ Name = 'null-conditional index ?[]'; Body = '$a = $null; ${a}?[0]'; Needle = '\?\[' }
        @{ Name = 'null coalescing ??'; Body = '$a = $null; $a ?? 1'; Needle = '\?\?' }
        @{ Name = 'null-coalescing assignment ??='; Body = '$a = $null; $a ??= 1'; Needle = '\?\?=' }
        @{ Name = 'ternary ?:'; Body = '$a = $true ? 1 : 2'; Needle = '\?' }
        @{ Name = 'pipeline chain &&'; Body = 'Get-Date && Get-Date'; Needle = '&&' }
        @{ Name = 'pipeline chain ||'; Body = 'Get-Date || Get-Date'; Needle = '\|\|' }
        @{ Name = 'ConvertFrom-Json -AsHashtable'; Body = '''{}'' | ConvertFrom-Json -AsHashtable'; Needle = 'AsHashtable' }
        @{ Name = 'ConvertFrom-Json -DateKind'; Body = '''{}'' | ConvertFrom-Json -DateKind String'; Needle = 'DateKind' }
        @{ Name = 'abbreviated -AsHash'; Body = '''{}'' | ConvertFrom-Json -AsHash'; Needle = 'AsHashtable' }
        @{ Name = 'Join-String'; Body = '1,2 | Join-String -Separator ","'; Needle = 'Join-String' }
        @{ Name = 'Get-Content -AsByteStream'; Body = 'Get-Content -LiteralPath $f -AsByteStream'; Needle = 'AsByteStream' }
        @{ Name = 'Set-Content -Encoding utf8NoBOM'; Body = 'Set-Content -LiteralPath $f -Value 1 -Encoding utf8NoBOM'; Needle = 'utf8NoBOM' }
        @{ Name = 'ForEach-Object -Parallel'; Body = '1..3 | ForEach-Object -Parallel { $_ }'; Needle = 'Parallel' }
    ) {
        $errors = Invoke-MutantScan $Body
        @($errors | Where-Object { $_ -match 'SevenOnly' -and $_ -match $Needle }).Count | Should -BeGreaterThan 0 -Because ($errors -join '; ')
    }

    It 'honors an allow-list entry and still flags the same construct without it' {
        $file = Join-Path $TestDrive 'allowed.ps1'
        Set-Content -LiteralPath $file -Value '1,2 | Join-String'
        @((Test-CtsGuestParse -Path $file -Root $TestDrive -Allow @{}).Errors).Count | Should -BeGreaterThan 0
        @((Test-CtsGuestParse -Path $file -Root $TestDrive -Allow @{ 'allowed.ps1|Join-String' = 'host-only block' }).Errors) | Should -BeNullOrEmpty
    }

    It 'is also enforced by the real 5.1 child report path (a 5.1 run flags a runtime-only construct)' -Skip:(-not (Test-Path -LiteralPath (Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'))) {
        $file = Join-Path $TestDrive 'runtime-only.ps1'
        Set-Content -LiteralPath $file -Value '1,2 | Join-String'
        $out = & $script:ps51 -NoProfile -NonInteractive -Command ". '$script:helper'; (Test-CtsGuestParse -Path '$file').Errors" | Out-String
        $out | Should -Match 'Join-String'
    }
}

Describe 'Guest parse report edition (L1)' {
    It 'reports the real edition: Core when emitted under pwsh' {
        $json = & (Join-Path $PSHOME 'pwsh.exe') -NoProfile -NonInteractive -File $script:helper -Root $script:reliabilityRoot -EmitParseReport
        $r = ($json | Out-String) | ConvertFrom-Json
        $r.psEdition | Should -Be 'Core'
        ([version]$r.psVersion).Major | Should -BeGreaterOrEqual 7
    }

    It 'reports Desktop when emitted under powershell.exe' -Skip:(-not (Test-Path -LiteralPath (Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'))) {
        $script:report.psEdition | Should -Be 'Desktop'
    }
}
