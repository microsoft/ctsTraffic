#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

<#
Purpose:
    Tests the Test-CtsScenario output contract of the schemaVersion 2 scenario format (S3). The private legacy
    G1B preset checks are tested in ScenarioLegacyPreset.Tests.ps1.
Preconditions:
    Pester 5; runs in Windows PowerShell 5.1 and PowerShell 7. Reads only Fixtures\SchemaV2 and
    Fixtures\LegacyG1b next to this script.
Post-conditions:
    No product state changes; scenario files are written only under $TestDrive and a unique temp folder that is
    removed again.
Side effects:
    Temporarily changes the PowerShell location (restored); no VM, network, or lab.local.json access.
#>

BeforeAll {
    . (Join-Path $PSScriptRoot 'SchemaV2.Support.ps1')
    . (Join-Path $PSScriptRoot 'CtsTestLab.Fixture.ps1')
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force

    $script:Module = Get-Module CtsReliability
    $script:Utf8 = [Text.UTF8Encoding]::new($false)
    $script:ExecLine = 'scenario execution validation is incomplete; execution is not supported'
    $script:BaseText = $script:Utf8.GetString([IO.File]::ReadAllBytes((Join-Path $PSScriptRoot 'Fixtures\SchemaV2\base.scenario.json')))
    $script:Lab3 = New-CtsTestLab -VmCount 3

    function Write-TestScenarioFile {
        param([string]$Name, [string]$Text)
        $path = Join-Path $TestDrive $Name
        [IO.File]::WriteAllBytes($path, $script:Utf8.GetBytes($Text))
        return $path
    }

    function Edit-TestText([object[]]$Edits) { return $script:Utf8.GetString((Edit-TestJson -Json $script:BaseText -Edits $Edits)) }

    function New-TestEdit([string]$Op, [string]$Path, $Value) { [pscustomobject]@{ op = $Op; path = $Path; value = $Value } }
}

Describe 'Test-CtsScenario: schemaVersion 2 output contract' -Tag 'SchemaV2', 'SchemaV2Schema' {
    It 'keeps the exported name and the Scenario/Path sets, adds an optional Definition, and has no Mode parameter' {
        $cmd = Get-Command -Module CtsReliability -Name Test-CtsScenario
        $cmd.Parameters.Keys | Should -Contain 'Scenario'
        $cmd.Parameters.Keys | Should -Contain 'Path'
        $cmd.Parameters.Keys | Should -Contain 'Definition'
        $cmd.Parameters.Keys | Should -Not -Contain 'Mode'
        $cmd.Parameters['Definition'].Attributes.Where({ $_ -is [System.Management.Automation.ParameterAttribute] }).Mandatory | Should -Not -Contain $true
    }

    It 'does not export the legacy preset checker or any v1 to v2 converter' {
        Get-Command -Module CtsReliability -Name Test-CtsG1bLegacyPreset -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
        Get-Command -Module CtsReliability -Name ConvertTo-CtsScenarioV2 -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
        $present = & $script:Module { [bool](Get-Command -Name ConvertTo-CtsScenarioV2 -ErrorAction SilentlyContinue) }
        $present | Should -BeFalse
    }

    It 'a valid scenario yields only the execution-unsupported line (object form and path form, with and without a lab)' {
        $path = Write-TestScenarioFile 'valid.json' $script:BaseText
        $object = $script:BaseText | ConvertFrom-Json
        foreach ($lines in @(
                @(Test-CtsScenario -Path $path -Definition $script:Lab3),
                @(Test-CtsScenario -Path $path),
                @(Test-CtsScenario -Scenario $object -Definition $script:Lab3),
                @(Test-CtsScenario -Scenario $object))) {
            $lines.Count | Should -Be 1 -Because ($lines -join '; ')
            $lines[0] | Should -BeExactly $script:ExecLine
        }
    }

    It 'an invalid scenario yields the execution line first, then one "<code> <path>: <message>" line per schema error' {
        $text = Edit-TestText @((New-TestEdit 'replace' '/watchdog/watchdogMs' 1000), (New-TestEdit 'add' '/bogus' 1))
        $path = Write-TestScenarioFile 'invalid.json' $text
        $lines = @(Test-CtsScenario -Path $path -Definition $script:Lab3)
        $lines[0] | Should -BeExactly $script:ExecLine
        $lines.Count | Should -Be 3 -Because ($lines -join '; ')
        $lines[1] | Should -MatchExactly '^SCN-UNKNOWN-MEMBER /bogus: .+'
        $lines[2] | Should -MatchExactly '^SCN-WATCHDOG-LOW /watchdog/watchdogMs: .+'
    }

    It 'the object form and the path form report the same lines' {
        $text = Edit-TestText @((New-TestEdit 'replace' '/instances/0/listen' 'banana'))
        $viaPath = @(Test-CtsScenario -Path (Write-TestScenarioFile 'same.json' $text) -Definition $script:Lab3)
        $viaObject = @(Test-CtsScenario -Scenario ($text | ConvertFrom-Json) -Definition $script:Lab3)
        $viaObject | Should -Be $viaPath
        @($viaPath | Where-Object { $_ -like 'SCN-LISTEN-MALFORMED /instances/0/listen: *' }).Count | Should -Be 1
    }

    It 'every unresolved[] entry is a "scenario unresolved requirement: <id>: <note>" line and is not a schema error' {
        $text = Edit-TestText @((New-TestEdit 'add' '/unresolved' @([pscustomobject]@{ id = 'U-1'; note = 'first note' }, [pscustomobject]@{ id = 'U-2'; note = 'second note' })))
        $lines = @(Test-CtsScenario -Path (Write-TestScenarioFile 'unresolved.json' $text) -Definition $script:Lab3)
        $lines[0] | Should -BeExactly $script:ExecLine
        $lines | Should -Contain 'scenario unresolved requirement: U-1: first note'
        $lines | Should -Contain 'scenario unresolved requirement: U-2: second note'
        @($lines | Where-Object { $_ -like 'SCN-*' }).Count | Should -Be 0 -Because ($lines -join '; ')
        $lines.Count | Should -Be 3
    }

    It 'a legacy schemaVersion 1 file (<Name>) reports SCN-SCHEMA-LEGACY at /schemaVersion and no legacy measurements.* line' -ForEach @(
        @{ Name = 'v1 fixture'; Fixture = 'g1b-clean-baseline.v1.json' }
        @{ Name = 'v2-named fixture'; Fixture = 'g1b-clean-baseline.v2.json' }
    ) {
        $path = Join-Path $PSScriptRoot "Fixtures\LegacyG1b\$Fixture"
        foreach ($lines in @(@(Test-CtsScenario -Path $path), @(Test-CtsScenario -Scenario (Get-Content -LiteralPath $path -Raw | ConvertFrom-Json)))) {
            $lines[0] | Should -BeExactly $script:ExecLine
            $legacy = @($lines | Where-Object { $_ -like 'SCN-SCHEMA-LEGACY /schemaVersion: *' })
            $legacy.Count | Should -Be 1 -Because ($lines -join '; ')
            @($lines | Where-Object { $_ -like 'SCN-*' }).Count | Should -Be 1 -Because 'schemaVersion 1 is the only reported fault'
            @($lines | Where-Object { $_ -like 'measurements.*' -or $_ -like 'scenario unresolved requirement:*' }).Count | Should -Be 0
        }
    }

    It 'a removed v1 member on a version 2 file is an SCN-UNKNOWN-MEMBER line, not a legacy message' {
        $text = Edit-TestText @((New-TestEdit 'add' '/measurements' @()))
        $lines = @(Test-CtsScenario -Path (Write-TestScenarioFile 'removed.json' $text) -Definition $script:Lab3)
        @($lines | Where-Object { $_ -like 'SCN-UNKNOWN-MEMBER /measurements: *' }).Count | Should -Be 1
    }

    It 'never throws for content problems: <Name> returns the execution line first' -ForEach @(
        @{ Name = 'an empty object'; Value = [pscustomobject]@{} }
        @{ Name = 'a bare string'; Value = 'not a scenario' }
        @{ Name = 'a number'; Value = 42 }
        @{ Name = 'an array'; Value = @(1, 2, 3) }
        @{ Name = 'a hashtable'; Value = @{ schemaVersion = 2; scenarioId = 'x' } }
        @{ Name = 'a bad schemaVersion'; Value = [pscustomobject]@{ schemaVersion = 'two' } }
    ) {
        $lines = $null
        { $script:Out = @(Test-CtsScenario -Scenario $Value) } | Should -Not -Throw
        $lines = $script:Out
        $lines[0] | Should -BeExactly $script:ExecLine
        @($lines | Where-Object { $_ -like 'SCN-*' }).Count | Should -BeGreaterThan 0 -Because 'a non-scenario must still be reported, not silently accepted'
    }

    It 'malformed JSON in -Path is an SCN-JSON-INVALID line, not an exception' {
        $path = Write-TestScenarioFile 'malformed.json' '{'
        $lines = $null
        { $script:Out = @(Test-CtsScenario -Path $path) } | Should -Not -Throw
        $lines = $script:Out
        $lines[0] | Should -BeExactly $script:ExecLine
        @($lines | Where-Object { $_ -like 'SCN-JSON-INVALID *' }).Count | Should -Be 1 -Because ($lines -join '; ')
    }

    It 'a duplicate key in -Path is an SCN-JSON-DUPLICATE-KEY line' {
        $path = Write-TestScenarioFile 'dup.json' '{"schemaVersion": 2, "schemaVersion": 2}'
        $lines = @(Test-CtsScenario -Path $path)
        @($lines | Where-Object { $_ -like 'SCN-JSON-DUPLICATE-KEY *' }).Count | Should -Be 1 -Because ($lines -join '; ')
    }

    It 'a file that cannot be read throws one IOException with the CtsScenarioUnreadable error id and no output' {
        $missing = Join-Path $TestDrive 'does-not-exist.json'
        $caught = $null
        $output = $null
        try { $output = @(Test-CtsScenario -Path $missing) } catch { $caught = $_ }
        $caught | Should -Not -BeNullOrEmpty
        $caught.Exception | Should -BeOfType ([System.IO.IOException])
        $caught.FullyQualifiedErrorId | Should -BeLike 'CtsScenarioUnreadable*'
        $caught.Exception.Message | Should -BeLike "*$missing*"
        $output | Should -BeNullOrEmpty -Because 'no execution line and no schema errors follow a failed read'
    }

    It 'an unreadable path stops at the first error even when errors are not set to stop (no continue-after-failure noise)' {
        $missing = Join-Path $TestDrive 'still-missing.json'
        $lines = $null
        try { $lines = @(Test-CtsScenario -Path $missing -ErrorAction SilentlyContinue -ErrorVariable readErrors) } catch { $null = $_ }
        $lines | Should -BeNullOrEmpty
        @($readErrors).Count | Should -BeGreaterThan 0
    }

    It 'a directory given as -Path is unreadable too' {
        $caught = $null
        try { $null = Test-CtsScenario -Path $TestDrive } catch { $caught = $_ }
        $caught.FullyQualifiedErrorId | Should -BeLike 'CtsScenarioUnreadable*'
    }

    It 'a relative -Path follows the PowerShell location, not the process directory' {
        $folder = Join-Path ([IO.Path]::GetTempPath()) ('cts-scn-rel-{0}' -f [guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $folder
        $location = Get-Location
        try {
            [IO.File]::WriteAllBytes((Join-Path $folder 'relative.json'), $script:Utf8.GetBytes($script:BaseText))
            [IO.File]::WriteAllBytes((Join-Path $folder 'bad.json'), $script:Utf8.GetBytes('{'))
            [Environment]::CurrentDirectory | Should -Not -BeExactly $folder -Because 'the process directory must differ from the PowerShell location for this test to prove anything'
            Set-Location -LiteralPath $folder
            $ok = @(Test-CtsScenario -Path '.\relative.json' -Definition $script:Lab3)
            $ok.Count | Should -Be 1 -Because ($ok -join '; ')
            $ok[0] | Should -BeExactly $script:ExecLine
            $bare = @(Test-CtsScenario -Path 'relative.json')
            $bare[0] | Should -BeExactly $script:ExecLine
            $malformed = @(Test-CtsScenario -Path 'bad.json')
            @($malformed | Where-Object { $_ -like 'SCN-JSON-INVALID *' }).Count | Should -Be 1 -Because ($malformed -join '; ')
            { $null = Test-CtsScenario -Path '.\nope.json' } | Should -Throw
        } finally {
            Set-Location -LiteralPath $location.Path
            Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'link and bind ids are case-sensitive: a lowercase link id is SCN-LINK-UNDECLARED on the bind' {
        $text = Edit-TestText @((New-TestEdit 'replace' '/instances/0/bind/link' 'ab'))
        $lines = @(Test-CtsScenario -Path (Write-TestScenarioFile 'case.json' $text) -Definition $script:Lab3)
        $lines[0] | Should -BeExactly $script:ExecLine
        @($lines | Where-Object { $_ -like 'SCN-LINK-UNDECLARED /instances/0/bind/link: *' }).Count | Should -Be 1 -Because ($lines -join '; ')
        $viaObject = @(Test-CtsScenario -Scenario ($text | ConvertFrom-Json) -Definition $script:Lab3)
        @($viaObject | Where-Object { $_ -like 'SCN-LINK-UNDECLARED /instances/0/bind/link: *' }).Count | Should -Be 1
    }
}

Describe 'Test-CtsScenario: every output line is a single escaped line (untrusted text cannot forge or hide lines)' -Tag 'SchemaV2', 'SchemaV2Schema' {
    BeforeAll {
        $script:HostileJsonName = 'bad\nSCN-FAKE /x: forged\u001b[31m\u202e'
        $script:HostileName = 'bad' + [char]10 + 'SCN-FAKE /x: forged' + [char]27 + '[31m' + [char]0x202e

        function Assert-SingleEscapedLines([string[]]$Lines) {
            foreach ($line in $Lines) {
                $line | Should -Not -Match '[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]' -Because 'no raw control or bidirectional character may reach the output'
            }
            @($Lines | Where-Object { $_ -like 'SCN-FAKE*' }).Count | Should -Be 0 -Because 'a forged line must not start a line of its own'
        }
    }

    It 'a hostile member name in -Path renders as one escaped SCN-UNKNOWN-MEMBER line' {
        $text = $script:BaseText.Replace('"schemaVersion": 2,', '"schemaVersion": 2, "' + $script:HostileJsonName + '": 1,')
        $text | Should -Not -BeExactly $script:BaseText
        $lines = @(Test-CtsScenario -Path (Write-TestScenarioFile 'hostile-name.json' $text) -Definition $script:Lab3)
        $lines.Count | Should -Be 2 -Because ($lines -join ' | ')
        $lines[0] | Should -BeExactly $script:ExecLine
        Assert-SingleEscapedLines $lines
        $lines[1] | Should -BeLike 'SCN-UNKNOWN-MEMBER /bad\u000aSCN-FAKE ~1x: forged\u001b[[]31m\u202e: *'
        $lines[1] | Should -BeLike '*unknown member ''bad\u000aSCN-FAKE /x: forged\u001b[[]31m\u202e''*'
    }

    It 'a hostile member name in the object form renders the same way' {
        $root = [pscustomobject]@{ schemaVersion = 2 }
        $root | Add-Member -NotePropertyName $script:HostileName -NotePropertyValue 1
        $lines = @(Test-CtsScenario -Scenario $root)
        Assert-SingleEscapedLines $lines
        @($lines | Where-Object { $_ -like 'SCN-UNKNOWN-MEMBER /bad\u000aSCN-FAKE ~1x: forged\u001b[[]31m\u202e: *' }).Count | Should -Be 1 -Because ($lines -join ' | ')
    }

    It 'a hostile unresolved id that breaks the id grammar is reported as one escaped schema line and produces no unresolved line' {
        $entry = [pscustomobject]@{ id = ('U1' + [char]10 + 'SCN-FAKE ' + [char]27 + [char]0x202e); note = 'n' }
        $text = Edit-TestText @((New-TestEdit 'add' '/unresolved' @($entry)))
        $lines = @(Test-CtsScenario -Path (Write-TestScenarioFile 'hostile-id.json' $text) -Definition $script:Lab3)
        Assert-SingleEscapedLines $lines
        @($lines | Where-Object { $_ -like 'scenario unresolved requirement:*' }).Count | Should -Be 0 -Because ($lines -join ' | ')
        $lines.Count | Should -Be 2 -Because ($lines -join ' | ')
        $lines[1] | Should -BeLike 'SCN-ENUM /unresolved/0/id: *'
    }

    It 'a hostile unresolved note is escaped on one line' {
        $entry = [pscustomobject]@{ id = 'U-1'; note = ('first' + [char]10 + 'SCN-FAKE /x: forged' + [char]27 + '[31m' + [char]0x202e + [char]13 + 'tail') }
        $text = Edit-TestText @((New-TestEdit 'add' '/unresolved' @($entry)))
        $lines = @(Test-CtsScenario -Path (Write-TestScenarioFile 'hostile-note.json' $text) -Definition $script:Lab3)
        Assert-SingleEscapedLines $lines
        $lines.Count | Should -Be 2 -Because ($lines -join ' | ')
        $lines[1] | Should -BeExactly 'scenario unresolved requirement: U-1: first\u000aSCN-FAKE /x: forged\u001b[31m\u202e\u000dtail'
    }

    It 'an unresolved note is cut at 1024 characters with an ellipsis (counting characters before escaping)' {
        $long = New-TestEdit 'add' '/unresolved' @([pscustomobject]@{ id = 'U-1'; note = ('x' * 2000) })
        $lines = @(Test-CtsScenario -Path (Write-TestScenarioFile 'long-note.json' (Edit-TestText @($long))) -Definition $script:Lab3)
        $lines[1] | Should -BeExactly ('scenario unresolved requirement: U-1: ' + ('x' * 1024) + '...')

        $exact = New-TestEdit 'add' '/unresolved' @([pscustomobject]@{ id = 'U-1'; note = ('x' * 1024) })
        $lines = @(Test-CtsScenario -Path (Write-TestScenarioFile 'exact-note.json' (Edit-TestText @($exact))) -Definition $script:Lab3)
        $lines[1] | Should -BeExactly ('scenario unresolved requirement: U-1: ' + ('x' * 1024))

        $escaped = New-TestEdit 'add' '/unresolved' @([pscustomobject]@{ id = 'U-1'; note = (('a' + [char]10) * 600) })
        $lines = @(Test-CtsScenario -Path (Write-TestScenarioFile 'escaped-note.json' (Edit-TestText @($escaped))) -Definition $script:Lab3)
        $lines[1] | Should -BeExactly ('scenario unresolved requirement: U-1: ' + ('a\u000a' * 512) + '...')
    }

    It '257 unresolved entries give 256 unresolved lines and one SCN-LIMIT line for the list' {
        $entries = @(1..257 | ForEach-Object { [pscustomobject]@{ id = "U-$_"; note = 'n' } })
        $lines = @(Test-CtsScenario -Path (Write-TestScenarioFile 'many-unresolved.json' (Edit-TestText @((New-TestEdit 'add' '/unresolved' $entries)))) -Definition $script:Lab3)
        @($lines | Where-Object { $_ -like 'scenario unresolved requirement:*' }).Count | Should -Be 256 -Because 'only the first 256 entries are reported'
        $lines | Should -Contain 'scenario unresolved requirement: U-256: n'
        $lines | Should -Not -Contain 'scenario unresolved requirement: U-257: n'
        @($lines | Where-Object { $_ -like 'SCN-LIMIT /unresolved: *' }).Count | Should -Be 1 -Because ($lines.Count)
    }
}

Describe 'Test-CtsScenario: a hostile long member name is cut before it is escaped (SEC-S3-06)' -Tag 'SchemaV2', 'SchemaV2Schema' {
    BeforeAll {
        # The uncut work was 136-400 s and ~40 MB of output for a 100-400 KB name; the bound is generous for a loaded 5.1.
        $script:CutSeconds = 20

        function Invoke-TimedLines {
            param([hashtable]$Splat)
            $watch = [Diagnostics.Stopwatch]::StartNew()
            $lines = @(Test-CtsScenario @Splat)
            $watch.Stop()
            return [pscustomobject]@{ Lines = $lines; Seconds = $watch.Elapsed.TotalSeconds; MaxLength = [int](($lines | ForEach-Object { $_.Length } | Measure-Object -Maximum).Maximum) }
        }

        function Add-RootMember([string]$JsonName, [string]$Value) {
            return $script:BaseText.Replace('"schemaVersion": 2,', '"schemaVersion": 2, "' + $JsonName + '": ' + $Value + ',')
        }
    }

    It 'a 100 KB member name in -Path is one line with the path cut at 256 characters and an ellipsis, within the time bound' {
        $text = Add-RootMember ('a' * 100000) '1'
        $r = Invoke-TimedLines @{ Path = (Write-TestScenarioFile 'name-100k.json' $text); Definition = $script:Lab3 }
        $r.Seconds | Should -BeLessThan $script:CutSeconds
        $r.Lines.Count | Should -Be 2 -Because 'one unknown member and the execution line'
        $r.Lines[1].StartsWith('SCN-UNKNOWN-MEMBER /' + ('a' * 255) + '...: ') | Should -BeTrue -Because $r.Lines[1].Substring(0, 80)
        $r.MaxLength | Should -BeLessThan 1000 -Because 'path (256) and message (512) are cut before escaping'
    }

    It 'a 400 KB member name is bounded the same way' {
        $text = Add-RootMember ('a' * 400000) '1'
        $r = Invoke-TimedLines @{ Path = (Write-TestScenarioFile 'name-400k.json' $text); Definition = $script:Lab3 }
        $r.Seconds | Should -BeLessThan $script:CutSeconds
        $r.Lines.Count | Should -Be 2
        $r.MaxLength | Should -BeLessThan 1000
    }

    It 'the cut is at exactly 256 path characters: a pointer of 256 is kept whole, one of 257 gets the ellipsis' {
        $whole = Test-CtsScenario -Path (Write-TestScenarioFile 'name-255.json' (Add-RootMember ('a' * 255) '1')) -Definition $script:Lab3
        @($whole | Where-Object { $_.StartsWith('SCN-UNKNOWN-MEMBER /' + ('a' * 255) + ': ') }).Count | Should -Be 1 -Because ($whole -join ' | ')
        $cut = Test-CtsScenario -Path (Write-TestScenarioFile 'name-256.json' (Add-RootMember ('a' * 256) '1')) -Definition $script:Lab3
        @($cut | Where-Object { $_.StartsWith('SCN-UNKNOWN-MEMBER /' + ('a' * 255) + '...: ') }).Count | Should -Be 1 -Because ($cut -join ' | ')
    }

    It 'a 100000-character name made only of escapes (a 600 KB document) is cut first, escaped after, and stays on one line' {
        $text = Add-RootMember ('\u001b' * 100000) '1'
        $r = Invoke-TimedLines @{ Path = (Write-TestScenarioFile 'name-esc.json' $text); Definition = $script:Lab3 }
        $r.Seconds | Should -BeLessThan $script:CutSeconds
        $r.Lines.Count | Should -Be 2
        $r.Lines[1] | Should -Not -Match '[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]'
        $r.Lines[1].StartsWith('SCN-UNKNOWN-MEMBER /' + ('\u001b' * 255) + '...: ') | Should -BeTrue -Because $r.Lines[1].Substring(0, 80)
        $r.MaxLength | Should -BeLessThan 5000 -Because 'at most 256 path and 512 message characters, each escaped to six'
    }

    It 'eight 100 KB member names are eight bounded lines within the time bound' {
        $members = (0..7 | ForEach-Object { '"m' + $_ + ('b' * 100000) + '": 1' }) -join ','
        $text = $script:BaseText.Replace('"schemaVersion": 2,', '"schemaVersion": 2, ' + $members + ',')
        $r = Invoke-TimedLines @{ Path = (Write-TestScenarioFile 'name-8x100k.json' $text); Definition = $script:Lab3 }
        $r.Seconds | Should -BeLessThan $script:CutSeconds
        $r.Lines.Count | Should -Be 9 -Because ($r.Lines.Count)
        $r.MaxLength | Should -BeLessThan 1000
        @($r.Lines | Where-Object { $_ -like 'SCN-UNKNOWN-MEMBER /m?bbbb*' }).Count | Should -Be 8
    }

    It 'a 100 KB member name below an opaque thresholds object cuts the descendant pointer too' {
        $anchor = '"reachability": "diagonal",'
        $text = $script:BaseText.Replace($anchor, $anchor + ' "thresholds": { "' + ('a' * 100000) + '": 1.5 },')
        $r = Invoke-TimedLines @{ Path = (Write-TestScenarioFile 'name-thresholds.json' $text); Definition = $script:Lab3 }
        $r.Seconds | Should -BeLessThan $script:CutSeconds
        $r.Lines.Count | Should -Be 2 -Because ($r.Lines.Count)
        $r.Lines[1].StartsWith('SCN-THRESH-NONCANON /thresholds/' + ('a' * 244) + '...: ') | Should -BeTrue -Because $r.Lines[1].Substring(0, 80)
        $r.MaxLength | Should -BeLessThan 1000
    }

    It 'a 100 KB member name in the parsed-object form is bounded the same way' {
        $root = $script:BaseText | ConvertFrom-Json
        $root | Add-Member -NotePropertyName ('a' * 100000) -NotePropertyValue 1
        $r = Invoke-TimedLines @{ Scenario = $root; Definition = $script:Lab3 }
        $r.Seconds | Should -BeLessThan $script:CutSeconds
        $r.Lines.Count | Should -Be 2
        $r.Lines[1].StartsWith('SCN-UNKNOWN-MEMBER /' + ('a' * 255) + '...: ') | Should -BeTrue
        $r.MaxLength | Should -BeLessThan 1000

        $table = [ordered]@{ schemaVersion = 2; ('c' * 100000) = 1 }
        $viaTable = Invoke-TimedLines @{ Scenario = $table }
        $viaTable.Seconds | Should -BeLessThan $script:CutSeconds
        $viaTable.MaxLength | Should -BeLessThan 1000
    }

    It 'invalid UTF-8 in a file is one SCN-JSON-INVALID line saying so, not a thrown error' {
        $bytes = $script:Utf8.GetBytes($script:BaseText)
        $bytes[[Array]::IndexOf($bytes, [byte]71)] = 0xFF
        $path = Join-Path $TestDrive 'bad-utf8.json'
        [IO.File]::WriteAllBytes($path, $bytes)
        $lines = @(Test-CtsScenario -Path $path)
        $lines.Count | Should -Be 2 -Because ($lines -join ' | ')
        $lines[0] | Should -BeExactly $script:ExecLine
        $lines[1] | Should -BeLike 'SCN-JSON-INVALID *not valid UTF-8*'
    }
}

Describe 'Test-CtsScenario: -Path refuses anything that is not a local disk file' -Tag 'SchemaV2', 'SchemaV2Schema' {
    BeforeAll {
        function Get-ScenarioReadFailure([string]$Path) {
            $caught = $null
            $output = $null
            try { $output = @(Test-CtsScenario -Path $Path) } catch { $caught = $_ }
            return [pscustomobject]@{ Error = $caught; Output = $output }
        }
    }

    It 'a UNC path (<Name>) is refused before any network access' -ForEach @(
        @{ Name = 'backslash'; Path = '\\cts-unc-test.invalid\share\s.json' }
        @{ Name = 'forward slash'; Path = '//cts-unc-test.invalid/share/s.json' }
    ) {
        $watch = [Diagnostics.Stopwatch]::StartNew()
        $result = Get-ScenarioReadFailure $Path
        $watch.Stop()
        $result.Error | Should -Not -BeNullOrEmpty
        $result.Error.Exception | Should -BeOfType ([System.IO.IOException])
        $result.Error.FullyQualifiedErrorId | Should -BeLike 'CtsScenarioUnreadable*'
        $result.Error.Exception.Message | Should -BeLike '*local disk*'
        $result.Output | Should -BeNullOrEmpty
        $watch.Elapsed.TotalSeconds | Should -BeLessThan 30 -Because 'a refused UNC path must not wait for name resolution'
    }

    It 'an extended-length or device prefix (<Prefix>) on an existing file is refused, not read' -ForEach @(
        @{ Prefix = '\\?\' }
        @{ Prefix = '\\.\' }
    ) {
        $file = Write-TestScenarioFile 'prefixed.json' $script:BaseText
        $result = Get-ScenarioReadFailure ($Prefix + $file)
        $result.Error | Should -Not -BeNullOrEmpty -Because 'the file exists and would be read if the prefix were accepted'
        $result.Error.FullyQualifiedErrorId | Should -BeLike 'CtsScenarioUnreadable*'
        $result.Error.Exception.Message | Should -BeLike '*local disk*'
        $result.Output | Should -BeNullOrEmpty
    }

    It 'the DOS device name <Name> is refused as a device, not read' -ForEach @(
        @{ Name = 'NUL'; Path = 'NUL' }
        @{ Name = 'CON'; Path = 'CON' }
        @{ Name = 'lower-case con'; Path = 'con' }
        @{ Name = 'NUL with an extension'; Path = 'nul.json' }
        @{ Name = 'COM1'; Path = 'COM1' }
        @{ Name = 'LPT1 with a directory'; Path = (Join-Path $env:TEMP 'LPT1.json') }
        @{ Name = 'AUX with trailing spaces'; Path = 'AUX  ' }
    ) {
        $result = Get-ScenarioReadFailure $Path
        $result.Error | Should -Not -BeNullOrEmpty
        $result.Error.Exception | Should -BeOfType ([System.IO.IOException])
        $result.Error.FullyQualifiedErrorId | Should -BeLike 'CtsScenarioUnreadable*'
        $result.Error.Exception.Message | Should -BeLike '*DOS device*'
        $result.Output | Should -BeNullOrEmpty
    }

    It 'a file named like a device but with a longer base name (console.json) is an ordinary missing file' {
        $result = Get-ScenarioReadFailure (Join-Path $TestDrive 'console.json')
        $result.Error.FullyQualifiedErrorId | Should -BeLike 'CtsScenarioUnreadable*'
        $result.Error.Exception.Message | Should -Not -BeLike '*DOS device*'
    }

    It 'the unreadable message shows the path escaped and bounded: <Name>' -ForEach @(
        @{ Name = 'bidi override'; Leaf = ('x' + [char]0x202e + 'y.json'); Escaped = '\u202e' }
        @{ Name = 'ESC character'; Leaf = ('x' + [char]27 + 'y.json'); Escaped = '\u001b' }
        @{ Name = 'line feed'; Leaf = ('x' + [char]10 + 'SCN-FAKE.json'); Escaped = '\u000a' }
    ) {
        $result = Get-ScenarioReadFailure (Join-Path $TestDrive $Leaf)
        $result.Error | Should -Not -BeNullOrEmpty
        $result.Error.FullyQualifiedErrorId | Should -BeLike 'CtsScenarioUnreadable*'
        $message = $result.Error.Exception.Message
        $message | Should -Not -Match '[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]' -Because 'the message must not carry raw control or bidi characters'
        $message.Contains($Escaped) | Should -BeTrue -Because $message
    }

    It 'a very long path is cut in the unreadable message' {
        $result = Get-ScenarioReadFailure (Join-Path $TestDrive (('d' * 300) + '.json'))
        $result.Error.FullyQualifiedErrorId | Should -BeLike 'CtsScenarioUnreadable*'
        $result.Error.Exception.Message.Length | Should -BeLessThan 900
        $result.Error.Exception.Message | Should -BeLike '*...*'
    }

    It 'a refused path is shown escaped and bounded too, where the inner message does not repeat it: <Name>' -ForEach @(
        @{ Name = 'UNC path with a bidi override'; Path = ('\\cts-unc-test.invalid\sh' + [char]0x202e + 'x\a.json'); Escaped = '\u202e'; Long = $false }
        @{ Name = 'UNC path with an ESC character'; Path = ('\\cts-unc-test.invalid\sh' + [char]27 + 'x\a.json'); Escaped = '\u001b'; Long = $false }
        @{ Name = 'device name with a bidi extension'; Path = ('NUL.' + [char]0x202e + 'json'); Escaped = '\u202e'; Long = $false }
        @{ Name = 'very long UNC path'; Path = ('\\cts-unc-test.invalid\' + ('s' * 400) + '\a.json'); Escaped = '...'; Long = $true }
    ) {
        $result = Get-ScenarioReadFailure $Path
        $result.Error.FullyQualifiedErrorId | Should -BeLike 'CtsScenarioUnreadable*'
        $message = $result.Error.Exception.Message
        $message | Should -Not -Match '[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]'
        $message.Contains($Escaped) | Should -BeTrue -Because $message
        if ($Long) { $message.Length | Should -BeLessThan 900 }
    }
}

Describe 'Test-CtsScenario: a scenario file is read with a size bound' -Tag 'SchemaV2', 'SchemaV2Schema' {
    BeforeAll {
        function New-PaddedScenarioFile([string]$Name, [int]$Length) {
            # A valid scenario padded with trailing spaces (valid JSON whitespace) to exactly $Length bytes.
            $bytes = $script:Utf8.GetBytes($script:BaseText.TrimEnd())
            $padded = New-Object byte[] $Length
            [Array]::Copy($bytes, $padded, $bytes.Length)
            for ($i = $bytes.Length; $i -lt $Length; $i++) { $padded[$i] = 32 }
            $path = Join-Path $TestDrive $Name
            [IO.File]::WriteAllBytes($path, $padded)
            return $path
        }
    }

    It 'a file of exactly 1 MiB is accepted' {
        $lines = @(Test-CtsScenario -Path (New-PaddedScenarioFile 'exact-1mib.json' 1048576) -Definition $script:Lab3)
        $lines.Count | Should -Be 1 -Because ($lines -join ' | ')
        $lines[0] | Should -BeExactly $script:ExecLine
    }

    It 'a file of 1 MiB plus one byte is one SCN-JSON-TOO-LARGE line' {
        $lines = @(Test-CtsScenario -Path (New-PaddedScenarioFile 'over-1mib.json' 1048577) -Definition $script:Lab3)
        $lines.Count | Should -Be 2 -Because ($lines -join ' | ')
        $lines[0] | Should -BeExactly $script:ExecLine
        $lines[1] | Should -BeLike 'SCN-JSON-TOO-LARGE *: *'
    }

    It 'a file of 1 MiB plus one byte that is not even JSON is still only SCN-JSON-TOO-LARGE (the size check comes first)' {
        $path = Join-Path $TestDrive 'junk-1mib-plus-1.json'
        [IO.File]::WriteAllBytes($path, [byte[]]((, [byte]120) * 1048577))
        $lines = @(Test-CtsScenario -Path $path)
        $lines.Count | Should -Be 2 -Because ($lines -join ' | ')
        $lines[1] | Should -BeLike 'SCN-JSON-TOO-LARGE *'
    }

    It 'a 5 MiB file is one SCN-JSON-TOO-LARGE line' {
        $lines = @(Test-CtsScenario -Path (New-PaddedScenarioFile 'five-mib.json' (5 * 1048576)))
        @($lines | Where-Object { $_ -like 'SCN-JSON-TOO-LARGE *' }).Count | Should -Be 1 -Because ($lines -join ' | ')
        @($lines | Where-Object { $_ -like 'SCN-*' }).Count | Should -Be 1
    }

    It 'a 3 GiB sparse file is refused as too large without reading it (a whole-file read would fail or take far longer)' {
        $path = Join-Path $TestDrive 'sparse-3gib.json'
        $stream = $null
        try {
            [IO.File]::WriteAllBytes($path, [byte[]]@())
            $null = & fsutil.exe sparse setflag $path 2>&1
            if ($LASTEXITCODE -ne 0) { Set-ItResult -Skipped -Because 'fsutil could not mark the file sparse'; return }
            $stream = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Write)
            $stream.SetLength(3GB)
            $stream.Dispose()
            $stream = $null
            $watch = [Diagnostics.Stopwatch]::StartNew()
            $lines = @(Test-CtsScenario -Path $path)
            $watch.Stop()
            @($lines | Where-Object { $_ -like 'SCN-JSON-TOO-LARGE *' }).Count | Should -Be 1 -Because ($lines -join ' | ')
            $watch.Elapsed.TotalSeconds | Should -BeLessThan 30
        } finally {
            if ($stream) { $stream.Dispose() }
            Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
        }
    }
}
