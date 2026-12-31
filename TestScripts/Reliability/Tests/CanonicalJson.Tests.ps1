#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
<#
.SYNOPSIS
    Pester tests for the canonical JSON serializer and digest helpers (S13): src\CanonicalJson.ps1.

.DESCRIPTION
    Purpose:
        Verifies, from the reconciled plan (S13 row and amended spec #12), that
          - the output is UTF-8 without a byte order mark, has no whitespace and no trailing LF, and the digests
            cover the UNTERMINATED bytes only (the file form appends exactly one LF and is never hashed),
          - object keys sort by UTF-8 byte order (U+E000 before U+1F600, which UTF-16 order gets backwards), checked
            by literal cases and by a property test against an independent byte-wise reference,
          - integers are accepted from -2^53 to 2^53 inclusive for every integral type, and 2^53+1, -2^53-1, UInt64
            and Int64 extremes throw; doubles, decimals, dates, NaN and other types have no canonical form,
          - keys that differ only by case, lone surrogates (in keys, values and array elements), nesting deeper than
            64 containers (dictionary, array, custom object, mixed) and cyclic structures throw ArgumentException
            carrying the RFC 6901 pointer (with ~0 and ~1 escaping) in Data['Pointer'],
          - strings escape only quote, backslash and controls below U+0020 as lower-case \u00xx (DEL, U+2028 and
            U+FEFF stay raw),
          - Hashtable, ordered dictionary and custom object forms of one document, in any insertion order, serialize
            to the same bytes, and those bytes equal the committed golden file Fixtures\canonical-json-golden.bin
            (264 bytes unterminated, 265 with the file-form LF), which is also compared with an independently
            written expectation,
          - Compare-CtsUtf8Ordinal, Get-CtsBytesSha256, Get-CtsCanonicalJsonSha256 and Test-CtsCanonicalValue.
        The functions are module-private, so they are reached with Invoke-InLab (the CtsReliability module scope).

    Preconditions:
        - Windows PowerShell 5.1 or PowerShell 7+ with Pester 5 or later; ..\CtsReliability.psm1 loads src\CanonicalJson.ps1.
        - Tests\Fixtures\canonical-json-golden.bin present (binary; Tests\Fixtures\.gitattributes pins it as -text).
        - The source is ASCII only; non-ASCII test data is built from code points.

    Post-conditions:
        - Pure computation: no file is written and no host, VM or network state is touched.
#>

BeforeDiscovery {
    $script:Max = [long]9007199254740992
    $script:IntegerAccepted = @(
        @{ Name = 'Int32 0'; Value = 0; Text = '0' }
        @{ Name = 'Int32 -1'; Value = -1; Text = '-1' }
        @{ Name = 'Int32 max'; Value = [int]::MaxValue; Text = '2147483647' }
        @{ Name = 'Int32 min'; Value = [int]::MinValue; Text = '-2147483648' }
        @{ Name = 'Byte 255'; Value = [byte]255; Text = '255' }
        @{ Name = 'SByte -128'; Value = [sbyte]-128; Text = '-128' }
        @{ Name = 'Int16 -32768'; Value = [int16]-32768; Text = '-32768' }
        @{ Name = 'UInt16 65535'; Value = [uint16]65535; Text = '65535' }
        @{ Name = 'UInt32 max'; Value = [uint32]4294967295; Text = '4294967295' }
        @{ Name = 'Int64 2^53 (inclusive)'; Value = [long]9007199254740992; Text = '9007199254740992' }
        @{ Name = 'Int64 -2^53 (inclusive)'; Value = [long]-9007199254740992; Text = '-9007199254740992' }
        @{ Name = 'Int64 2^53-1'; Value = [long]9007199254740991; Text = '9007199254740991' }
        @{ Name = 'Int64 -2^53+1'; Value = [long]-9007199254740991; Text = '-9007199254740991' }
        @{ Name = 'UInt64 2^53 (inclusive)'; Value = [uint64]9007199254740992; Text = '9007199254740992' }
        @{ Name = 'UInt64 2^53-1'; Value = [uint64]9007199254740991; Text = '9007199254740991' }
    )
    $script:IntegerRejected = @(
        @{ Name = 'Int64 2^53+1'; Value = [long]9007199254740993 }
        @{ Name = 'Int64 -(2^53+1)'; Value = [long]-9007199254740993 }
        @{ Name = 'UInt64 2^53+1'; Value = [uint64]9007199254740993 }
        @{ Name = 'UInt64 2^53+2'; Value = [uint64]9007199254740994 }
        @{ Name = 'Int64 max'; Value = [long]::MaxValue }
        @{ Name = 'Int64 min'; Value = [long]::MinValue }
        @{ Name = 'UInt64 max'; Value = [uint64]::MaxValue }
    )
    $script:NotCanonical = @(
        @{ Name = 'double 1.5'; Value = [double]1.5 }
        @{ Name = 'double 1.0 (integral but a double)'; Value = [double]1.0 }
        @{ Name = 'double 2^53'; Value = [double]9007199254740992 }
        @{ Name = 'double NaN'; Value = [double]::NaN }
        @{ Name = 'double +Infinity'; Value = [double]::PositiveInfinity }
        @{ Name = 'double -Infinity'; Value = [double]::NegativeInfinity }
        @{ Name = 'single 1'; Value = [single]1 }
        @{ Name = 'decimal 1'; Value = [decimal]1 }
        @{ Name = 'decimal 1.5'; Value = [decimal]1.5 }
        @{ Name = 'decimal 2^53'; Value = [decimal]9007199254740992 }
        @{ Name = 'DateTime'; Value = [datetime]'2026-01-02T03:04:05Z' }
        @{ Name = 'DateTimeOffset'; Value = [datetimeoffset]::new(2026, 1, 2, 3, 4, 5, [timespan]::Zero) }
        @{ Name = 'TimeSpan'; Value = [timespan]::FromSeconds(5) }
        @{ Name = 'Guid'; Value = [guid]::Empty }
        @{ Name = 'Char'; Value = [char]'a' }
        @{ Name = 'enum'; Value = [System.DayOfWeek]::Monday }
    )
}

BeforeAll {
    $script:Root = Split-Path $PSScriptRoot -Parent
    Import-Module (Join-Path $script:Root 'CtsReliability.psm1') -Force
    $script:Module = Get-Module CtsReliability
    $script:Utf8 = [System.Text.UTF8Encoding]::new($false, $true)
    function Invoke-InLab([scriptblock]$Script, [object[]]$Arguments = @()) { & $script:Module $Script @Arguments }
    function Get-Canonical($Value) { Invoke-InLab { param($v) ConvertTo-CtsCanonicalJson -Value $v } @(, $Value) }
    function Get-Thrown([scriptblock]$Script, [object[]]$Arguments = @()) {
        try { $null = Invoke-InLab $Script $Arguments } catch { return $_.Exception }
        return $null
    }
    function Get-CanonicalThrown($Value) { Get-Thrown { param($v) ConvertTo-CtsCanonicalJson -Value $v } @(, $Value) }
    function Get-Pointer($Exception) { [string]$Exception.Data['Pointer'] }
    function ConvertTo-Hex([byte[]]$Bytes) { ($Bytes | ForEach-Object { $_.ToString('x2') }) -join '' }
    function Get-ReferenceSha256([byte[]]$Bytes) {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { ConvertTo-Hex $sha.ComputeHash($Bytes) } finally { $sha.Dispose() }
    }
    function New-Chain([int]$Levels, [string]$Kind) {
        # $Levels nested containers, innermost empty. Kind: dict, array, object or mixed (arrays at even levels counted from the inside).
        $value = $null
        for ($i = 1; $i -le $Levels; $i++) {
            $array = $Kind -eq 'array' -or ($Kind -eq 'mixed' -and $i % 2 -eq 0)
            if ($i -eq 1) { $value = if ($array) { , @() } elseif ($Kind -eq 'object') { [pscustomobject]@{} } else { @{} } }
            elseif ($array) { $value = , $value }
            elseif ($Kind -eq 'object') { $value = [pscustomobject]@{ k = $value } }
            else { $value = @{ k = $value } }
        }
        return , $value
    }
    function New-RandomText([System.Random]$Random, [string[]]$Alphabet, [int]$Min, [int]$Max) {
        $builder = [System.Text.StringBuilder]::new()
        $length = $Random.Next($Min, $Max + 1)
        for ($i = 0; $i -lt $length; $i++) { [void]$builder.Append($Alphabet[$Random.Next($Alphabet.Count)]) }
        return $builder.ToString()
    }
    function Get-Utf8Bytes([string]$Text) { , $script:Utf8.GetBytes($Text) }
    function Compare-ByteWise([byte[]]$A, [byte[]]$B) {
        $n = [Math]::Min($A.Length, $B.Length)
        for ($i = 0; $i -lt $n; $i++) { if ($A[$i] -ne $B[$i]) { return $(if ($A[$i] -lt $B[$i]) { -1 } else { 1 }) } }
        return [Math]::Sign($A.Length - $B.Length)
    }
    $script:Emoji = [char]::ConvertFromUtf32(0x1F600)
    $script:Supp10000 = [char]::ConvertFromUtf32(0x10000)
    $script:Last = [char]::ConvertFromUtf32(0x10FFFF)
    $script:EAcute = [string][char]0x00E9
    $script:Euro = [string][char]0x20AC
    $script:Ls = [string][char]0x2028
    $script:PrivateUse = [string][char]0xE000
    $script:HighSurrogate = [string][char]0xD83D
    $script:LowSurrogate = [string][char]0xDE00

    # The golden document, built with scrambled insertion order in three equivalent representations.
    $strValue = 'q"b\c' + [char]10 + [char]9 + [char]1 + [char]0x1F + [char]0x7F + ' ' + $script:EAcute + ' ' + $script:Euro + ' ' + $script:Ls + ' ' + $script:Emoji
    $script:GoldenStr = $strValue
    function New-GoldenHashtable {
        $nested = @{}; $nested['y'] = @(@{ b = 1; a = @() }); $nested['x'] = ''
        $h = @{}
        $h[$script:Emoji] = 'supplementary key'; $h['ints'] = @(0, -1, 255, [long]9007199254740992, [long]-9007199254740992)
        $h['_'] = $null; $h['nested'] = $nested; $h[$script:PrivateUse] = 'private-use key'; $h['Z'] = $true
        $h['str'] = $script:GoldenStr; $h['B'] = $false; $h['a'] = @{}; $h['empty'] = @(); $h[$script:EAcute] = 'latin key'
        return $h
    }
    function New-GoldenOrdered([string[]]$Order) {
        $nested = [ordered]@{}; $nested['x'] = ''; $nested['y'] = @([ordered]@{ a = @(); b = 1 })
        $values = @{
            ints = @(0, -1, 255, [long]9007199254740992, [long]-9007199254740992); str = $script:GoldenStr; _ = $null; Z = $true; B = $false
            a = [ordered]@{}; empty = @(); nested = $nested
        }
        $values[$script:Emoji] = 'supplementary key'; $values[$script:PrivateUse] = 'private-use key'; $values[$script:EAcute] = 'latin key'
        $o = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
        foreach ($k in $Order) { $o[$k] = $values[$k] }
        return $o
    }
    function New-GoldenObject {
        $inner = [pscustomobject]@{}
        $inner | Add-Member NoteProperty b 1; $inner | Add-Member NoteProperty a @()
        $nested = [pscustomobject]@{}
        $nested | Add-Member NoteProperty y @($inner); $nested | Add-Member NoteProperty x ''
        $o = [pscustomobject]@{}
        $o | Add-Member NoteProperty $script:EAcute 'latin key'
        $o | Add-Member NoteProperty ints @(0, -1, 255, [long]9007199254740992, [long]-9007199254740992)
        $o | Add-Member NoteProperty $script:Emoji 'supplementary key'
        $o | Add-Member NoteProperty empty @()
        $o | Add-Member NoteProperty a ([pscustomobject]@{})
        $o | Add-Member NoteProperty _ $null
        $o | Add-Member NoteProperty str $script:GoldenStr
        $o | Add-Member NoteProperty Z $true
        $o | Add-Member NoteProperty nested $nested
        $o | Add-Member NoteProperty B $false
        $o | Add-Member NoteProperty $script:PrivateUse 'private-use key'
        return $o
    }
    $script:GoldenKeys = @('B', 'Z', '_', 'a', 'empty', 'ints', 'nested', 'str', $script:EAcute, $script:PrivateUse, $script:Emoji)
    $script:GoldenFile = [System.IO.File]::ReadAllBytes((Join-Path $PSScriptRoot 'Fixtures\canonical-json-golden.bin'))
    $script:GoldenSha256 = '2ca40cd3f845d36c36504f1a88899487886655bbf18cd287f8694dfda8e92815'
    $script:GoldenFileSha256 = '1e94922e073913347cc7c0580b5e110be9431af257ffad143811008fa2ed9eca'
    # Independent expectation: written out by hand, not produced by the serializer.
    $script:GoldenExpectedText = '{"B":false,"Z":true,"_":null,"a":{},"empty":[],"ints":[0,-1,255,9007199254740992,-9007199254740992],' +
        '"nested":{"x":"","y":[{"a":[],"b":1}]},"str":"q\"b\\c\u000a\u0009\u0001\u001f' + [char]0x7F + ' ' + $script:EAcute + ' ' + $script:Euro + ' ' + $script:Ls + ' ' + $script:Emoji + '",' +
        '"' + $script:EAcute + '":"latin key","' + $script:PrivateUse + '":"private-use key","' + $script:Emoji + '":"supplementary key"}'
}

Describe 'Golden bytes (Fixtures\canonical-json-golden.bin)' {
    It 'the fixture is the 265-byte file form: 264 unterminated bytes plus one LF, with the committed digests' {
        $script:GoldenFile.Length | Should -Be 265
        $script:GoldenFile[264] | Should -Be 0x0A
        $script:GoldenFile[263] | Should -Be 0x7D -Because 'the unterminated value ends with the closing brace'
        Get-ReferenceSha256 $script:GoldenFile | Should -Be $script:GoldenFileSha256
        Get-ReferenceSha256 ([byte[]]$script:GoldenFile[0..263]) | Should -Be $script:GoldenSha256
        $script:GoldenFile[0] | Should -Be 0x7B -Because 'there is no byte order mark'
        @($script:GoldenFile | Where-Object { $_ -eq 0x0A }).Count | Should -Be 1 -Because 'the only raw LF is the file-form terminator; the LF inside the string is escaped'
    }
    It 'the hand-written expectation encodes to exactly the fixture bytes' {
        $expected = Get-Utf8Bytes $script:GoldenExpectedText
        $expected.Length | Should -Be 264
        ConvertTo-Hex $expected | Should -Be (ConvertTo-Hex ([byte[]]$script:GoldenFile[0..263]))
    }
    It 'serializes the Hashtable form to the golden text and the golden unterminated bytes' {
        $h = New-GoldenHashtable
        Get-Canonical $h | Should -BeExactly $script:GoldenExpectedText
        $bytes = Invoke-InLab { param($v) ConvertTo-CtsCanonicalJsonBytes -Value $v } @(, $h)
        ConvertTo-Hex $bytes | Should -Be (ConvertTo-Hex ([byte[]]$script:GoldenFile[0..263]))
    }
    It 'serializes the file form (-AppendLf) to exactly the 265 fixture bytes' {
        $bytes = Invoke-InLab { param($v) ConvertTo-CtsCanonicalJsonBytes -Value $v -AppendLf } @(, (New-GoldenHashtable))
        $bytes.Length | Should -Be 265
        ConvertTo-Hex $bytes | Should -Be (ConvertTo-Hex $script:GoldenFile)
    }
    It 'digests the UNTERMINATED bytes: Get-CtsCanonicalJsonSha256 is 2ca40cd3... and never the LF form 1e94922e...' {
        $digest = Invoke-InLab { param($v) Get-CtsCanonicalJsonSha256 -Value $v } @(, (New-GoldenHashtable))
        $digest | Should -BeExactly $script:GoldenSha256
        $digest | Should -Not -Be $script:GoldenFileSha256
        Invoke-InLab { param($b) Get-CtsBytesSha256 -Bytes $b } @(, [byte[]]$script:GoldenFile[0..263]) | Should -BeExactly $script:GoldenSha256
    }
    It 'serializes the ordered-dictionary form, inserted in <Name> order, to the same bytes' -ForEach @(
        @{ Name = 'sorted'; Order = $null }
        @{ Name = 'reverse'; Order = 'reverse' }
        @{ Name = 'interleaved'; Order = 'interleaved' }
    ) {
        $keys = $script:GoldenKeys
        $order = switch ($Order) {
            'reverse' { $keys[($keys.Count - 1)..0] }
            'interleaved' { @($keys | Where-Object { $keys.IndexOf($_) % 2 -eq 0 }) + @($keys | Where-Object { $keys.IndexOf($_) % 2 -eq 1 }) }
            default { $keys }
        }
        Get-Canonical (New-GoldenOrdered $order) | Should -BeExactly $script:GoldenExpectedText
    }
    It 'serializes the custom-object form (members added in scrambled order) to the same bytes' {
        Get-Canonical (New-GoldenObject) | Should -BeExactly $script:GoldenExpectedText
    }
    It 'is independent of insertion order for 25 seeded random permutations of the keys' {
        $random = [System.Random]::new(13)
        foreach ($trial in 1..25) {
            $order = @($script:GoldenKeys | Sort-Object { $random.Next() })
            Get-Canonical (New-GoldenOrdered $order) | Should -BeExactly $script:GoldenExpectedText
        }
    }
}

Describe 'ConvertTo-CtsCanonicalJson: scalars and layout' {
    It 'renders <Name>' -ForEach @(
        @{ Name = 'null'; Value = $null; Text = 'null' }
        @{ Name = 'true'; Value = $true; Text = 'true' }
        @{ Name = 'false'; Value = $false; Text = 'false' }
        @{ Name = 'empty string'; Value = ''; Text = '""' }
        @{ Name = 'a string'; Value = 'x y'; Text = '"x y"' }
        @{ Name = 'empty array'; Value = @(); Text = '[]' }
        @{ Name = 'empty hashtable'; Value = @{}; Text = '{}' }
        @{ Name = 'empty custom object'; Value = [pscustomobject]@{}; Text = '{}' }
        @{ Name = 'a null member'; Value = @{ a = $null }; Text = '{"a":null}' }
        @{ Name = 'an array of mixed scalars'; Value = @(1, 'a', $true, $null); Text = '[1,"a",true,null]' }
        @{ Name = 'a single-element array stays an array'; Value = , @(5); Text = '[[5]]' }
        @{ Name = 'nested empties'; Value = @{ b = @(); a = @{} }; Text = '{"a":{},"b":[]}' }
    ) {
        Get-Canonical $Value | Should -BeExactly $Text
    }
    It 'has no whitespace outside strings and no trailing LF' {
        $text = Get-Canonical @{ b = @(1, 2, @{ d = 'x y'; c = $null }); a = $true }
        $text | Should -BeExactly '{"a":true,"b":[1,2,{"c":null,"d":"x y"}]}'
        $text.EndsWith("`n") | Should -BeFalse
        $text.Contains("`r") | Should -BeFalse
    }
    It 'renders integers the same under culture <Culture> (invariant digits and ASCII minus)' -ForEach @(
        @{ Culture = 'sv-SE' }, @{ Culture = 'fa-IR' }, @{ Culture = 'de-DE' }
    ) {
        $culture = try { [System.Globalization.CultureInfo]::GetCultureInfo($Culture) } catch { $null }
        if (-not $culture) { Set-ItResult -Skipped -Because "culture $Culture is not available"; return }
        $thread = [System.Threading.Thread]::CurrentThread
        $previous = $thread.CurrentCulture
        try {
            $thread.CurrentCulture = $culture
            Get-Canonical @(-12345, 9007199254740992, -9007199254740992) | Should -BeExactly '[-12345,9007199254740992,-9007199254740992]'
        }
        finally { $thread.CurrentCulture = $previous }
    }
    It 'treats a dictionary with a non-string key by its string form' {
        Get-Canonical @{ 5 = 'x' } | Should -BeExactly '{"5":"x"}'
    }
    It 'accepts the same (acyclic) object referenced twice' {
        $shared = @{ s = 1 }
        Get-Canonical @{ a = $shared; b = $shared; c = @($shared, $shared) } | Should -BeExactly '{"a":{"s":1},"b":{"s":1},"c":[{"s":1},{"s":1}]}'
    }
    It 'accepts keys that differ only by Unicode normalization as two distinct keys (no normalization)' {
        $composed = [string][char]0x00E9
        $decomposed = 'e' + [char]0x0301
        $d = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
        $d[$decomposed] = 1; $d[$composed] = 2
        $text = Get-Canonical $d
        $text | Should -BeExactly ('{"' + $decomposed + '":1,"' + $composed + '":2}') -Because 'U+0065 U+0301 begins with byte 0x65, before U+00E9 (C3 A9)'
    }
}

Describe 'ConvertTo-CtsCanonicalJson: integers' {
    It 'accepts <Name> and writes <Text>' -ForEach $script:IntegerAccepted {
        Get-Canonical $Value | Should -BeExactly $Text
        Get-Canonical @{ n = @($Value) } | Should -BeExactly ('{"n":[' + $Text + ']}')
    }
    It 'rejects <Name> with an ArgumentException whose pointer is the value' -ForEach $script:IntegerRejected {
        $ex = Get-CanonicalThrown $Value
        $ex | Should -Not -BeNullOrEmpty
        $ex.GetType().FullName | Should -Be 'System.ArgumentException'
        Get-Pointer $ex | Should -BeExactly ''
        $nested = Get-CanonicalThrown @{ a = @(0, $Value) }
        $nested.GetType().FullName | Should -Be 'System.ArgumentException'
        Get-Pointer $nested | Should -BeExactly '/a/1'
    }
    It 'rejects <Name> because it has no canonical form, with the pointer of the offending element' -ForEach $script:NotCanonical {
        $ex = Get-CanonicalThrown $Value
        $ex | Should -Not -BeNullOrEmpty
        $ex.GetType().FullName | Should -Be 'System.ArgumentException'
        Get-Pointer $ex | Should -BeExactly ''
        Get-Pointer (Get-CanonicalThrown ([ordered]@{ ok = 1; list = @(@{ deep = $Value }) })) | Should -BeExactly '/list/0/deep'
    }
    It 'reports the pointer of the FIRST offending element, in key order' {
        $ex = Get-CanonicalThrown ([ordered]@{ z = [double]1; a = [double]2 })
        Get-Pointer $ex | Should -BeExactly '/a'
    }
    It 'does not mistake an in-range integer-valued string or boolean for a number' {
        Get-Canonical '9007199254740993' | Should -BeExactly '"9007199254740993"'
    }
}

Describe 'Object key order is UTF-8 byte order' {
    It 'puts U+E000 before U+1F600 (UTF-16 order would put the surrogate pair first)' {
        $d = [ordered]@{}; $d[$script:Emoji] = 1; $d[$script:PrivateUse] = 2
        Get-Canonical $d | Should -BeExactly ('{"' + $script:PrivateUse + '":2,"' + $script:Emoji + '":1}')
        $d = [ordered]@{}; $d[$script:PrivateUse] = 2; $d[$script:Emoji] = 1
        Get-Canonical $d | Should -BeExactly ('{"' + $script:PrivateUse + '":2,"' + $script:Emoji + '":1}')
    }
    It 'orders <Name>' -ForEach @(
        @{ Name = 'ASCII upper case before lower case and underscore between them'; Keys = @('b', 'a', '_', 'Z', 'C'); Expected = @('C', 'Z', '_', 'a', 'b') }
        @{ Name = 'a prefix before its extension'; Keys = @('ab', 'a', 'abc', 'aa'); Expected = @('a', 'aa', 'ab', 'abc') }
        @{ Name = 'the empty key first'; Keys = @('a', ''); Expected = @('', 'a') }
        @{ Name = 'digits before letters'; Keys = @('a', '9', '10', '1'); Expected = @('1', '10', '9', 'a') }
        @{ Name = 'U+D7FF < U+E000 < U+FFFF < U+10000 < U+1F600 < U+10FFFF'; Keys = @([char]::ConvertFromUtf32(0x10FFFF), [string][char]0xFFFF, [char]::ConvertFromUtf32(0x1F600), [string][char]0xE000, [char]::ConvertFromUtf32(0x10000), [string][char]0xD7FF); Expected = @([string][char]0xD7FF, [string][char]0xE000, [string][char]0xFFFF, [char]::ConvertFromUtf32(0x10000), [char]::ConvertFromUtf32(0x1F600), [char]::ConvertFromUtf32(0x10FFFF)) }
        @{ Name = 'U+FF5E before U+10000'; Keys = @([char]::ConvertFromUtf32(0x10000), [string][char]0xFF5E); Expected = @([string][char]0xFF5E, [char]::ConvertFromUtf32(0x10000)) }
        @{ Name = 'a Latin key after every ASCII key'; Keys = @([string][char]0x00E9, 'z', '~', 'A'); Expected = @('A', 'z', '~', [string][char]0x00E9) }
        @{ Name = 'a supplementary key against a BMP key sharing its prefix'; Keys = @(('a' + [char]::ConvertFromUtf32(0x10000)), ('a' + [char]0xE000), 'a'); Expected = @('a', ('a' + [char]0xE000), ('a' + [char]::ConvertFromUtf32(0x10000))) }
    ) {
        foreach ($direction in 'forward', 'reverse') {
            $d = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
            $sequence = if ($direction -eq 'forward') { $Keys } else { $Keys[($Keys.Count - 1)..0] }
            foreach ($k in $sequence) { $d[$k] = 0 }
            $expectedText = '{' + (($Expected | ForEach-Object { '"' + $_ + '":0' }) -join ',') + '}'
            Get-Canonical $d | Should -BeExactly $expectedText
        }
    }
    It 'sorts custom-object members by UTF-8 byte order too' {
        $o = [pscustomobject]@{}
        $o | Add-Member NoteProperty $script:Emoji 1
        $o | Add-Member NoteProperty $script:PrivateUse 2
        $o | Add-Member NoteProperty b 3
        Get-Canonical $o | Should -BeExactly ('{"b":3,"' + $script:PrivateUse + '":2,"' + $script:Emoji + '":1}')
    }
    It 'matches an independent byte-wise reference for 200 seeded random key sets' {
        $alphabet = @('a', 'b', '_', '0', '9', [string][char]0x00DF, [string][char]0x07FF, [string][char]0xD7FF, [string][char]0xE000, [string][char]0xFF5E, [string][char]0xFFFF,
            [char]::ConvertFromUtf32(0x10000), [char]::ConvertFromUtf32(0x1F600), [char]::ConvertFromUtf32(0x10FFFF))
        $random = [System.Random]::new(53)
        $mismatches = [System.Collections.Generic.List[string]]::new()
        foreach ($trial in 1..200) {
            $keys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
            $count = $random.Next(2, 9)
            while ($keys.Count -lt $count) { $null = $keys.Add((New-RandomText $random $alphabet 1 3)) }
            $d = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
            foreach ($k in $keys) { $d[$k] = 0 }
            $sorted = [System.Collections.Generic.List[string]]::new()
            foreach ($k in $keys) {
                $at = 0
                while ($at -lt $sorted.Count -and (Compare-ByteWise ([byte[]]$script:Utf8.GetBytes($sorted[$at])) ([byte[]]$script:Utf8.GetBytes($k))) -lt 0) { $at++ }
                $sorted.Insert($at, $k)
            }
            $expectedText = '{' + (($sorted | ForEach-Object { '"' + $_ + '":0' }) -join ',') + '}'
            if ((Get-Canonical $d) -cne $expectedText) { $mismatches.Add("trial $trial") }
        }
        $mismatches | Should -BeNullOrEmpty
    }
}

Describe 'Keys that differ only by case' {
    It 'rejects <Name> and reports the pointer of the colliding key' -ForEach @(
        @{ Name = 'a and A'; First = 'a'; Second = 'A' }
        @{ Name = 'mixed-case words'; First = 'Alpha'; Second = 'ALPHA' }
    ) {
        $d = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
        $d[$First] = 1; $d[$Second] = 2
        $ex = Get-CanonicalThrown $d
        $ex | Should -Not -BeNullOrEmpty
        $ex.GetType().FullName | Should -Be 'System.ArgumentException'
        Get-Pointer $ex | Should -BeExactly ('/' + $Second)
        $nested = Get-CanonicalThrown @{ outer = @($d) }
        Get-Pointer $nested | Should -BeExactly ('/outer/0/' + $Second)
    }
    It 'accepts <Name> as two distinct keys (the collision check folds ASCII A-Z only) with fixed bytes and digest' -ForEach @(
        @{ Name = 'Latin-1 e-acute and E-acute'; Low = 0x00E9; Up = 0x00C9; Hex = '7b22c389223a322c22c3a9223a317d'; Sha = '23a9339d93398402ed8a3d75592c7e2dcb3a0075e0d59014d773d456e11c213c' }
        @{ Name = 'Greek alpha and capital alpha'; Low = 0x03B1; Up = 0x0391; Hex = '7b22ce91223a322c22ceb1223a317d'; Sha = '0e2a1668d7c959396a353b6bc59b73855c3f0f57f3d7950a69b4ce7e20c44750' }
        @{ Name = 'Georgian Mkhedruli U+10D0 and Mtavruli U+1C90'; Low = 0x1C90; Up = 0x10D0; Hex = '7b22e18390223a322c22e1b290223a317d'; Sha = '8bdd188e790669e254796f8f1ac9712c37ba6347b3dff87f6ffc822101844d95' }
        @{ Name = 'Vithkuqi U+10570 and U+10597'; Low = 0x10570; Up = 0x10597; Hex = '7b22f09095b0223a312c22f0909697223a327d'; Sha = '5a06fec468086f652a5d620e6e00703cc156e7c711e7b4b883ee4f609c7b3dc1' }
    ) {
        foreach ($direction in 'forward', 'reverse') {
            $d = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
            $pairs = @(@([char]::ConvertFromUtf32($Low), 1), @([char]::ConvertFromUtf32($Up), 2))
            if ($direction -eq 'reverse') { $pairs = @($pairs[1], $pairs[0]) }
            foreach ($pair in $pairs) { $d[$pair[0]] = $pair[1] }
            $bytes = Invoke-InLab { param($v) ConvertTo-CtsCanonicalJsonBytes -Value $v } @(, $d)
            ConvertTo-Hex $bytes | Should -BeExactly $Hex
            Get-ReferenceSha256 $bytes | Should -BeExactly $Sha
            Invoke-InLab { param($v) Get-CtsCanonicalJsonSha256 -Value $v } @(, $d) | Should -BeExactly $Sha
            Invoke-InLab { param($v) Test-CtsCanonicalValue -Value $v } @(, $d) | Should -BeTrue
        }
    }
    It 'serializes all eight non-ASCII case pairs together with fixed bytes (identical on both editions)' {
        $d = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
        $i = 0
        foreach ($code in 0x10D0, 0x1C90, 0x10570, 0x10597, 0x00E9, 0x00C9, 0x03B1, 0x0391) { $i++; $d[[char]::ConvertFromUtf32($code)] = $i }
        $bytes = Invoke-InLab { param($v) ConvertTo-CtsCanonicalJsonBytes -Value $v } @(, $d)
        ConvertTo-Hex $bytes | Should -BeExactly '7b22c389223a362c22c3a9223a352c22ce91223a382c22ceb1223a372c22e18390223a312c22e1b290223a322c22f09095b0223a332c22f0909697223a347d'
        Get-ReferenceSha256 $bytes | Should -BeExactly '5765a900d40d1763b002acfc1d569dcd6f918ed2064013d0580072c5810ecd4f'
    }
    It 'still rejects ASCII collisions <First>/<Second> wherever they occur in the key' -ForEach @(
        @{ First = 'ab'; Second = 'aB' }
        @{ First = 'aB'; Second = 'Ab' }
        @{ First = 'k_x'; Second = 'K_X' }
        @{ First = 'z'; Second = 'Z' }
        @{ First = 'xyz'; Second = 'XYZ' }
        @{ First = 'a'; Second = 'A' }
        @{ First = ('a' + [char]0x00E9 + 'b'); Second = ('A' + [char]0x00E9 + 'B') }
    ) {
        $d = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
        $d[$First] = 1; $d[$Second] = 2
        $ex = Get-CanonicalThrown $d
        $ex.GetType().FullName | Should -Be 'System.ArgumentException'
        Get-Pointer $ex | Should -BeExactly ('/' + $Second)
    }
    It 'does not fold characters next to the ASCII letter range (@ [ ` {)' {
        $d = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
        foreach ($k in '@', '`', '[', '{') { $d[$k] = 1 }
        Get-Canonical $d | Should -BeExactly '{"@":1,"[":1,"`":1,"{":1}'
    }
    It 'rejects collisions in an ordinal OrderedDictionary and reports the pointer with escaping' {
        $o = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
        $o['a/b'] = 1; $o['A/B'] = 2
        Get-Pointer (Get-CanonicalThrown $o) | Should -BeExactly '/A~1B'
    }
    It 'accepts keys that differ by more than case' {
        $d = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
        $d['a'] = 1; $d['A1'] = 2; $d['b'] = 3
        Get-Canonical $d | Should -BeExactly '{"A1":2,"a":1,"b":3}'
    }
    It 'reports a collision through Test-CtsCanonicalValue -Detail' {
        $d = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
        $d['k'] = 1; $d['K'] = 2
        $detail = Invoke-InLab { param($v) Test-CtsCanonicalValue -Value $v -Detail } @(, $d)
        $detail.IsCanonical | Should -BeFalse
        $detail.Pointer | Should -BeExactly '/K'
        $detail.Message | Should -Match 'case'
    }
}

Describe 'Lone surrogates' {
    It 'rejects a string value holding <Name>' -ForEach @(
        @{ Name = 'a lone high surrogate'; Text = [string][char]0xD83D }
        @{ Name = 'a lone low surrogate'; Text = [string][char]0xDE00 }
        @{ Name = 'two high surrogates'; Text = ([string][char]0xD83D + [char]0xD83D) }
        @{ Name = 'a reversed pair (low then high)'; Text = ([string][char]0xDE00 + [char]0xD83D) }
        @{ Name = 'a trailing high surrogate'; Text = ('ab' + [char]0xD83D) }
        @{ Name = 'a leading low surrogate'; Text = ([string][char]0xDE00 + 'ab') }
        @{ Name = 'a high surrogate followed by a letter'; Text = ([string][char]0xD83D + 'a') }
    ) {
        $ex = Get-CanonicalThrown $Text
        $ex.GetType().FullName | Should -Be 'System.ArgumentException'
        Get-Pointer $ex | Should -BeExactly ''
        Get-Pointer (Get-CanonicalThrown @{ list = @('ok', @{ v = $Text }) }) | Should -BeExactly '/list/1/v'
        Get-Pointer (Get-CanonicalThrown @('ok', $Text)) | Should -BeExactly '/1'
        Invoke-InLab { param($v) Test-CtsCanonicalValue -Value $v } @(, @{ v = $Text }) | Should -BeFalse
        { Invoke-InLab { param($t) ConvertTo-CtsCanonicalJsonString -Text $t } @(, $Text) } | Should -Throw -ExceptionType ([System.ArgumentException])
    }
    It 'rejects an object key holding <Name> and points at the key' -ForEach @(
        @{ Name = 'a lone high surrogate'; Key = ('k' + [char]0xD83D) }
        @{ Name = 'a lone low surrogate'; Key = ([string][char]0xDE00 + 'k') }
    ) {
        $d = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
        $d[$Key] = 1
        $ex = Get-CanonicalThrown @{ outer = $d }
        $ex.GetType().FullName | Should -Be 'System.ArgumentException'
        (Get-Pointer $ex).StartsWith('/outer/') | Should -BeTrue
        $o = [pscustomobject]@{}
        $o | Add-Member NoteProperty $Key 1
        (Get-Pointer (Get-CanonicalThrown $o)).StartsWith('/') | Should -BeTrue
        Get-CanonicalThrown $o | Should -Not -BeNullOrEmpty
    }
    It 'accepts a valid surrogate pair, raw, in a value and a key' {
        $d = [ordered]@{}; $d[$script:Emoji] = $script:Emoji + 'x' + $script:Supp10000
        Get-Canonical $d | Should -BeExactly ('{"' + $script:Emoji + '":"' + $script:Emoji + 'x' + $script:Supp10000 + '"}')
    }
}

Describe 'Nesting depth and cycles' {
    It 'accepts 64 nested <Kind> containers' -ForEach @(
        @{ Kind = 'dict' }, @{ Kind = 'array' }, @{ Kind = 'object' }, @{ Kind = 'mixed' }
    ) {
        $chain = New-Chain 64 $Kind
        { Get-Canonical $chain } | Should -Not -Throw
        $text = Get-Canonical $chain
        $text.Length | Should -BeGreaterThan 64
        Invoke-InLab { param($v) Test-CtsCanonicalValue -Value $v } @(, $chain) | Should -BeTrue
    }
    It 'rejects the 65th nested <Kind> container with the pointer of that container' -ForEach @(
        @{ Kind = 'dict'; Step = '/k' }, @{ Kind = 'array'; Step = '/0' }, @{ Kind = 'object'; Step = '/k' }
    ) {
        $chain = New-Chain 65 $Kind
        $ex = Get-CanonicalThrown $chain
        $ex | Should -Not -BeNullOrEmpty
        $ex.GetType().FullName | Should -Be 'System.ArgumentException'
        Get-Pointer $ex | Should -BeExactly ($Step * 64)
        $ex.Message | Should -Match '64'
        $detail = Invoke-InLab { param($v) Test-CtsCanonicalValue -Value $v -Detail } @(, $chain)
        $detail.IsCanonical | Should -BeFalse
        $detail.Pointer | Should -BeExactly ($Step * 64)
    }
    It 'rejects a mixed dictionary and array chain of 65 containers' {
        $ex = Get-CanonicalThrown (New-Chain 65 'mixed')
        $ex.GetType().FullName | Should -Be 'System.ArgumentException'
        (Get-Pointer $ex).Split('/').Count | Should -Be 65 -Because 'the pointer has 64 tokens after the leading slash'
    }
    It 'counts only containers: a scalar inside the 64th container is accepted' {
        $leaf = @{ v = 1 }
        $value = $leaf
        foreach ($i in 2..64) { $value = @{ k = $value } }
        Get-Canonical $value | Should -Match '"v":1'
    }
    It 'refuses <Name> with an ArgumentException instead of overflowing the stack' -ForEach @(
        @{ Name = 'a dictionary that contains itself'; Kind = 'dict' }
        @{ Name = 'a list that contains itself'; Kind = 'list' }
        @{ Name = 'a custom object whose member is itself'; Kind = 'object' }
        @{ Name = 'two dictionaries that contain each other'; Kind = 'pair' }
        @{ Name = 'a cycle through an array inside a dictionary'; Kind = 'viaarray' }
    ) {
        switch ($Kind) {
            'dict' { $v = @{}; $v['self'] = $v }
            'list' { $v = [System.Collections.ArrayList]::new(); [void]$v.Add($v) }
            'object' { $v = [pscustomobject]@{ self = $null }; $v.self = $v }
            'pair' { $v = @{}; $other = @{ back = $v }; $v['next'] = $other }
            'viaarray' { $v = @{}; $v['items'] = @($v) }
        }
        $ex = Get-CanonicalThrown $v
        $ex | Should -Not -BeNullOrEmpty
        $ex.GetType().FullName | Should -Be 'System.ArgumentException'
        (Get-Pointer $ex).Length | Should -BeGreaterThan 100 -Because 'the pointer shows the path to the 65th level'
        Invoke-InLab { param($x) Test-CtsCanonicalValue -Value $x } @(, $v) | Should -BeFalse
    }
}

Describe 'RFC 6901 pointers' {
    It 'escapes ~ as ~0 and / as ~1 in <Name>' -ForEach @(
        @{ Name = 'a slash'; Key = 'a/b'; Token = 'a~1b' }
        @{ Name = 'a tilde'; Key = 'a~b'; Token = 'a~0b' }
        @{ Name = 'both, tilde first'; Key = '~/'; Token = '~0~1' }
        @{ Name = 'a literal ~1 (must become ~01, not ~1)'; Key = '~1'; Token = '~01' }
        @{ Name = 'a literal ~0'; Key = '~0'; Token = '~00' }
        @{ Name = 'two slashes'; Key = '//'; Token = '~1~1' }
        @{ Name = 'the empty key'; Key = ''; Token = '' }
    ) {
        $d = @{}; $d[$Key] = @(1, [double]2.5)
        Get-Pointer (Get-CanonicalThrown $d) | Should -BeExactly ('/' + $Token + '/1')
    }
    It 'uses member names for custom objects and zero-based indexes for arrays' {
        $o = [pscustomobject]@{ 'x/y' = @(0, 1, [pscustomobject]@{ 'm~n' = [datetime]'2026-01-01Z' }) }
        Get-Pointer (Get-CanonicalThrown $o) | Should -BeExactly '/x~1y/2/m~0n'
    }
    It 'returns IsCanonical true with an empty pointer and message for a valid value' {
        $detail = Invoke-InLab { param($v) Test-CtsCanonicalValue -Value $v -Detail } @(, @{ a = 1 })
        $detail.IsCanonical | Should -BeTrue
        $detail.Pointer | Should -BeExactly ''
        $detail.Message | Should -BeExactly ''
    }
    It 'returns a Boolean from Test-CtsCanonicalValue without -Detail' {
        $good = Invoke-InLab { param($v) Test-CtsCanonicalValue -Value $v } @(, @{ a = 1 })
        $bad = Invoke-InLab { param($v) Test-CtsCanonicalValue -Value $v } @(, @{ a = 1.5 })
        $good | Should -BeOfType [bool]
        $good | Should -BeTrue
        $bad | Should -BeOfType [bool]
        $bad | Should -BeFalse
    }
}

Describe 'ConvertTo-CtsCanonicalJsonString' {
    It 'escapes only quote, backslash and controls below U+0020' {
        $text = 'a"b\c/d' + [char]0x7F + [char]0x2028 + [char]0x2029 + [char]0x00A0 + [char]0xFEFF + [char]0x0085 + $script:Euro + $script:Emoji + ' '
        Invoke-InLab { param($t) ConvertTo-CtsCanonicalJsonString -Text $t } @(, $text) |
            Should -BeExactly ('"a\"b\\c/d' + [char]0x7F + [char]0x2028 + [char]0x2029 + [char]0x00A0 + [char]0xFEFF + [char]0x0085 + $script:Euro + $script:Emoji + ' "')
    }
    It 'writes control character U+<Code> as a lower-case \u00xx escape (never \n, \t, \r, \b or \f)' -ForEach @(
        @{ Code = '0000'; Expected = '\u0000' }, @{ Code = '0001'; Expected = '\u0001' }, @{ Code = '0008'; Expected = '\u0008' }
        @{ Code = '0009'; Expected = '\u0009' }, @{ Code = '000A'; Expected = '\u000a' }, @{ Code = '000C'; Expected = '\u000c' }
        @{ Code = '000D'; Expected = '\u000d' }, @{ Code = '001B'; Expected = '\u001b' }, @{ Code = '001F'; Expected = '\u001f' }
    ) {
        $character = [string][char][Convert]::ToInt32($Code, 16)
        Invoke-InLab { param($t) ConvertTo-CtsCanonicalJsonString -Text $t } @(, $character) | Should -BeExactly ('"' + $Expected + '"')
    }
    It 'leaves U+0020 and DEL raw and writes the empty string as two quotes' {
        Invoke-InLab { param($t) ConvertTo-CtsCanonicalJsonString -Text $t } @(, ' ') | Should -BeExactly '" "'
        Invoke-InLab { param($t) ConvertTo-CtsCanonicalJsonString -Text $t } @(, [string][char]0x7F) | Should -BeExactly ('"' + [char]0x7F + '"')
        Invoke-InLab { param($t) ConvertTo-CtsCanonicalJsonString -Text $t } @(, '') | Should -BeExactly '""'
    }
    It 'escapes keys exactly as it escapes values' {
        $d = @{}; $d["k`"`n"] = "v`"`n"
        Get-Canonical $d | Should -BeExactly '{"k\"\u000a":"v\"\u000a"}'
    }
    It 'encodes DEL as one byte 0x7F, U+2028 as E2 80 A8, U+FEFF as EF BB BF inside the value and no BOM at the start' {
        $bytes = Invoke-InLab { param($v) ConvertTo-CtsCanonicalJsonBytes -Value $v } @(, ([string][char]0x7F + [char]0x2028 + [char]0xFEFF))
        ConvertTo-Hex $bytes | Should -BeExactly '227fe280a8efbbbf22'
    }
}

Describe 'ConvertTo-CtsCanonicalJsonBytes' {
    It 'returns UTF-8 bytes with no byte order mark and no trailing LF' {
        $bytes = Invoke-InLab { param($v) ConvertTo-CtsCanonicalJsonBytes -Value $v } @(, @{ a = $script:Euro })
        , $bytes | Should -BeOfType [byte[]]
        ConvertTo-Hex $bytes | Should -BeExactly (ConvertTo-Hex (Get-Utf8Bytes ('{"a":"' + $script:Euro + '"}')))
        $bytes[0] | Should -Be 0x7B
        $bytes[-1] | Should -Be 0x7D
    }
    It 'appends exactly one LF with -AppendLf and nothing else changes' {
        $plain = Invoke-InLab { param($v) ConvertTo-CtsCanonicalJsonBytes -Value $v } @(, @{ a = @(1) })
        $file = Invoke-InLab { param($v) ConvertTo-CtsCanonicalJsonBytes -Value $v -AppendLf } @(, @{ a = @(1) })
        $file.Length | Should -Be ($plain.Length + 1)
        $file[-1] | Should -Be 0x0A
        $file[-2] | Should -Be 0x7D
        ConvertTo-Hex ([byte[]]$file[0..($plain.Length - 1)]) | Should -BeExactly (ConvertTo-Hex $plain)
    }
    It 'returns a byte array, not an unrolled pipeline, for a one-byte or short value' {
        $bytes = Invoke-InLab { ConvertTo-CtsCanonicalJsonBytes -Value 0 }
        , $bytes | Should -BeOfType [byte[]]
        ConvertTo-Hex $bytes | Should -BeExactly '30'
        ConvertTo-Hex (Invoke-InLab { ConvertTo-CtsCanonicalJsonBytes -Value $null -AppendLf }) | Should -BeExactly '6e756c6c0a'
    }
    It 'throws for a value with no canonical form and never returns partial bytes' {
        (Get-Thrown { ConvertTo-CtsCanonicalJsonBytes -Value @{ a = 1.5 } }).GetType().FullName | Should -Be 'System.ArgumentException'
    }
}

Describe 'Digests' {
    It 'Get-CtsBytesSha256 matches the published vector for <Name>' -ForEach @(
        @{ Name = 'the empty input'; Bytes = [byte[]]@(); Expected = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' }
        @{ Name = 'abc'; Bytes = [byte[]][char[]]'abc'; Expected = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad' }
    ) {
        $digest = Invoke-InLab { param($b) Get-CtsBytesSha256 -Bytes $b } @(, $Bytes)
        $digest | Should -BeExactly $Expected
        $digest | Should -MatchExactly '^[0-9a-f]{64}$'
    }
    It 'Get-CtsCanonicalJsonSha256 hashes the canonical bytes without the LF and ignores key order' {
        $a = Invoke-InLab { param($v) Get-CtsCanonicalJsonSha256 -Value $v } @(, ([ordered]@{ b = 1; a = 2 }))
        $b = Invoke-InLab { param($v) Get-CtsCanonicalJsonSha256 -Value $v } @(, ([ordered]@{ a = 2; b = 1 }))
        $a | Should -BeExactly $b
        $a | Should -BeExactly (Get-ReferenceSha256 (Get-Utf8Bytes '{"a":2,"b":1}'))
        $a | Should -Not -Be (Get-ReferenceSha256 (Get-Utf8Bytes ('{"a":2,"b":1}' + "`n")))
    }
    It 'Get-CtsCanonicalJsonSha256 of null is the digest of the four bytes "null"' {
        Invoke-InLab { Get-CtsCanonicalJsonSha256 -Value $null } | Should -BeExactly (Get-ReferenceSha256 (Get-Utf8Bytes 'null'))
    }
    It 'Get-CtsCanonicalJsonSha256 throws for a value with no canonical form' {
        (Get-Thrown { Get-CtsCanonicalJsonSha256 -Value @{ a = [double]1 } }).GetType().FullName | Should -Be 'System.ArgumentException'
    }
    It 'every digest of a changed value differs (a flipped boolean, a changed integer, a changed key)' {
        $digests = @(
            @{ a = $true }, @{ a = $false }, @{ a = 1 }, @{ a = 2 }, @{ b = 1 }, @{ a = @(1) }, @{ a = '1' }
        ) | ForEach-Object { Invoke-InLab { param($v) Get-CtsCanonicalJsonSha256 -Value $v } @(, $_) }
        @($digests | Sort-Object -Unique).Count | Should -Be $digests.Count
    }
}

Describe 'Compare-CtsUtf8Ordinal' {
    It 'returns <Expected> for <Name>' -ForEach @(
        @{ Name = 'equal strings'; Left = 'abc'; Right = 'abc'; Expected = 0 }
        @{ Name = 'two empty strings'; Left = ''; Right = ''; Expected = 0 }
        @{ Name = 'empty before non-empty'; Left = ''; Right = 'a'; Expected = -1 }
        @{ Name = 'non-empty after empty'; Left = 'a'; Right = ''; Expected = 1 }
        @{ Name = 'a prefix before its extension'; Left = 'ab'; Right = 'abc'; Expected = -1 }
        @{ Name = 'an extension after its prefix'; Left = 'abc'; Right = 'ab'; Expected = 1 }
        @{ Name = 'upper case before lower case'; Left = 'B'; Right = 'a'; Expected = -1 }
        @{ Name = 'lower case after upper case'; Left = 'a'; Right = 'B'; Expected = 1 }
        @{ Name = 'U+E000 before U+1F600 (UTF-16 order says the opposite)'; Left = [string][char]0xE000; Right = [char]::ConvertFromUtf32(0x1F600); Expected = -1 }
        @{ Name = 'U+1F600 after U+E000'; Left = [char]::ConvertFromUtf32(0x1F600); Right = [string][char]0xE000; Expected = 1 }
        @{ Name = 'U+FFFF before U+10000'; Left = [string][char]0xFFFF; Right = [char]::ConvertFromUtf32(0x10000); Expected = -1 }
        @{ Name = 'U+D7FF before U+10000'; Left = [string][char]0xD7FF; Right = [char]::ConvertFromUtf32(0x10000); Expected = -1 }
        @{ Name = 'U+10000 after U+D7FF'; Left = [char]::ConvertFromUtf32(0x10000); Right = [string][char]0xD7FF; Expected = 1 }
        @{ Name = 'U+10000 before U+10FFFF'; Left = [char]::ConvertFromUtf32(0x10000); Right = [char]::ConvertFromUtf32(0x10FFFF); Expected = -1 }
        @{ Name = 'two pairs by their low surrogates'; Left = [char]::ConvertFromUtf32(0x1F601); Right = [char]::ConvertFromUtf32(0x1F600); Expected = 1 }
        @{ Name = 'two pairs by their high surrogates'; Left = [char]::ConvertFromUtf32(0x10400); Right = [char]::ConvertFromUtf32(0x1F600); Expected = -1 }
        @{ Name = 'Latin-1 after ASCII'; Left = [string][char]0x00E9; Right = 'z'; Expected = 1 }
        @{ Name = 'a shared prefix then a pair against U+E000'; Left = ('a' + [char]::ConvertFromUtf32(0x10000)); Right = ('a' + [char]0xE000); Expected = 1 }
    ) {
        Invoke-InLab { param($l, $r) Compare-CtsUtf8Ordinal -Left $l -Right $r } @($Left, $Right) | Should -Be $Expected
    }
    It 'is antisymmetric and matches the UTF-8 byte order for 1500 seeded random pairs' {
        $alphabet = @('a', 'b', 'A', [string][char]0x00E9, [string][char]0x07FF, [string][char]0xD7FF, [string][char]0xE000, [string][char]0xFF5E, [string][char]0xFFFF,
            [char]::ConvertFromUtf32(0x10000), [char]::ConvertFromUtf32(0x1F600), [char]::ConvertFromUtf32(0x10FFFF))
        $random = [System.Random]::new(97)
        $pairs = foreach ($trial in 1..1500) { , @((New-RandomText $random $alphabet 0 3), (New-RandomText $random $alphabet 0 3)) }
        $results = Invoke-InLab {
            param($pairs)
            foreach ($p in $pairs) { , @((Compare-CtsUtf8Ordinal -Left $p[0] -Right $p[1]), (Compare-CtsUtf8Ordinal -Left $p[1] -Right $p[0])) }
        } @(, $pairs)
        $mismatches = [System.Collections.Generic.List[string]]::new()
        for ($i = 0; $i -lt $pairs.Count; $i++) {
            $expected = Compare-ByteWise ([byte[]]$script:Utf8.GetBytes($pairs[$i][0])) ([byte[]]$script:Utf8.GetBytes($pairs[$i][1]))
            if ($results[$i][0] -ne $expected -or $results[$i][1] -ne (-$expected)) { $mismatches.Add("pair $i") }
        }
        $mismatches | Should -BeNullOrEmpty
    }
}
Describe 'Object members named like dictionary properties (BS05)' {
    It 'serializes a Hashtable whose members are named Keys and Count with every member present' {
        $d = @{ Keys = @(); Count = 3; Other = 1 }
        Get-Canonical $d | Should -BeExactly '{"Count":3,"Keys":[],"Other":1}'
    }
}