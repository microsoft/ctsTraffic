#Requires -Version 7.5
<#
Purpose:
    Dot-sourced helper library: the one canonical JSON serializer for every hash and signature in the
    ctsTraffic reliability lab (address plan, scenario plan, approvals), plus the digest helpers over its bytes.
    Canonical form: UTF-8 without a byte order mark, no insignificant whitespace, object keys in ordinal
    UTF-8 byte order, strings with minimal escapes (quote, backslash and controls below U+0020 as lower-case
    \u00xx; everything else raw), and only these values: object, array, string, boolean, null and integers
    in the closed range -2^53 .. 2^53, nested at most 64 containers deep (a cyclic value throws). Floats,
    decimals, dates, NaN, keys that collide when only ASCII A-Z is case-folded (a Unicode-aware fold differs between
    editions, so e and E-acute are distinct keys) and
    unpaired surrogates have no canonical form and throw. Digests are taken over the UNTERMINATED value;
    a file form may append exactly one LF (ConvertTo-CtsCanonicalJsonBytes -AppendLf) but is never hashed
    with it. Functions: ConvertTo-CtsCanonicalJson, ConvertTo-CtsCanonicalJsonString,
    ConvertTo-CtsCanonicalJsonBytes, Get-CtsCanonicalJsonSha256, Get-CtsBytesSha256, Test-CtsCanonicalValue,
    Compare-CtsUtf8Ordinal.

Preconditions:
    - Windows PowerShell 5.1 or PowerShell 7+ on Windows; compatible with Set-StrictMode -Version Latest.
    - Loaded as part of CtsReliability.psm1; uses Format-CtsMessageValue from Lab.ps1 at call time.
    - The source is ASCII only; both editions run the same code path.

Post-conditions:
    - Dot-sourcing defines functions and one script constant; it touches no files, processes or network state.
    - Every function is pure. A value with no canonical form throws System.ArgumentException whose
      Data['Pointer'] holds the RFC 6901 JSON pointer of the first offending element ('' for the root).
#>

# Largest absolute integer the canonical form accepts: every such value is exactly representable as an IEEE-754
# double, so consumers that parse numbers as doubles read the same integer back.
$script:CtsCanonicalMaxInteger = [decimal]9007199254740992
# Deepest container nesting accepted (the root container is level 1); deeper values, including cycles, throw.
$script:CtsCanonicalMaxDepth = 64

function ConvertTo-CtsCanonicalJsonString {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)
    $builder = [System.Text.StringBuilder]::new()
    [void]$builder.Append('"')
    $chars = $Text.ToCharArray()
    for ($i = 0; $i -lt $chars.Length; $i++) {
        $c = $chars[$i]
        # A lone surrogate would encode to U+FFFD and let different texts hash alike.
        if ([char]::IsHighSurrogate($c) -and $i + 1 -lt $chars.Length -and [char]::IsLowSurrogate($chars[$i + 1])) {
            [void]$builder.Append($c).Append($chars[$i + 1])
            $i++
            continue
        }
        if ([char]::IsSurrogate($c)) { throw [System.ArgumentException]::new('Text contains an unpaired UTF-16 surrogate and has no canonical JSON form.') }
        if ($c -eq [char]'"') { [void]$builder.Append('\"') }
        elseif ($c -eq [char]'\') { [void]$builder.Append('\\') }
        elseif ([int]$c -lt 0x20) { [void]$builder.AppendFormat('\u{0:x4}', [int]$c) }
        else { [void]$builder.Append($c) }
    }
    [void]$builder.Append('"')
    return $builder.ToString()
}

function Compare-CtsUtf8Ordinal {
    # Orders two strings by their UTF-8 bytes (equivalently by Unicode code point). UTF-16 ordinal order differs only
    # where a supplementary character (surrogate pair) meets U+E000..U+FFFF, so the surrogate range is remapped
    # above the rest of the BMP before the first differing UTF-16 unit is compared. Inputs must have no lone surrogate.
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Left,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Right
    )
    $shared = [Math]::Min($Left.Length, $Right.Length)
    for ($i = 0; $i -lt $shared; $i++) {
        $a = [int]$Left[$i]
        $b = [int]$Right[$i]
        if ($a -eq $b) { continue }
        if ($a -ge 0xD800 -and $b -ge 0xD800) {
            if ($a -ge 0xE000) { $a -= 0x800 } else { $a += 0x2000 }
            if ($b -ge 0xE000) { $b -= 0x800 } else { $b += 0x2000 }
        }
        if ($a -lt $b) { return -1 }
        return 1
    }
    return [Math]::Sign($Left.Length - $Right.Length)
}

function New-CtsCanonicalJsonException {
    param([string]$Message, [string]$Pointer)
    $exception = [System.ArgumentException]::new($Message)
    $exception.Data['Pointer'] = $Pointer
    return $exception
}

function ConvertTo-CtsCanonicalJsonPointerToken {
    param([string]$Token)
    return $Token.Replace('~', '~0').Replace('/', '~1')
}

function ConvertTo-CtsCanonicalJsonAsciiFold {
    # Folds ONLY ASCII A-Z to a-z. The runtime's own case tables differ between pwsh 7 and Windows PowerShell 5.1
    # (for example Georgian U+1C90 / U+10D0 and Vithkuqi U+10570 / U+10597), so the duplicate-key check never uses them.
    param([string]$Text)
    $chars = $Text.ToCharArray()
    for ($i = 0; $i -lt $chars.Length; $i++) {
        if ($chars[$i] -ge [char]'A' -and $chars[$i] -le [char]'Z') { $chars[$i] = [char]([int]$chars[$i] + 32) }
    }
    return [string]::new($chars)
}

function ConvertTo-CtsCanonicalJsonCore {
    param([AllowNull()]$Value, [string]$Pointer, [int]$Depth = 0)
    if ($null -eq $Value) { return 'null' }
    if ($Value -is [bool]) { return $(if ($Value) { 'true' } else { 'false' }) }
    if ($Value -is [string]) {
        try { return ConvertTo-CtsCanonicalJsonString $Value }
        catch { throw (New-CtsCanonicalJsonException $_.Exception.Message $Pointer) }
    }
    if ($Value -is [int] -or $Value -is [long] -or $Value -is [int16] -or $Value -is [sbyte] -or $Value -is [byte] -or
        $Value -is [uint16] -or $Value -is [uint32] -or $Value -is [uint64]) {
        $number = [decimal]$Value
        if ($number -gt $script:CtsCanonicalMaxInteger -or $number -lt -$script:CtsCanonicalMaxInteger) {
            throw (New-CtsCanonicalJsonException "Integer $number is outside the canonical JSON range of -2^53 to 2^53." $Pointer)
        }
        return $number.ToString([System.Globalization.CultureInfo]::InvariantCulture)
    }
    if ($Value -is [System.Collections.IDictionary] -or $Value -is [System.Management.Automation.PSCustomObject]) {
        if ($Depth -ge $script:CtsCanonicalMaxDepth) { throw (New-CtsCanonicalJsonException "Nesting is deeper than the canonical JSON limit of $script:CtsCanonicalMaxDepth levels (a cyclic value is refused)." $Pointer) }
        $pairs = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
        $escapedKeys = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::Ordinal)
        $folded = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        $source = if ($Value -is [System.Collections.IDictionary]) {
            foreach ($entry in $Value.GetEnumerator()) { [pscustomobject]@{ Name = [string]$entry.Key; Value = $entry.Value } }
        }
        else { foreach ($p in $Value.PSObject.Properties) { [pscustomobject]@{ Name = $p.Name; Value = $p.Value } } }
        foreach ($member in $source) {
            $childPointer = $Pointer + '/' + (ConvertTo-CtsCanonicalJsonPointerToken $member.Name)
            if (-not $folded.Add((ConvertTo-CtsCanonicalJsonAsciiFold $member.Name))) {
                throw (New-CtsCanonicalJsonException "Object keys that differ only by case (ASCII letters A-Z only, the same on every edition) ('$(Format-CtsMessageValue $member.Name)') have no canonical JSON form." $childPointer)
            }
            try { $escapedKeys[$member.Name] = ConvertTo-CtsCanonicalJsonString $member.Name }
            catch { throw (New-CtsCanonicalJsonException $_.Exception.Message $childPointer) }
            $pairs[$member.Name] = $member.Value
        }
        $keys = [System.Collections.Generic.List[string]]::new([string[]]@($pairs.GetEnumerator() | ForEach-Object { $_.Key }))
        $keys.Sort([System.Comparison[string]] { param($x, $y) Compare-CtsUtf8Ordinal -Left $x -Right $y })
        $members = foreach ($key in $keys) {
            $escapedKeys[$key] + ':' + (ConvertTo-CtsCanonicalJsonCore -Value $pairs[$key] -Pointer ($Pointer + '/' + (ConvertTo-CtsCanonicalJsonPointerToken $key)) -Depth ($Depth + 1))
        }
        return '{' + (@($members) -join ',') + '}'
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        if ($Depth -ge $script:CtsCanonicalMaxDepth) { throw (New-CtsCanonicalJsonException "Nesting is deeper than the canonical JSON limit of $script:CtsCanonicalMaxDepth levels (a cyclic value is refused)." $Pointer) }
        $index = 0
        $items = foreach ($item in $Value) {
            ConvertTo-CtsCanonicalJsonCore -Value $item -Pointer "$Pointer/$index" -Depth ($Depth + 1)
            $index++
        }
        return '[' + (@($items) -join ',') + ']'
    }
    throw (New-CtsCanonicalJsonException "Value of type '$($Value.GetType().FullName)' has no canonical JSON form." $Pointer)
}

function ConvertTo-CtsCanonicalJson {
    <#
    .SYNOPSIS
    Serializes a value to canonical JSON text: no whitespace, object keys in ordinal UTF-8 byte order, integers only.
    .DESCRIPTION
    Accepts null, booleans, strings, integers within -2^53..2^53, arrays, dictionaries and custom objects. Any other
    value (a double, decimal, date, an integer outside the range), a lone surrogate, or object keys that differ only
    by case (ASCII letters A-Z only, so the result is the same on every edition) throws System.ArgumentException,
    so a hash can never cover an ambiguous encoding. The text is unterminated;
    callers encode it as UTF-8 without a byte order mark (ConvertTo-CtsCanonicalJsonBytes).
    #>
    param([AllowNull()]$Value)
    return ConvertTo-CtsCanonicalJsonCore -Value $Value -Pointer ''
}

function ConvertTo-CtsCanonicalJsonBytes {
    # UTF-8 bytes (no BOM) of the canonical text. -AppendLf is the file form: one trailing LF that digests never cover.
    [CmdletBinding()]
    param([AllowNull()]$Value, [switch]$AppendLf)
    $text = ConvertTo-CtsCanonicalJson -Value $Value
    if ($AppendLf) { $text += "`n" }
    return , [System.Text.UTF8Encoding]::new($false, $true).GetBytes($text)
}

function Get-CtsBytesSha256 {
    # Lower-case hex SHA-256 of the bytes exactly as given.
    param([Parameter(Mandatory)][AllowEmptyCollection()][byte[]]$Bytes)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $hash = $sha.ComputeHash($Bytes) } finally { $sha.Dispose() }
    return (($hash | ForEach-Object { $_.ToString('x2') }) -join '')
}

function Get-CtsCanonicalJsonSha256 {
    # Lower-case hex SHA-256 over the UNTERMINATED canonical UTF-8 bytes of the value (never over the file form).
    param([AllowNull()]$Value)
    return Get-CtsBytesSha256 -Bytes (ConvertTo-CtsCanonicalJsonBytes -Value $Value)
}

function Test-CtsCanonicalValue {
    <#
    .SYNOPSIS
    Returns $true when the value has a canonical JSON form. With -Detail returns { IsCanonical, Pointer, Message }.
    .DESCRIPTION
    Pointer is the RFC 6901 pointer, relative to the value, of the first element with no canonical form ('' for the
    value itself). Callers that map it into a larger document prefix their own pointer (for example the opaque
    scenario thresholds, whose failure is SCN-THRESH-NONCANON).
    #>
    param([AllowNull()]$Value, [switch]$Detail)
    $isCanonical = $true
    $pointer = ''
    $message = ''
    try { $null = ConvertTo-CtsCanonicalJson -Value $Value }
    catch {
        $isCanonical = $false
        $message = $_.Exception.Message
        if ($_.Exception.Data.Contains('Pointer')) { $pointer = [string]$_.Exception.Data['Pointer'] }
    }
    if ($Detail) { return [pscustomobject]@{ IsCanonical = $isCanonical; Pointer = $pointer; Message = $message } }
    return $isCanonical
}
