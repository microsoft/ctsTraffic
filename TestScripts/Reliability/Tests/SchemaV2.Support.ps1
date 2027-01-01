#Requires -Version 7.5
<#
.SYNOPSIS
    Dot-sourced helpers for the SchemaV2 tests: an independent canonical-JSON writer, JSON-pointer edits and plan diffing.

.DESCRIPTION
    Purpose:
        Support library for ScenarioSchemaV2.Tests.ps1. Everything here is written from the reconciled
        spec (sections 2, 3, 6 and the S13 canonical-JSON rules) and deliberately shares no code with
        src\, so a defect in the product canonicalizer cannot hide behind the same defect in the test.
        It provides ConvertTo-TestCanonJson (canon), Get-TestSha256Hex, JSON-pointer helpers
        (Get-TestLeafPointers, Edit-TestJson, Get-TestPointerMap), Compare-TestPlan (pointer-level
        plan diff) and Get-TestScenarioErrors (reads CtsScenarioPlanException.errors).

    Preconditions:
        - Windows PowerShell 5.1 or PowerShell 7+.
        - Pure functions: no file, clock, network or module access.

    Post-conditions:
        - Dot-sourcing defines functions only.
#>

function Get-TestSha256Hex {
    param([Parameter(Mandatory)][AllowEmptyCollection()][byte[]]$Bytes)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($Bytes)) -replace '-', '').ToLowerInvariant() } finally { $sha.Dispose() }
}

function ConvertTo-TestUtf8([string]$Text) { , ([Text.UTF8Encoding]::new($false).GetBytes($Text)) }

function ConvertTo-TestCanonString([string]$Value) {
    # Minimal escapes: quote, backslash and C0 controls as lowercase \u00xx. Everything else (including non-ASCII) is raw.
    $sb = [Text.StringBuilder]::new()
    [void]$sb.Append('"')
    foreach ($ch in $Value.ToCharArray()) {
        $code = [int]$ch
        if ($ch -eq '"') { [void]$sb.Append('\"') }
        elseif ($ch -eq '\') { [void]$sb.Append('\\') }
        elseif ($code -lt 0x20) { [void]$sb.Append(('\u{0:x4}' -f $code)) }
        else { [void]$sb.Append($ch) }
    }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function ConvertTo-TestCanonJson {
    <#
    .SYNOPSIS
    canon: no insignificant whitespace, object keys sorted by ordinal UTF-8 bytes, integers only (|n| <= 2^53).
    .DESCRIPTION
    Accepts PSCustomObject, IDictionary, arrays, strings, booleans, $null and integral numbers. Floats, NaN and
    out-of-range integers throw. Returns a string; use ConvertTo-TestUtf8 for bytes (no BOM, no trailing newline).
    #>
    param($Value)
    if ($null -eq $Value) { return 'null' }
    if ($Value -is [string]) { return (ConvertTo-TestCanonString $Value) }
    if ($Value -is [bool]) { return $(if ($Value) { 'true' } else { 'false' }) }
    if ($Value -is [byte] -or $Value -is [int16] -or $Value -is [int32] -or $Value -is [int64] -or $Value -is [uint16] -or $Value -is [uint32] -or $Value -is [uint64] -or $Value -is [decimal] -or $Value -is [double] -or $Value -is [single]) {
        $d = [decimal]$Value
        if ($d -ne [decimal]::Truncate($d)) { throw "canon: non-integer number '$Value'." }
        if ([math]::Abs($d) -gt 9007199254740992) { throw "canon: number '$Value' is outside +-2^53." }
        return ([int64]$d).ToString([Globalization.CultureInfo]::InvariantCulture)
    }
    $pairs = $null
    if ($Value -is [System.Collections.IDictionary]) {
        $pairs = foreach ($k in $Value.Keys) { [pscustomobject]@{ Key = [string]$k; Value = $Value[$k] } }
    } elseif ($Value -is [System.Collections.IEnumerable]) {
        $items = foreach ($item in $Value) { ConvertTo-TestCanonJson $item }
        return '[' + (@($items) -join ',') + ']'
    } else {
        $pairs = foreach ($p in $Value.PSObject.Properties) { [pscustomobject]@{ Key = $p.Name; Value = $p.Value } }
    }
    $encoder = [Text.UTF8Encoding]::new($false)
    $items = @($pairs)
    $encoded = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([StringComparer]::Ordinal)
    foreach ($p in $items) { $encoded[$p.Key] = ([BitConverter]::ToString($encoder.GetBytes($p.Key))).Replace('-', '') }
    # Insertion sort: ordinal compare of the key's UTF-8 bytes as fixed-width upper-case hex equals byte-wise ordering.
    $arr = New-Object System.Collections.Generic.List[object]
    foreach ($p in $items) {
        $at = $arr.Count
        while ($at -gt 0 -and [string]::CompareOrdinal($encoded[$arr[$at - 1].Key], $encoded[$p.Key]) -gt 0) { $at-- }
        $arr.Insert($at, $p)
    }
    $parts = foreach ($p in $arr) { (ConvertTo-TestCanonString $p.Key) + ':' + (ConvertTo-TestCanonJson $p.Value) }
    return '{' + (@($parts) -join ',') + '}'
}

function ConvertTo-TestJsonPointerToken([string]$Token) { $Token.Replace('~', '~0').Replace('/', '~1') }
function ConvertFrom-TestJsonPointerToken([string]$Token) { $Token.Replace('~1', '/').Replace('~0', '~') }

function Get-TestPointerSegments([string]$Pointer) {
    if ($Pointer -eq '' -or $Pointer -eq '/') { return @() }
    return @($Pointer.Substring(1).Split('/') | ForEach-Object { ConvertFrom-TestJsonPointerToken $_ })
}

function ConvertTo-TestPointer([string]$Path) {
    # Accepts a JSON pointer (/a/b/0), a dotted path (a.b[0]) or a JSONPath-ish one ($.a.b[0]); returns the pointer.
    if ($null -eq $Path) { return $null }
    if ($Path -eq '') { return '' }
    if ($Path.StartsWith('/')) { return $Path }
    $p = $Path
    if ($p.StartsWith('$.')) { $p = $p.Substring(2) } elseif ($p -eq '$') { return '' }
    $tokens = [regex]::Matches($p, '[^.\[\]]+') | ForEach-Object { $_.Value }
    return '/' + ((@($tokens) | ForEach-Object { ConvertTo-TestJsonPointerToken $_ }) -join '/')
}

function Get-TestLeafPointers {
    # Every leaf (scalar, empty array, empty object) of a parsed JSON tree, as a JSON pointer.
    param($Node, [string]$Prefix = '')
    if ($null -eq $Node -or $Node -is [string] -or $Node -is [bool] -or $Node -is [ValueType]) { return , $Prefix }
    if ($Node -is [System.Collections.IEnumerable] -and $Node -isnot [System.Collections.IDictionary]) {
        $items = @($Node)
        if ($items.Count -eq 0) { return , $Prefix }
        for ($i = 0; $i -lt $items.Count; $i++) { Get-TestLeafPointers $items[$i] "$Prefix/$i" }
        return
    }
    $props = @($Node.PSObject.Properties)
    if ($props.Count -eq 0) { return , $Prefix }
    foreach ($p in $props) { Get-TestLeafPointers $p.Value ($Prefix + '/' + (ConvertTo-TestJsonPointerToken $p.Name)) }
}

function Get-TestPointerMap {
    # pointer -> canonical JSON text of the leaf value, for diffing two trees.
    param($Node)
    # Ordinal keys: [ordered]@{} folds case, which would hide a case-only member rename.
    $map = [System.Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
    foreach ($pointer in @(Get-TestLeafPointers $Node)) {
        $value = $Node
        foreach ($segment in (Get-TestPointerSegments $pointer)) {
            if ($value -is [System.Collections.IEnumerable] -and $value -isnot [string]) { $value = @($value)[[int]$segment] }
            else { $value = $value.PSObject.Properties[$segment].Value }
        }
        $map[$pointer] = ConvertTo-TestCanonJson $value
    }
    return $map
}

function Compare-TestPlan {
    <#
    .SYNOPSIS
    Pointer-level diff of two plan trees: returns objects { Pointer, Before, After } for every added, removed or changed leaf.
    #>
    param($Before, $After)
    $a = Get-TestPointerMap $Before
    $b = Get-TestPointerMap $After
    $all = @($a.Keys) + @($b.Keys) | Select-Object -Unique
    foreach ($pointer in $all) {
        $x = if ($a.Contains($pointer)) { $a[$pointer] } else { '<absent>' }
        $y = if ($b.Contains($pointer)) { $b[$pointer] } else { '<absent>' }
        if (($x -cne $y) -or ($null -ne $x -and $null -ne $y -and $x.GetType() -ne $y.GetType())) { [pscustomobject]@{ Pointer = $pointer; Before = $x; After = $y } }
    }
}

function Edit-TestJson {
    <#
    .SYNOPSIS
    Applies replace/add/remove edits ({op, path, value}) to a JSON document and returns UTF-8 bytes (no BOM).
    .DESCRIPTION
    add on an array accepts only '-' (append); replace and remove take an index. Order of edits is preserved. The input text is not modified.
    #>
    param([Parameter(Mandatory)][string]$Json, [object[]]$Edits)
    $root = $Json | ConvertFrom-Json
    $isArray = { param($n) $n -is [System.Collections.IEnumerable] -and $n -isnot [string] -and $n -isnot [System.Collections.IDictionary] -and $n -isnot [pscustomobject] }
    foreach ($edit in @($Edits)) {
        $op = [string]$edit.op
        $segments = @(Get-TestPointerSegments ([string]$edit.path))
        if ($segments.Count -eq 0) { throw 'Edit-TestJson: the document root cannot be edited.' }
        $grand = $null; $grandKey = $null; $parent = $root
        for ($i = 0; $i -lt $segments.Count - 1; $i++) {
            $grand = $parent; $grandKey = $segments[$i]
            if (& $isArray $parent) { $parent = @($parent)[[int]$segments[$i]] }
            else {
                $next = $parent.PSObject.Properties[$segments[$i]]
                if (-not $next) { throw "Edit-TestJson: '$($edit.path)' does not exist at '$($segments[$i])'." }
                $parent = $next.Value
            }
        }
        $leaf = $segments[-1]
        $value = $null
        if ($edit.PSObject.Properties['value']) { $value = $edit.value }
        if (& $isArray $parent) {
            $items = @($parent)
            switch ($op) {
                'replace' { $items[[int]$leaf] = $value }
                'add' { if ($leaf -eq '-') { $items = @($items) + , $value } else { throw "Edit-TestJson: only '-' (append) is supported for array add." } }
                'remove' { $keep = @(); for ($n = 0; $n -lt $items.Count; $n++) { if ($n -ne [int]$leaf) { $keep += , $items[$n] } }; $items = $keep }
                default { throw "Edit-TestJson: unknown op '$op'." }
            }
            if ($null -eq $grand) { throw 'Edit-TestJson: a root array cannot be edited.' }
            $grand.PSObject.Properties[$grandKey].Value = $items
            continue
        }
        $existing = $parent.PSObject.Properties[$leaf]
        switch ($op) {
            'replace' {
                if (-not $existing) { throw "Edit-TestJson: replace target '$($edit.path)' does not exist." }
                $existing.Value = $value
            }
            'add' {
                if ($existing) { $existing.Value = $value }
                else { $parent | Add-Member -NotePropertyName $leaf -NotePropertyValue $value }
            }
            'remove' {
                if (-not $existing) { throw "Edit-TestJson: remove target '$($edit.path)' does not exist." }
                $parent.PSObject.Properties.Remove($leaf)
            }
            default { throw "Edit-TestJson: unknown op '$op'." }
        }
    }
    return , ([Text.UTF8Encoding]::new($false).GetBytes(($root | ConvertTo-Json -Depth 30)))
}

function Resolve-TestVariantText([string]$Text, $Variant) {
    $out = $Text
    if ($Variant -is [pscustomobject] -and -not $Variant.PSObject.Properties['repeat']) {
        foreach ($p in $Variant.PSObject.Properties) { $out = $out.Replace('$variant.' + $p.Name, [string]$p.Value) }
    }
    $str = if ($Variant -is [string]) { $Variant } elseif ($Variant -is [pscustomobject] -and $Variant.PSObject.Properties['repeat']) { ([string]$Variant.repeat) * [int]$Variant.count } else { [string]$Variant }
    return $out.Replace('$variant', $str)
}

function Resolve-TestVariant($Node, $Variant) {
    # Typed substitution: a string equal to '$variant' / '$variant.<prop>' becomes the variant value itself.
    if ($Node -is [string]) {
        if ($Node -ceq '$variant') {
            if ($Variant -is [pscustomobject] -and $Variant.PSObject.Properties['repeat']) { return (Resolve-TestVariantText $Node $Variant) }
            return , $Variant
        }
        if ($Node -cmatch '^\$variant\.(\w+)$' -and $Variant -is [pscustomobject]) { return , $Variant.PSObject.Properties[$Matches[1]].Value }
        return (Resolve-TestVariantText $Node $Variant)
    }
    if ($null -eq $Node -or $Node -is [ValueType]) { return , $Node }
    if ($Node -is [System.Collections.IEnumerable]) {
        $list = New-Object System.Collections.Generic.List[object]
        foreach ($item in $Node) { $list.Add((Resolve-TestVariant $item $Variant)) }
        return , $list.ToArray()
    }
    $copy = [ordered]@{}
    foreach ($p in $Node.PSObject.Properties) { $copy[$p.Name] = Resolve-TestVariant $p.Value $Variant }
    return [pscustomobject]$copy
}

function Get-TestVariantLabel($Variant) {
    if ($Variant -is [string]) { if ($Variant.Length -gt 24) { return $Variant.Substring(0, 24) + '...' } return "'$Variant'" }
    if ($Variant -is [pscustomobject] -and $Variant.PSObject.Properties['repeat']) { return "'$($Variant.repeat)'x$($Variant.count)" }
    return (ConvertTo-Json -InputObject $Variant -Compress -Depth 5)
}

function Expand-TestRows {
    # One case per (row, variant) as @{ Name; Row } where Row has every '$variant' token resolved.
    param([object[]]$Rows)
    foreach ($row in @($Rows)) {
        if ($row.PSObject.Properties['variants']) {
            foreach ($variant in $row.variants) {
                $resolved = Resolve-TestVariant $row $variant
                @{ Name = ('{0} [{1}]' -f $row.id, (Get-TestVariantLabel $variant)); Row = $resolved }
            }
        } else {
            @{ Name = [string]$row.id; Row = $row }
        }
    }
}

function New-TestScenarioBytes {
    # Applies a table row's mutation (edits, rawReplace, rawText or generate) to the base scenario text.
    param([Parameter(Mandatory)][string]$BaseText, [Parameter(Mandatory)]$Row)
    $utf8 = [Text.UTF8Encoding]::new($false)
    if ($Row.PSObject.Properties['rawText']) { return , ($utf8.GetBytes([string]$Row.rawText)) }
    $anchor = '"reachability": "diagonal",'
    if ($Row.PSObject.Properties['generate']) {
        switch ([string]$Row.generate.kind) {
            'oversize' {
                $pad = 'x' * 1100000
                return , ($utf8.GetBytes($BaseText.Replace('Provisional G1B-shaped', $pad)))
            }
            'depth' {
                $nested = ('{"a":' * 20) + '1' + ('}' * 20)
                return , ($utf8.GetBytes($BaseText.Replace($anchor, $anchor + ' "thresholds": ' + $nested + ',')))
            }
            'deepThresholds' {
                $nested = ('{"a":' * 20) + '1' + ('}' * 20)
                return , ($utf8.GetBytes($BaseText.Replace($anchor, $anchor + ' "thresholds": ' + $nested + ',')))
            }
            default { throw "Unknown generate kind '$($Row.generate.kind)'." }
        }
    }
    $text = $BaseText
    if ($Row.PSObject.Properties['rawReplace']) {
        if (-not $text.Contains([string]$Row.rawReplace.find)) { throw "rawReplace anchor not found in the base scenario: $($Row.rawReplace.find)" }
        $text = $text.Replace([string]$Row.rawReplace.find, [string]$Row.rawReplace.replace)
    }
    if ($Row.PSObject.Properties['edits'] -and @($Row.edits).Count -gt 0) { return , (Edit-TestJson -Json $text -Edits $Row.edits) }
    return , ($utf8.GetBytes($text))
}

function Test-TestErrorMatch {
    # True when one translator error {code,path} satisfies one expectation item (code / codeAnyOf / codePattern, path / pathAnyOf).
    param($TranslatorError, $Expect)
    $code = [string]$TranslatorError.code
    if ($Expect.PSObject.Properties['code'] -and $code -cne [string]$Expect.code) { return $false }
    if ($Expect.PSObject.Properties['codeAnyOf'] -and @($Expect.codeAnyOf) -cnotcontains $code) { return $false }
    if ($Expect.PSObject.Properties['codePattern'] -and $code -cnotmatch [string]$Expect.codePattern) { return $false }
    $actual = ConvertTo-TestPointer ([string]$TranslatorError.path)
    if ($Expect.PSObject.Properties['path'] -and $null -ne $Expect.path) {
        if ($actual -cne (ConvertTo-TestPointer ([string]$Expect.path))) { return $false }
    }
    if ($Expect.PSObject.Properties['pathAnyOf']) {
        $allowed = @($Expect.pathAnyOf | ForEach-Object { ConvertTo-TestPointer ([string]$_) })
        if ($allowed -cnotcontains $actual) { return $false }
    }
    return $true
}

function Test-TestAlwaysAllowedPointer {
    param([string]$Pointer, $Manifest)
    foreach ($prefix in (Get-TestItems $Manifest.alwaysAllowedPointerPrefixes)) { if (Test-TestPointerUnder $Pointer ([string]$prefix)) { return $true } }
    foreach ($suffix in (Get-TestItems $Manifest.alwaysAllowedPointerSuffixes)) { if ($Pointer.EndsWith([string]$suffix)) { return $true } }
    return $false
}

function Test-TestPointerUnder([string]$Pointer, [string]$Prefix) {
    return ($Pointer -eq $Prefix -or $Pointer.StartsWith($Prefix + '/'))
}

function Get-TestItems($Value) {
    # Null-safe list: $null -> empty array, scalar -> one item, null items dropped (@($null).Count is 1, which hides missing members).
    $out = New-Object System.Collections.Generic.List[object]
    if ($null -ne $Value) { foreach ($v in @($Value)) { if ($null -ne $v) { $out.Add($v) } } }
    return , $out.ToArray()
}

function Get-TestNode {
    # Value at a JSON pointer in a parsed tree, or $null when any segment is absent.
    param($Tree, [string]$Pointer)
    $node = $Tree
    foreach ($segment in (Get-TestPointerSegments $Pointer)) {
        if ($null -eq $node) { return $null }
        if ($node -is [System.Collections.IEnumerable] -and $node -isnot [string] -and $node -isnot [pscustomobject]) {
            $items = @($node)
            $index = 0
            if (-not [int]::TryParse($segment, [ref]$index) -or $index -ge $items.Count) { return $null }
            $node = $items[$index]
        } else {
            $prop = $node.PSObject.Properties[$segment]
            if (-not $prop) { return $null }
            $node = $prop.Value
        }
    }
    # The comma keeps a one-element array an array (a bare return would unroll ["C"] to "C").
    return , $node
}

function ConvertTo-TestPlanTree {
    # Normalises whatever the translator returns (object, JSON string or UTF-8 bytes) into a parsed JSON tree.
    param($Plan)
    if ($null -eq $Plan) { return $null }
    if ($Plan -is [string]) { return ($Plan | ConvertFrom-Json) }
    if ($Plan -is [byte[]]) { return ([Text.Encoding]::UTF8.GetString($Plan) | ConvertFrom-Json) }
    return ($Plan | ConvertTo-Json -Depth 50 -Compress | ConvertFrom-Json)
}

function Get-TestScenarioErrors {
    # Reads the {code,path,message} list from a CtsScenarioPlanException however the product exposes it.
    param([Parameter(Mandatory)]$ErrorRecord)
    $ex = $ErrorRecord.Exception
    while ($ex) {
        foreach ($name in 'errors', 'Errors') {
            $prop = $ex.PSObject.Properties[$name]
            if ($prop -and $null -ne $prop.Value) { return @($prop.Value) }
        }
        $ex = $ex.InnerException
    }
    return $null
}
