#Requires -Version 7.5
<#
Purpose:
    Dot-sourced helper library with the single scenario schema (schemaVersion 2) validator of the reliability
    module. Test-CtsScenarioSchema is the authority: it parses the scenario bytes (or a parsed object) with a
    strict JSON reader and reports every fault as { code; path; message } where path is an RFC 6901 JSON pointer
    into the scenario. It is module-internal (not exported) and has no dispatch to any other schema version.

    Rules enforced here (docs: plan-reconciled.md sections 2 and 'S3/S4 pins'): size limit 1 MiB, depth limit 16,
    duplicate keys, $ref keys, number forms (JSON integer only, within +-2^53, except where the value is opaque),
    unknown members at every level (removed members such as architecture or addressPlan are unknown members),
    required members, enums, id syntax, participants, links, requires, instances (bind, listen, port, peer),
    workload, iterations, collect, instrumentation, watchdog floor, opaque thresholds (shape and canonical form
    only), and unresolved entries. Lab-dependent checks (participant VMs, links, address counts) run only when a
    lab definition is supplied.

Preconditions:
    - Windows PowerShell 5.1 or PowerShell 7+; compatible with Set-StrictMode -Version Latest.
    - Loaded as part of CtsReliability.psm1: uses Get-CtsTestAddressPlan and Format-CtsMessageValue from Lab.ps1.
    - ASCII-only source; no file, network, clock or host access: the functions are pure.

Post-conditions:
    - Test-CtsScenarioSchema never throws for a content problem; it returns the faults (nothing when the scenario
      is valid). It throws only for an argument problem (a null scenario, or an invalid lab definition).
    - Errors are sorted by path then code (ordinal) and de-duplicated on code and path.

Resource bounds (a hostile file must cost bounded time; every check is linear in the bounded input):
    - Bytes: at most 1 MiB (SCN-JSON-TOO-LARGE). Depth: at most 16 (SCN-JSON-TOO-DEEP).
    - Values: at most 10000 JSON values per scenario, and at most 1000 members per object or items per array
      (all SCN-JSON-TOO-LARGE, fatal: the parse stops and that one fault is the result).
    - Semantic list limits (SCN-LIMIT at the array path; only the leading items are validated): participants 16,
      links 16, instances 256, bind indices 64 (the per-NIC IPv6 address limit), extraArguments 64, collect.metrics 16,
      requiredSnapshotFields 256, unresolved 256. The address limits (24 IPv4, 64 IPv6 per NIC and family) are unchanged.
    - Faults: at most 100 distinct (code, path) faults are kept; when more are found the result also contains one
      SCN-LIMIT fault at path '' stating that further faults are suppressed.
    - Listener conflicts are found with per VM and port indexes, never an all-pairs scan.
    - Raw fault fields are bounded: a pointer path is cut at 512 characters plus '...' (faults whose pointers are cut
      that short de-duplicate together) and a message at 1024 characters plus '...'. Pointer tokens are RFC 6901
      escaped and otherwise raw; consumers must escape them before display (Test-CtsScenario does).

Free text: description, goal, verifyReason and requiredSnapshotFields entries are sanitised
(Test-CtsScnFreeTextValue, SCN-TEXT-INVALID): at most 1024 characters (256 for a snapshot field; description and goal are
bounded only by the 1 MiB document limit), no control, format
(bidi, zero-width), line or paragraph separator, private-use or unassigned characters, and no leading or trailing space.
Unresolved notes are type-checked only; Test-CtsScenario escapes and truncates them when it prints them.
extraArguments are checked by the semantic registry of CtsTrafficArguments.ps1 (default deny; name, grammar, duplicates).

Identifiers (link ids, participant roles, instance ids, unresolved ids, VM letters) are compared ordinally,
case-sensitively: 'ab' and 'AB' are different ids to the comparison helpers. Participant roles and unresolved ids that
collide case-insensitively are rejected here with SCN-ID-DUPLICATE; instance ids that collide case-insensitively are
accepted by the schema and rejected by Resolve-CtsScenarioPlan, because the translator and
S13 turn ids into path segments and file names and the filesystem does not distinguish case.

Every comparison of scenario text (enum values, member names, listen, protocol, mode, family, ids, VM letters, peer
targets) is ordinal: PowerShell -eq/-ceq/-in/-cin/-contains and switch are culture-aware and ignore zero-width and
soft-hyphen characters, so Test-CtsScnOrdinalEq / Test-CtsScnOrdinalIn ([string]::Equals with Ordinal) are used and
a value such as 't<U+200B>cp' is an SCN-ENUM fault, never valid. Lookup tables are ordinal (New-CtsScnMap).
#>

$script:CtsScnMaxBytes = 1048576
$script:CtsScnMaxDepth = 16
$script:CtsScnMaxNodes = 10000
$script:CtsScnMaxContainer = 1000
$script:CtsScnMaxErrors = 100
$script:CtsScnMaxPointer = 512
$script:CtsScnMaxMessage = 1024
$script:CtsScnMaxParticipants = 16
$script:CtsScnMaxLinks = 16
$script:CtsScnMaxInstances = 256
$script:CtsScnMaxIndices = 64
$script:CtsScnMaxExtraArguments = 64
$script:CtsScnMaxMetrics = 16
$script:CtsScnMaxListEntries = 256
$script:CtsScnQuote = [char]34
$script:CtsScnMaxInt = [long]9007199254740992
$script:CtsScnVmLetters = @('A', 'B', 'C', 'D', 'E')
$script:CtsScnReservedDeviceNames = @('CON', 'PRN', 'AUX', 'NUL') + @(1..9 | ForEach-Object { "COM$_"; "LPT$_" })
$script:CtsScnReservedPorts = @(22, 135, 445, 3389, 5985, 5986)
$script:CtsScnWildcardListen = @('any', '0.0.0.0', '::')
$script:CtsScnSeparator = [string][char]0x1F
$script:CtsScnStringBodyRegex = [regex]::new('\A(?>[^\\\x00-\x1f]+|\\["\\/bfnrt]|\\u[0-9a-fA-F]{4})*\z')
$script:CtsScnEscapeRegex = [regex]::new('\\(?:u([0-9a-fA-F]{4})|(.))')
$script:CtsScnEscapeEvaluator = [System.Text.RegularExpressions.MatchEvaluator] {
    param($Match)
    if ($Match.Groups[1].Success) { return [string][char][Convert]::ToInt32($Match.Groups[1].Value, 16) }
    switch ($Match.Groups[2].Value) {
        'b' { return [string][char]8 }
        'f' { return [string][char]12 }
        'n' { return "`n" }
        'r' { return "`r" }
        't' { return "`t" }
        default { return $Match.Groups[2].Value }
    }
}

$script:CtsScnMaxFreeText = 1024
$script:CtsScnMaxDocumentText = 1048576
$script:CtsScnMaxSnapshotField = 256

$script:CtsScnTopMembers = @(
    'schemaVersion', 'scenarioId', 'scenarioVersion', 'description', 'goal', 'participants', 'links', 'reachability',
    'requires', 'instances', 'workload', 'iterations', 'collect', 'instrumentation', 'thresholds', 'watchdog', 'unresolved')
$script:CtsScnTopRequired = @(
    'schemaVersion', 'scenarioId', 'scenarioVersion', 'participants', 'links', 'reachability', 'requires', 'instances',
    'workload', 'iterations', 'collect', 'instrumentation', 'watchdog')


function New-CtsScnMap {
    # Id lookups are case-sensitive (like VM letters); a plain @{} would match 'ab' against 'AB'.
    return [hashtable]::new([System.StringComparer]::Ordinal)
}

# Every validation comparison of scenario text is ordinal. PowerShell -eq/-ceq/-in/-cin/-contains and switch use the
# current culture or ICU, which ignores zero-width and soft-hyphen characters ('t<U+200B>cp' -ceq 'tcp' is true on
# pwsh 7, 'ser<U+00AD>ver' -ceq 'server' is true on 5.1), so a scenario could validate yet differ byte-wise from
# the canonical value. These helpers are the only string comparators the schema code uses.
function Test-CtsScnOrdinalEq {
    param([AllowNull()]$Value, [string]$Expected)
    return ($Value -is [string] -and [string]::Equals([string]$Value, $Expected, [System.StringComparison]::Ordinal))
}

function Test-CtsScnOrdinalIn {
    param([AllowNull()]$Value, [AllowNull()][AllowEmptyCollection()][string[]]$List)
    if ($Value -isnot [string]) { return $false }
    foreach ($item in $List) { if ([string]::Equals([string]$Value, $item, [System.StringComparison]::Ordinal)) { return $true } }
    return $false
}

function Add-CtsScnError {
    # De-duplicates on code and path and keeps at most CtsScnMaxErrors faults; the caller appends one SCN-LIMIT entry
    # when faults were dropped, so a hostile file cannot make the report (or its sort) grow without bound.
    param($Ctx, [string]$Code, [string]$Path, [string]$Message)
    # Backstop for the raw fields: no fault path or message is longer than these bounds.
    if ($Path.Length -gt $script:CtsScnMaxPointer + 3) { $Path = $Path.Substring(0, $script:CtsScnMaxPointer) + '...' }
    if ($Message.Length -gt $script:CtsScnMaxMessage) { $Message = $Message.Substring(0, $script:CtsScnMaxMessage) + '...' }
    $key = $Code + $script:CtsScnSeparator + $Path
    if ($Ctx.ErrorKeys.ContainsKey($key)) { return }
    if ($Ctx.Errors.Count -ge $script:CtsScnMaxErrors) { $Ctx.Suppressed = $true; return }
    $Ctx.ErrorKeys[$key] = $true
    $Ctx.Errors.Add([pscustomobject][ordered]@{ code = $Code; path = $Path; message = $Message })
}

function Limit-CtsScnArray {
    # Returns how many leading items of an array are validated; reports SCN-LIMIT when it holds more than $Max.
    param($Ctx, $Array, [string]$Path, [int]$Max)
    if ($Array.Count -le $Max) { return $Array.Count }
    Add-CtsScnError $Ctx 'SCN-LIMIT' $Path "must not contain more than $Max items."
    return $Max
}

function Join-CtsScnPointer {
    # Pointers are bounded (CtsScnMaxPointer characters, then '...'): a hostile member name must not be copied into
    # every descendant pointer and fault. Faults whose pointers are cut that short de-duplicate together.
    param([string]$Base, $Token)
    if ($Base.Length -ge $script:CtsScnMaxPointer) { return $Base }
    $pointer = $Base + '/' + ([string]$Token).Replace('~', '~0').Replace('/', '~1')
    if ($pointer.Length -gt $script:CtsScnMaxPointer) { return $pointer.Substring(0, $script:CtsScnMaxPointer) + '...' }
    return $pointer
}

function Stop-CtsScnParse {
    param([string]$Code, [string]$Path, [string]$Message)
    throw [System.FormatException]::new($Code + $script:CtsScnSeparator + $Path + $script:CtsScnSeparator + $Message)
}

function New-CtsScnNumber {
    # A number that is not a canonical integer; the validator treats it as a wrong type or, where opaque, as non-canonical.
    param([string]$Kind, [string]$Text)
    return [pscustomobject]@{ CtsNumber = $Kind; Text = $Text }
}

function Get-CtsScnKind {
    param([AllowNull()]$Value)
    if ($null -eq $Value) { return 'null' }
    if ($Value -is [string]) { return 'string' }
    if ($Value -is [bool]) { return 'bool' }
    if ($Value -is [long]) { return 'int' }
    if ($Value -is [System.Collections.IDictionary]) { return 'object' }
    if ($Value -is [System.Collections.IList]) { return 'array' }
    return 'number'
}

function Test-CtsScnLoneSurrogate {
    param([string]$Text)
    for ($i = 0; $i -lt $Text.Length; $i++) {
        $c = $Text[$i]
        if ([char]::IsHighSurrogate($c)) {
            if ($i + 1 -lt $Text.Length -and [char]::IsLowSurrogate($Text[$i + 1])) { $i++; continue }
            return $true
        }
        if ([char]::IsLowSurrogate($c)) { return $true }
    }
    return $false
}

function Skip-CtsScnWhitespace {
    param($State)
    $text = $State.Text
    while ($State.Pos -lt $State.Length) {
        $c = $text[$State.Pos]
        if ($c -eq ' ' -or $c -eq "`t" -or $c -eq "`n" -or $c -eq "`r") { $State.Pos++ } else { break }
    }
}

function Read-CtsScnString {
    # Scans for the closing quote with ordinal IndexOf and validates only the extracted body, so the cost stays
    # linear in the text (a regex Match(text, startAt) over the whole document made large inputs quadratic).
    param($State, [string]$Pointer)
    $text = $State.Text
    $start = $State.Pos + 1
    $end = $text.IndexOf($script:CtsScnQuote, $start)
    while ($end -ge 0) {
        $k = $end - 1
        while ($k -ge $start -and $text[$k] -eq '\') { $k-- }
        if ((($end - 1 - $k) % 2) -eq 0) { break }
        $end = $text.IndexOf($script:CtsScnQuote, $end + 1)
    }
    if ($end -lt 0) { Stop-CtsScnParse 'SCN-JSON-INVALID' $Pointer "malformed JSON string at offset $($State.Pos)." }
    $body = $text.Substring($start, $end - $start)
    if (-not $script:CtsScnStringBodyRegex.IsMatch($body)) { Stop-CtsScnParse 'SCN-JSON-INVALID' $Pointer "malformed JSON string at offset $($State.Pos)." }
    $State.Pos = $end + 1
    if ($body.IndexOf([char]92) -lt 0) { return $body }
    $value = $script:CtsScnEscapeRegex.Replace($body, $script:CtsScnEscapeEvaluator)
    if (Test-CtsScnLoneSurrogate $value) { $State.Lone.Add($Pointer) }
    return $value
}

function Read-CtsScnNumber {
    # Scans the number by hand: Regex.Match(text, startAt) costs time proportional to the whole document per call.
    param($State, [string]$Pointer)
    $text = $State.Text
    $length = $State.Length
    $start = $State.Pos
    $p = $start
    if ($text[$p] -eq '-') { $p++ }
    if ($p -ge $length -or $text[$p] -lt '0' -or $text[$p] -gt '9') { Stop-CtsScnParse 'SCN-JSON-INVALID' $Pointer "malformed JSON number at offset $start." }
    if ($text[$p] -eq '0') { $p++ }
    else { while ($p -lt $length -and $text[$p] -ge '0' -and $text[$p] -le '9') { $p++ } }
    $isFloat = $false
    if ($p + 1 -lt $length -and $text[$p] -eq '.' -and $text[$p + 1] -ge '0' -and $text[$p + 1] -le '9') {
        $p += 2
        while ($p -lt $length -and $text[$p] -ge '0' -and $text[$p] -le '9') { $p++ }
        $isFloat = $true
    }
    if ($p -lt $length -and ($text[$p] -eq 'e' -or $text[$p] -eq 'E')) {
        $q = $p + 1
        if ($q -lt $length -and ($text[$q] -eq '+' -or $text[$q] -eq '-')) { $q++ }
        if ($q -lt $length -and $text[$q] -ge '0' -and $text[$q] -le '9') {
            while ($q -lt $length -and $text[$q] -ge '0' -and $text[$q] -le '9') { $q++ }
            $p = $q
            $isFloat = $true
        }
    }
    $State.Pos = $p
    $numberText = $text.Substring($start, $p - $start)
    if ($isFloat) { return (New-CtsScnNumber 'float' $numberText) }
    $digits = $numberText.TrimStart('-')
    if ($digits.Length -gt 16) { return (New-CtsScnNumber 'big' $numberText) }
    $number = [long]::Parse($numberText, [System.Globalization.CultureInfo]::InvariantCulture)
    if ($number -gt $script:CtsScnMaxInt -or $number -lt (-$script:CtsScnMaxInt)) { return (New-CtsScnNumber 'big' $numberText) }
    return $number
}

function Read-CtsScnValue {
    param($State, [string]$Pointer, [int]$Depth)
    Skip-CtsScnWhitespace $State
    if ($State.Pos -ge $State.Length) { Stop-CtsScnParse 'SCN-JSON-INVALID' $Pointer 'unexpected end of JSON.' }
    $text = $State.Text
    $State.Ctx.Nodes++
    if ($State.Ctx.Nodes -gt $script:CtsScnMaxNodes) { Stop-CtsScnParse 'SCN-JSON-TOO-LARGE' $Pointer "the scenario has more than $($script:CtsScnMaxNodes) values." }
    $c = $text[$State.Pos]
    if ($c -eq '{') {
        if ($Depth + 1 -gt $script:CtsScnMaxDepth) { Stop-CtsScnParse 'SCN-JSON-TOO-DEEP' $Pointer "nesting is deeper than $($script:CtsScnMaxDepth) levels." }
        $object = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
        $members = 0
        $State.Pos++
        Skip-CtsScnWhitespace $State
        if ($State.Pos -lt $State.Length -and $text[$State.Pos] -eq '}') { $State.Pos++; return $object }
        while ($true) {
            $members++
            if ($members -gt $script:CtsScnMaxContainer) { Stop-CtsScnParse 'SCN-JSON-TOO-LARGE' $Pointer "an object has more than $($script:CtsScnMaxContainer) members." }
            Skip-CtsScnWhitespace $State
            if ($State.Pos -ge $State.Length -or $text[$State.Pos] -ne '"') { Stop-CtsScnParse 'SCN-JSON-INVALID' $Pointer "expected a member name at offset $($State.Pos)." }
            $keyPointerProbe = $Pointer + '/?'
            $key = Read-CtsScnString $State $keyPointerProbe
            $memberPointer = Join-CtsScnPointer $Pointer $key
            if ($State.Lone.Count -gt 0 -and [string]::Equals($State.Lone[$State.Lone.Count - 1], $keyPointerProbe, [System.StringComparison]::Ordinal)) { $State.Lone[$State.Lone.Count - 1] = $memberPointer }
            Skip-CtsScnWhitespace $State
            if ($State.Pos -ge $State.Length -or $text[$State.Pos] -ne ':') { Stop-CtsScnParse 'SCN-JSON-INVALID' $memberPointer "expected ':' at offset $($State.Pos)." }
            $State.Pos++
            $member = Read-CtsScnValue $State $memberPointer ($Depth + 1)
            if ([string]::Equals($key, '$ref', [System.StringComparison]::Ordinal)) {
                Add-CtsScnError $State.Ctx 'SCN-JSON-REF' $memberPointer '$ref is not allowed.'
            }
            elseif ($object.Contains($key)) {
                Add-CtsScnError $State.Ctx 'SCN-JSON-DUPLICATE-KEY' $memberPointer "duplicate member '$(Format-CtsMessageValue $key)'."
            }
            else { $object[$key] = $member }
            Skip-CtsScnWhitespace $State
            if ($State.Pos -ge $State.Length) { Stop-CtsScnParse 'SCN-JSON-INVALID' $Pointer 'unexpected end of JSON.' }
            $next = $text[$State.Pos]
            $State.Pos++
            if ($next -eq '}') { break }
            if ($next -ne ',') { Stop-CtsScnParse 'SCN-JSON-INVALID' $Pointer "expected ',' or '}' at offset $($State.Pos - 1)." }
        }
        return $object
    }
    if ($c -eq '[') {
        if ($Depth + 1 -gt $script:CtsScnMaxDepth) { Stop-CtsScnParse 'SCN-JSON-TOO-DEEP' $Pointer "nesting is deeper than $($script:CtsScnMaxDepth) levels." }
        $list = [System.Collections.Generic.List[object]]::new()
        $State.Pos++
        Skip-CtsScnWhitespace $State
        if ($State.Pos -lt $State.Length -and $text[$State.Pos] -eq ']') { $State.Pos++; return , $list }
        while ($true) {
            if ($list.Count -ge $script:CtsScnMaxContainer) { Stop-CtsScnParse 'SCN-JSON-TOO-LARGE' $Pointer "an array has more than $($script:CtsScnMaxContainer) items." }
            $item = Read-CtsScnValue $State ($Pointer + '/' + $list.Count) ($Depth + 1)
            $list.Add($item)
            Skip-CtsScnWhitespace $State
            if ($State.Pos -ge $State.Length) { Stop-CtsScnParse 'SCN-JSON-INVALID' $Pointer 'unexpected end of JSON.' }
            $next = $text[$State.Pos]
            $State.Pos++
            if ($next -eq ']') { break }
            if ($next -ne ',') { Stop-CtsScnParse 'SCN-JSON-INVALID' $Pointer "expected ',' or ']' at offset $($State.Pos - 1)." }
        }
        return , $list
    }
    if ($c -eq '"') { return (Read-CtsScnString $State $Pointer) }
    if ($c -eq '-' -or ($c -ge '0' -and $c -le '9')) { return (Read-CtsScnNumber $State $Pointer) }
    # Substring plus an ordinal compare: String.CompareOrdinal with an index costs time proportional to the whole text.
    $remaining = $State.Length - $State.Pos
    if ($c -ceq 't' -and $remaining -ge 4 -and [string]::Equals($text.Substring($State.Pos, 4), 'true', [System.StringComparison]::Ordinal)) { $State.Pos += 4; return $true }
    if ($c -ceq 'f' -and $remaining -ge 5 -and [string]::Equals($text.Substring($State.Pos, 5), 'false', [System.StringComparison]::Ordinal)) { $State.Pos += 5; return $false }
    if ($c -ceq 'n' -and $remaining -ge 4 -and [string]::Equals($text.Substring($State.Pos, 4), 'null', [System.StringComparison]::Ordinal)) { $State.Pos += 4; return $null }
    Stop-CtsScnParse 'SCN-JSON-INVALID' $Pointer "unexpected character at offset $($State.Pos)."
}

function ConvertFrom-CtsScnJsonText {
    # Returns @{ Value = <tree> }; throws FormatException (code, path, message) on a fatal fault.
    param([string]$Text, $Ctx)
    $state = @{ Text = $Text; Pos = 0; Length = $Text.Length; Ctx = $Ctx; Lone = [System.Collections.Generic.List[string]]::new() }
    $value = Read-CtsScnValue $state '' 0
    Skip-CtsScnWhitespace $state
    if ($state.Pos -ne $state.Length) { Stop-CtsScnParse 'SCN-JSON-INVALID' '' "unexpected content after the JSON value at offset $($state.Pos)." }
    foreach ($pointer in $state.Lone) { $Ctx.Lone.Add($pointer) }
    return @{ Value = $value }
}

function ConvertTo-CtsScnTree {
    # Normalizes an already parsed object (ConvertFrom-Json output, hashtables, arrays) into the validator tree.
    param($Ctx, [AllowNull()]$Value, [string]$Pointer, [int]$Depth)
    $Ctx.Nodes++
    if ($Ctx.Nodes -gt $script:CtsScnMaxNodes) { Stop-CtsScnParse 'SCN-JSON-TOO-LARGE' $Pointer "the scenario has more than $($script:CtsScnMaxNodes) values." }
    if ($null -eq $Value) { return $null }
    if ($Value -is [string]) {
        if (Test-CtsScnLoneSurrogate $Value) { $Ctx.Lone.Add($Pointer) }
        return $Value
    }
    if ($Value -is [bool]) { return $Value }
    if ($Value -is [byte] -or $Value -is [int16] -or $Value -is [int] -or $Value -is [long] -or $Value -is [uint16] -or $Value -is [uint32]) { return [long]$Value }
    if ($Value -is [uint64] -or $Value -is [decimal] -or $Value -is [double] -or $Value -is [single] -or $Value.GetType().FullName -eq 'System.Numerics.BigInteger') {
        $text = [string]::Format([System.Globalization.CultureInfo]::InvariantCulture, '{0}', $Value)
        if ($Value -is [double] -or $Value -is [single]) {
            $d = [double]$Value
            if ([double]::IsNaN($d) -or [double]::IsInfinity($d)) { return (New-CtsScnNumber 'float' $text) }
            if ($d -eq [Math]::Truncate($d) -and [Math]::Abs($d) -le [double]$script:CtsScnMaxInt) { return [long]$d }
            return (New-CtsScnNumber $(if ($d -eq [Math]::Truncate($d)) { 'big' } else { 'float' }) $text)
        }
        if ($Value -is [decimal]) {
            if ($Value -ne [decimal]::Truncate($Value)) { return (New-CtsScnNumber 'float' $text) }
            if ([Math]::Abs($Value) -le [decimal]$script:CtsScnMaxInt) { return [long]$Value }
            return (New-CtsScnNumber 'big' $text)
        }
        $parsed = [decimal]0
        if ([decimal]::TryParse($text, [System.Globalization.NumberStyles]::AllowLeadingSign, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$parsed) -and [Math]::Abs($parsed) -le [decimal]$script:CtsScnMaxInt) { return [long]$parsed }
        return (New-CtsScnNumber 'big' $text)
    }
    if ($Value -is [datetime]) { return $Value.ToString('o', [System.Globalization.CultureInfo]::InvariantCulture) }
    if ($Value -is [System.Collections.IDictionary] -or $Value -is [System.Management.Automation.PSCustomObject]) {
        if ($Depth + 1 -gt $script:CtsScnMaxDepth) { Stop-CtsScnParse 'SCN-JSON-TOO-DEEP' $Pointer "nesting is deeper than $($script:CtsScnMaxDepth) levels." }
        $memberCount = if ($Value -is [System.Collections.IDictionary]) { @($Value.GetEnumerator()).Count } else { @($Value.PSObject.Properties).Count }
        if ($memberCount -gt $script:CtsScnMaxContainer) { Stop-CtsScnParse 'SCN-JSON-TOO-LARGE' $Pointer "an object has more than $($script:CtsScnMaxContainer) members." }
        $pairs = if ($Value -is [System.Collections.IDictionary]) {
            foreach ($entry in $Value.GetEnumerator()) { [pscustomobject]@{ Name = [string]$entry.Key; Value = $entry.Value } }
        }
        else { foreach ($p in $Value.PSObject.Properties) { [pscustomobject]@{ Name = $p.Name; Value = $p.Value } } }
        $object = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
        foreach ($pair in $pairs) {
            $memberPointer = Join-CtsScnPointer $Pointer $pair.Name
            if (Test-CtsScnLoneSurrogate $pair.Name) { $Ctx.Lone.Add($memberPointer) }
            $member = ConvertTo-CtsScnTree $Ctx $pair.Value $memberPointer ($Depth + 1)
            if ([string]::Equals($pair.Name, '$ref', [System.StringComparison]::Ordinal)) { Add-CtsScnError $Ctx 'SCN-JSON-REF' $memberPointer '$ref is not allowed.' }
            elseif ($object.Contains($pair.Name)) { Add-CtsScnError $Ctx 'SCN-JSON-DUPLICATE-KEY' $memberPointer "duplicate member '$(Format-CtsMessageValue $pair.Name)'." }
            else { $object[$pair.Name] = $member }
        }
        return $object
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        if ($Depth + 1 -gt $script:CtsScnMaxDepth) { Stop-CtsScnParse 'SCN-JSON-TOO-DEEP' $Pointer "nesting is deeper than $($script:CtsScnMaxDepth) levels." }
        $list = [System.Collections.Generic.List[object]]::new()
        foreach ($item in $Value) {
            if ($list.Count -ge $script:CtsScnMaxContainer) { Stop-CtsScnParse 'SCN-JSON-TOO-LARGE' $Pointer "an array has more than $($script:CtsScnMaxContainer) items." }
            $list.Add((ConvertTo-CtsScnTree $Ctx $item ($Pointer + '/' + $list.Count) ($Depth + 1)))
        }
        return , $list
    }
    Stop-CtsScnParse 'SCN-JSON-INVALID' $Pointer "a value of type '$($Value.GetType().FullName)' is not valid JSON data."
}


function Test-CtsScnIdText {
    param([string]$Text)
    if ($Text -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\z') { return $false }
    if ($Text.EndsWith('.', [System.StringComparison]::Ordinal)) { return $false }
    return (-not (Test-CtsScnOrdinalIn ($Text.Split('.')[0].ToUpperInvariant()) $script:CtsScnReservedDeviceNames))
}

function Test-CtsScnMembers {
    # Object check plus unknown and missing member reporting; $false when $Node is not an object.
    param($Ctx, $Node, [string]$Path, [string[]]$Allowed, [string[]]$Required = @())
    if ($Node -isnot [System.Collections.IDictionary]) {
        Add-CtsScnError $Ctx 'SCN-TYPE' $Path 'must be a JSON object.'
        return $false
    }
    foreach ($key in @($Node.GetEnumerator() | ForEach-Object { $_.Key })) {
        if (-not (Test-CtsScnOrdinalIn $key $Allowed)) { Add-CtsScnError $Ctx 'SCN-UNKNOWN-MEMBER' (Join-CtsScnPointer $Path $key) "unknown member '$(Format-CtsMessageValue $key)'." }
    }
    foreach ($name in $Required) {
        if (-not $Node.Contains($name)) { Add-CtsScnError $Ctx 'SCN-REQUIRED-MISSING' (Join-CtsScnPointer $Path $name) "required member '$name' is missing." }
    }
    return $true
}

function Test-CtsScnIntValue {
    param($Ctx, [AllowNull()]$Value, [string]$Path, [long]$Min, [long]$Max = 9007199254740992)
    $kind = Get-CtsScnKind $Value
    if ($kind -eq 'number' -and $Value.CtsNumber -eq 'big') {
        Add-CtsScnError $Ctx 'SCN-ENUM' $Path "must be an integer from $Min through $Max."
        return $false
    }
    if ($kind -ne 'int') { Add-CtsScnError $Ctx 'SCN-TYPE' $Path 'must be a JSON integer.'; return $false }
    if ($Value -lt $Min -or $Value -gt $Max) { Add-CtsScnError $Ctx 'SCN-ENUM' $Path "must be an integer from $Min through $Max."; return $false }
    return $true
}

function Test-CtsScnEnumValue {
    param($Ctx, [AllowNull()]$Value, [string]$Path, [string[]]$Allowed)
    if ($Value -isnot [string]) { Add-CtsScnError $Ctx 'SCN-TYPE' $Path 'must be a string.'; return $false }
    if (-not (Test-CtsScnOrdinalIn $Value $Allowed)) { Add-CtsScnError $Ctx 'SCN-ENUM' $Path "must be one of: $($Allowed -join ', ')."; return $false }
    return $true
}

function Test-CtsScnIdValue {
    param($Ctx, [AllowNull()]$Value, [string]$Path)
    if ($Value -isnot [string]) { Add-CtsScnError $Ctx 'SCN-TYPE' $Path 'must be a string.'; return $false }
    if (-not (Test-CtsScnIdText $Value)) {
        Add-CtsScnError $Ctx 'SCN-ENUM' $Path "'$(Format-CtsMessageValue $Value)' is not a valid id (1-64 of A-Z a-z 0-9 . _ -, starting alphanumeric, no trailing dot, no reserved device name)."
        return $false
    }
    return $true
}

function Test-CtsScnBoolValue {
    param($Ctx, [AllowNull()]$Value, [string]$Path)
    if ($Value -isnot [bool]) { Add-CtsScnError $Ctx 'SCN-TYPE' $Path 'must be a JSON boolean.'; return $false }
    return $true
}

function Test-CtsScnFreeTextValue {
    # Free text must stay safe to log, report and put in a plan: bounded, no control, format (bidi, zero-width), line or
    # paragraph separator, private-use, surrogate-fragment or unassigned character, and no leading or trailing space.
    param([string]$Text, [int]$MaxLength)
    if ($Text.Length -gt $MaxLength) { return $false }
    if ($Text.Length -gt 0 -and ($Text[0] -eq [char]32 -or $Text[$Text.Length - 1] -eq [char]32)) { return $false }
    # Fast path for text without surrogates: classify each distinct character once with the .NET category API (not the
    # regex tables, which differ between .NET Framework and .NET). Text with a surrogate takes the pair-aware loop.
    $distinct = [System.Collections.Generic.HashSet[char]]::new([char[]]$Text.ToCharArray())
    $hasSurrogate = $false
    foreach ($c in $distinct) {
        if (Test-CtsScnInvisibleCodeUnit ([int]$c)) { return $false }
        $category = [char]::GetUnicodeCategory($c)
        if ($category -eq [System.Globalization.UnicodeCategory]::Surrogate) { $hasSurrogate = $true; break }
        if ($category -eq [System.Globalization.UnicodeCategory]::SpaceSeparator) { if ($c -ne [char]32) { return $false }; continue }
        foreach ($bad in 'Control', 'Format', 'LineSeparator', 'ParagraphSeparator', 'PrivateUse', 'OtherNotAssigned') {
            if ([string]::Equals($category.ToString(), $bad, [System.StringComparison]::Ordinal)) { return $false }
        }
    }
    if (-not $hasSurrogate) { return $true }
    for ($i = 0; $i -lt $Text.Length; $i++) {
        $width = 1
        if ([char]::IsHighSurrogate($Text[$i]) -and $i + 1 -lt $Text.Length -and [char]::IsLowSurrogate($Text[$i + 1])) { $width = 2 }
        if ($width -eq 1 -and (Test-CtsScnInvisibleCodeUnit ([int]$Text[$i]))) { return $false }
        $category = [System.Globalization.CharUnicodeInfo]::GetUnicodeCategory($Text, $i)
        $i += $width - 1
        if ($category -eq [System.Globalization.UnicodeCategory]::SpaceSeparator) {
            if ($width -ne 1 -or $Text[$i] -ne [char]32) { return $false }
            continue
        }
        foreach ($bad in 'Control', 'Format', 'LineSeparator', 'ParagraphSeparator', 'PrivateUse', 'Surrogate', 'OtherNotAssigned') {
            if ([string]::Equals($category.ToString(), $bad, [System.StringComparison]::Ordinal)) { return $false }
        }
    }
    return $true
}

function Test-CtsScnStringValue {
    param($Ctx, [AllowNull()]$Value, [string]$Path, [switch]$NonEmpty, [switch]$TypeOnly, [int]$MaxLength = $script:CtsScnMaxFreeText)
    if ($Value -isnot [string]) { Add-CtsScnError $Ctx 'SCN-TYPE' $Path 'must be a string.'; return $false }
    if ($NonEmpty -and [string]::IsNullOrWhiteSpace($Value)) { Add-CtsScnError $Ctx 'SCN-ENUM' $Path 'must not be empty.'; return $false }
    if ($TypeOnly) { return $true }
    if (-not (Test-CtsScnFreeTextValue $Value $MaxLength)) {
        # A lone surrogate is already reported as SCN-JSON-INVALID at this pointer.
        if (-not [regex]::IsMatch($Value, '[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]')) {
            Add-CtsScnError $Ctx 'SCN-TEXT-INVALID' $Path "must be at most $MaxLength characters of printable text (no control, format or separator characters, no leading or trailing space)."
        }
        return $false
    }
    return $true
}

function Get-CtsScnLabInfo {
    param($Definition)
    $plan = Get-CtsTestAddressPlan -Definition $Definition
    $count = [int]$plan.VmCount
    $links = New-CtsScnMap
    foreach ($link in $plan.Links) { $links[[string]$link.Pair] = @($link.Pair.Substring(0, 1), $link.Pair.Substring(1, 1)) }
    $counts = New-CtsScnMap
    foreach ($entry in $plan.Entries) {
        $key = '{0}|{1}|{2}' -f $entry.Vm, $entry.Link, $entry.Family
        $counts[$key] = 1 + [int]$counts[$key]
    }
    return @{ Vms = @($script:CtsScnVmLetters[0..($count - 1)]); Links = $links; Counts = $counts }
}

function Get-CtsScnLabCount {
    param($Ctx, [string]$Vm, [string]$Link, [string]$Family)
    $key = '{0}|{1}|{2}' -f $Vm, $Link, $(if (Test-CtsScnOrdinalEq $Family 'ipv4') { 'IPv4' } else { 'IPv6' })
    return [int]$Ctx.Lab.Counts[$key]
}

function Test-CtsScnIndicesOverlap {
    param($Left, $Right)
    if ($Left -is [string] -or $Right -is [string]) { return $true }
    foreach ($index in $Left) { if ($index -in $Right) { return $true } }
    return $false
}

function Test-CtsScnBind {
    # Validates a bind selector ({link, family, indices[, scope]}) or a client peer selector; returns a descriptor or $null.
    param($Ctx, $Node, [string]$Path, [string]$Vm, [switch]$Peer)
    if (-not (Test-CtsScnMembers $Ctx $Node $Path @('link', 'family', 'indices', 'scope') @('link', 'family', 'indices'))) { return $null }
    $wildcardCode = if ($Peer) { 'SCN-PEER-WILDCARD' } else { 'SCN-BIND-INVALID' }
    $ok = $true
    $link = $null
    $family = $null

    if ($Node.Contains('link')) {
        $value = $Node['link']
        $p = Join-CtsScnPointer $Path 'link'
        if ($value -isnot [string]) { Add-CtsScnError $Ctx 'SCN-TYPE' $p 'must be a string.'; $ok = $false }
        elseif (Test-CtsScnOrdinalIn $value $script:CtsScnWildcardListen) { Add-CtsScnError $Ctx $wildcardCode $p 'a wildcard literal is only valid in listen.'; $ok = $false }
        elseif (-not $Ctx.Links.ContainsKey($value)) { Add-CtsScnError $Ctx 'SCN-LINK-UNDECLARED' $p "link '$(Format-CtsMessageValue $value)' is not declared in links."; $ok = $false }
        elseif (-not $Peer -and $Vm -and -not (Test-CtsScnOrdinalIn $Vm $Ctx.Links[$value])) { Add-CtsScnError $Ctx 'SCN-LINK-NOT-ATTACHED' $p "link '$value' is not attached to VM '$Vm'."; $ok = $false }
        else { $link = $value }
    }
    if ($Node.Contains('family')) {
        $value = $Node['family']
        $p = Join-CtsScnPointer $Path 'family'
        if (Test-CtsScnOrdinalIn $value $script:CtsScnWildcardListen) { Add-CtsScnError $Ctx $wildcardCode $p 'a wildcard literal is only valid in listen.'; $ok = $false }
        elseif (Test-CtsScnEnumValue $Ctx $value $p @('ipv4', 'ipv6', 'linklocal')) { $family = $value }
        else { $ok = $false }
    }
    if ($Node.Contains('scope')) {
        $p = Join-CtsScnPointer $Path 'scope'
        if (-not (Test-CtsScnEnumValue $Ctx $Node['scope'] $p @('linkLocal'))) { $ok = $false }
        elseif (-not (Test-CtsScnOrdinalEq $family 'ipv6')) { Add-CtsScnError $Ctx 'SCN-BIND-INVALID' $p "scope 'linkLocal' requires family 'ipv6'."; $ok = $false }
        else { $family = 'linklocal' }
    }
    $indices = $null
    if ($Node.Contains('indices')) {
        $value = $Node['indices']
        $p = Join-CtsScnPointer $Path 'indices'
        $kind = Get-CtsScnKind $value
        if ($kind -eq 'string') {
            if (Test-CtsScnOrdinalEq $value 'all') { $indices = 'all' } else { Add-CtsScnError $Ctx 'SCN-ENUM' $p "must be an array of address indices or the string 'all'."; $ok = $false }
        }
        elseif ($kind -eq 'array') {
            if ($value.Count -eq 0) { Add-CtsScnError $Ctx 'SCN-BIND-INVALID' $p 'must select at least one address index.'; $ok = $false }
            else {
                $limit = if (Test-CtsScnOrdinalEq $family 'ipv4') { 24 } elseif (Test-CtsScnOrdinalEq $family 'ipv6') { 64 } elseif (Test-CtsScnOrdinalEq $family 'linklocal') { 1 } else { 64 }
                $seen = @{}
                $list = [System.Collections.Generic.List[long]]::new()
                $count = Limit-CtsScnArray $Ctx $value $p $script:CtsScnMaxIndices
                if ($count -lt $value.Count) { $ok = $false }
                for ($i = 0; $i -lt $count; $i++) {
                    $ip = Join-CtsScnPointer $p $i
                    if (-not (Test-CtsScnIntValue $Ctx $value[$i] $ip 0)) { $ok = $false; continue }
                    $index = [long]$value[$i]
                    if ((Test-CtsScnOrdinalEq $family 'linklocal') -and $index -ne 0) { Add-CtsScnError $Ctx 'SCN-BIND-INVALID' $ip 'a link-local binding has the single index 0.'; $ok = $false; continue }
                    if ($index -ge $limit) { Add-CtsScnError $Ctx 'SCN-LIMIT' $ip "index exceeds the limit of $limit addresses per NIC and family."; $ok = $false; continue }
                    if ($seen.ContainsKey($index)) { Add-CtsScnError $Ctx 'SCN-BIND-INVALID' $ip "duplicate index $index."; $ok = $false; continue }
                    $seen[$index] = $true
                    if ($null -ne $Ctx.Lab -and $null -ne $link -and $Vm -and -not (Test-CtsScnOrdinalEq $family 'linklocal') -and $null -ne $family -and $index -ge (Get-CtsScnLabCount $Ctx $Vm $link $family)) {
                        Add-CtsScnError $Ctx 'SCN-BIND-INVALID' $ip "the lab address plan has no $family address with index $index for VM '$Vm' on link '$link'."
                        $ok = $false
                        continue
                    }
                    $list.Add($index)
                }
                if ($ok) { $indices = $list.ToArray() }
            }
        }
        else { Add-CtsScnError $Ctx 'SCN-TYPE' $p "must be an array of address indices or the string 'all'."; $ok = $false }
    }
    if (-not $ok -or $null -eq $link -or $null -eq $family -or $null -eq $indices) { return $null }
    return @{ Link = $link; Family = $family; Indices = $indices }
}

function Test-CtsScnThresholdValue {
    # thresholds are opaque; only their canonical form is checked (integers within +-2^53, no lone surrogates).
    param($Ctx, [AllowNull()]$Value, [string]$Path)
    # Once the fault cap is reached nothing more can be reported, so stop walking.
    if ($Ctx.Suppressed) { return }
    $kind = Get-CtsScnKind $Value
    if ($kind -eq 'number') { Add-CtsScnError $Ctx 'SCN-THRESH-NONCANON' $Path 'thresholds numbers must be integers within +-2^53; write decimals as strings.' }
    elseif ($kind -eq 'object') { foreach ($key in @($Value.GetEnumerator() | ForEach-Object { $_.Key })) { Test-CtsScnThresholdValue $Ctx $Value[$key] (Join-CtsScnPointer $Path $key) } }
    elseif ($kind -eq 'array') { for ($i = 0; $i -lt $Value.Count -and -not $Ctx.Suppressed; $i++) { Test-CtsScnThresholdValue $Ctx $Value[$i] (Join-CtsScnPointer $Path $i) } }
}

function Test-CtsScnInstance {
    param($Ctx, $Node, [int]$Index, $Info, $Roles)
    $path = '/instances/' + $Index
    $mode = $Info.Mode
    $common = @('id', 'role', 'mode', 'bind')
    $allowed = switch ($mode) {
        'server' { $common + @('listen', 'port', 'persistent') }
        'client' { $common + @('peer', 'connections') }
        default { $common + @('listen', 'port', 'persistent', 'peer', 'connections') }
    }
    $required = switch ($mode) {
        'server' { @('id', 'role', 'port', 'persistent') }
        'client' { @('id', 'role', 'bind', 'peer') }
        default { @('id', 'role') }
    }
    if (-not (Test-CtsScnMembers $Ctx $Node $path $allowed $required)) { return }

    if ($Node.Contains('id')) {
        $idPath = $path + '/id'
        if (Test-CtsScnIdValue $Ctx $Node['id'] $idPath) {
            if ($Ctx.InstanceIds.ContainsKey($Node['id'])) { Add-CtsScnError $Ctx 'SCN-ID-DUPLICATE' $idPath "duplicate instance id '$($Node['id'])'." }
            else { $Ctx.InstanceIds[$Node['id']] = $Index }
        }
    }
    $vm = $null
    if ($Node.Contains('role')) {
        $rolePath = $path + '/role'
        if (Test-CtsScnIdValue $Ctx $Node['role'] $rolePath) {
            if ($Roles.ContainsKey($Node['role'])) { $vm = $Roles[$Node['role']] }
            else { Add-CtsScnError $Ctx 'SCN-PARTICIPANT-VM' $rolePath "role '$($Node['role'])' does not name a participant." }
        }
    }
    if ($Node.Contains('mode')) { [void](Test-CtsScnEnumValue $Ctx $Node['mode'] ($path + '/mode') @('server', 'client')) }
    elseif ($null -eq $mode) { Add-CtsScnError $Ctx 'SCN-REQUIRED-MISSING' ($path + '/mode') "required member 'mode' is missing (the role is not 'server' or 'client')." }

    $bind = $null
    if ($Node.Contains('bind')) { $bind = Test-CtsScnBind $Ctx $Node['bind'] ($path + '/bind') $vm }

    if ((Test-CtsScnOrdinalEq $mode 'server') -or ($null -eq $mode -and $Node.Contains('listen'))) {
        $listenPath = $path + '/listen'
        $listen = $null
        $listenOk = $false
        if (-not $Node.Contains('listen') -or $null -eq $Node['listen'] -or ($Node['listen'] -is [string] -and [string]::IsNullOrWhiteSpace($Node['listen']))) {
            Add-CtsScnError $Ctx 'SCN-LISTEN-UNSPECIFIED' $listenPath "a server must state 'listen': 'bind', 'any', '0.0.0.0' or '::'."
        }
        elseif (-not (Test-CtsScnOrdinalIn $Node['listen'] (@('bind') + $script:CtsScnWildcardListen))) {
            Add-CtsScnError $Ctx 'SCN-LISTEN-MALFORMED' $listenPath "listen must be exactly 'bind', 'any', '0.0.0.0' or '::'."
        }
        else { $listen = [string]$Node['listen']; $listenOk = $true }
        if ($listenOk -and (Test-CtsScnOrdinalEq $listen 'bind') -and -not $Node.Contains('bind')) {
            Add-CtsScnError $Ctx 'SCN-REQUIRED-MISSING' ($path + '/bind') "listen 'bind' requires a bind selector."
        }
        elseif ($listenOk -and -not (Test-CtsScnOrdinalEq $listen 'bind') -and $Node.Contains('bind')) {
            Add-CtsScnError $Ctx 'SCN-BIND-WILDCARD' ($path + '/bind') "a bind selector cannot be combined with the wildcard listen '$listen'."
            $bind = $null
        }

        $port = $null
        if ($Node.Contains('port')) {
            $portPath = $path + '/port'
            $value = $Node['port']
            if ($value -is [string]) {
                if (Test-CtsScnOrdinalEq $value 'auto') { $port = 'auto' } else { Add-CtsScnError $Ctx 'SCN-PORT-INVALID' $portPath "port must be 'auto' or an integer from 1024 through 65535." }
            }
            elseif ((Get-CtsScnKind $value) -ne 'int' -or $value -lt 1024 -or $value -gt 65535) {
                Add-CtsScnError $Ctx 'SCN-PORT-INVALID' $portPath "port must be 'auto' or an integer from 1024 through 65535."
            }
            elseif ([int]$value -in $script:CtsScnReservedPorts) {
                Add-CtsScnError $Ctx 'SCN-PORT-RESERVED' $portPath "port $value is reserved."
            }
            else { $port = [int]$value }
        }
        if ($Node.Contains('persistent')) { [void](Test-CtsScnBoolValue $Ctx $Node['persistent'] ($path + '/persistent')) }

        if ($listenOk -and $null -ne $vm) {
            $listener = @{ Index = $Index; Vm = $vm; Port = $port; Wildcard = (-not (Test-CtsScnOrdinalEq $listen 'bind')); Scope = $null; Link = $null; Family = $null; Indices = $null; Valid = $false }
            if (-not (Test-CtsScnOrdinalEq $listen 'bind')) {
                $listener.Scope = if (Test-CtsScnOrdinalEq $listen 'any') { 'any' } elseif (Test-CtsScnOrdinalEq $listen '0.0.0.0') { 'ipv4' } else { 'ipv6' }
                $listener.Valid = $true
            }
            elseif ($null -ne $bind) {
                $listener.Link = $bind.Link; $listener.Family = $bind.Family; $listener.Indices = $bind.Indices
                $listener.Valid = $true
            }
            if ($listener.Valid) { $Ctx.Listeners.Add($listener) }
        }
        $Info.Bind = $bind
        $Info.Vm = $vm
    }
    elseif ((Test-CtsScnOrdinalEq $mode 'client') -or ($null -eq $mode -and $Node.Contains('peer'))) {
        if ($Node.Contains('connections')) { [void](Test-CtsScnIntValue $Ctx $Node['connections'] ($path + '/connections') 1 100000) }
        $Info.Bind = $bind
        $Info.Vm = $vm
        if ($Node.Contains('peer')) { $Ctx.Clients.Add(@{ Index = $Index; Peer = $Node['peer'] }) }
    }
}

function Test-CtsScnWorkload {
    param($Ctx, $Node)
    $path = '/workload'
    $members = @('protocol', 'io', 'pattern', 'verify', 'verifyReason', 'connections', 'transferBytes', 'statusUpdateMs', 'timeLimitMs', 'extraArguments', 'stopAfterIterations')
    $required = @('protocol', 'io', 'pattern', 'verify', 'connections', 'transferBytes', 'statusUpdateMs', 'timeLimitMs')
    if (-not (Test-CtsScnMembers $Ctx $Node $path $members $required)) { return }
    foreach ($check in @(
            @{ n = 'protocol'; v = @('tcp', 'udp') }
            @{ n = 'io'; v = @('iocp', 'rioiocp', 'readwritefile') }
            @{ n = 'pattern'; v = @('push', 'pull', 'pushpull', 'duplex') }
            @{ n = 'verify'; v = @('data', 'connection') })) {
        if ($Node.Contains($check.n)) { [void](Test-CtsScnEnumValue $Ctx $Node[$check.n] "$path/$($check.n)" $check.v) }
    }
    if ($Node.Contains('verifyReason')) { [void](Test-CtsScnStringValue $Ctx $Node['verifyReason'] "$path/verifyReason" -NonEmpty) }
    elseif ($Node.Contains('verify') -and (Test-CtsScnOrdinalEq $Node['verify'] 'connection')) {
        Add-CtsScnError $Ctx 'SCN-REQUIRED-MISSING' "$path/verifyReason" "verify 'connection' requires a verifyReason."
    }
    if ($Node.Contains('connections')) { [void](Test-CtsScnIntValue $Ctx $Node['connections'] "$path/connections" 1 100000) }
    if ($Node.Contains('stopAfterIterations')) { [void](Test-CtsScnIntValue $Ctx $Node['stopAfterIterations'] "$path/stopAfterIterations" 1 100) }
    foreach ($name in 'transferBytes', 'statusUpdateMs', 'timeLimitMs') {
        if ($Node.Contains($name)) { if (Test-CtsScnIntValue $Ctx $Node[$name] "$path/$name" 1) { if ([string]::Equals($name, 'timeLimitMs', [System.StringComparison]::Ordinal)) { $Ctx.Facts.TimeLimitMs = [long]$Node[$name] } } }
    }
    if ($Node.Contains('extraArguments')) {
        $arguments = $Node['extraArguments']
        $argumentsPath = "$path/extraArguments"
        if ((Get-CtsScnKind $arguments) -ne 'array') { Add-CtsScnError $Ctx 'SCN-TYPE' $argumentsPath 'must be an array.'; return }
        $argumentCount = Limit-CtsScnArray $Ctx $arguments $argumentsPath $script:CtsScnMaxExtraArguments
        $seenArguments = New-CtsScnMap
        for ($i = 0; $i -lt $argumentCount; $i++) {
            $itemPath = "$argumentsPath/$i"
            if (-not (Test-CtsScnMembers $Ctx $arguments[$i] $itemPath @('name', 'value') @('name', 'value'))) { continue }
            $name = $arguments[$i]['name']
            $value = $arguments[$i]['value']
            $nameOk = Test-CtsScnStringValue $Ctx $name "$itemPath/name" -NonEmpty -MaxLength 64
            $valueOk = $value -is [string]
            if (-not $valueOk) { Add-CtsScnError $Ctx 'SCN-TYPE' "$itemPath/value" 'must be a string.' }
            if (-not $nameOk) { continue }
            $verdict = Test-CtsTrafficExtraArgument $name $(if ($valueOk) { $value } else { 'x' })
            if (-not $verdict.Ok) {
                if ($valueOk -or [string]::Equals($verdict.Field, 'name', [System.StringComparison]::Ordinal)) { Add-CtsScnError $Ctx $verdict.Code "$itemPath/$($verdict.Field)" $verdict.Message }
                continue
            }
            $folded = $name.ToUpperInvariant()
            if ($seenArguments.ContainsKey($folded)) { Add-CtsScnError $Ctx 'SCN-ARGS-FORBIDDEN' "$itemPath/name" "'$(Format-CtsMessageValue $name)' is a duplicate of an earlier extra argument (names compare case-insensitively)." }
            else { $seenArguments[$folded] = $true }
        }
    }
}

function Test-CtsScnIterations {
    param($Ctx, $Node)
    $path = '/iterations'
    if (-not (Test-CtsScnMembers $Ctx $Node $path @('warmup', 'measured', 'coolDown') @('warmup', 'measured', 'coolDown'))) { return }
    if ($Node.Contains('warmup') -and (Test-CtsScnIntValue $Ctx $Node['warmup'] "$path/warmup" 0 100000)) { $Ctx.Facts.Warmup = [long]$Node['warmup'] }
    if ($Node.Contains('measured') -and (Test-CtsScnIntValue $Ctx $Node['measured'] "$path/measured" 1 100000)) { $Ctx.Facts.Measured = [long]$Node['measured'] }
    if (-not $Node.Contains('coolDown')) { return }
    if (-not (Test-CtsScnMembers $Ctx $Node['coolDown'] "$path/coolDown" @('quiescence') @('quiescence'))) { return }
    $quiescencePath = "$path/coolDown/quiescence"
    $names = @('clientsExited', 'testPortConnectionsRemaining', 'cpuBelowPercent', 'settleSeconds', 'timeoutSeconds')
    if (-not (Test-CtsScnMembers $Ctx $Node['coolDown']['quiescence'] $quiescencePath $names $names)) { return }
    $q = $Node['coolDown']['quiescence']
    if ($q.Contains('clientsExited')) { [void](Test-CtsScnBoolValue $Ctx $q['clientsExited'] "$quiescencePath/clientsExited") }
    if ($q.Contains('testPortConnectionsRemaining')) { [void](Test-CtsScnIntValue $Ctx $q['testPortConnectionsRemaining'] "$quiescencePath/testPortConnectionsRemaining" 0) }
    if ($q.Contains('cpuBelowPercent')) { [void](Test-CtsScnIntValue $Ctx $q['cpuBelowPercent'] "$quiescencePath/cpuBelowPercent" 1 100) }
    if ($q.Contains('settleSeconds')) { [void](Test-CtsScnIntValue $Ctx $q['settleSeconds'] "$quiescencePath/settleSeconds" 0) }
    if ($q.Contains('timeoutSeconds') -and (Test-CtsScnIntValue $Ctx $q['timeoutSeconds'] "$quiescencePath/timeoutSeconds" 1)) { $Ctx.Facts.TimeoutSeconds = [long]$q['timeoutSeconds'] }
}

function Test-CtsScnCollect {
    param($Ctx, $Node)
    $path = '/collect'
    $names = @('leak', 'metrics', 'sampleIntervalMs', 'requiredSnapshotFields')
    if (-not (Test-CtsScnMembers $Ctx $Node $path $names $names)) { return }
    if ($Node.Contains('leak') -and (Test-CtsScnMembers $Ctx $Node['leak'] "$path/leak" @('enabled', 'noiseFloor') @('enabled'))) {
        $leak = $Node['leak']
        if ($leak.Contains('enabled') -and (Test-CtsScnBoolValue $Ctx $leak['enabled'] "$path/leak/enabled")) { $Ctx.Facts.LeakEnabled = [bool]$leak['enabled'] }
        if ($Ctx.Facts.LeakEnabled -and -not $leak.Contains('noiseFloor')) {
            Add-CtsScnError $Ctx 'SCN-REQUIRED-MISSING' "$path/leak/noiseFloor" 'leak collection requires a noiseFloor.'
        }
        if ($leak.Contains('noiseFloor') -and (Test-CtsScnMembers $Ctx $leak['noiseFloor'] "$path/leak/noiseFloor" @('count', 'intervalMs') @('count', 'intervalMs'))) {
            $floor = $leak['noiseFloor']
            if ($floor.Contains('count') -and (Test-CtsScnIntValue $Ctx $floor['count'] "$path/leak/noiseFloor/count" 1 1000)) { $Ctx.Facts.NoiseCount = [long]$floor['count'] }
            if ($floor.Contains('intervalMs') -and (Test-CtsScnIntValue $Ctx $floor['intervalMs'] "$path/leak/noiseFloor/intervalMs" 1)) { $Ctx.Facts.NoiseIntervalMs = [long]$floor['intervalMs'] }
        }
    }
    if ($Node.Contains('metrics')) {
        $metrics = $Node['metrics']
        if ((Get-CtsScnKind $metrics) -ne 'array') { Add-CtsScnError $Ctx 'SCN-TYPE' "$path/metrics" 'must be an array.' }
        else {
            $seen = New-CtsScnMap
            $metricCount = Limit-CtsScnArray $Ctx $metrics "$path/metrics" $script:CtsScnMaxMetrics
            for ($i = 0; $i -lt $metricCount; $i++) {
                $itemPath = "$path/metrics/$i"
                if (-not (Test-CtsScnEnumValue $Ctx $metrics[$i] $itemPath @('process', 'system', 'pool'))) { continue }
                if ($seen.ContainsKey($metrics[$i])) { Add-CtsScnError $Ctx 'SCN-ID-DUPLICATE' $itemPath "duplicate metric '$($metrics[$i])'." }
                $seen[$metrics[$i]] = $true
            }
        }
    }
    if ($Node.Contains('sampleIntervalMs')) { [void](Test-CtsScnIntValue $Ctx $Node['sampleIntervalMs'] "$path/sampleIntervalMs" 1) }
    if ($Node.Contains('requiredSnapshotFields')) {
        $fields = $Node['requiredSnapshotFields']
        if ((Get-CtsScnKind $fields) -ne 'array') { Add-CtsScnError $Ctx 'SCN-TYPE' "$path/requiredSnapshotFields" 'must be an array.' }
        else {
            $fieldCount = Limit-CtsScnArray $Ctx $fields "$path/requiredSnapshotFields" $script:CtsScnMaxListEntries
            for ($i = 0; $i -lt $fieldCount; $i++) { [void](Test-CtsScnStringValue $Ctx $fields[$i] "$path/requiredSnapshotFields/$i" -NonEmpty -MaxLength $script:CtsScnMaxSnapshotField) }
        }
    }
}

function Test-CtsScnInstrumentation {
    param($Ctx, $Node)
    $path = '/instrumentation'
    $names = @('applicationVerifier', 'driverVerifier', 'faultInjection')
    if (-not (Test-CtsScnMembers $Ctx $Node $path $names $names)) { return }
    foreach ($check in @(
            @{ n = 'applicationVerifier'; v = @('disabled', 'enabled') }
            @{ n = 'driverVerifier'; v = @('disabled', 'enabled') }
            @{ n = 'faultInjection'; v = @('none', 'enabled') })) {
        if ($Node.Contains($check.n) -and (Test-CtsScnEnumValue $Ctx $Node[$check.n] "$path/$($check.n)" $check.v)) {
            if ((Test-CtsScnOrdinalEq $Node[$check.n] 'enabled')) { $Ctx.Facts.InstrumentationEnabled.Add($check.n) }
        }
    }
}

function Get-CtsScnWatchdogRequiredMs {
    # The derived watchdog budget: listener start, noise-floor snapshots, one slot per iteration (client start and
    # exit, time limit, quiescence timeout, leak capture), a graceful plus forced stop reserve and a 12.5 percent margin.
    # Returns $null while a needed fact is missing. Shared by the schema floor and the translator's timingBudgetMs.
    param($Facts, [int]$DeviceCount)
    $f = $Facts
    foreach ($name in 'Warmup', 'Measured', 'TimeLimitMs', 'TimeoutSeconds') { if ($null -eq $f[$name]) { return $null } }
    $devices = [decimal][Math]::Max(1, $DeviceCount)
    $captureMs = $devices * 60000
    $slots = [decimal]($f.Warmup + $f.Measured)
    $work = [decimal]30000
    if ($f.LeakEnabled) {
        if ($null -eq $f.NoiseCount -or $null -eq $f.NoiseIntervalMs) { return $null }
        $work += [decimal]$f.NoiseCount * $captureMs + ([decimal]$f.NoiseCount - 1) * [decimal]$f.NoiseIntervalMs
    }
    $slotMs = [decimal]30000 + [decimal]$f.TimeLimitMs + 30000 + [decimal]$f.TimeoutSeconds * 1000
    if ($f.LeakEnabled) { $slotMs += $captureMs }
    $work += $slots * $slotMs
    return ($work + 60000 + [Math]::Ceiling($work / 8))
}

function Test-CtsScnWatchdogFloor {
    # The schema-level floor refuses an obviously low watchdog; the translator reports the same derived budget.
    param($Ctx, $Watchdog)
    $f = $Ctx.Facts
    if ($null -eq $f.WatchdogMs) { return }
    $required = Get-CtsScnWatchdogRequiredMs $f $Ctx.ParticipantVms.Count
    if ($null -eq $required) { return }
    if ([decimal]$f.WatchdogMs -lt $required) {
        Add-CtsScnError $Ctx 'SCN-WATCHDOG-LOW' '/watchdog/watchdogMs' "watchdogMs is below the derived budget of $required ms."
    }
}

function Test-CtsScnDocument {
    param($Ctx, $Root)
    if (-not $Root.Contains('schemaVersion')) {
        Add-CtsScnError $Ctx 'SCN-REQUIRED-MISSING' '/schemaVersion' "required member 'schemaVersion' is missing."
        return
    }
    $version = $Root['schemaVersion']
    if ((Get-CtsScnKind $version) -eq 'int' -and $version -eq 1) {
        Add-CtsScnError $Ctx 'SCN-SCHEMA-LEGACY' '/schemaVersion' 'schemaVersion 1 (the old preset shape) is no longer accepted; use schemaVersion 2.'
        return
    }
    if (-not ((Get-CtsScnKind $version) -eq 'int' -and $version -eq 2)) {
        Add-CtsScnError $Ctx $(if ((Get-CtsScnKind $version) -eq 'int') { 'SCN-ENUM' } else { 'SCN-TYPE' }) '/schemaVersion' 'schemaVersion must be the integer 2.'
        return
    }
    [void](Test-CtsScnMembers $Ctx $Root '' $script:CtsScnTopMembers $script:CtsScnTopRequired)

    if ($Root.Contains('scenarioId')) { [void](Test-CtsScnIdValue $Ctx $Root['scenarioId'] '/scenarioId') }
    if ($Root.Contains('scenarioVersion')) { [void](Test-CtsScnIntValue $Ctx $Root['scenarioVersion'] '/scenarioVersion' 1) }
    foreach ($name in 'description', 'goal') { if ($Root.Contains($name)) { [void](Test-CtsScnStringValue $Ctx $Root[$name] "/$name" -MaxLength $script:CtsScnMaxDocumentText) } }

    # participants
    $roles = New-CtsScnMap
    $rolesFolded = New-CtsScnMap
    if ($Root.Contains('participants')) {
        $participants = $Root['participants']
        if ((Get-CtsScnKind $participants) -ne 'array') { Add-CtsScnError $Ctx 'SCN-TYPE' '/participants' 'must be an array.' }
        elseif ($participants.Count -eq 0) { Add-CtsScnError $Ctx 'SCN-ENUM' '/participants' 'must contain at least one participant.' }
        else {
            $seenVms = New-CtsScnMap
            $participantCount = Limit-CtsScnArray $Ctx $participants '/participants' $script:CtsScnMaxParticipants
            for ($i = 0; $i -lt $participantCount; $i++) {
                $path = "/participants/$i"
                if (-not (Test-CtsScnMembers $Ctx $participants[$i] $path @('role', 'vm') @('role', 'vm'))) { continue }
                $node = $participants[$i]
                $roleOk = $node.Contains('role') -and (Test-CtsScnIdValue $Ctx $node['role'] "$path/role")
                $vmValue = $null
                if ($node.Contains('vm') -and (Test-CtsScnEnumValue $Ctx $node['vm'] "$path/vm" $script:CtsScnVmLetters)) {
                    $vmValue = [string]$node['vm']
                    if ($null -ne $Ctx.Lab -and -not (Test-CtsScnOrdinalIn $vmValue $Ctx.Lab.Vms)) { Add-CtsScnError $Ctx 'SCN-PARTICIPANT-VM' "$path/vm" "VM '$vmValue' is not in the lab."; $vmValue = $null }
                    elseif ($seenVms.ContainsKey($vmValue)) { Add-CtsScnError $Ctx 'SCN-ID-DUPLICATE' "$path/vm" "duplicate participant VM '$vmValue'."; $vmValue = $null }
                    else { $seenVms[$vmValue] = $true; $Ctx.ParticipantVms.Add($vmValue) }
                }
                if ($node.Contains('role') -and $node['role'] -is [string]) {
                    if ($roleOk -and $roles.ContainsKey($node['role'])) { Add-CtsScnError $Ctx 'SCN-ID-DUPLICATE' "$path/role" "duplicate participant role '$($node['role'])'." }
                    elseif ($roleOk -and $rolesFolded.ContainsKey($node['role'].ToUpperInvariant())) { Add-CtsScnError $Ctx 'SCN-ID-DUPLICATE' "$path/role" "participant role '$($node['role'])' differs only by case from an earlier role." }
                    elseif (-not $roles.ContainsKey($node['role'])) { $roles[$node['role']] = $vmValue; if ($roleOk) { $rolesFolded[$node['role'].ToUpperInvariant()] = $true } }
                }
            }
        }
    }

    # links
    if ($Root.Contains('links')) {
        $links = $Root['links']
        if ((Get-CtsScnKind $links) -ne 'array') { Add-CtsScnError $Ctx 'SCN-TYPE' '/links' 'must be an array.' }
        else {
            $linkCount = Limit-CtsScnArray $Ctx $links '/links' $script:CtsScnMaxLinks
            for ($i = 0; $i -lt $linkCount; $i++) {
                $path = "/links/$i"
                if (-not (Test-CtsScnMembers $Ctx $links[$i] $path @('linkId', 'vms') @('linkId', 'vms'))) { continue }
                $node = $links[$i]
                $vms = @()
                $vmsOk = $false
                if ($node.Contains('vms')) {
                    $vmsValue = $node['vms']
                    if ((Get-CtsScnKind $vmsValue) -ne 'array') { Add-CtsScnError $Ctx 'SCN-TYPE' "$path/vms" 'must be an array of two VM letters.' }
                    elseif ($vmsValue.Count -ne 2) { Add-CtsScnError $Ctx 'SCN-ENUM' "$path/vms" 'must name exactly two VMs.' }
                    else {
                        $vmsOk = $true
                        for ($m = 0; $m -lt 2; $m++) { if (-not (Test-CtsScnEnumValue $Ctx $vmsValue[$m] "$path/vms/$m" $script:CtsScnVmLetters)) { $vmsOk = $false } }
                        if ($vmsOk -and [string]::Equals([string]$vmsValue[0], [string]$vmsValue[1], [System.StringComparison]::Ordinal)) { Add-CtsScnError $Ctx 'SCN-ENUM' "$path/vms/1" 'a link joins two different VMs.'; $vmsOk = $false }
                        if ($vmsOk) { $vms = @([string]$vmsValue[0], [string]$vmsValue[1]) }
                    }
                }
                $linkId = $null
                if ($node.Contains('linkId')) {
                    $idPath = "$path/linkId"
                    if ($node['linkId'] -isnot [string]) { Add-CtsScnError $Ctx 'SCN-TYPE' $idPath 'must be a string.' }
                    elseif ($node['linkId'] -cnotmatch '\A[A-E][A-E]\z') { Add-CtsScnError $Ctx 'SCN-ENUM' $idPath 'must be two VM letters such as AB.' }
                    else { $linkId = [string]$node['linkId'] }
                }
                if ($null -eq $linkId -or -not $vmsOk) { continue }
                $sorted = @($vms | Sort-Object { [int][char]$_ })
                if (-not [string]::Equals($linkId, ($sorted -join ''), [System.StringComparison]::Ordinal)) { Add-CtsScnError $Ctx 'SCN-LINK-UNDECLARED' "$path/linkId" "linkId '$linkId' does not match the link VMs '$($sorted -join '')'."; continue }
                if ($null -ne $Ctx.Lab -and -not $Ctx.Lab.Links.ContainsKey($linkId)) { Add-CtsScnError $Ctx 'SCN-LINK-UNDECLARED' $path "link '$linkId' is not a link of the lab."; continue }
                if ($Ctx.Links.ContainsKey($linkId)) { Add-CtsScnError $Ctx 'SCN-ID-DUPLICATE' "$path/linkId" "duplicate link '$linkId'."; continue }
                for ($m = 0; $m -lt 2; $m++) {
                    if (-not (Test-CtsScnOrdinalIn $vms[$m] $Ctx.ParticipantVms)) { Add-CtsScnError $Ctx 'SCN-LINK-NOT-ATTACHED' "$path/vms/$m" "VM '$($vms[$m])' is not a participant." }
                }
                $Ctx.Links[$linkId] = $sorted
            }
        }
    }

    if ($Root.Contains('reachability')) { [void](Test-CtsScnEnumValue $Ctx $Root['reachability'] '/reachability' @('diagonal', 'mesh')) }

    # requires (checked against the lab address plan, never applied)
    if ($Root.Contains('requires') -and (Test-CtsScnMembers $Ctx $Root['requires'] '/requires' @('ipv4Min', 'ipv6Min', 'linkLocal') @('ipv4Min', 'ipv6Min', 'linkLocal'))) {
        $requires = $Root['requires']
        foreach ($check in @(@{ n = 'ipv4Min'; min = 1; limit = 24; family = 'ipv4' }, @{ n = 'ipv6Min'; min = 0; limit = 64; family = 'ipv6' })) {
            if (-not $requires.Contains($check.n)) { continue }
            $path = "/requires/$($check.n)"
            if (-not (Test-CtsScnIntValue $Ctx $requires[$check.n] $path $check.min)) { continue }
            $need = [long]$requires[$check.n]
            if ($need -gt $check.limit) { Add-CtsScnError $Ctx 'SCN-LIMIT' $path "exceeds the limit of $($check.limit) addresses per NIC and family."; continue }
            if ($null -eq $Ctx.Lab) { continue }
            $least = $null
            foreach ($linkId in $Ctx.Links.get_Keys()) {
                foreach ($vm in $Ctx.Links[$linkId]) {
                    if (-not (Test-CtsScnOrdinalIn $vm $Ctx.ParticipantVms)) { continue }
                    $have = Get-CtsScnLabCount $Ctx $vm $linkId $check.family
                    if ($null -eq $least -or $have -lt $least) { $least = $have }
                }
            }
            if ($null -ne $least -and $least -lt $need) { Add-CtsScnError $Ctx 'SCN-ADDR-REQUIRES' $path "the lab address plan provides $least $($check.family) address(es) per participant NIC; $need required." }
        }
        if ($requires.Contains('linkLocal')) { [void](Test-CtsScnEnumValue $Ctx $requires['linkLocal'] '/requires/linkLocal' @('none', 'verify')) }
    }

    # instances
    if ($Root.Contains('instances')) {
        $instances = $Root['instances']
        if ((Get-CtsScnKind $instances) -ne 'array') { Add-CtsScnError $Ctx 'SCN-TYPE' '/instances' 'must be an array.' }
        elseif ($instances.Count -eq 0) { Add-CtsScnError $Ctx 'SCN-ENUM' '/instances' 'must contain at least one instance.' }
        else {
            $infos = @{}
            $instanceCount = Limit-CtsScnArray $Ctx $instances '/instances' $script:CtsScnMaxInstances
            for ($i = 0; $i -lt $instanceCount; $i++) {
                $node = $instances[$i]
                $mode = $null
                if ($node -is [System.Collections.IDictionary]) {
                    if ($node.Contains('mode') -and (Test-CtsScnOrdinalIn $node['mode'] @('server', 'client'))) { $mode = [string]$node['mode'] }
                    elseif (-not $node.Contains('mode') -and $node.Contains('role') -and (Test-CtsScnOrdinalIn $node['role'] @('server', 'client'))) { $mode = [string]$node['role'] }
                    if ($null -ne $mode -and $node.Contains('id') -and $node['id'] -is [string]) { $Ctx.ModeById[$node['id']] = $mode }
                }
                $infos[$i] = @{ Mode = $mode; Bind = $null; Vm = $null }
            }
            for ($i = 0; $i -lt $instanceCount; $i++) { Test-CtsScnInstance $Ctx $instances[$i] $i $infos[$i] $roles }

            # Listener conflicts: each listener is checked only against the earlier listeners of the same VM and port,
            # kept as per-scope wildcard heads, per-family heads and per link/family buckets (no all-pairs scan).
            $byPort = New-CtsScnMap
            foreach ($candidate in $Ctx.Listeners) {
                if ($null -eq $candidate.Port -or $candidate.Port -is [string]) { continue }
                $portKey = '{0}|{1}' -f $candidate.Vm, $candidate.Port
                if (-not $byPort.ContainsKey($portKey)) { $byPort[$portKey] = @{ Wild = New-CtsScnMap; Family = New-CtsScnMap; Buckets = New-CtsScnMap } }
                $state = $byPort[$portKey]
                $hit = $null
                $considered = [System.Collections.Generic.List[object]]::new()
                if ($candidate.Wildcard) {
                    foreach ($scope in 'any', 'ipv4', 'ipv6') {
                        if ($state.Wild.ContainsKey($scope) -and ((Test-CtsScnOrdinalEq $candidate.Scope 'any') -or [string]::Equals($scope, 'any', [System.StringComparison]::Ordinal) -or (Test-CtsScnOrdinalEq $scope $candidate.Scope))) { $considered.Add($state.Wild[$scope]) }
                    }
                    foreach ($familyClass in 'ipv4', 'ipv6') {
                        if ($state.Family.ContainsKey($familyClass) -and ((Test-CtsScnOrdinalEq $candidate.Scope 'any') -or (Test-CtsScnOrdinalEq $candidate.Scope $familyClass))) { $considered.Add($state.Family[$familyClass]) }
                    }
                }
                else {
                    $familyClass = if (Test-CtsScnOrdinalEq $candidate.Family 'ipv4') { 'ipv4' } else { 'ipv6' }
                    foreach ($scope in 'any', $familyClass) { if ($state.Wild.ContainsKey($scope)) { $considered.Add($state.Wild[$scope]) } }
                    $bucketKey = '{0}|{1}' -f $candidate.Link, $candidate.Family
                    if ($state.Buckets.ContainsKey($bucketKey)) {
                        foreach ($other in $state.Buckets[$bucketKey]) {
                            if (Test-CtsScnIndicesOverlap $other.Indices $candidate.Indices) { $considered.Add($other); break }
                        }
                    }
                }
                foreach ($other in $considered) { if ($null -eq $hit -or $other.Index -lt $hit.Index) { $hit = $other } }
                if ($null -ne $hit) {
                    $Ctx.Conflicts[$candidate.Index] = "instance '$(Format-CtsMessageValue $instances[$hit.Index]['id'])' already listens on port $($candidate.Port) of VM '$($candidate.Vm)'."
                }
                if ($candidate.Wildcard) { if (-not $state.Wild.ContainsKey($candidate.Scope)) { $state.Wild[$candidate.Scope] = $candidate } }
                else {
                    $familyClass = if (Test-CtsScnOrdinalEq $candidate.Family 'ipv4') { 'ipv4' } else { 'ipv6' }
                    if (-not $state.Family.ContainsKey($familyClass)) { $state.Family[$familyClass] = $candidate }
                    if (-not $state.Buckets.ContainsKey($bucketKey)) { $state.Buckets[$bucketKey] = [System.Collections.Generic.List[object]]::new() }
                    $state.Buckets[$bucketKey].Add($candidate)
                }
            }
            foreach ($index in @($Ctx.Conflicts.Keys | Sort-Object { [int]$_ })) { Add-CtsScnError $Ctx 'SCN-PORT-CONFLICT' "/instances/$index/port" $Ctx.Conflicts[$index] }

            $selectorListeners = New-CtsScnMap
            foreach ($listener in $Ctx.Listeners) {
                if ($listener.Wildcard) { continue }
                $selectorKey = '{0}|{1}' -f $listener.Link, $listener.Family
                if (-not $selectorListeners.ContainsKey($selectorKey)) { $selectorListeners[$selectorKey] = [System.Collections.Generic.List[object]]::new() }
                $selectorListeners[$selectorKey].Add($listener)
            }
            foreach ($client in $Ctx.Clients) {
                $peerPath = "/instances/$($client.Index)/peer"
                $peer = $client.Peer
                if ($peer -is [string]) {
                    if (Test-CtsScnOrdinalIn $peer $script:CtsScnWildcardListen) { Add-CtsScnError $Ctx 'SCN-PEER-WILDCARD' $peerPath 'a wildcard literal is only valid in listen.' }
                    else { Add-CtsScnError $Ctx 'SCN-TYPE' $peerPath 'must be an object naming a server instance.' }
                    continue
                }
                if ($peer -isnot [System.Collections.IDictionary]) { Add-CtsScnError $Ctx 'SCN-TYPE' $peerPath 'must be an object naming a server instance.'; continue }
                if ($peer.Contains('instance')) {
                    if (-not (Test-CtsScnMembers $Ctx $peer $peerPath @('instance') @('instance'))) { continue }
                    $target = $peer['instance']
                    $targetPath = "$peerPath/instance"
                    if ($target -isnot [string]) { Add-CtsScnError $Ctx 'SCN-TYPE' $targetPath 'must be a string.' }
                    elseif (Test-CtsScnOrdinalIn $target $script:CtsScnWildcardListen) { Add-CtsScnError $Ctx 'SCN-PEER-WILDCARD' $targetPath 'a wildcard literal is only valid in listen.' }
                    elseif (-not $Ctx.ModeById.ContainsKey($target) -or -not (Test-CtsScnOrdinalEq $Ctx.ModeById[$target] 'server')) { Add-CtsScnError $Ctx 'SCN-PEER-UNRESOLVED' $targetPath "peer '$(Format-CtsMessageValue $target)' does not name a server instance." }
                    continue
                }
                $selector = Test-CtsScnBind $Ctx $peer $peerPath $null -Peer
                if ($null -eq $selector) { continue }
                $matched = $false
                $selectorKey = '{0}|{1}' -f $selector.Link, $selector.Family
                if ($selectorListeners.ContainsKey($selectorKey)) {
                    foreach ($listener in $selectorListeners[$selectorKey]) {
                        if (Test-CtsScnIndicesOverlap $listener.Indices $selector.Indices) { $matched = $true; break }
                    }
                }
                if (-not $matched) { Add-CtsScnError $Ctx 'SCN-PEER-UNRESOLVED' $peerPath 'no server instance listens on the selected link, family and indices.' }
            }
        }
    }

    if ($Root.Contains('workload')) { Test-CtsScnWorkload $Ctx $Root['workload'] }
    if ($Root.Contains('iterations')) { Test-CtsScnIterations $Ctx $Root['iterations'] }
    if ($Root.Contains('collect')) { Test-CtsScnCollect $Ctx $Root['collect'] }
    if ($Root.Contains('instrumentation')) { Test-CtsScnInstrumentation $Ctx $Root['instrumentation'] }

    if ($Ctx.Facts.LeakEnabled) {
        if ($Ctx.Facts.Warmup -is [long] -and $Ctx.Facts.Warmup -lt 1) { Add-CtsScnError $Ctx 'SCN-LEAK-EVIDENCE' '/iterations/warmup' 'leak collection requires at least one warm-up iteration.' }
        foreach ($name in $Ctx.Facts.InstrumentationEnabled) { Add-CtsScnError $Ctx 'SCN-INSTRUMENTATION-CONFLICT' "/instrumentation/$name" "leak collection requires $name to be disabled or none." }
    }

    if ($Root.Contains('watchdog') -and (Test-CtsScnMembers $Ctx $Root['watchdog'] '/watchdog' @('watchdogMs') @('watchdogMs'))) {
        if ($Root['watchdog'].Contains('watchdogMs') -and (Test-CtsScnIntValue $Ctx $Root['watchdog']['watchdogMs'] '/watchdog/watchdogMs' 1)) {
            $Ctx.Facts.WatchdogMs = [long]$Root['watchdog']['watchdogMs']
            Test-CtsScnWatchdogFloor $Ctx $Root['watchdog']
        }
    }

    if ($Root.Contains('thresholds')) {
        if ((Get-CtsScnKind $Root['thresholds']) -ne 'object') { Add-CtsScnError $Ctx 'SCN-TYPE' '/thresholds' 'must be a JSON object (its members are opaque).' }
        else { Test-CtsScnThresholdValue $Ctx $Root['thresholds'] '/thresholds' }
    }

    if ($Root.Contains('unresolved')) {
        $unresolved = $Root['unresolved']
        if ((Get-CtsScnKind $unresolved) -ne 'array') { Add-CtsScnError $Ctx 'SCN-TYPE' '/unresolved' 'must be an array.' }
        else {
            $unresolvedCount = Limit-CtsScnArray $Ctx $unresolved '/unresolved' $script:CtsScnMaxListEntries
            $unresolvedFolded = New-CtsScnMap
            for ($i = 0; $i -lt $unresolvedCount; $i++) {
                if (-not (Test-CtsScnMembers $Ctx $unresolved[$i] "/unresolved/$i" @('id', 'note') @('id', 'note'))) { continue }
                if ($unresolved[$i].Contains('id') -and (Test-CtsScnIdValue $Ctx $unresolved[$i]['id'] "/unresolved/$i/id")) {
                    $foldedId = $unresolved[$i]['id'].ToUpperInvariant()
                    if ($unresolvedFolded.ContainsKey($foldedId)) { Add-CtsScnError $Ctx 'SCN-ID-DUPLICATE' "/unresolved/$i/id" "unresolved id '$($unresolved[$i]['id'])' duplicates an earlier id (ids compare case-insensitively)." }
                    else { $unresolvedFolded[$foldedId] = $true }
                }
                if ($unresolved[$i].Contains('note')) { [void](Test-CtsScnStringValue $Ctx $unresolved[$i]['note'] "/unresolved/$i/note" -TypeOnly) }
            }
        }
    }
}

function Invoke-CtsScenarioSchema {
    # Returns @{ Errors = <sorted fault list>; Tree = <validated tree or $null> }.
    [CmdletBinding()]
    param(
        [AllowNull()][AllowEmptyCollection()][byte[]]$ScenarioBytes,
        $Scenario,
        $Definition
    )
    $ctx = @{
        Errors = [System.Collections.Generic.List[object]]::new()
        ErrorKeys = New-CtsScnMap
        Suppressed = $false
        Nodes = 0
        Lone = [System.Collections.Generic.List[string]]::new()
        Lab = $null
        Links = New-CtsScnMap
        ParticipantVms = [System.Collections.Generic.List[string]]::new()
        InstanceIds = New-CtsScnMap
        ModeById = New-CtsScnMap
        Listeners = [System.Collections.Generic.List[object]]::new()
        Clients = [System.Collections.Generic.List[object]]::new()
        Conflicts = @{}
        Facts = @{
            LeakEnabled = $false; Warmup = $null; Measured = $null; TimeLimitMs = $null; TimeoutSeconds = $null
            WatchdogMs = $null; NoiseCount = $null; NoiseIntervalMs = $null
            InstrumentationEnabled = [System.Collections.Generic.List[string]]::new()
        }
    }
    if ($null -ne $Definition) { $ctx.Lab = Get-CtsScnLabInfo $Definition }
    $tree = $null
    try {
        if ($PSBoundParameters.ContainsKey('ScenarioBytes')) {
            if ($null -eq $ScenarioBytes) { $ScenarioBytes = [byte[]]::new(0) }
            if ($ScenarioBytes.Length -gt $script:CtsScnMaxBytes) {
                Stop-CtsScnParse 'SCN-JSON-TOO-LARGE' '' "the scenario is larger than $($script:CtsScnMaxBytes) bytes."
            }
            $offset = 0
            if ($ScenarioBytes.Length -ge 3 -and $ScenarioBytes[0] -eq 239 -and $ScenarioBytes[1] -eq 187 -and $ScenarioBytes[2] -eq 191) { $offset = 3 }
            try { $text = [System.Text.UTF8Encoding]::new($false, $true).GetString($ScenarioBytes, $offset, $ScenarioBytes.Length - $offset) }
            catch { Stop-CtsScnParse 'SCN-JSON-INVALID' '' 'the scenario is not valid UTF-8.' }
            $tree = (ConvertFrom-CtsScnJsonText $text $ctx).Value
        }
        else { $tree = ConvertTo-CtsScnTree $ctx $Scenario '' 0 }
        if ($tree -isnot [System.Collections.IDictionary]) { Stop-CtsScnParse 'SCN-JSON-INVALID' '' 'the scenario must be a JSON object.' }
        foreach ($pointer in $ctx.Lone) {
            if ([string]::Equals($pointer, '/thresholds', [System.StringComparison]::Ordinal) -or $pointer.StartsWith('/thresholds/', [System.StringComparison]::Ordinal)) { Add-CtsScnError $ctx 'SCN-THRESH-NONCANON' $pointer 'a string contains an unpaired surrogate and has no canonical form.' }
            else { Add-CtsScnError $ctx 'SCN-JSON-INVALID' $pointer 'a string contains an unpaired surrogate.' }
        }
        Test-CtsScnDocument $ctx $tree
    }
    catch [System.FormatException] {
        $parts = $_.Exception.Message.Split([string[]]@($script:CtsScnSeparator), 3, [System.StringSplitOptions]::None)
        if ($parts.Count -ne 3) { throw }
        $ctx.Errors.Clear()
        $ctx.ErrorKeys.Clear()
        $ctx.Suppressed = $false
        Add-CtsScnError $ctx $parts[0] $parts[1] $parts[2]
        $tree = $null
    }

    $unique = $ctx.Errors
    if ($ctx.Suppressed) {
        $unique.Add([pscustomobject][ordered]@{ code = 'SCN-LIMIT'; path = ''; message = "more than $($script:CtsScnMaxErrors) faults were found; further faults are suppressed." })
    }
    $unique.Sort([System.Comparison[object]] {
            param($a, $b)
            $c = [string]::CompareOrdinal($a.path, $b.path)
            if ($c -ne 0) { return $c }
            return [string]::CompareOrdinal($a.code, $b.code)
        })
    return @{ Errors = $unique.ToArray(); Tree = $tree }
}

function Test-CtsScenarioSchema {
    <#
    .SYNOPSIS
    Validates a schemaVersion 2 scenario and returns every fault as { code; path; message }.
    .DESCRIPTION
    -ScenarioBytes is authoritative (adds size, depth, duplicate-key, $ref and number-form rules); -Scenario takes an
    already parsed object. -Definition (a lab definition) enables the lab-dependent checks. An empty result means the
    scenario is valid. Content problems never throw.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Bytes')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Bytes')][AllowEmptyCollection()][byte[]]$ScenarioBytes,
        [Parameter(Mandatory, ParameterSetName = 'Object')]$Scenario,
        $Definition
    )
    $result = Invoke-CtsScenarioSchema @PSBoundParameters
    return $result.Errors
}
