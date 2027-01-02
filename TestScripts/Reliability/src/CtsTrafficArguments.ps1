#Requires -Version 5.1
<#
Purpose:
    Dot-sourced helper library with the semantic ctsTraffic extra-argument registry (plan-reconciled.md finding 4,
    slice S4 data, consumed by the scenario schema and the translator). Every row is { Name; Arity; ValueGrammar;
    Class } with Class 'safe' (a reviewed tuning option a scenario may pass through), 'translatorOwned' (the translator
    emits it from the typed scenario, so a scenario may never pass it) or 'forbidden' (changes stop, interface, output,
    pacing or traffic shape). The registry is default deny: a name that is not a row is refused, whatever its spelling.

    Source of the rows: the ctsTraffic usage text (PrintUsage) and the option parsers of ctsTraffic\ctsConfig.cpp. The
    usage text is not executable offline, so the registry records HelpSha256, the SHA-256 (lower hex, UTF-8) of the usage
    SOURCE literals of ctsTraffic\ctsConfig.cpp (not the output of 'ctsTraffic -?'): the region from the PrintUsage
    definition line up to the line before the fwprintf_s that prints the usage string, LF-normalised and joined with LF
    (Get-CtsTrafficHelpSourceExtract / Get-CtsTrafficHelpSourceSha256 define it by those markers, not by line numbers).
    A change to the usage text must be re-reviewed and the registry and HelpSha256 regenerated; the registry is
    security-sensitive data (security-sdl review). RegistryVersion tracks the rows.

    Launch boundary (slice S15): Test-CtsTrafficLaunchArgv joins the registry to the argv that is about to be launched
    (the adapter and the guardian reach it through ConvertTo-CtsWindowsCommandLine -CtsTrafficRegistry in
    PilotSuspendedLaunch.ps1). This file is therefore also staged into the guest by the connected guardian dependency
    manifest and dot-sourced there, so it must stay free of any dependency on Lab.ps1 or the module: the launch-boundary
    functions never call Format-CtsMessageValue and never echo a token.

Preconditions:
    - Windows PowerShell 5.1 or PowerShell 7+; compatible with Set-StrictMode -Version Latest.
    - ASCII-only source; no file, network, clock or host access: the functions are pure.
    - Host-owned output options (-ConnectionFilename, -StatusFilename) are accepted only when SafePath.ps1
      (Get-CtsPathSegmentProblem) is loaded; without it they are refused (fail closed). The connected guardian stages
      SafePath.ps1 next to this file.

Post-conditions:
    - Test-CtsTrafficLaunchArgv never throws for a content problem; it returns { Ok; Code; Message; Index }. It accepts a
      token only as '-Name:value' (printable ASCII, no separate value, no '/' spelling) whose Name is spelled exactly as a
      registry row (ordinal, case-sensitive: an abbreviation or another case is refused) of class safe or translatorOwned
      (emitted by the translator or the live adapter), with the value checked by the row grammar, or one
      of the two host-owned output options of the live preset whose value is a safe drive-letter path
      (Test-CtsTrafficLaunchHostPath: no UNC, device prefix, stream, '..', relative form, reserved name, trailing dot or
      space, control or invisible character). A forbidden or unknown name is refused (default deny), and
      a name may occur once unless it is -Listen, -Target or -Bind (one token per address, at most 64 each).
    - Test-CtsTrafficExtraArgument never throws for a content problem; it returns { Ok; Code; Message; Canonical }.
    - Names are matched on the full option name, ordinal and case-insensitive (ctsTraffic itself matches the full name
      case-insensitively); the canonical spelling of the registry row is what the translator emits. Values are matched
      ordinally and case-sensitively against a literal list or an ASCII digit pattern; there is no culture-sensitive
      comparison and no regular-expression ignore-case option (which could fold U+212A to 'k').
#>

$script:CtsTrafficArgumentRegistryVersion = 2
$script:CtsTrafficHelpSha256 = '44e98623c89b818bcb23334b96d87ee1cf95f381d4e46e9933cd0271fc8f740a'
$script:CtsTrafficMaxArgumentValueLength = 64
$script:CtsTrafficHelpBeginMarker = 'void PrintUsage(PrintUsageOption option)'
$script:CtsTrafficHelpEndMarker = '(void)fwprintf_s(stdout, L"%ws", usage.c_str());'
$script:CtsTrafficLaunchMaxTokenLength = 1024
# One token per address, so these are the only options that may repeat in a launch argv. The cap is the most addresses
# one NIC and family can hold (the lab limit); the exact count is fixed by the approved plan argv.
$script:CtsTrafficLaunchRepeatableOptions = @('-Listen', '-Target', '-Bind')
$script:CtsTrafficLaunchMaxRepeats = 64
# Output options the live adapter preset passes with a drive-absolute path; deliberately not registry rows (the registry
# never lists -Console* or -*Filename, so a scenario can never pass them as extra arguments). The value must be a
# drive-letter path of safe segments (Test-CtsTrafficLaunchHostPath, which needs SafePath.ps1 loaded and refuses otherwise).
$script:CtsTrafficLaunchHostOwnedOptions = @('-ConnectionFilename', '-StatusFilename')

function Get-CtsTrafficHelpSourceExtract {
    <#
    .SYNOPSIS
    Returns the ctsConfig.cpp usage source region that HelpSha256 covers, or $null when the markers are not found.
    .DESCRIPTION
    The region starts at the single line whose trimmed text is the PrintUsage definition and ends at the line before the
    first later line whose trimmed text is the fwprintf_s that prints the usage string, so it covers every usage literal
    (all PrintUsageOption cases, the end of -Threadpool and the whole -TimeLimit entry) and does not depend on line
    numbers. Line breaks are normalised to LF and the lines are joined with LF (no trailing LF). It is usage SOURCE
    text, not the output of 'ctsTraffic -?'. Ordinal comparisons only.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$SourceText)
    $lines = $SourceText.Replace("`r`n", "`n").Replace("`r", "`n").Split([char]10)
    $begin = -1
    for ($i = 0; $i -lt $lines.Length; $i++) {
        if ([string]::Equals($lines[$i].Trim(), $script:CtsTrafficHelpBeginMarker, [System.StringComparison]::Ordinal)) {
            if ($begin -ge 0) { return $null }
            $begin = $i
        }
    }
    if ($begin -lt 0) { return $null }
    $end = -1
    for ($i = $begin + 1; $i -lt $lines.Length; $i++) {
        if ([string]::Equals($lines[$i].Trim(), $script:CtsTrafficHelpEndMarker, [System.StringComparison]::Ordinal)) { $end = $i; break }
    }
    if ($end -lt 0) { return $null }
    return [string]::Join("`n", $lines, $begin, $end - $begin)
}

function Get-CtsTrafficHelpSourceSha256 {
    <#
    .SYNOPSIS
    Returns the lower-case hex SHA-256 (UTF-8) of the ctsConfig.cpp usage source region, or $null when it is not found.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$SourceText)
    $extract = Get-CtsTrafficHelpSourceExtract -SourceText $SourceText
    if ($null -eq $extract) { return $null }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $hash = $sha.ComputeHash([System.Text.UTF8Encoding]::new($false).GetBytes($extract)) } finally { $sha.Dispose() }
    return (($hash | ForEach-Object { $_.ToString('x2') }) -join '')
}

function New-CtsTrafficArgumentRow {
    param([string]$Name, [string]$Class, [string]$Kind = 'none', $Grammar = $null)
    return [pscustomobject][ordered]@{ Name = $Name; Arity = $(if ([string]::Equals($Kind, 'none', [System.StringComparison]::Ordinal)) { 'none' } else { 'value' }); Class = $Class; ValueKind = $Kind; ValueGrammar = $Grammar }
}

function New-CtsTrafficArgumentRegistry {
    $rows = [System.Collections.Generic.List[object]]::new()
    $digits = { param($n) '\A[0-9]{1,' + $n + '}\z' }
    # safe: tuning options that change neither the stop condition, the interface, the output files nor the traffic shape.
    foreach ($row in @(
            @('-PrePostRecvs', 'pattern', (& $digits 5)), @('-PrePostSends', 'pattern', (& $digits 5))
            @('-RecvBufValue', 'pattern', (& $digits 10)), @('-SendBufValue', 'pattern', (& $digits 10))
            @('-KeepAliveValue', 'pattern', (& $digits 7)), @('-QosDscpValue', 'pattern', (& $digits 2))
            @('-MsgWaitAll', 'list', @('on', 'off')), @('-InlineCompletions', 'list', @('on', 'off'))
            @('-Threadpool', 'list', @('default', 'runslong')), @('-EnableRecvSharding', 'list', @('on', 'off'))
            @('-ShardCount', 'pattern', (& $digits 4)), @('-ShardWorkerCount', 'pattern', (& $digits 4))
            @('-IocpBatchSize', 'pattern', (& $digits 4)), @('-CpuSetGroupId', 'pattern', (& $digits 4))
            @('-AffinityPolicy', 'list', @('PerCpu', 'PerGroup', 'RssAligned')), @('-Options', 'list', @('keepalive', 'tcpfastpath')))) {
        $rows.Add((New-CtsTrafficArgumentRow $row[0] 'safe' $row[1] $row[2]))
    }
    # translatorOwned: emitted by the translator from the typed scenario (never passed through). The grammars are checked at
    # the launch boundary (SEC-S15-01); counts refuse 0, which ctsTraffic reads as unlimited.
    $positive = { param($n) '\A[1-9][0-9]{0,' + ($n - 1) + '}\z' }
    $port = '\A(?:[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])\z'
    foreach ($row in @(
            @('-Protocol', 'list', @('tcp', 'udp')), @('-TimeLimit', 'pattern', (& $positive 10))
            @('-Bind', 'address', $null), @('-Target', 'address', $null), @('-Listen', 'listenAddress', $null)
            @('-Port', 'pattern', $port), @('-Connections', 'pattern', (& $positive 6))
            @('-Pattern', 'list', @('push', 'pull', 'pushpull', 'duplex')), @('-IO', 'list', @('iocp', 'rioiocp', 'readwritefile'))
            @('-Verify', 'list', @('data', 'connection')), @('-Transfer', 'pattern', (& $positive 19))
            @('-TransferBytes', 'pattern', (& $positive 19)), @('-StatusUpdate', 'pattern', (& $positive 10))
            @('-ServerExitLimit', 'pattern', (& $positive 10)), @('-IfIndex', 'pattern', (& $positive 10))
            @('-Conn', 'list', @('ConnectEx', 'connect', 'ConnectByName')), @('-Acc', 'list', @('accept', 'AcceptEx')), @('-Iterations', 'pattern', (& $positive 6)))) {
        $rows.Add((New-CtsTrafficArgumentRow $row[0] 'translatorOwned' $row[1] $row[2]))
    }
    # forbidden: changes the stop condition, process lifetime, interface selection, ports, pacing or traffic shape.
    foreach ($name in @('-Shutdown', '-PauseAtEnd', '-OnError', '-Compartment', '-LocalPort', '-PortScalability', '-Buffer',
            '-RateLimit', '-RateLimitPeriod', '-PushBytes', '-PullBytes', '-BurstCount', '-BurstDelay', '-BitsPerSecond', '-FrameRate',
            '-StreamLength', '-BufferDepth', '-DatagramByteSize', '-ThrottleConnections', '-MaxConnections', '-Help')) {
        $rows.Add((New-CtsTrafficArgumentRow $name 'forbidden' 'pattern' '\A\z'))
    }
    return $rows.ToArray()
}

$script:CtsTrafficArgumentRows = @(New-CtsTrafficArgumentRegistry)

function Get-CtsTrafficArgumentRegistry {
    <#
    .SYNOPSIS
    Returns the reviewed ctsTraffic argument registry rows (default deny).
    #>
    [CmdletBinding()]
    param()
    return $script:CtsTrafficArgumentRows
}

function Find-CtsTrafficArgumentRow {
    param([string]$Name)
    foreach ($row in (Get-CtsTrafficArgumentRegistry)) {
        if ([string]::Equals($row.Name, $Name, [System.StringComparison]::OrdinalIgnoreCase)) { return $row }
    }
    return $null
}

function Test-CtsTrafficIpLiteral {
    # A dotted-quad IPv4 or a colon-form IPv6 literal (optional numeric zone); never a host name or a short form.
    param([string]$Value)
    if ($Value -cmatch '\A(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\z') { return $true }
    $parsed = [regex]::Match($Value, '\A([0-9A-Fa-f:]{2,39})(?:%[1-9][0-9]{0,9})?\z')
    if (-not $parsed.Success -or $parsed.Groups[1].Value.IndexOf([char]':') -lt 0) { return $false }
    $address = $null
    return ([System.Net.IPAddress]::TryParse($parsed.Groups[1].Value, [ref]$address) -and
        $address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6)
}

function Test-CtsTrafficRowValue {
    param($Row, [string]$Value)
    switch -CaseSensitive ($Row.ValueKind) {
        'list' {
            foreach ($item in $Row.ValueGrammar) { if ([string]::Equals($Value, [string]$item, [System.StringComparison]::Ordinal)) { return $true } }
            return $false
        }
        'pattern' { return ($Value -cmatch $Row.ValueGrammar) }
        # Only a listener may name a wildcard ('*', 0.0.0.0 or ::).
        'listenAddress' { return ($Value -ceq '*' -or (Test-CtsTrafficIpLiteral $Value)) }
        'address' {
            if (-not (Test-CtsTrafficIpLiteral $Value)) { return $false }
            # Compare bytes, not spelling: every form of the wildcard is all zero (the zone id is ignored).
            $ip = [System.Net.IPAddress]::Parse($Value.Split([char]'%')[0])
            if ($ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }
            return (@($ip.GetAddressBytes() | Where-Object { $_ -ne 0 }).Count -gt 0)
        }
        default { return $false }
    }
}

function Test-CtsTrafficExtraArgument {
    <#
    .SYNOPSIS
    Checks one scenario extra argument against the registry; never throws.
    .DESCRIPTION
    Returns { Ok; Code; Message; Field; Canonical }. Field is 'name' or 'value' (where the fault is). Canonical is
    '<registry name>:<value>' for an accepted argument. An option owned by the translator, a forbidden option, an
    abbreviation and an unknown name are all refused with SCN-ARGS-FORBIDDEN; a value outside the row's grammar, longer
    than 64 characters or outside printable ASCII is refused the same way.
    #>
    [CmdletBinding()]
    param([AllowNull()]$Name, [AllowNull()]$Value)
    $fail = { param($field, $text) return [pscustomobject][ordered]@{ Ok = $false; Code = 'SCN-ARGS-FORBIDDEN'; Message = $text; Field = $field; Canonical = '' } }
    if ($Name -isnot [string] -or $Name -cnotmatch '\A-[A-Za-z][A-Za-z0-9]{0,63}\z') {
        return (& $fail 'name' 'is not a ctsTraffic option name.')
    }
    $row = Find-CtsTrafficArgumentRow $Name
    if ($null -eq $row) { return (& $fail 'name' "'$(Format-CtsMessageValue $Name)' is not in the reviewed extra-argument registry (default deny).") }
    if (-not [string]::Equals($row.Class, 'safe', [System.StringComparison]::Ordinal)) {
        return (& $fail 'name' "'$(Format-CtsMessageValue $Name)' is a $($row.Class) option and cannot be passed as an extra argument.")
    }
    if ($Value -isnot [string] -or $Value.Length -lt 1 -or $Value.Length -gt $script:CtsTrafficMaxArgumentValueLength -or $Value -cnotmatch '\A[\x21-\x7e]+\z') {
        return (& $fail 'value' "the value of '$($row.Name)' must be 1 to $($script:CtsTrafficMaxArgumentValueLength) printable ASCII characters without spaces.")
    }
    if (-not (Test-CtsTrafficRowValue $row $Value)) { return (& $fail 'value' "the value of '$($row.Name)' does not match its reviewed grammar.") }
    return [pscustomobject][ordered]@{ Ok = $true; Code = ''; Message = ''; Field = ''; Canonical = $row.Name + ':' + $Value }
}

function Test-CtsTrafficLaunchHostPath {
    <#
    .SYNOPSIS
    Returns $true only for a drive-letter path whose every segment passes Get-CtsPathSegmentProblem (SafePath.ps1); never throws.
    .DESCRIPTION
    Refused: UNC and \\?\ or \\.\ prefixes, a relative or drive-relative path, a trailing or doubled backslash (an empty
    segment), '.' and '..', ':' (alternate data stream), wildcards, quotes, reserved device names, a trailing dot or space,
    '~', control, bidi and other invisible characters. Fail closed: when Get-CtsPathSegmentProblem is not loaded the answer is
    $false.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()]$Value)
    if ($Value -isnot [string] -or $Value -cnotmatch '\A[A-Za-z]:\\.+\z') { return $false }
    if ($null -eq (Get-Command -Name 'Get-CtsPathSegmentProblem' -CommandType Function -ErrorAction SilentlyContinue)) { return $false }
    foreach ($segment in $Value.Substring(3).Split([char]92)) {
        if ($null -ne (Get-CtsPathSegmentProblem -Name $segment)) { return $false }
    }
    return $true
}

function Test-CtsTrafficLaunchArgv {
    <#
    .SYNOPSIS
    Checks the argv that is about to be launched against the registry (launch boundary, default deny); never throws.
    .DESCRIPTION
    Returns { Ok; Code; Message; Index }. Index is the offending token (-1 when the argv itself is not an array). Every
    token must be '-Name:value' in printable ASCII (at most 1024 characters, no '/' spelling, no separate value token). Name
    must be spelled exactly as a registry row: safe and translatorOwned rows check the value grammar (addresses are IP
    literals), and the two host-owned output options carry a drive-absolute path. A forbidden name, an unknown name, an
    abbreviation, a name in another case and a repeated name are refused; -Listen, -Target and -Bind may repeat (one token
    per address) at most 64 times each. The message never contains the token text.
    #>
    [CmdletBinding()]
    param([AllowNull()]$Argv)
    $fail = { param($index, $text) return [pscustomobject][ordered]@{ Ok = $false; Code = 'LAUNCH-ARGV-FORBIDDEN'; Message = $text; Index = $index } }
    if ($Argv -isnot [array]) { return (& $fail -1 'the argument vector must be an array of strings.') }
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $repeats = @{}
    $index = -1
    foreach ($token in $Argv) {
        $index++
        if ($token -isnot [string] -or $token.Length -gt $script:CtsTrafficLaunchMaxTokenLength) {
            return (& $fail $index "argv[$index] is not a string of at most $($script:CtsTrafficLaunchMaxTokenLength) characters.")
        }
        $parsed = [regex]::Match($token, '\A(-[A-Za-z][A-Za-z0-9]{0,63}):([\x20-\x7e]+)\z')
        if (-not $parsed.Success) { return (& $fail $index "argv[$index] is not a printable ASCII '-Name:value' option.") }
        $name = $parsed.Groups[1].Value
        $value = $parsed.Groups[2].Value
        $row = Find-CtsTrafficArgumentRow $name
        if ($null -eq $row) {
            if ($script:CtsTrafficLaunchHostOwnedOptions -ccontains $name) {
                if (-not (Test-CtsTrafficLaunchHostPath $value)) { return (& $fail $index "argv[$index] host-owned option value must be a safe drive-absolute path.") }
            }
            else { return (& $fail $index "argv[$index] is not in the reviewed argument registry (default deny).") }
        }
        else {
            if (-not [string]::Equals($row.Name, $name, [System.StringComparison]::Ordinal)) {
                return (& $fail $index "argv[$index] must use the canonical option spelling.")
            }
            if ([string]::Equals($row.Class, 'safe', [System.StringComparison]::Ordinal)) {
                if (-not (Test-CtsTrafficExtraArgument -Name $name -Value $value).Ok) { return (& $fail $index "argv[$index] value is outside the reviewed grammar.") }
            }
            elseif (-not [string]::Equals($row.Class, 'translatorOwned', [System.StringComparison]::Ordinal)) {
                return (& $fail $index "argv[$index] is a $($row.Class) option and cannot be launched.")
            }
            elseif (-not (Test-CtsTrafficRowValue $row $value)) {
                return (& $fail $index "argv[$index] value is outside the reviewed grammar.")
            }
        }
        $repeatable = $script:CtsTrafficLaunchRepeatableOptions -ccontains $name
        if (-not $seen.Add($name) -and -not $repeatable) {
            return (& $fail $index "argv[$index] repeats an option that may appear only once.")
        }
        if ($repeatable) {
            $repeats[$name] = 1 + [int]$repeats[$name]
            if ($repeats[$name] -gt $script:CtsTrafficLaunchMaxRepeats) { return (& $fail $index "argv[$index] repeats an address option too many times.") }
        }
    }
    return [pscustomobject][ordered]@{ Ok = $true; Code = ''; Message = ''; Index = -1 }
}
