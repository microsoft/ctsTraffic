#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
<#
.SYNOPSIS
    Pester tests for the semantic ctsTraffic extra-argument registry (src\CtsTrafficArguments.ps1, slice S4 data).

.DESCRIPTION
    Purpose:
        Independent tests (written from plan-reconciled.md finding 4 and the "Ids and free text" amendment, not from the
        implementation) for Get-CtsTrafficArgumentRegistry and Test-CtsTrafficExtraArgument:
          - the registry is default deny and every name is classified safe / translatorOwned / forbidden against hand-written lists;
          - every reserved option named by the contract is refused, as are -Console* and -*Filename (never in the registry);
          - names match ordinally and case-insensitively on the FULL name (no abbreviation, no '/x', no '-x:v', no culture folding);
          - values are 1-64 printable ASCII characters matched case-sensitively against a literal list or an ASCII digit pattern
            (hostile characters, zero-width and soft-hyphen characters, control characters, Unicode digits, caps);
          - the function never throws and returns { Ok; Code; Message; Field; Canonical } with a stable shape;
          - HelpSha256 still equals the SHA-256 of the ctsConfig.cpp usage source region (PrintUsage definition up to the usage fwprintf_s;
            marker-based, with synthetic-edit tests for the extraction) and RegistryVersion is 2.

    Preconditions:
        - Windows PowerShell 5.1 or PowerShell 7+ with Pester 5 or later; ..\CtsReliability.psm1 importable.
        - ..\..\..\ctsTraffic\ctsConfig.cpp is read only by the drift test (skipped with a reason when absent).
        - No elevation, host, VM, network or lab.local.json access.

    Post-conditions:
        - Nothing is written. The thread culture is restored after the culture test.
#>

BeforeDiscovery {
    # Hand-written classification lists (contract finding 4 and the reviewed usage text); not read from the registry.
    $script:SafeCases = @(
        @{ Name = '-PrePostRecvs'; Kind = 'digits'; Max = 5; Good = '8' }
        @{ Name = '-PrePostSends'; Kind = 'digits'; Max = 5; Good = '8' }
        @{ Name = '-RecvBufValue'; Kind = 'digits'; Max = 10; Good = '65536' }
        @{ Name = '-SendBufValue'; Kind = 'digits'; Max = 10; Good = '65536' }
        @{ Name = '-KeepAliveValue'; Kind = 'digits'; Max = 7; Good = '30000' }
        @{ Name = '-QosDscpValue'; Kind = 'digits'; Max = 2; Good = '46' }
        @{ Name = '-ShardCount'; Kind = 'digits'; Max = 4; Good = '4' }
        @{ Name = '-ShardWorkerCount'; Kind = 'digits'; Max = 4; Good = '2' }
        @{ Name = '-IocpBatchSize'; Kind = 'digits'; Max = 4; Good = '16' }
        @{ Name = '-CpuSetGroupId'; Kind = 'digits'; Max = 4; Good = '1' }
        @{ Name = '-MsgWaitAll'; Kind = 'list'; Values = @('on', 'off'); Good = 'on' }
        @{ Name = '-InlineCompletions'; Kind = 'list'; Values = @('on', 'off'); Good = 'off' }
        @{ Name = '-EnableRecvSharding'; Kind = 'list'; Values = @('on', 'off'); Good = 'on' }
        @{ Name = '-Threadpool'; Kind = 'list'; Values = @('default', 'runslong'); Good = 'runslong' }
        @{ Name = '-AffinityPolicy'; Kind = 'list'; Values = @('PerCpu', 'PerGroup', 'RssAligned'); Good = 'PerGroup' }
        @{ Name = '-Options'; Kind = 'list'; Values = @('keepalive', 'tcpfastpath'); Good = 'keepalive' }
    )
    $script:SafeNames = @($script:SafeCases | ForEach-Object { $_.Name })
    $script:OwnedNames = @('-Protocol', '-TimeLimit', '-Bind', '-Target', '-Listen', '-Port', '-Connections', '-Pattern', '-IO', '-Verify',
        '-Transfer', '-TransferBytes', '-StatusUpdate', '-ServerExitLimit', '-IfIndex', '-Conn', '-Acc', '-Iterations')
    $script:ForbiddenNames = @('-Shutdown', '-PauseAtEnd', '-OnError', '-Compartment', '-LocalPort', '-PortScalability', '-Buffer',
        '-RateLimit', '-RateLimitPeriod', '-PushBytes', '-PullBytes', '-BurstCount', '-BurstDelay', '-BitsPerSecond', '-FrameRate',
        '-StreamLength', '-BufferDepth', '-DatagramByteSize', '-ThrottleConnections', '-MaxConnections', '-Help')
    # Never in the registry: refused by default deny (contract: -Console* and -*Filename are translator/host owned).
    $script:UnknownNames = @('-ConsoleVerbosity', '-StatusFilename', '-ConnectionFilename', '-ErrorFilename', '-JitterFilename',
        '-Foo', '-Q', '-Pre', '-PrePost', '-Prepostrecvss', '-Debug', '-Dump', '-LogFile', '-ServerExit', '-Rate')
    $script:SafeNameRows = @($script:SafeNames | ForEach-Object { @{ Name = $_ } })
    $script:OwnedRows = @($script:OwnedNames | ForEach-Object { @{ Name = $_ } })
    $script:ForbiddenRows = @($script:ForbiddenNames | ForEach-Object { @{ Name = $_ } })
    $script:UnknownRows = @($script:UnknownNames | ForEach-Object { @{ Name = $_ } })
    $script:ListCases = @($script:SafeCases | Where-Object { $_.Kind -eq 'list' })
    $script:DigitCases = @($script:SafeCases | Where-Object { $_.Kind -eq 'digits' })
}

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force
    $script:Module = Get-Module CtsReliability

    function Invoke-TestArg {
        # Calls the (module-private) validator without ever letting an exception escape silently: a throw is returned as Threw.
        param($Name, $Value)
        try {
            $r = & $script:Module { param($n, $v) Test-CtsTrafficExtraArgument -Name $n -Value $v } $Name $Value
            return [pscustomobject]@{ Threw = $false; Result = $r }
        }
        catch { return [pscustomobject]@{ Threw = $true; Result = $null; Error = $_ } }
    }

    function Get-TestRegistry { return @(& $script:Module { Get-CtsTrafficArgumentRegistry }) }
}

Describe 'CtsTrafficArguments registry data' -ForEach @(@{ SafeList = $script:SafeNames; OwnedList = $script:OwnedNames; ForbiddenList = $script:ForbiddenNames }) {
    It 'has exactly the hand-listed safe, translatorOwned and forbidden names and nothing else' {
        $rows = Get-TestRegistry
        $classOf = @{}
        foreach ($r in $rows) { $classOf[$r.Name] = $r.Class }
        $rows.Count | Should -Be ($SafeList.Count + $OwnedList.Count + $ForbiddenList.Count)
        (@($rows | Where-Object Class -CEQ 'safe' | ForEach-Object Name | Sort-Object) -join ',') | Should -BeExactly (($SafeList | Sort-Object) -join ',')
        (@($rows | Where-Object Class -CEQ 'translatorOwned' | ForEach-Object Name | Sort-Object) -join ',') | Should -BeExactly (($OwnedList | Sort-Object) -join ',')
        (@($rows | Where-Object Class -CEQ 'forbidden' | ForEach-Object Name | Sort-Object) -join ',') | Should -BeExactly (($ForbiddenList | Sort-Object) -join ',')
        $classOf.Count | Should -Be $rows.Count
    }

    It 'has no duplicate name, even when case is folded, and only the three classes' {
        $rows = Get-TestRegistry
        $folded = @($rows | ForEach-Object { $_.Name.ToUpperInvariant() })
        @($folded | Select-Object -Unique).Count | Should -Be $rows.Count
        foreach ($r in $rows) { $r.Class | Should -BeIn @('safe', 'translatorOwned', 'forbidden') }
    }

    It 'gives every row a name that is a full ctsTraffic option spelling ("-" then letters and digits)' {
        foreach ($r in (Get-TestRegistry)) { $r.Name | Should -MatchExactly '^-[A-Za-z][A-Za-z0-9]*$' }
    }

    It 'never lets a name be both safe and reserved: every contract-reserved option is non-safe' {
        $rows = Get-TestRegistry
        # Reserved by plan-reconciled.md finding 4.
        foreach ($n in '-Protocol', '-TimeLimit', '-IfIndex', '-Bind', '-Target', '-Listen', '-Port', '-Connections', '-Pattern', '-IO', '-Verify', '-TransferBytes', '-StatusUpdate', '-ServerExitLimit') {
            $row = @($rows | Where-Object { $_.Name -ieq $n })
            $row.Count | Should -Be 1 -Because "$n must be classified"
            $row[0].Class | Should -Not -BeExactly 'safe'
        }
    }

    It 'records the registry version and the help digest in a stable form' {
        $version = & $script:Module { $script:CtsTrafficArgumentRegistryVersion }
        $sha = & $script:Module { $script:CtsTrafficHelpSha256 }
        $version | Should -Be 2
        $sha | Should -MatchExactly '^[0-9a-f]{64}$'
    }

    It 'still matches the ctsConfig.cpp usage source region (PrintUsage definition up to the usage fwprintf_s, 456 lines, LF-joined, UTF-8): a changed usage text needs a re-review' {
        $cpp = Join-Path $PSScriptRoot '..\..\..\ctsTraffic\ctsConfig.cpp'
        if (-not (Test-Path -LiteralPath $cpp)) { Set-ItResult -Skipped -Because 'ctsConfig.cpp is not present next to TestScripts'; return }
        # Independent extraction: first line whose trimmed text is the begin marker, up to (excluding) the next line whose trimmed text is the end marker.
        $lines = [IO.File]::ReadAllLines((Resolve-Path -LiteralPath $cpp).Path, [Text.UTF8Encoding]::new($false))
        $begin = @(0..($lines.Count - 1) | Where-Object { $lines[$_].Trim() -ceq 'void PrintUsage(PrintUsageOption option)' })
        $begin.Count | Should -Be 1
        $end = @($begin[0]..($lines.Count - 1) | Where-Object { $lines[$_].Trim() -ceq '(void)fwprintf_s(stdout, L"%ws", usage.c_str());' })[0]
        ($end - $begin[0]) | Should -Be 456
        $text = ($lines[$begin[0]..($end - 1)] -join "`n")
        $hash = [Security.Cryptography.SHA256]::Create().ComputeHash([Text.UTF8Encoding]::new($false).GetBytes($text))
        $hex = -join ($hash | ForEach-Object { $_.ToString('x2') })
        $hex | Should -BeExactly '44e98623c89b818bcb23334b96d87ee1cf95f381d4e46e9933cd0271fc8f740a'
        $hex | Should -BeExactly (& $script:Module { $script:CtsTrafficHelpSha256 })
        $source = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $cpp).Path, [Text.UTF8Encoding]::new($false))
        (& $script:Module { param($t) Get-CtsTrafficHelpSourceSha256 -SourceText $t } $source) | Should -BeExactly $hex
        (& $script:Module { param($t) Get-CtsTrafficHelpSourceExtract -SourceText $t } $source) | Should -BeExactly $text
    }

    Context 'help source markers (synthetic ctsConfig.cpp text)' {
        BeforeAll {
            $script:HelpBegin = 'void PrintUsage(PrintUsageOption option)'
            $script:HelpEnd = '(void)fwprintf_s(stdout, L"%ws", usage.c_str());'
            function Get-TestSyntheticSource([string]$Before = 'int before;', [string]$Inside = '    usage = L"-Foo";', [string]$After = 'int after;', [string]$Nl = "`n") {
                return (@($Before, $script:HelpBegin, '{', $Inside, ('    ' + $script:HelpEnd), $After) -join $Nl)
            }
            function Get-TestHelpHash([string]$Text) { return (& $script:Module { param($t) Get-CtsTrafficHelpSourceSha256 -SourceText $t } $Text) }
            function Get-TestHelpExtract([string]$Text) { return (& $script:Module { param($t) Get-CtsTrafficHelpSourceExtract -SourceText $t } $Text) }
            function Get-TestSha256Lower([string]$Text) {
                $h = [Security.Cryptography.SHA256]::Create().ComputeHash([Text.UTF8Encoding]::new($false).GetBytes($Text))
                return (-join ($h | ForEach-Object { $_.ToString('x2') }))
            }
        }

        It 'the extract runs from the begin marker line up to, excluding, the end marker line, LF-joined with no trailing LF' {
            Get-TestHelpExtract (Get-TestSyntheticSource) | Should -BeExactly ("void PrintUsage(PrintUsageOption option)`n{`n    usage = L`"-Foo`";")
        }

        It 'the hash is the SHA-256 (lower hex, UTF-8) of that extract' {
            Get-TestHelpHash (Get-TestSyntheticSource) | Should -BeExactly (Get-TestSha256Lower "void PrintUsage(PrintUsageOption option)`n{`n    usage = L`"-Foo`";")
        }

        It 'a change inside the usage literals changes the hash' {
            Get-TestHelpHash (Get-TestSyntheticSource -Inside '    usage = L"-Fox";') | Should -Not -BeExactly (Get-TestHelpHash (Get-TestSyntheticSource))
        }

        It 'a change before the begin marker or after the end marker does not change the hash' {
            $base = Get-TestHelpHash (Get-TestSyntheticSource)
            Get-TestHelpHash (Get-TestSyntheticSource -Before 'int other_before = 42; // edited') | Should -BeExactly $base
            Get-TestHelpHash (Get-TestSyntheticSource -After "int after = 1;`nint more;") | Should -BeExactly $base
        }

        It 'CRLF and LF line endings give the same hash' {
            Get-TestHelpHash (Get-TestSyntheticSource -Nl "`r`n") | Should -BeExactly (Get-TestHelpHash (Get-TestSyntheticSource))
        }

        It 'a missing begin marker returns null' {
            Get-TestHelpHash 'int a;' | Should -BeNullOrEmpty
            Get-TestHelpExtract "int a;`n    $($script:HelpEnd)`nint b;" | Should -BeNullOrEmpty
        }

        It 'a missing end marker returns null (also when only an earlier end marker exists)' {
            Get-TestHelpHash "int a;`n$($script:HelpBegin)`n{`n}`n" | Should -BeNullOrEmpty
            Get-TestHelpExtract "$($script:HelpEnd)`n$($script:HelpBegin)`n{`n}" | Should -BeNullOrEmpty
        }

        It 'a repeated begin marker returns null (ambiguous region)' {
            $text = (Get-TestSyntheticSource) + "`n" + $script:HelpBegin + "`n{`n}"
            Get-TestHelpHash $text | Should -BeNullOrEmpty
            Get-TestHelpExtract $text | Should -BeNullOrEmpty
        }

        It 'a repeated begin marker before the end marker returns null too (the first begin is not silently replaced by the later one)' {
            $text = (@('int before;', $script:HelpBegin, '{', '    int stale;', $script:HelpBegin, '{', '    usage = L"-Foo";', ('    ' + $script:HelpEnd), 'int after;') -join "`n")
            Get-TestHelpHash $text | Should -BeNullOrEmpty
            Get-TestHelpExtract $text | Should -BeNullOrEmpty
        }

        It 'the begin and end marker lines are matched after trimming surrounding whitespace (an indented begin marker with trailing blanks is found)' {
            $text = (@('int before;', ('    ' + $script:HelpBegin + '  '), '{', '    usage = L"-Foo";', ("`t" + $script:HelpEnd + ' '), 'int after;') -join "`n")
            Get-TestHelpExtract $text | Should -BeExactly ((@(('    ' + $script:HelpBegin + '  '), '{', '    usage = L"-Foo";') -join "`n"))
        }

        It 'an empty source returns null' {
            Get-TestHelpHash '' | Should -BeNullOrEmpty
        }

        It 'a comment line that merely contains the begin marker is not a begin marker (whole trimmed line is compared)' {
            $text = (Get-TestSyntheticSource -Before ('// ' + $script:HelpBegin))
            Get-TestHelpExtract $text | Should -BeExactly ("void PrintUsage(PrintUsageOption option)`n{`n    usage = L`"-Foo`";")
        }

        It 'the first end marker after the begin marker closes the region; a later one is ignored' {
            $text = (Get-TestSyntheticSource -After ("    " + $script:HelpEnd + "`nint late;"))
            Get-TestHelpExtract $text | Should -BeExactly ("void PrintUsage(PrintUsageOption option)`n{`n    usage = L`"-Foo`";")
        }
    }

    It 'keeps the source ASCII-only and free of file, network, clock and host access (the functions are pure)' {
        $path = Join-Path $PSScriptRoot '..\src\CtsTrafficArguments.ps1'
        $bytes = [IO.File]::ReadAllBytes($path)
        @($bytes | Where-Object { $_ -gt 127 }).Count | Should -Be 0
        $code = [Text.Encoding]::ASCII.GetString($bytes)
        $code | Should -Not -Match '(?i)\b(Get-Content|Set-Content|Invoke-WebRequest|Invoke-RestMethod|Get-Date|Start-Process|Get-ItemProperty|Test-Path|Get-NetFirewall)\b'
    }
}

Describe 'Test-CtsTrafficExtraArgument classification' -ForEach @(@{ OwnedList = $script:OwnedNames; ForbiddenList = $script:ForbiddenNames }) {
    It 'accepts the safe option <Name> with a value from its grammar' -ForEach @($script:SafeCases) {
        $r = Invoke-TestArg $Name $Good
        $r.Threw | Should -BeFalse
        $r.Result.Ok | Should -BeTrue
        $r.Result.Code | Should -BeExactly ''
        $r.Result.Field | Should -BeExactly ''
        $r.Result.Canonical | Should -BeExactly "${Name}:$Good"
    }

    It 'refuses the translator-owned option <Name> with SCN-ARGS-FORBIDDEN on the name' -ForEach @($script:OwnedRows) {
        $r = Invoke-TestArg $Name '1'
        $r.Threw | Should -BeFalse
        $r.Result.Ok | Should -BeFalse
        $r.Result.Code | Should -BeExactly 'SCN-ARGS-FORBIDDEN'
        $r.Result.Field | Should -BeExactly 'name'
        $r.Result.Canonical | Should -BeExactly ''
        $r.Result.Message | Should -Match 'translatorOwned'
    }

    It 'refuses the forbidden option <Name> with SCN-ARGS-FORBIDDEN on the name' -ForEach @($script:ForbiddenRows) {
        $r = Invoke-TestArg $Name '1'
        $r.Threw | Should -BeFalse
        $r.Result.Ok | Should -BeFalse
        $r.Result.Code | Should -BeExactly 'SCN-ARGS-FORBIDDEN'
        $r.Result.Field | Should -BeExactly 'name'
        $r.Result.Message | Should -Match 'forbidden'
    }

    It 'refuses the unregistered name <Name> by default deny' -ForEach @($script:UnknownRows) {
        $r = Invoke-TestArg $Name '1'
        $r.Threw | Should -BeFalse
        $r.Result.Ok | Should -BeFalse
        $r.Result.Code | Should -BeExactly 'SCN-ARGS-FORBIDDEN'
        $r.Result.Field | Should -BeExactly 'name'
        $r.Result.Message | Should -Match 'default deny'
    }

    It 'refuses a reserved or forbidden name whatever value it carries (a safe-looking value does not rescue it)' {
        foreach ($n in $OwnedList + $ForbiddenList) {
            foreach ($v in 'on', '0', '1', 'tcp') {
                (Invoke-TestArg $n $v).Result.Ok | Should -BeFalse -Because "$n`:$v"
            }
        }
    }
}

Describe 'Test-CtsTrafficExtraArgument names' -ForEach @(@{ SafeList = $script:SafeNames }) {
    It 'matches the full name ordinally and case-insensitively and emits the registry spelling' {
        $r = (Invoke-TestArg '-prepostrecvs' '7').Result
        $r.Ok | Should -BeTrue
        $r.Canonical | Should -BeExactly '-PrePostRecvs:7'
        (Invoke-TestArg '-PREPOSTRECVS' '7').Result.Canonical | Should -BeExactly '-PrePostRecvs:7'
        (Invoke-TestArg '-oPtIoNs' 'keepalive').Result.Canonical | Should -BeExactly '-Options:keepalive'
    }

    It 'rejects every abbreviation of a safe name (ctsTraffic itself needs the full name)' {
        foreach ($n in $SafeList) {
            $short = $n.Substring(0, $n.Length - 1)
            (Invoke-TestArg $short '1').Result.Ok | Should -BeFalse -Because $short
        }
    }

    It 'rejects a name with the wrong prefix, an embedded value, padding or a doubled dash' -ForEach @(
        @{ Bad = '/PrePostRecvs' }, @{ Bad = 'PrePostRecvs' }, @{ Bad = '--PrePostRecvs' }, @{ Bad = '-PrePostRecvs:8' },
        @{ Bad = '-PrePostRecvs=8' }, @{ Bad = ' -PrePostRecvs' }, @{ Bad = '-PrePostRecvs ' }, @{ Bad = "-PrePostRecvs`n" },
        @{ Bad = '-' }, @{ Bad = '' }, @{ Bad = '-1Options' }, @{ Bad = '-Options-' }, @{ Bad = '-Pre PostRecvs' }
    ) {
        $r = Invoke-TestArg $Bad '8'
        $r.Threw | Should -BeFalse
        $r.Result.Ok | Should -BeFalse
        $r.Result.Code | Should -BeExactly 'SCN-ARGS-FORBIDDEN'
        $r.Result.Field | Should -BeExactly 'name'
    }

    It 'rejects look-alike names built from zero-width, soft-hyphen, control and non-ASCII characters' {
        $hostile = @(
            ('-Options' + [char]0x200B), ('-Opt' + [char]0x200B + 'ions'), ('-Opt' + [char]0x00AD + 'ions'), ('-Options' + [char]0x0000),
            ('-Options' + [char]0x001B), ('-Options' + [char]0x00A0), ('-' + [char]0xFF2F + 'ptions'),                 # fullwidth O
            ('-Opt' + [char]0x0131 + 'ons'),                                                                         # dotless i
            ('-Opt' + [char]0x0130 + 'ons'),                                                                         # dotted capital I
            ('-' + [char]0x212A + 'eepAliveValue'), ('-' + [char]0x017F + 'hardCount'),                                # Kelvin sign, long s
            ([string][char]0x2011 + 'Options')                                                                       # non-breaking hyphen as the dash
        )
        foreach ($n in $hostile) {
            $r = Invoke-TestArg $n 'keepalive'
            $r.Threw | Should -BeFalse
            $r.Result.Ok | Should -BeFalse -Because ('U+' + (($n.ToCharArray() | ForEach-Object { '{0:X4}' -f [int]$_ }) -join ' '))
            $r.Result.Field | Should -BeExactly 'name'
        }
    }

    It 'does not echo a hostile name or value into the message' {
        $r = (Invoke-TestArg ('-Options' + [char]0x1B + [char]0x200B) 'keepalive').Result
        $r.Message | Should -Not -Match '[\x00-\x1f\u200b]'
        $v = (Invoke-TestArg '-Options' ('keep' + [char]0x200B + 'alive')).Result
        $v.Message | Should -Not -Match '\u200b'
        $v.Message | Should -Not -Match 'keep'
    }

    It 'caps the name length at 64 characters after the dash' {
        (Invoke-TestArg ('-A' + ('b' * 63)) '1').Result.Message | Should -Match 'default deny'    # 64 chars: well-formed, unknown
        $r = (Invoke-TestArg ('-A' + ('b' * 64)) '1').Result                                       # 65 chars: not an option name
        $r.Ok | Should -BeFalse
        $r.Message | Should -Match 'not a ctsTraffic option name'
    }

    It 'folds case ordinally, not by the current culture (Turkish i must not change the outcome)' {
        $saved = [Threading.Thread]::CurrentThread.CurrentCulture
        try {
            [Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]::new('tr-TR')
            (Invoke-TestArg '-iocpbatchsize' '16').Result.Canonical | Should -BeExactly '-IocpBatchSize:16'
            (Invoke-TestArg '-IOCPBATCHSIZE' '16').Result.Canonical | Should -BeExactly '-IocpBatchSize:16'
            (Invoke-TestArg '-INLINECOMPLETIONS' 'on').Result.Canonical | Should -BeExactly '-InlineCompletions:on'
            (Invoke-TestArg '-io' '1').Result.Message | Should -Match 'translatorOwned'
            (Invoke-TestArg '-IO' '1').Result.Message | Should -Match 'translatorOwned'
        }
        finally { [Threading.Thread]::CurrentThread.CurrentCulture = $saved }
    }
}

Describe 'Test-CtsTrafficExtraArgument values' {
    It 'accepts every listed value of <Name> exactly, case-sensitively' -ForEach @($script:ListCases) {
        foreach ($v in $Values) {
            $r = (Invoke-TestArg $Name $v).Result
            $r.Ok | Should -BeTrue -Because "$Name $v"
            $r.Canonical | Should -BeExactly "${Name}:$v"
        }
        foreach ($v in $Values) {
            foreach ($bad in $v.ToUpperInvariant(), ($v.Substring(0, 1).ToUpperInvariant() + $v.Substring(1)), ($v + 'x'), $v.Substring(0, $v.Length - 1), ($v + ' '), (' ' + $v)) {
                if ($Values -ccontains $bad) { continue }
                $r = (Invoke-TestArg $Name $bad).Result
                $r.Ok | Should -BeFalse -Because "$Name '$bad'"
                $r.Field | Should -BeExactly 'value'
                $r.Code | Should -BeExactly 'SCN-ARGS-FORBIDDEN'
            }
        }
        (Invoke-TestArg $Name '1').Result.Ok | Should -BeFalse
        foreach ($other in 'maybe', 'true', 'false', 'yes', 'no', '0', 'all', 'none', 'default', 'runslong', 'PerCpu', 'keepalive', 'tcpfastpath', 'on', 'off') {
            if ($Values -ccontains $other) { continue }
            (Invoke-TestArg $Name $other).Result.Ok | Should -BeFalse -Because "$Name '$other' is not in its reviewed value list"
        }
    }

    It 'accepts 1 to <Max> ASCII digits for <Name> and refuses <Max> + 1 digits' -ForEach @($script:DigitCases) {
        (Invoke-TestArg $Name '0').Result.Ok | Should -BeTrue
        (Invoke-TestArg $Name ('9' * $Max)).Result.Ok | Should -BeTrue
        (Invoke-TestArg $Name ('9' * $Max)).Result.Canonical | Should -BeExactly ($Name + ':' + ('9' * $Max))
        $r = (Invoke-TestArg $Name ('9' * ($Max + 1))).Result
        $r.Ok | Should -BeFalse
        $r.Field | Should -BeExactly 'value'
    }

    It 'refuses a malformed number for <Name>' -ForEach @($script:DigitCases) {
        $bad = @('', ' ', '-1', '+1', '1.0', '1e3', '0x10', '1 2', ' 1', '1 ', "1`n", "1`r`n", "`n1", "1`0", "1`t", 'one', '1,2', '1;2', [string][char]0xFF11, [string][char]0x0663, [string][char]0x0967, ('1' + [char]0x200B), ([string][char]0x00AD + '1'), ('1' + [char]0x00A0), ('1' + [char]0x2028))
        foreach ($v in $bad) {
            $r = Invoke-TestArg $Name $v
            $r.Threw | Should -BeFalse
            $r.Result.Ok | Should -BeFalse -Because ('value U+' + (($v.ToCharArray() | ForEach-Object { '{0:X4}' -f [int]$_ }) -join ' '))
            $r.Result.Field | Should -BeExactly 'value'
        }
    }

    It 'refuses a value longer than 64 characters and one at the limit that is not in the grammar' {
        (Invoke-TestArg '-Options' ('k' * 65)).Result.Field | Should -BeExactly 'value'
        (Invoke-TestArg '-Options' ('k' * 64)).Result.Ok | Should -BeFalse
        (Invoke-TestArg '-RecvBufValue' ('1' * 64)).Result.Ok | Should -BeFalse
    }

    It 'refuses an argument value that tries to smuggle a second argument or shell syntax' {
        foreach ($v in 'on -Iterations:1', 'on;calc', 'on|x', 'on&x', 'on"', "on'", 'on`n', '$x', '%x%', 'on:off', '-on', '/on', 'on\') {
            (Invoke-TestArg '-MsgWaitAll' $v).Result.Ok | Should -BeFalse -Because $v
        }
    }

    It 'treats a non-string name or value as a refusal, never an exception' {
        foreach ($case in @(
                @{ N = $null; V = '1' }, @{ N = 5; V = '1' }, @{ N = @('-Options'); V = 'keepalive' }, @{ N = [pscustomobject]@{ a = 1 }; V = '1' },
                @{ N = '-Options'; V = $null }, @{ N = '-Options'; V = 5 }, @{ N = '-QosDscpValue'; V = 46 }, @{ N = '-Options'; V = @('keepalive') },
                @{ N = '-Options'; V = [pscustomobject]@{ a = 1 } }, @{ N = '-Options'; V = $true })) {
            $r = Invoke-TestArg $case.N $case.V
            $r.Threw | Should -BeFalse
            $r.Result.Ok | Should -BeFalse
            $r.Result.Code | Should -BeExactly 'SCN-ARGS-FORBIDDEN'
        }
    }

    It 'reports the name fault before the value fault, and the value field when only the value is wrong' {
        (Invoke-TestArg '-Bogus' 'zzz').Result.Field | Should -BeExactly 'name'
        (Invoke-TestArg '-Options' 'zzz').Result.Field | Should -BeExactly 'value'
    }
}

Describe 'Test-CtsTrafficExtraArgument result shape and determinism' {
    It 'returns the same five properties in the same order for success and failure' {
        foreach ($case in @(@{ N = '-Options'; V = 'keepalive' }, @{ N = '-Options'; V = 'x' }, @{ N = '-Port'; V = '1' }, @{ N = $null; V = $null })) {
            $r = (Invoke-TestArg $case.N $case.V).Result
            ($r.PSObject.Properties.Name -join ',') | Should -BeExactly 'Ok,Code,Message,Field,Canonical'
            $r.Ok | Should -BeOfType [bool]
        }
    }

    It 'is pure: repeated calls return identical results and the registry rows are not changed by a call' {
        $before = (Get-TestRegistry | ForEach-Object { '{0}|{1}|{2}' -f $_.Name, $_.Class, $_.Arity }) -join ';'
        $a = (Invoke-TestArg '-Threadpool' 'default').Result
        $b = (Invoke-TestArg '-Threadpool' 'default').Result
        $a.Canonical | Should -BeExactly $b.Canonical
        $a.Canonical | Should -BeExactly '-Threadpool:default'
        $after = (Get-TestRegistry | ForEach-Object { '{0}|{1}|{2}' -f $_.Name, $_.Class, $_.Arity }) -join ';'
        $after | Should -BeExactly $before
    }

    It 'marks every safe row as taking a value and reserves no value grammar for refused rows' {
        foreach ($r in (Get-TestRegistry)) {
            if ($r.Class -ceq 'safe') { $r.Arity | Should -BeExactly 'value' }
            else { (Invoke-TestArg $r.Name '1').Result.Ok | Should -BeFalse }
        }
    }
}

Describe 'Test-CtsTrafficLaunchArgv (S15 launch boundary, default deny)' {
    BeforeDiscovery {
        $script:LaunchOwnedNames = @('-Protocol', '-TimeLimit', '-Bind', '-Target', '-Listen', '-Port', '-Connections', '-Pattern', '-IO', '-Verify',
            '-Transfer', '-TransferBytes', '-StatusUpdate', '-ServerExitLimit', '-IfIndex', '-Conn', '-Acc', '-Iterations')
        $script:LaunchForbiddenNames = @('-Shutdown', '-PauseAtEnd', '-OnError', '-Compartment', '-LocalPort', '-PortScalability', '-Buffer',
            '-RateLimit', '-RateLimitPeriod', '-PushBytes', '-PullBytes', '-BurstCount', '-BurstDelay', '-BitsPerSecond', '-FrameRate',
            '-StreamLength', '-BufferDepth', '-DatagramByteSize', '-ThrottleConnections', '-MaxConnections', '-Help')
        $good = @{ '-Protocol' = 'tcp'; '-TimeLimit' = '5000'; '-Bind' = '10.0.0.1'; '-Target' = '10.0.0.1'; '-Listen' = '10.0.0.1'; '-Port' = '4444'
            '-Connections' = '2'; '-Pattern' = 'push'; '-IO' = 'iocp'; '-Verify' = 'data'; '-Transfer' = '1'; '-TransferBytes' = '1'; '-StatusUpdate' = '1'
            '-ServerExitLimit' = '1'; '-IfIndex' = '1'; '-Conn' = 'connect'; '-Acc' = 'accept'; '-Iterations' = '3' }
        $script:LaunchOwnedRows = @($script:LaunchOwnedNames | ForEach-Object { @{ Name = $_; Value = $good[$_] } })
        $script:LaunchForbiddenRows = @($script:LaunchForbiddenNames | ForEach-Object { @{ Name = $_ } })
        $script:LaunchSafeRows = @(
            @{ Token = '-PrePostRecvs:8' }, @{ Token = '-PrePostSends:8' }, @{ Token = '-RecvBufValue:65536' }, @{ Token = '-SendBufValue:65536' },
            @{ Token = '-KeepAliveValue:30000' }, @{ Token = '-QosDscpValue:46' }, @{ Token = '-ShardCount:4' }, @{ Token = '-ShardWorkerCount:2' },
            @{ Token = '-IocpBatchSize:16' }, @{ Token = '-CpuSetGroupId:1' }, @{ Token = '-MsgWaitAll:on' }, @{ Token = '-InlineCompletions:off' },
            @{ Token = '-EnableRecvSharding:on' }, @{ Token = '-Threadpool:runslong' }, @{ Token = '-AffinityPolicy:PerGroup' }, @{ Token = '-Options:keepalive' }
        )
        $script:LaunchHostileChars = @(
            @{ Id = 'NUL'; Cp = 0x00 }, @{ Id = 'TAB'; Cp = 0x09 }, @{ Id = 'LF'; Cp = 0x0A }, @{ Id = 'CR'; Cp = 0x0D },
            @{ Id = 'ESC'; Cp = 0x1B }, @{ Id = 'US U+001F'; Cp = 0x1F }, @{ Id = 'DEL'; Cp = 0x7F },
            @{ Id = 'C1 U+0080'; Cp = 0x80 }, @{ Id = 'C1 U+0085'; Cp = 0x85 }, @{ Id = 'C1 U+009F'; Cp = 0x9F },
            @{ Id = 'NBSP U+00A0'; Cp = 0xA0 }, @{ Id = 'soft hyphen U+00AD'; Cp = 0xAD }, @{ Id = 'zero-width space U+200B'; Cp = 0x200B },
            @{ Id = 'RLM U+200F'; Cp = 0x200F }, @{ Id = 'LS U+2028'; Cp = 0x2028 }, @{ Id = 'RLO U+202E'; Cp = 0x202E },
            @{ Id = 'isolate U+2066'; Cp = 0x2066 }, @{ Id = 'BOM U+FEFF'; Cp = 0xFEFF }, @{ Id = 'fullwidth digit U+FF11'; Cp = 0xFF11 },
            @{ Id = 'e-acute'; Cp = 0xE9 }, @{ Id = 'lone high surrogate'; Cp = 0xD800 }, @{ Id = 'lone low surrogate'; Cp = 0xDFFF }
        )
    }

    BeforeAll {
        function Invoke-TestLaunchArgv {
            param($Argv)
            return & $script:Module { param($a) Test-CtsTrafficLaunchArgv -Argv $a } $Argv
        }
        function Invoke-TestHostPath {
            param($Value)
            return & $script:Module { param($v) Test-CtsTrafficLaunchHostPath -Value $v } $Value
        }
        $script:GoodConn = 'C:\ctsReliability\runs\baseline-0123\conn.csv'
        $script:GoodStatus = 'C:\ctsReliability\runs\baseline-0123\status.csv'
    }

    It 'accepts the live adapter preset shape: addresses, owned options, safe options, and both host-owned outputs' {
        $argv = @('-Listen:10.0.0.1', '-Target:10.0.0.1', '-Bind:10.0.0.2', '-Pattern:push', '-IO:iocp', '-Transfer:1048576', '-Verify:connection',
            '-StatusUpdate:1000', '-TimeLimit:30000', '-Connections:4', "-ConnectionFilename:$script:GoodConn", "-StatusFilename:$script:GoodStatus", '-PrePostRecvs:8')
        $r = Invoke-TestLaunchArgv $argv
        $r.Ok | Should -BeTrue
        $r.Code | Should -BeExactly ''
        $r.Index | Should -Be -1
    }

    It 'accepts an empty argv and returns the stable four-property result in order' {
        $r = Invoke-TestLaunchArgv @()
        $r.Ok | Should -BeTrue
        ($r.PSObject.Properties.Name -join ',') | Should -BeExactly 'Ok,Code,Message,Index'
        $bad = Invoke-TestLaunchArgv @('x')
        ($bad.PSObject.Properties.Name -join ',') | Should -BeExactly 'Ok,Code,Message,Index'
        $bad.Ok | Should -BeFalse
        $bad.Code | Should -BeExactly 'LAUNCH-ARGV-FORBIDDEN'
    }

    It 'accepts the safe token <Token>' -ForEach $script:LaunchSafeRows {
        (Invoke-TestLaunchArgv @($Token)).Ok | Should -BeTrue
    }

    It 'refuses a safe option whose value is outside its grammar' {
        foreach ($t in @('-PrePostRecvs:abc', '-PrePostRecvs:123456', '-MsgWaitAll:ON', '-MsgWaitAll:maybe', '-Threadpool:other', '-QosDscpValue:100')) {
            $r = Invoke-TestLaunchArgv @($t)
            $r.Ok | Should -BeFalse -Because $t
            $r.Index | Should -Be 0
        }
    }

    It 'accepts the translator-owned option <Name> with a value in its grammar' -ForEach $script:LaunchOwnedRows {
        (Invoke-TestLaunchArgv @("${Name}:$Value")).Ok | Should -BeTrue
    }

    It 'refuses the forbidden option <Name>' -ForEach $script:LaunchForbiddenRows {
        $r = Invoke-TestLaunchArgv @("${Name}:1")
        $r.Ok | Should -BeFalse
        $r.Code | Should -BeExactly 'LAUNCH-ARGV-FORBIDDEN'
        $r.Message | Should -Match 'forbidden option'
    }

    It 'refuses an unknown option, including -Console* and the other *Filename options (default deny)' {
        foreach ($name in @('-Foo', '-ConsoleVerbosity', '-ErrorFilename', '-JitterFilename', '-Debug', '-Q', '-Rate', '-ServerExit', '-X')) {
            $r = Invoke-TestLaunchArgv @("${name}:1")
            $r.Ok | Should -BeFalse -Because $name
            $r.Message | Should -Match 'default deny'
        }
    }

    It 'refuses an abbreviation of a safe or translator-owned option' {
        foreach ($t in @('-PrePost:8', '-PrePostRecv:8', '-Pre:8', '-Prot:tcp', '-Time:30', '-Threadp:default', '-Opt:keepalive', '-Listen1:1.2.3.4', '-Ac:1', '-I:1')) {
            $r = Invoke-TestLaunchArgv @($t)
            $r.Ok | Should -BeFalse -Because $t
        }
    }

    It 'refuses another case of a registry option (the spelling must be canonical), for safe, owned and host-owned rows' {
        foreach ($t in @('-prepostrecvs:8', '-PREPOSTRECVS:8', '-Prepostrecvs:8', '-threadpool:default', '-listen:1.2.3.4', '-LISTEN:1.2.3.4', '-timelimit:5', '-iO:iocp', '-Io:iocp',
                "-connectionfilename:$script:GoodConn", "-CONNECTIONFILENAME:$script:GoodConn", "-statusfilename:$script:GoodStatus")) {
            $r = Invoke-TestLaunchArgv @($t)
            $r.Ok | Should -BeFalse -Because $t
        }
    }

    It 'refuses the /name:value, /name value, -name value and value-only spellings' {
        foreach ($argv in @(@('/PrePostRecvs:8'), @('/Listen:1.2.3.4'), @('/ConnectionFilename:' + $script:GoodConn), @('-PrePostRecvs', '8'), @('8'), @('-PrePostRecvs'),
                @('-PrePostRecvs:'), @(':8'), @('PrePostRecvs:8'), @('-:8'), @('--PrePostRecvs:8'), @('-1abc:8'), @(''), @(' '), @('-PrePostRecvs=8'), @('-PrePostRecvs :8'), @(' -PrePostRecvs:8'), @('-PrePostRecvs:8 '))) {
            $r = Invoke-TestLaunchArgv $argv
            $r.Ok | Should -BeFalse -Because ($argv -join '|')
        }
    }

    It 'refuses an option name of 65 characters and accepts the grammar boundary only as a registry name' {
        (Invoke-TestLaunchArgv @('-A' + ('b' * 63) + ':1')).Ok | Should -BeFalse
        (Invoke-TestLaunchArgv @('-A' + ('b' * 64) + ':1')).Ok | Should -BeFalse
    }

    It 'caps a token at 1024 characters: 1024 reaches the grammar, 1025 is refused for length' {
        $make = { param($length)
            $p = '-ConnectionFilename:C:'
            while ($length - $p.Length -gt 201) { $p += '\' + ('a' * 198) }
            $p + '\' + ('a' * ($length - $p.Length - 1)) }
        $t1025 = & $make 1025
        $t1024 = & $make 1024
        $t1023 = & $make 1023
        $t1024.Length | Should -Be 1024
        (Invoke-TestLaunchArgv @($t1023)).Ok | Should -BeTrue
        (Invoke-TestLaunchArgv @($t1024)).Ok | Should -BeTrue
        $over = Invoke-TestLaunchArgv @($t1025)
        $over.Ok | Should -BeFalse
        $over.Message | Should -Match '1024'
        (Invoke-TestLaunchArgv @('-Target:1.2.3.4', $t1025)).Index | Should -Be 1
    }

    It 'refuses a value containing <Id> in a translator-owned option and in a safe option, and never echoes the token' -ForEach $script:LaunchHostileChars {
        foreach ($prefix in @('-Target:SECRET', '-PrePostRecvs:SECRET')) {
            $r = Invoke-TestLaunchArgv @($prefix + [string][char]$Cp + 'tail')
            $r.Ok | Should -BeFalse
            $r.Code | Should -BeExactly 'LAUNCH-ARGV-FORBIDDEN'
            $r.Message | Should -Not -Match 'SECRET'
            $r.Message | Should -Not -Match 'tail'
        }
    }

    It 'refuses a hostile character in the name part and in a host-owned path, and a leading hostile character' -ForEach $script:LaunchHostileChars {
        (Invoke-TestLaunchArgv @(('-Tar' + [string][char]$Cp + 'get:1'))).Ok | Should -BeFalse
        (Invoke-TestLaunchArgv @(([string][char]$Cp + '-Target:1'))).Ok | Should -BeFalse
        (Invoke-TestLaunchArgv @(('-ConnectionFilename:C:\a\x' + [string][char]$Cp + 'y.csv'))).Ok | Should -BeFalse
    }

    It 'refuses every spelling of the wildcard address for -Bind and -Target, but not for -Listen' {
        foreach ($v in '0.0.0.0', '::', '0::0', '::0', '0:0:0:0:0:0:0:0', '::%1', '::ffff:0.0.0.0', '::ffff:0:0') {
            (Invoke-TestLaunchArgv @("-Bind:$v")).Ok | Should -BeFalse -Because "-Bind:$v"
            (Invoke-TestLaunchArgv @("-Target:$v")).Ok | Should -BeFalse -Because "-Target:$v"
        }
        foreach ($v in '*', '0.0.0.0', '::', '0::0', '::0', '::%1') {
            (Invoke-TestLaunchArgv @("-Listen:$v")).Ok | Should -BeTrue -Because "-Listen:$v"
        }
        foreach ($v in '::1', 'fe80::1%4', '::ffff:a00:1') {
            (Invoke-TestLaunchArgv @("-Target:$v")).Ok | Should -BeTrue -Because "-Target:$v"
        }
    }

    It 'refuses a value with a space or a non-printable character for safe and translator-owned options' {
        (Invoke-TestLaunchArgv @('-Pattern:a b')).Ok | Should -BeFalse
        (Invoke-TestLaunchArgv @('-PrePostRecvs:8 9')).Ok | Should -BeFalse
    }

    It 'refuses a non-array argv without throwing: <Id>' -ForEach @(
        @{ Id = 'null'; Value = $null }
        @{ Id = 'string'; Value = '-Target:1' }
        @{ Id = 'hashtable'; Value = @{ a = 1 } }
        @{ Id = 'integer'; Value = 5 }
    ) {
        $r = Invoke-TestLaunchArgv $Value
        $r.Ok | Should -BeFalse
        $r.Index | Should -Be -1
    }

    It 'refuses a non-string token and reports its index: <Id>' -ForEach @(
        @{ Id = 'null'; Argv = @('-Target:10.0.0.1', $null); Index = 1 }
        @{ Id = 'integer'; Argv = @(5); Index = 0 }
        @{ Id = 'char'; Argv = @('-Target:10.0.0.1', '-Pattern:push', [char]97); Index = 2 }
        @{ Id = 'nested array'; Argv = @(,@('-Target:1')); Index = 0 }
    ) {
        $r = Invoke-TestLaunchArgv $Argv
        $r.Ok | Should -BeFalse
        $r.Index | Should -Be $Index
    }

    It 'reports the index of the first offending token' {
        (Invoke-TestLaunchArgv @('-Target:10.0.0.1', '-Pattern:push', '-Shutdown:rude', '-Foo:1')).Index | Should -Be 2
        (Invoke-TestLaunchArgv @('-Target:10.0.0.1', '-Target:10.0.0.1', '-Foo:1')).Index | Should -Be 2
    }

    Context 'duplicates' {
        It 'refuses a repeat of every non-repeatable option, safe, owned and host-owned' {
            foreach ($t in @('-PrePostRecvs:8', '-Threadpool:default', '-Pattern:push', '-IO:iocp', '-Verify:connection', '-Port:4444', '-Connections:2', '-TimeLimit:5', '-StatusUpdate:1',
                    "-ConnectionFilename:$script:GoodConn", "-StatusFilename:$script:GoodStatus")) {
                $r = Invoke-TestLaunchArgv @($t, $t)
                $r.Ok | Should -BeFalse -Because $t
                $r.Index | Should -Be 1
                $r.Message | Should -Match 'only once'
            }
        }

        It 'refuses a repeat with a different value, and a repeat separated by other tokens' {
            (Invoke-TestLaunchArgv @('-PrePostRecvs:8', '-PrePostRecvs:9')).Ok | Should -BeFalse
            (Invoke-TestLaunchArgv @('-Pattern:push', '-Port:1', '-IO:iocp', '-Pattern:pull')).Ok | Should -BeFalse
            (Invoke-TestLaunchArgv @("-ConnectionFilename:$script:GoodConn", "-ConnectionFilename:C:\other\x.csv")).Ok | Should -BeFalse
        }

        It 'refuses a different-case repeat (it is refused for spelling, and must never slip through as a second spelling)' {
            (Invoke-TestLaunchArgv @('-PrePostRecvs:8', '-prepostrecvs:9')).Ok | Should -BeFalse
            (Invoke-TestLaunchArgv @('-Pattern:push', '/Pattern:pull')).Ok | Should -BeFalse
        }

        It 'allows -Listen, -Target and -Bind to repeat (one token per address), also with different values and interleaved' {
            (Invoke-TestLaunchArgv @('-Listen:10.0.0.1', '-Listen:10.0.0.2', '-Listen:10.0.0.3')).Ok | Should -BeTrue
            (Invoke-TestLaunchArgv @('-Target:10.0.0.1', '-Target:10.0.0.1')).Ok | Should -BeTrue
            (Invoke-TestLaunchArgv @('-Bind:10.0.0.1', '-Pattern:push', '-Bind:10.0.0.2', '-Bind:10.0.0.3')).Ok | Should -BeTrue
            (Invoke-TestLaunchArgv @('-Listen:10.0.0.1', '-Target:10.0.0.1', '-Bind:10.0.0.1', '-Listen:10.0.0.2', '-Target:10.0.0.2', '-Bind:10.0.0.2')).Ok | Should -BeTrue
        }

        It 'allows only -Listen, -Target and -Bind to repeat: no other translator-owned option may' -ForEach @(@{ LaunchOwnedRowsForRepeat = $script:LaunchOwnedRows }) {
            foreach ($row in $LaunchOwnedRowsForRepeat) {
                $name = $row.Name
                $repeatable = $name -in @('-Listen', '-Target', '-Bind')
                (Invoke-TestLaunchArgv @("${name}:$($row.Value)", "${name}:$($row.Value)")).Ok | Should -Be $repeatable -Because $name
            }
        }

        It 'allows at most 64 tokens for <Name>' -ForEach @(@{ Name = '-Listen' }, @{ Name = '-Target' }, @{ Name = '-Bind' }) {
            $tokens = [string[]]@(1..64 | ForEach-Object { "${Name}:10.0.0.$_" })
            (Invoke-TestLaunchArgv $tokens).Ok | Should -BeTrue
            $over = Invoke-TestLaunchArgv ([string[]]($tokens + "${Name}:10.0.0.65"))
            $over.Ok | Should -BeFalse
            $over.Index | Should -Be 64
        }

        It 'accepts -Iterations only as a positive number of up to 6 digits' {
            (Invoke-TestLaunchArgv @('-Iterations:999999')).Ok | Should -BeTrue
            foreach ($v in '0', '01', '-1', '1000000', 'a', '0x1') {
                (Invoke-TestLaunchArgv @("-Iterations:$v")).Ok | Should -BeFalse -Because $v
            }
        }

        It 'still validates every repeated -Listen/-Target/-Bind token' {
            (Invoke-TestLaunchArgv @('-Listen:10.0.0.1', ('-Listen:10.0.0.2' + [char]10))).Ok | Should -BeFalse
            (Invoke-TestLaunchArgv @('-Target:10.0.0.1', ('-Target:' + ('1' * 1025)))).Ok | Should -BeFalse
            (Invoke-TestLaunchArgv @('-Bind:10.0.0.1', '-Bind:')).Ok | Should -BeFalse
        }
    }

    Context 'host-owned -ConnectionFilename and -StatusFilename' {
        It 'accepts a drive-absolute path for <Name>' -ForEach @(@{ Name = '-ConnectionFilename' }, @{ Name = '-StatusFilename' }) {
            (Invoke-TestLaunchArgv @("${Name}:$script:GoodConn")).Ok | Should -BeTrue
        }

        It 'refuses <Id> as the value of <Name>' -ForEach @(
            foreach ($n in '-ConnectionFilename', '-StatusFilename') {
                foreach ($c in @(
                        @{ Id = 'UNC'; Path = '\\server\share\x.csv' }, @{ Id = 'extended-length'; Path = '\\?\C:\a\x.csv' }, @{ Id = 'device namespace'; Path = '\\.\C:\a\x.csv' },
                        @{ Id = 'alternate data stream'; Path = 'C:\a\x.csv:s' }, @{ Id = 'dot-dot'; Path = 'C:\a\..\x.csv' }, @{ Id = 'relative'; Path = 'x.csv' },
                        @{ Id = 'device name'; Path = 'C:\a\NUL' }, @{ Id = 'COM1'; Path = 'C:\a\COM1.csv' }, @{ Id = 'trailing dot'; Path = 'C:\a\x.' }, @{ Id = 'trailing space'; Path = 'C:\a\x ' },
                        @{ Id = 'empty segment'; Path = 'C:\a\\x.csv' }, @{ Id = 'bidi override'; Path = "C:\a\$([char]0x202E)x.csv" }, @{ Id = '8.3 alias'; Path = 'C:\PROGRA~1\x.csv' },
                        @{ Id = 'empty value'; Path = '' }, @{ Id = 'drive root'; Path = 'C:\' })) {
                    @{ Name = $n; Id = $c.Id; Path = $c.Path }
                }
            }
        ) {
            $r = Invoke-TestLaunchArgv @("${Name}:$Path")
            $r.Ok | Should -BeFalse
            $r.Message | Should -Match 'drive-absolute|printable ASCII'
        }

        It 'fails closed when SafePath.ps1 is not loaded: the same argv that passes in the module is refused' {
            $lib = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\src\CtsTrafficArguments.ps1')).Path
            $ps = [powershell]::Create()
            try {
                $null = $ps.AddScript({
                        param($lib, $path)
                        . $lib
                        [pscustomobject]@{
                            HasSegmentCheck = Test-Path -LiteralPath 'function:Get-CtsPathSegmentProblem'
                            HostPath        = Test-CtsTrafficLaunchHostPath $path
                            ConnArgv        = (Test-CtsTrafficLaunchArgv -Argv @("-ConnectionFilename:$path")).Ok
                            PlainArgv       = (Test-CtsTrafficLaunchArgv -Argv @('-Target:1.2.3.4', '-PrePostRecvs:8')).Ok
                        }
                    }).AddArgument($lib).AddArgument($script:GoodConn)
                $result = @($ps.Invoke())
                $result.Count | Should -Be 1
                $result[0].HasSegmentCheck | Should -BeFalse
                $result[0].HostPath | Should -BeFalse
                $result[0].ConnArgv | Should -BeFalse
                $result[0].PlainArgv | Should -BeTrue
            }
            finally { $ps.Dispose() }
            (Invoke-TestHostPath $script:GoodConn) | Should -BeTrue
        }
    }

    It 'never mentions the offending token in any refusal message' {
        foreach ($t in @('-SECRETforbidden:1', '-Iterations:SECRETVALUE', '-PrePostRecvs:SECRETVALUE', '-ConnectionFilename:C:\SECRETDIR\..\x', ('-Target:SECRET' + [char]7))) {
            $r = Invoke-TestLaunchArgv @($t)
            $r.Ok | Should -BeFalse
            $r.Message | Should -Not -Match 'SECRET'
        }
    }
}

Describe 'Test-CtsTrafficLaunchHostPath (S15 host-owned output path)' {
    BeforeAll {
        function Invoke-TestHostPath2 {
            param($Value)
            return & $script:Module { param($v) Test-CtsTrafficLaunchHostPath -Value $v } $Value
        }
    }

    It 'returns a bool for non-string input without throwing: <Id>' -ForEach @(
        @{ Id = 'null'; Value = $null }, @{ Id = 'integer'; Value = 5 }, @{ Id = 'array'; Value = @('C:\a') }, @{ Id = 'hashtable'; Value = @{ a = 1 } }, @{ Id = 'empty string'; Value = '' }
    ) {
        $r = Invoke-TestHostPath2 $Value
        $r | Should -BeOfType [bool]
        $r | Should -BeFalse
    }

    It 'accepts drive-absolute <Path>' -ForEach @(
        @{ Path = 'C:\ctsReliability\runs\baseline-0123\conn.csv' }
        @{ Path = 'c:\x' }
        @{ Path = 'Z:\a b\c.csv' }
        @{ Path = 'C:\a\.hidden' }
        @{ Path = 'C:\a\CONSOLE.txt' }
        @{ Path = 'C:\a\COM10' }
        @{ Path = 'C:\ctsReliability\runs\baseline-4f1c2e3a-1111-2222-3333-444455556666\status.csv' }
    ) {
        (Invoke-TestHostPath2 $Path) | Should -BeTrue
    }

    It 'accepts a final segment of exactly 255 characters and refuses 256' {
        (Invoke-TestHostPath2 ('C:\' + ('a' * 255))) | Should -BeTrue
        (Invoke-TestHostPath2 ('C:\' + ('a' * 256))) | Should -BeFalse
    }

    It 'refuses <Id>: <Path>' -ForEach @(
        @{ Id = 'UNC'; Path = '\\server\share\x.csv' }
        @{ Id = 'extended-length prefix'; Path = '\\?\C:\a\x.csv' }
        @{ Id = 'device prefix'; Path = '\\.\C:\a\x.csv' }
        @{ Id = 'NT namespace'; Path = '\??\C:\a\x.csv' }
        @{ Id = 'alternate data stream'; Path = 'C:\a\x.csv:stream' }
        @{ Id = 'colon in a middle segment'; Path = 'C:\a:b\x.csv' }
        @{ Id = 'dot-dot segment'; Path = 'C:\a\..\x.csv' }
        @{ Id = 'dot segment'; Path = 'C:\a\.\x.csv' }
        @{ Id = 'trailing dot-dot'; Path = 'C:\a\..' }
        @{ Id = 'relative'; Path = 'a\x.csv' }
        @{ Id = 'drive-relative'; Path = 'C:x.csv' }
        @{ Id = 'rooted without drive'; Path = '\a\x.csv' }
        @{ Id = 'forward slashes'; Path = 'C:/a/x.csv' }
        @{ Id = 'drive root only'; Path = 'C:\' }
        @{ Id = 'drive only'; Path = 'C:' }
        @{ Id = 'digit drive'; Path = '1:\a' }
        @{ Id = 'device name CON'; Path = 'C:\CON' }
        @{ Id = 'device name NUL with extension'; Path = 'C:\a\nul.csv' }
        @{ Id = 'device name COM1'; Path = 'C:\a\COM1' }
        @{ Id = 'device name LPT9'; Path = 'C:\a\LPT9.txt' }
        @{ Id = 'device name AUX in a middle segment'; Path = 'C:\AUX\x.csv' }
        @{ Id = 'trailing dot'; Path = 'C:\a\x.' }
        @{ Id = 'trailing space'; Path = 'C:\a\x ' }
        @{ Id = 'trailing dot in a middle segment'; Path = 'C:\a.\x.csv' }
        @{ Id = 'empty segment (double backslash)'; Path = 'C:\a\\x.csv' }
        @{ Id = 'trailing backslash'; Path = 'C:\a\' }
        @{ Id = 'leading empty segment'; Path = 'C:\\a' }
        @{ Id = '8.3 alias'; Path = 'C:\PROGRA~1\x.csv' }
        @{ Id = 'wildcard star'; Path = 'C:\a\*.csv' }
        @{ Id = 'wildcard question mark'; Path = 'C:\a\x?.csv' }
        @{ Id = 'pipe'; Path = 'C:\a\x|y.csv' }
        @{ Id = 'angle bracket'; Path = 'C:\a\x<y.csv' }
        @{ Id = 'quote'; Path = 'C:\a\"x".csv' }
    ) {
        (Invoke-TestHostPath2 $Path) | Should -BeFalse
    }

    It 'refuses a path with the hostile character U+<Code>' -ForEach @(
        foreach ($cp in 0x00, 0x09, 0x0A, 0x0D, 0x1F, 0x7F, 0x80, 0x85, 0x9F, 0xAD, 0x200B, 0x200F, 0x2028, 0x202E, 0x2066, 0xFEFF) { @{ Code = ('{0:X4}' -f $cp); Cp = $cp } }
    ) {
        (Invoke-TestHostPath2 ('C:\a\x' + [string][char]$Cp + 'y.csv')) | Should -BeFalse
        (Invoke-TestHostPath2 ('C:\a' + [string][char]$Cp + '\y.csv')) | Should -BeFalse
    }

    It 'refuses an astral invisible character and a superscript device name' {
        (Invoke-TestHostPath2 ('C:\a\x' + [char]::ConvertFromUtf32(0xE0041) + 'y.csv')) | Should -BeFalse
        (Invoke-TestHostPath2 ('C:\a\COM' + [char]0xB2)) | Should -BeFalse
    }

    It 'refuses a trailing newline that a $-anchored regex would let through' {
        (Invoke-TestHostPath2 ("C:\a\x.csv`n")) | Should -BeFalse
    }
}
