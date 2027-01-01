#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
<#
.SYNOPSIS
    Pester tests for the safe-name, contained-path and pinned-file helpers (S13): src\SafePath.ps1.

.DESCRIPTION
    Purpose:
        Verifies, from the reconciled plan (S13 row and amended spec #12), that
          - Get-CtsPathSegmentProblem / Assert-CtsSafePathSegment reject empty names, '.' and '..', control characters,
            each of \ / : * ? " < > |, '~' (8.3 forms), a trailing dot or space and every reserved device name
            (CON PRN AUX NUL COM1-9 LPT1-9 CONIN$ CONOUT$, the superscript digits, any case, with or without an
            extension) while ordinary names, COM0, LPT0, COM10 and look-alikes stay accepted (the observed behaviour is pinned),
          - Resolve-CtsContainedPath refuses traversal, absolute and drive-relative paths, alternate data streams, device
            names and non-canonical roots, and fails closed (InvalidOperationException) on a junction or symbolic link
            at Root, at ANY ancestor of Root, or anywhere below it, while a missing tail is allowed and an empty
            RelativePath returns Root under StrictMode,
          - Open-CtsPinnedFile opens a file once, reads and hashes it through that handle, applies ExpectedSha256 and
            MaxBytes (inclusive), blocks writers, deleters, renamers and ancestor renames while the handle is held,
            allows readers, refuses reparse points and aliases, and closes the handle on EVERY failure (the file can be
            exclusively opened afterwards),
          - Assert-CtsPinnedFile fails closed (InvalidOperationException) for a changed identity, length, location,
            grafted handle, tampered hash or bytes and a closed handle, and passes with and without -Rehash otherwise,
          - Close-CtsPinnedFile is idempotent, and Open-CtsPinnedFile never opens a path a second time (source scan).
        A replacement between approval and use cannot be staged while the pin is held, so the tests prove that every
        swap, truncate, delete and rename attempt is refused by the file system and that the pin still verifies afterwards.
        The functions are module-private and are reached with Invoke-InLab (the CtsReliability module scope).

    Preconditions:
        - Windows PowerShell 5.1 or PowerShell 7+ with Pester 5 or later; FullLanguage mode (Add-Type); NTFS under $env:TEMP.
        - Junction tests need no privilege; symbolic-link and subst tests skip themselves when they cannot be created.
        - lab.local.json is never read.

    Post-conditions:
        - Everything is created under one unique directory below $env:TEMP (cts-s13-safepath-<guid>), removed in AfterAll
          (links are deleted first, then the tree). No host, VM or network state is touched; a temporary subst drive,
          if used, is removed in a finally block.
#>

BeforeDiscovery {
    $script:RejectedSegments = @(
        @{ Name = 'a null name'; Segment = $null; Why = 'empty' }
        @{ Name = 'an empty name'; Segment = ''; Why = 'empty' }
        @{ Name = 'a single dot'; Segment = '.'; Why = 'relative' }
        @{ Name = 'a double dot'; Segment = '..'; Why = 'relative' }
        @{ Name = 'a trailing dot'; Segment = 'a.'; Why = 'dot or a space' }
        @{ Name = 'two trailing dots'; Segment = 'a..'; Why = 'dot or a space' }
        @{ Name = 'only dots'; Segment = '...'; Why = 'dot or a space' }
        @{ Name = 'a trailing space'; Segment = 'a '; Why = 'dot or a space' }
        @{ Name = 'a space then a dot at the end'; Segment = 'a .'; Why = 'dot or a space' }
        @{ Name = 'a dot then a space at the end'; Segment = 'a. '; Why = 'dot or a space' }
        @{ Name = 'a tilde in the middle'; Segment = 'a~1'; Why = '~' }
        @{ Name = 'a lone tilde'; Segment = '~'; Why = '~' }
        @{ Name = 'an 8.3 short name'; Segment = 'PROGRA~1'; Why = '~' }
        @{ Name = 'a leading tilde'; Segment = '~a'; Why = '~' }
    )
    $script:RejectedSegments += @{ Name = 'a leading space'; Segment = ' lead'; Why = 'starts with a space' }
    $script:RejectedSegments += @{ Name = 'a leading space and a tilde-free name with extension'; Segment = ' a.txt'; Why = 'starts with a space' }
    $script:RejectedSegments += @{ Name = 'two leading spaces'; Segment = '  lead'; Why = 'starts with a space' }
    $script:RejectedSegments += @{ Name = 'a single space'; Segment = ' '; Why = 'dot or a space' }
    foreach ($code in 0x0080, 0x0085, 0x009F, 0x00AD, 0x200B, 0x200E, 0x202E, 0x2060, 0xFEFF, 0x2028, 0x2029, 0x061C, 0x180E, 0x2066, 0xFFF9) {
        $script:RejectedSegments += @{ Name = ('invisible character U+{0:X4} inside a name' -f $code); Segment = ('a' + [char]$code + 'b'); Why = 'invisible' }
        $script:RejectedSegments += @{ Name = ('invisible character U+{0:X4} alone' -f $code); Segment = [string][char]$code; Why = 'invisible' }
        $script:RejectedSegments += @{ Name = ('invisible character U+{0:X4} leading' -f $code); Segment = ([string][char]$code + 'ab'); Why = 'invisible' }
    }
    foreach ($code in 0xE0001, 0xE0041, 0xE007F, 0xE0020, 0x1D173, 0x13430) {
        $script:RejectedSegments += @{ Name = ('astral invisible character U+{0:X5} inside a name' -f $code); Segment = ('a' + [char]::ConvertFromUtf32($code) + 'b'); Why = 'invisible' }
        $script:RejectedSegments += @{ Name = ('astral invisible character U+{0:X5} alone' -f $code); Segment = [char]::ConvertFromUtf32($code); Why = 'invisible' }
    }    foreach ($code in 0x00, 0x01, 0x08, 0x09, 0x0A, 0x0D, 0x1B, 0x1F, 0x7F) {
        $script:RejectedSegments += @{ Name = ('control character U+{0:X4} inside a name' -f $code); Segment = ('a' + [char]$code + 'b'); Why = 'control' }
        $script:RejectedSegments += @{ Name = ('control character U+{0:X4} alone' -f $code); Segment = [string][char]$code; Why = 'control' }
    }
    foreach ($character in '\', '/', ':', '*', '?', '"', '<', '>', '|') {
        $script:RejectedSegments += @{ Name = "the character $character inside a name"; Segment = "a${character}b"; Why = 'separator' }
        $script:RejectedSegments += @{ Name = "the character $character alone"; Segment = $character; Why = 'separator' }
    }
    $script:RejectedSegments += @{ Name = 'an alternate data stream'; Segment = 'file.txt:stream'; Why = 'separator' }
    $script:RejectedSegments += @{ Name = 'a drive prefix'; Segment = 'C:'; Why = 'separator' }
    $script:RejectedSegments += @{ Name = 'a wildcard name'; Segment = '*.txt'; Why = 'separator' }

    $superscripts = [char]0x00B9, [char]0x00B2, [char]0x00B3
    $deviceBases = @('CON', 'PRN', 'AUX', 'NUL', 'CONIN$', 'CONOUT$')
    $deviceBases += 1..9 | ForEach-Object { "COM$_" }
    $deviceBases += 1..9 | ForEach-Object { "LPT$_" }
    $deviceBases += $superscripts | ForEach-Object { "COM$_" }
    $deviceBases += $superscripts | ForEach-Object { "LPT$_" }
    $script:DeviceBases = @($deviceBases | ForEach-Object { , @{ Base = $_ } })
    $script:AcceptedSegments = @(
        'COM0', 'LPT0', 'COM10', 'LPT10', 'COM', 'LPT', 'CONSOLE', 'CON1', 'COMM1', 'NULL', 'AUXX', 'PRNT', 'xCON', 'COM1x', 'CONIN', 'CONOUT', 'CON-1',
        'a.con', 'x.CON', '.con', '.hidden', 'CLOCK$', 'run-001', 'vm_A', 'ctsRel-A', 'a b', 'file.v1.json', '1', 'a$', [string][char]0x00E9, 'ok.txt', 'A', 'Z9'
    ) | ForEach-Object { , @{ Segment = $_ } }
}

BeforeAll {
    $script:Root = Split-Path $PSScriptRoot -Parent
    Import-Module (Join-Path $script:Root 'CtsReliability.psm1') -Force
    $script:Module = Get-Module CtsReliability
    function Invoke-InLab([scriptblock]$Script, [object[]]$Arguments = @()) { & $script:Module $Script @Arguments }
    function Get-Thrown([scriptblock]$Script, [object[]]$Arguments = @()) {
        try { $null = Invoke-InLab $Script $Arguments } catch { return $_.Exception }
        return $null
    }
    function Get-ThrownRoot([scriptblock]$Script, [object[]]$Arguments = @()) {
        $e = Get-Thrown $Script $Arguments
        while ($e -and $e.InnerException) { $e = $e.InnerException }
        return $e
    }
    function Get-Problem($Name) { Invoke-InLab { param($n) Get-CtsPathSegmentProblem -Name $n } @(, $Name) }
    function Resolve-Contained([string]$Root, [string]$Relative) { Invoke-InLab { param($r, $p) Resolve-CtsContainedPath -Root $r -RelativePath $p } @($Root, $Relative) }
    function Get-ResolveThrown([string]$Root, [string]$Relative) { Get-Thrown { param($r, $p) Resolve-CtsContainedPath -Root $r -RelativePath $p } @($Root, $Relative) }
    function Open-Pinned([hashtable]$Arguments) { Invoke-InLab { param($a) Open-CtsPinnedFile @a } @(, $Arguments) }
    function Get-OpenThrown([hashtable]$Arguments) { Get-Thrown { param($a) $null = Open-CtsPinnedFile @a } @(, $Arguments) }
    function Close-Pinned($File) { if ($File) { Invoke-InLab { param($f) Close-CtsPinnedFile -File $f } @(, $File) } }
    function Get-ReferenceSha256([byte[]]$Bytes) {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { (($sha.ComputeHash($Bytes) | ForEach-Object { $_.ToString('x2') }) -join '') } finally { $sha.Dispose() }
    }
    function Assert-Released([string]$Path) {
        # An exclusive open succeeds only when no handle to the file is open anywhere.
        $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
        $stream.Dispose()
    }
    function Copy-Pinned($File, [hashtable]$Override = @{}) {
        $h = [ordered]@{ PSTypeName = 'CtsReliability.PinnedFile' }
        foreach ($n in 'Path', 'FinalPath', 'Length', 'Sha256', 'Bytes', 'Identity', 'Stream') { $h[$n] = $File.$n }
        foreach ($k in $Override.Keys) { $h[$k] = $Override[$k] }
        return [pscustomobject]$h
    }
    $script:Scratch = Join-Path $env:TEMP ('cts-s13-safepath-' + [guid]::NewGuid().ToString('N'))
    $script:CaseCount = 0
    $script:Links = [System.Collections.Generic.List[object]]::new()
    function New-Case {
        $script:CaseCount++
        $dir = Join-Path $script:Scratch ('case{0}' -f $script:CaseCount)
        $root = Join-Path $dir 'root'
        [void][System.IO.Directory]::CreateDirectory($root)
        [void][System.IO.Directory]::CreateDirectory((Join-Path $dir 'outside'))
        return [pscustomobject]@{ Dir = $dir; Root = $root; Outside = (Join-Path $dir 'outside') }
    }
    function New-TestFile([string]$Path, [byte[]]$Bytes) {
        [void][System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($Path))
        [System.IO.File]::WriteAllBytes($Path, $Bytes)
    }
    function New-TestLink([string]$Path, [string]$Target, [string]$Kind) {
        # Kind: Junction, DirSymlink, FileSymlink. Returns $false when the link cannot be created (no privilege).
        try {
            $type = if ($Kind -eq 'Junction') { 'Junction' } else { 'SymbolicLink' }
            $null = New-Item -ItemType $type -Path $Path -Target $Target -ErrorAction Stop
            $script:Links.Add(@($Path, $Kind))
            return $true
        }
        catch { return $false }
    }
    $script:Bytes = [System.Text.Encoding]::ASCII.GetBytes('hello pinned file')
    [void][System.IO.Directory]::CreateDirectory($script:Scratch)
    # The scratch base must itself be a usable lab root; otherwise every containment test would be meaningless.
    $baseline = Get-Thrown { param($r) $null = Resolve-CtsContainedPath -Root $r -RelativePath 'x' } @(, $script:Scratch)
    if ($baseline) { throw "The scratch directory '$script:Scratch' is not usable as a contained root ($($baseline.Message)); set TEMP to a canonical NTFS path without reparse points." }
}

AfterAll {
    if ($script:Scratch -and $script:Scratch.StartsWith($env:TEMP, [System.StringComparison]::OrdinalIgnoreCase) -and $script:Scratch -match 'cts-s13-safepath-[0-9a-f]{32}$') {
        foreach ($link in $script:Links) {
            try {
                if ($link[1] -eq 'FileSymlink') { [System.IO.File]::Delete($link[0]) }
                elseif ([System.IO.Directory]::Exists($link[0])) { [System.IO.Directory]::Delete($link[0]) }
                else { [System.IO.File]::Delete($link[0]) }
            }
            catch { Write-Warning "could not remove test link '$($link[0])': $($_.Exception.Message)" }
        }
        if (Test-Path -LiteralPath $script:Scratch) { Remove-Item -LiteralPath $script:Scratch -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

Describe 'Get-CtsPathSegmentProblem' {
    It 'rejects <Name> with a reason mentioning "<Why>"' -ForEach $script:RejectedSegments {
        $problem = Get-Problem $Segment
        $problem | Should -Not -BeNullOrEmpty
        $problem | Should -Match ([regex]::Escape($Why))
    }
    It 'rejects the reserved device name <Base> in every case and with or without an extension' -ForEach $script:DeviceBases {
        $variants = @($Base, $Base.ToLowerInvariant(), ($Base.Substring(0, 1).ToUpperInvariant() + $Base.Substring(1).ToLowerInvariant()), "$Base.txt", "$Base.tar.gz", ($Base.ToLowerInvariant() + '.TXT'), "$Base .txt", "$Base..txt")
        $missed = @($variants | Where-Object { -not (Get-Problem $_) -or (Get-Problem $_) -notmatch 'device' })
        $missed | Should -BeNullOrEmpty
    }
    It 'accepts the visible non-ASCII name <Name>' -ForEach @(
        @{ Name = 'a no-break space inside'; Segment = ('a' + [char]0x00A0 + 'b') }
        @{ Name = 'a leading no-break space'; Segment = ([string][char]0x00A0 + 'a') }
        @{ Name = 'e-acute'; Segment = [string][char]0x00E9 }
        @{ Name = 'an emoji'; Segment = [char]::ConvertFromUtf32(0x1F600) }
        @{ Name = 'an emoji with letters'; Segment = ('run-' + [char]::ConvertFromUtf32(0x1F600) + '-1') }
        @{ Name = 'a plain-space name'; Segment = 'a b' }
        @{ Name = 'a CJK name'; Segment = ([string][char]0x65E5 + [char]0x672C) }
        @{ Name = 'a tag-adjacent astral letter U+1D400'; Segment = [char]::ConvertFromUtf32(0x1D400) }
        @{ Name = 'U+E0000 (unassigned, not a format character)'; Segment = [char]::ConvertFromUtf32(0xE0000) }
        @{ Name = 'U+E0080 (just above the tag block)'; Segment = [char]::ConvertFromUtf32(0xE0080) }
        @{ Name = 'U+00A1 (just above the C1 controls and U+00A0)'; Segment = [string][char]0x00A1 }
    ) {
        Get-Problem $Segment | Should -BeNullOrEmpty
    }
    It 'reports a leading space through Assert-CtsSafePathSegment as ArgumentException' {
        $ex = Get-Thrown { param($n) Assert-CtsSafePathSegment -Name $n } @(, ' lead')
        $ex.GetType().FullName | Should -Be 'System.ArgumentException'
        $ex.Message | Should -Match 'starts with a space'
    }
    It 'refuses an invisible character in a relative path segment through Resolve-CtsContainedPath' -ForEach @(
        @{ Segment = ('a' + [char]0x202E + 'b') }, @{ Segment = ([string][char]0x200B + 'a') }, @{ Segment = (' lead') }, @{ Segment = ('a' + [char]::ConvertFromUtf32(0xE0041)) }
    ) {
        $root = Join-Path $env:TEMP ('cts-s13-vec-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $root | Out-Null
        try {
            (Get-ResolveThrown $root $Segment).GetType().FullName | Should -Be 'System.ArgumentException'
            (Get-ResolveThrown $root ('ok\' + $Segment)).GetType().FullName | Should -Be 'System.ArgumentException'
        }
        finally { [System.IO.Directory]::Delete($root) }
    }
    It 'accepts <Segment>' -ForEach $script:AcceptedSegments {
        Get-Problem $Segment | Should -BeNullOrEmpty
    }
    It 'does not reject a name only because it contains a device name inside it' {
        @(@('console.txt', 'xcon', 'a.con.b', 'COM1x.txt', 'concat', 'auxiliary', 'nullable') | Where-Object { Get-Problem $_ }) | Should -BeNullOrEmpty
    }
    It 'accepts a 255-character segment and rejects a 256-character one with a reason naming 255' {
        Get-Problem ('a' * 255) | Should -BeNullOrEmpty
        Get-Problem ('a' * 256) | Should -Match '255'
        Get-Problem (('a' * 252) + '.txt') | Should -Match '255'
        Get-Problem (('a' * 251) + '.txt') | Should -BeNullOrEmpty
    }
    It 'measures the segment length in UTF-16 characters, so a long run of supplementary characters is rejected' {
        $pair = [char]::ConvertFromUtf32(0x1F600)
        Get-Problem ($pair * 127) | Should -BeNullOrEmpty
        Get-Problem ($pair * 128) | Should -Match '255'
    }
    It 'rejects a long run of ordinary rejected input without throwing' {
        { Get-Problem ('a' * 5000 + ':') } | Should -Not -Throw
        Get-Problem ('a' * 5000 + ':') | Should -Not -BeNullOrEmpty
    }
}

Describe 'Assert-CtsSafePathSegment' {
    It 'returns nothing for the safe name <Segment>' -ForEach @(@{ Segment = 'run-001' }, @{ Segment = 'ctsRel-A' }, @{ Segment = 'COM0' }) {
        Invoke-InLab { param($n) Assert-CtsSafePathSegment -Name $n } @(, $Segment) | Should -BeNullOrEmpty
    }
    It 'throws ArgumentException naming the label, the name and the reason for <Segment>' -ForEach @(
        @{ Segment = 'a:b'; Reason = 'stream' }, @{ Segment = 'NUL.txt'; Reason = 'device' }, @{ Segment = 'x.'; Reason = 'dot or a space' }, @{ Segment = '..'; Reason = 'relative' }
    ) {
        $ex = Get-Thrown { param($n) Assert-CtsSafePathSegment -Name $n } @(, $Segment)
        $ex.GetType().FullName | Should -Be 'System.ArgumentException'
        $ex.Message | Should -Match 'path segment'
        $ex.Message | Should -Match ([regex]::Escape($Segment))
        $ex.Message | Should -Match $Reason
    }
    It 'throws ArgumentException for DEL and for a 256-character segment, and accepts 255' {
        $del = [string][char]0x7F
        $ex = Get-Thrown { param($n) Assert-CtsSafePathSegment -Name $n } @(, ('a' + $del + 'b'))
        $ex.GetType().FullName | Should -Be 'System.ArgumentException'
        $ex.Message | Should -Match 'control'
        $ex = Get-Thrown { param($n) Assert-CtsSafePathSegment -Name $n } @(, ('a' * 256))
        $ex.GetType().FullName | Should -Be 'System.ArgumentException'
        $ex.Message | Should -Match '255'
        Invoke-InLab { param($n) Assert-CtsSafePathSegment -Name $n } @(, ('a' * 255)) | Should -BeNullOrEmpty
    }
    It 'uses the caller label in the message' {
        $ex = Get-Thrown { Assert-CtsSafePathSegment -Name 'a/b' -Label 'run id' }
        $ex.GetType().FullName | Should -Be 'System.ArgumentException'
        $ex.Message | Should -Match "run id 'a/b'"
    }
    It 'throws ArgumentException for a null and an empty name' {
        (Get-Thrown { Assert-CtsSafePathSegment -Name $null }).GetType().FullName | Should -Be 'System.ArgumentException'
        (Get-Thrown { Assert-CtsSafePathSegment -Name '' }).GetType().FullName | Should -Be 'System.ArgumentException'
    }
}

Describe 'Resolve-CtsContainedPath: names and shape' {
    BeforeAll {
        $script:Case = New-Case
        New-TestFile (Join-Path $script:Case.Root 'sub\f.txt') $script:Bytes
    }
    It 'returns the canonical path for <Relative>, existing or missing' -ForEach @(
        @{ Relative = 'sub' }, @{ Relative = 'sub\f.txt' }, @{ Relative = 'sub\missing.txt' }, @{ Relative = 'missing\deeper\x.txt' }, @{ Relative = 'a.b' }, @{ Relative = 'new file' }, @{ Relative = 'COM0' }
    ) {
        Resolve-Contained $script:Case.Root $Relative | Should -BeExactly ($script:Case.Root + '\' + $Relative)
    }
    It 'refuses a 255+1 character relative segment and accepts a 255-character one' {
        (Get-ResolveThrown $script:Case.Root ('a' * 256)).GetType().FullName | Should -Be 'System.ArgumentException'
        (Get-ResolveThrown $script:Case.Root ('sub\' + ('a' * 256))).GetType().FullName | Should -Be 'System.ArgumentException'
        Resolve-Contained $script:Case.Root ('a' * 255) | Should -BeExactly ($script:Case.Root + '\' + ('a' * 255))
    }
    It 'refuses a file as Root with ArgumentException saying it is not a directory, for any RelativePath' -ForEach @(
        @{ Relative = '' }, @{ Relative = 'x' }, @{ Relative = 'a\b' }
    ) {
        $file = Join-Path $script:Case.Root 'sub\f.txt'
        $ex = Get-ResolveThrown $file $Relative
        $ex | Should -Not -BeNullOrEmpty
        $ex.GetType().FullName | Should -Be 'System.ArgumentException'
        $ex.Message | Should -Match 'not a directory'
    }
    It 'refuses a file as Root through Open-CtsPinnedFile -Root and leaves the file free' {
        $file = Join-Path $script:Case.Root 'sub\f.txt'
        $ex = Get-OpenThrown @{ Root = $file; RelativePath = 'x' }
        $ex | Should -Not -BeNullOrEmpty
        $ex.GetType().FullName | Should -Be 'System.ArgumentException'
        $ex.Message | Should -Match 'not a directory'
        $ex = Get-OpenThrown @{ Root = $file; RelativePath = 'a\b' }
        $ex.GetType().FullName | Should -Be 'System.ArgumentException'
        $ex.Message | Should -Match 'not a directory'
        Assert-Released $file
    }
    It 'returns Root exactly for an empty RelativePath under StrictMode Latest' {
        Invoke-InLab { param($r) Set-StrictMode -Version Latest; Resolve-CtsContainedPath -Root $r -RelativePath '' } @(, $script:Case.Root) | Should -BeExactly $script:Case.Root
        Invoke-InLab { param($r) Set-StrictMode -Version Latest; Resolve-CtsContainedPath -Root $r } @(, $script:Case.Root) | Should -BeExactly $script:Case.Root
    }
    It 'returns paths without a doubled separator when Root has a trailing backslash' {
        Resolve-Contained ($script:Case.Root + '\') 'sub\f.txt' | Should -BeExactly ($script:Case.Root + '\sub\f.txt')
        Resolve-Contained ($script:Case.Root + '\') '' | Should -BeExactly $script:Case.Root
    }
    It 'rejects the RelativePath <Relative> (<Why>) with ArgumentException' -ForEach @(
        @{ Relative = '..'; Why = 'parent' }
        @{ Relative = '..\x'; Why = 'parent first' }
        @{ Relative = 'sub\..\..\x'; Why = 'parent after a segment' }
        @{ Relative = 'a\..\b'; Why = 'parent in the middle' }
        @{ Relative = '.'; Why = 'dot' }
        @{ Relative = 'a\.\b'; Why = 'dot in the middle' }
        @{ Relative = 'a/b'; Why = 'forward slash' }
        @{ Relative = '..\..\Windows'; Why = 'traversal out of the root' }
        @{ Relative = '\a'; Why = 'leading separator (empty segment)' }
        @{ Relative = 'a\'; Why = 'trailing separator (empty segment)' }
        @{ Relative = 'a\\b'; Why = 'doubled separator' }
        @{ Relative = 'C:\Windows'; Why = 'absolute path' }
        @{ Relative = 'C:\Windows\System32'; Why = 'absolute path, deeper' }
        @{ Relative = 'C:foo'; Why = 'drive-relative' }
        @{ Relative = 'C:'; Why = 'bare drive' }
        @{ Relative = '\\server\share\x'; Why = 'UNC' }
        @{ Relative = '\\?\C:\x'; Why = 'extended-length prefix' }
        @{ Relative = '\\.\C:\x'; Why = 'device prefix' }
        @{ Relative = 'a:b'; Why = 'alternate data stream' }
        @{ Relative = 'sub\f.txt:stream'; Why = 'stream on a file' }
        @{ Relative = 'sub\f.txt::$DATA'; Why = 'default stream' }
        @{ Relative = 'CON'; Why = 'device name' }
        @{ Relative = 'sub\NUL.txt'; Why = 'device name with extension' }
        @{ Relative = 'COM1'; Why = 'device name' }
        @{ Relative = 'PROGRA~1'; Why = '8.3 alias' }
        @{ Relative = 'sub\a.'; Why = 'trailing dot' }
        @{ Relative = 'a b '; Why = 'trailing space' }
        @{ Relative = 'a*b'; Why = 'wildcard' }
        @{ Relative = 'a|b'; Why = 'pipe' }
    ) {
        $ex = Get-ResolveThrown $script:Case.Root $Relative
        $ex | Should -Not -BeNullOrEmpty
        $ex.GetType().FullName | Should -Be 'System.ArgumentException'
    }
    It 'rejects the Root <Root> (<Why>) with ArgumentException' -ForEach @(
        @{ Root = 'relative\path'; Why = 'relative' }
        @{ Root = 'C:foo'; Why = 'drive-relative' }
        @{ Root = 'C:'; Why = 'bare drive' }
        @{ Root = 'C:\'; Why = 'drive root' }
        @{ Root = '\\server\share\x'; Why = 'UNC' }
        @{ Root = '\\?\C:\x'; Why = 'extended-length prefix' }
        @{ Root = 'C:/a/b'; Why = 'forward slashes' }
        @{ Root = 'C:\a\..\b'; Why = 'parent segment' }
        @{ Root = 'C:\a\.\b'; Why = 'dot segment' }
        @{ Root = 'C:\a\\b'; Why = 'doubled separator' }
        @{ Root = 'C:\CON\x'; Why = 'device name' }
        @{ Root = 'C:\PROGRA~1\x'; Why = '8.3 alias' }
        @{ Root = 'C:\a:b'; Why = 'stream' }
        @{ Root = 'C:\lab\run.'; Why = 'trailing dot' }
    ) {
        $ex = Get-ResolveThrown $Root 'x'
        $ex | Should -Not -BeNullOrEmpty
        $ex.GetType().FullName | Should -Be 'System.ArgumentException'
    }
    It 'throws when Root does not exist, and when an ancestor of Root does not exist' {
        $missing = Join-Path $script:Case.Dir 'nope'
        Get-ResolveThrown $missing 'x' | Should -Not -BeNullOrEmpty
        Get-ResolveThrown (Join-Path $missing 'deeper') 'x' | Should -Not -BeNullOrEmpty
        Get-ResolveThrown $missing '' | Should -Not -BeNullOrEmpty
    }
}

Describe 'Resolve-CtsContainedPath: reparse points' {
    It 'refuses a junction below Root at the link itself, below it and for a missing tail under it' {
        $case = New-Case
        New-TestFile (Join-Path $case.Outside 'secret.txt') $script:Bytes
        New-TestFile (Join-Path $case.Root 'real\f.txt') $script:Bytes
        (New-TestLink (Join-Path $case.Root 'link') $case.Outside 'Junction') | Should -BeTrue
        foreach ($relative in 'link', 'link\secret.txt', 'link\missing', 'link\a\b\c') {
            $ex = Get-ResolveThrown $case.Root $relative
            $ex | Should -Not -BeNullOrEmpty -Because $relative
            $ex.GetType().FullName | Should -Be 'System.InvalidOperationException' -Because $relative
            $ex.Message | Should -Match 'reparse point'
        }
        Resolve-Contained $case.Root 'real\f.txt' | Should -BeExactly ($case.Root + '\real\f.txt') -Because 'a sibling without a link still resolves'
    }
    It 'refuses a junction that points back inside Root, and a junction several levels down' {
        $case = New-Case
        New-TestFile (Join-Path $case.Root 'a\b\real.txt') $script:Bytes
        (New-TestLink (Join-Path $case.Root 'alias') (Join-Path $case.Root 'a') 'Junction') | Should -BeTrue
        (New-TestLink (Join-Path $case.Root 'a\b\deep') $case.Outside 'Junction') | Should -BeTrue
        (Get-ResolveThrown $case.Root 'alias\b\real.txt').GetType().FullName | Should -Be 'System.InvalidOperationException'
        (Get-ResolveThrown $case.Root 'a\b\deep').GetType().FullName | Should -Be 'System.InvalidOperationException'
        (Get-ResolveThrown $case.Root 'a\b\deep\x').GetType().FullName | Should -Be 'System.InvalidOperationException'
        Resolve-Contained $case.Root 'a\b\real.txt' | Should -BeExactly ($case.Root + '\a\b\real.txt')
    }
    It 'refuses Root itself when it is a junction, for every RelativePath including empty' {
        $case = New-Case
        $real = Join-Path $case.Dir 'realroot'
        New-TestFile (Join-Path $real 'f.txt') $script:Bytes
        $linkRoot = Join-Path $case.Dir 'linkroot'
        (New-TestLink $linkRoot $real 'Junction') | Should -BeTrue
        foreach ($relative in '', 'f.txt', 'missing') {
            $ex = Get-ResolveThrown $linkRoot $relative
            $ex | Should -Not -BeNullOrEmpty -Because "'$relative'"
            $ex.GetType().FullName | Should -Be 'System.InvalidOperationException' -Because "'$relative'"
            $ex.Message | Should -Match 'reparse point'
            $ex.Message | Should -Not -Match 'ancestor directory'
        }
    }
    It 'refuses a junction at the direct parent of Root, with the ancestor message' {
        $case = New-Case
        $real = Join-Path $case.Dir 'real'
        [void][System.IO.Directory]::CreateDirectory((Join-Path $real 'root'))
        New-TestFile (Join-Path $real 'root\f.txt') $script:Bytes
        $anc = Join-Path $case.Dir 'anc'
        (New-TestLink $anc $real 'Junction') | Should -BeTrue
        $root = Join-Path $anc 'root'
        foreach ($relative in '', 'f.txt', 'missing\x') {
            $ex = Get-ResolveThrown $root $relative
            $ex | Should -Not -BeNullOrEmpty -Because "'$relative'"
            $ex.GetType().FullName | Should -Be 'System.InvalidOperationException' -Because "'$relative'"
            $ex.Message | Should -Match "ancestor directory '.*' is a reparse point"
        }
    }
    It 'refuses a junction several levels above Root, in the middle of the ancestor chain' {
        $case = New-Case
        $real = Join-Path $case.Dir 'real'
        [void][System.IO.Directory]::CreateDirectory((Join-Path $real 'c\d'))
        $mid = Join-Path $case.Dir 'a\b'
        [void][System.IO.Directory]::CreateDirectory((Join-Path $case.Dir 'a'))
        (New-TestLink $mid $real 'Junction') | Should -BeTrue
        $root = Join-Path $mid 'c\d'
        $ex = Get-ResolveThrown $root 'x'
        $ex.GetType().FullName | Should -Be 'System.InvalidOperationException'
        $ex.Message | Should -Match "ancestor directory '.*' is a reparse point"
        (Get-ResolveThrown $root '').GetType().FullName | Should -Be 'System.InvalidOperationException'
    }
    It 'refuses a <Kind> below Root, including a dangling one' -ForEach @(
        @{ Kind = 'DirSymlink'; Target = 'dir' }, @{ Kind = 'FileSymlink'; Target = 'file' }, @{ Kind = 'FileSymlink'; Target = 'missing' }, @{ Kind = 'DirSymlink'; Target = 'missing' }
    ) {
        $case = New-Case
        New-TestFile (Join-Path $case.Outside 'target.txt') $script:Bytes
        $target = switch ($Target) { 'dir' { $case.Outside } 'file' { Join-Path $case.Outside 'target.txt' } default { Join-Path $case.Outside 'not-there' } }
        if (-not (New-TestLink (Join-Path $case.Root 'link') $target $Kind)) { Set-ItResult -Skipped -Because 'symbolic links cannot be created in this session'; return }
        $ex = Get-ResolveThrown $case.Root 'link'
        $ex | Should -Not -BeNullOrEmpty
        $ex.GetType().FullName | Should -Be 'System.InvalidOperationException'
        $ex.Message | Should -Match 'reparse point'
    }
    It 'refuses a symbolic link at an ancestor of Root and at Root' {
        $case = New-Case
        $real = Join-Path $case.Dir 'real'
        [void][System.IO.Directory]::CreateDirectory((Join-Path $real 'root'))
        $anc = Join-Path $case.Dir 'ancsym'
        if (-not (New-TestLink $anc $real 'DirSymlink')) { Set-ItResult -Skipped -Because 'symbolic links cannot be created in this session'; return }
        (Get-ResolveThrown (Join-Path $anc 'root') 'x').Message | Should -Match "ancestor directory '.*' is a reparse point"
        $rootLink = Join-Path $case.Dir 'rootsym'
        (New-TestLink $rootLink (Join-Path $real 'root') 'DirSymlink') | Should -BeTrue
        (Get-ResolveThrown $rootLink 'x').GetType().FullName | Should -Be 'System.InvalidOperationException'
    }
}

Describe 'Open-CtsPinnedFile: result' {
    BeforeAll {
        $script:Case = New-Case
        $script:FilePath = Join-Path $script:Case.Root 'sub\f.txt'
        New-TestFile $script:FilePath $script:Bytes
        $script:ExpectedSha = Get-ReferenceSha256 $script:Bytes
    }
    It 'returns the bytes, length, lower-case SHA-256, identity and a read-only stream for a path' {
        $f = Open-Pinned @{ Path = $script:FilePath }
        try {
            $f.PSObject.TypeNames | Should -Contain 'CtsReliability.PinnedFile'
            $f.Path | Should -BeExactly $script:FilePath
            $f.FinalPath | Should -Be $script:FilePath
            $f.Length | Should -Be $script:Bytes.Length
            $f.Length | Should -BeOfType [long]
            $f.Sha256 | Should -BeExactly $script:ExpectedSha
            $f.Sha256 | Should -MatchExactly '^[0-9a-f]{64}$'
            , $f.Bytes | Should -BeOfType [byte[]]
            [System.BitConverter]::ToString($f.Bytes) | Should -Be ([System.BitConverter]::ToString($script:Bytes))
            $f.Identity | Should -Not -BeNullOrEmpty
            $f.Stream | Should -BeOfType [System.IO.FileStream]
            $f.Stream.CanRead | Should -BeTrue
            $f.Stream.CanWrite | Should -BeFalse
            (Get-ReferenceSha256 $f.Bytes) | Should -BeExactly $f.Sha256
        }
        finally { Close-Pinned $f }
    }
    It 'returns the same result through Root and RelativePath' {
        $f = Open-Pinned @{ Root = $script:Case.Root; RelativePath = 'sub\f.txt' }
        try {
            $f.Path | Should -BeExactly $script:FilePath
            $f.Sha256 | Should -BeExactly $script:ExpectedSha
            $f.Length | Should -Be $script:Bytes.Length
        }
        finally { Close-Pinned $f }
    }
    It 'accepts a lower-case drive letter in the path (the final path is compared without regard to case)' {
        $lower = $script:FilePath.Substring(0, 1).ToLowerInvariant() + $script:FilePath.Substring(1)
        $f = Open-Pinned @{ Path = $lower }
        try { $f.Sha256 | Should -BeExactly $script:ExpectedSha; $f.Path | Should -BeExactly $lower }
        finally { Close-Pinned $f }
    }
    It 'gives the same Identity for two opens of one file and a different Identity for another file' {
        $other = Join-Path $script:Case.Root 'sub\other.txt'
        New-TestFile $other ([byte[]](1, 2, 3))
        $a = $b = $c = $null
        try {
            $a = Open-Pinned @{ Path = $script:FilePath }
            $b = Open-Pinned @{ Path = $script:FilePath }
            $c = Open-Pinned @{ Path = $other }
            $a.Identity | Should -BeExactly $b.Identity
            $a.Identity | Should -Not -BeExactly $c.Identity
        }
        finally { Close-Pinned $a; Close-Pinned $b; Close-Pinned $c }
    }
    It 'pins a zero-length file with the empty digest' {
        $empty = Join-Path $script:Case.Root 'empty.bin'
        New-TestFile $empty ([byte[]]@())
        $f = Open-Pinned @{ Path = $empty }
        try {
            $f.Length | Should -Be 0
            $f.Bytes.Length | Should -Be 0
            $f.Sha256 | Should -BeExactly 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
        }
        finally { Close-Pinned $f }
    }
    It 'pins a file larger than the stream buffer and hashes every byte' {
        $big = Join-Path $script:Case.Root 'big.bin'
        $bytes = [byte[]]::new(1048576 + 17)
        [System.Random]::new(5).NextBytes($bytes)
        New-TestFile $big $bytes
        $f = Open-Pinned @{ Path = $big }
        try {
            $f.Length | Should -Be $bytes.Length
            $f.Sha256 | Should -BeExactly (Get-ReferenceSha256 $bytes)
        }
        finally { Close-Pinned $f }
    }
    It 'rejects a path that is not an absolute canonical local path: <Path>' -ForEach @(
        @{ Path = 'sub\f.txt' }, @{ Path = 'C:f.txt' }, @{ Path = '\\server\share\f.txt' }, @{ Path = '\\?\C:\Windows\win.ini' }, @{ Path = 'C:\Windows\..\Windows\win.ini' }
        @{ Path = 'C:\Windows\win.ini:stream' }, @{ Path = 'C:\Windows\CON' }, @{ Path = 'C:\PROGRA~1\x.txt' }, @{ Path = 'C:/Windows/win.ini' }
    ) {
        $ex = Get-OpenThrown @{ Path = $Path }
        $ex | Should -Not -BeNullOrEmpty
        $ex.GetType().FullName | Should -Be 'System.ArgumentException'
    }
    It 'rejects a RelativePath that escapes Root (<Relative>) and opens nothing' -ForEach @(
        @{ Relative = '..\outside.txt' }, @{ Relative = 'C:\Windows\win.ini' }, @{ Relative = 'sub\f.txt:stream' }, @{ Relative = 'C:foo' }
    ) {
        (Get-OpenThrown @{ Root = $script:Case.Root; RelativePath = $Relative }).GetType().FullName | Should -Be 'System.ArgumentException'
    }
    It 'refuses a missing file and a directory, and leaves no handle' {
        Get-OpenThrown @{ Path = (Join-Path $script:Case.Root 'sub\nope.txt') } | Should -Not -BeNullOrEmpty
        Get-OpenThrown @{ Path = (Join-Path $script:Case.Root 'sub') } | Should -Not -BeNullOrEmpty
        Assert-Released $script:FilePath
    }
    It 'rejects -MaxBytes 0 and a path combined with a root' {
        { Invoke-InLab { param($p) Open-CtsPinnedFile -Path $p -MaxBytes 0 } @(, $script:FilePath) } | Should -Throw
        { Invoke-InLab { param($p, $r) Open-CtsPinnedFile -Path $p -Root $r -RelativePath 'x' } @($script:FilePath, $script:Case.Root) } | Should -Throw
        Assert-Released $script:FilePath
    }
}

Describe 'Open-CtsPinnedFile: approval digest, size limit and release on failure' {
    BeforeAll {
        $script:Case = New-Case
        $script:FilePath = Join-Path $script:Case.Root 'approved.bin'
        New-TestFile $script:FilePath $script:Bytes
        $script:ExpectedSha = Get-ReferenceSha256 $script:Bytes
    }
    It 'accepts a matching ExpectedSha256 in lower and in upper case' {
        foreach ($digest in $script:ExpectedSha, $script:ExpectedSha.ToUpperInvariant()) {
            $f = Open-Pinned @{ Path = $script:FilePath; ExpectedSha256 = $digest }
            try { $f.Sha256 | Should -BeExactly $script:ExpectedSha } finally { Close-Pinned $f }
        }
    }
    It 'throws InvalidOperationException on a digest mismatch, names both digests, and releases the handle' {
        $wrong = '0' * 64
        $ex = Get-OpenThrown @{ Path = $script:FilePath; ExpectedSha256 = $wrong }
        $ex.GetType().FullName | Should -Be 'System.InvalidOperationException'
        $ex.Message | Should -Match $script:ExpectedSha
        $ex.Message | Should -Match $wrong
        Assert-Released $script:FilePath
    }
    It 'rejects a malformed ExpectedSha256 (<Value>) with ArgumentException before opening' -ForEach @(
        @{ Value = '' }, @{ Value = 'abc' }, @{ Value = ('a' * 63) }, @{ Value = ('a' * 65) }, @{ Value = ('g' * 64) }, @{ Value = (' ' + 'a' * 63) }
    ) {
        $ex = Get-OpenThrown @{ Path = $script:FilePath; ExpectedSha256 = $Value }
        $ex.GetType().FullName | Should -Be 'System.ArgumentException'
        Assert-Released $script:FilePath
    }
    It 'applies MaxBytes inclusively: a file of exactly MaxBytes opens, one byte more throws, and the handle is released' {
        $length = $script:Bytes.Length
        $f = Open-Pinned @{ Path = $script:FilePath; MaxBytes = $length }
        try { $f.Length | Should -Be $length } finally { Close-Pinned $f }
        $ex = Get-OpenThrown @{ Path = $script:FilePath; MaxBytes = ($length - 1) }
        $ex.GetType().FullName | Should -Be 'System.InvalidOperationException'
        $ex.Message | Should -Match 'larger than'
        Assert-Released $script:FilePath
    }
    It 'refuses a file one byte over the 64 MiB default without reading it, and releases the handle' {
        $path = Join-Path $script:Case.Root 'huge.bin'
        $stream = [System.IO.File]::Create($path)
        try { $stream.SetLength(64MB + 1) } finally { $stream.Dispose() }
        try {
            $ex = Get-OpenThrown @{ Path = $path }
            $ex.GetType().FullName | Should -Be 'System.InvalidOperationException'
            $ex.Message | Should -Match 'larger than 67108864 bytes'
            Assert-Released $path
        }
        finally { Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue }
    }
    It 'refuses a file that a writer holds open (IOException) and succeeds once the writer closes' {
        $writer = [System.IO.File]::Open($script:FilePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite)
        try {
            $ex = Get-ThrownRoot { param($p) $null = Open-CtsPinnedFile -Path $p } @(, $script:FilePath)
            $ex | Should -BeOfType [System.IO.IOException]
        }
        finally { $writer.Dispose() }
        $f = Open-Pinned @{ Path = $script:FilePath }
        try { $f.Sha256 | Should -BeExactly $script:ExpectedSha } finally { Close-Pinned $f }
    }
    It 'refuses a leaf symbolic link and a link that resolves elsewhere, and leaves the target unlocked' {
        $case = New-Case
        $target = Join-Path $case.Outside 'target.bin'
        New-TestFile $target $script:Bytes
        if (-not (New-TestLink (Join-Path $case.Root 'leaf.bin') $target 'FileSymlink')) { Set-ItResult -Skipped -Because 'symbolic links cannot be created in this session'; return }
        $ex = Get-OpenThrown @{ Root = $case.Root; RelativePath = 'leaf.bin' }
        $ex.GetType().FullName | Should -Be 'System.InvalidOperationException'
        (Get-OpenThrown @{ Path = (Join-Path $case.Root 'leaf.bin') }).GetType().FullName | Should -Be 'System.InvalidOperationException'
        Assert-Released $target
    }
    It 'refuses a file reached through a junction (below Root, and at an ancestor of the path) and leaves the target unlocked' {
        $case = New-Case
        $target = Join-Path $case.Outside 'target.bin'
        New-TestFile $target $script:Bytes
        (New-TestLink (Join-Path $case.Root 'link') $case.Outside 'Junction') | Should -BeTrue
        $below = Get-OpenThrown @{ Root = $case.Root; RelativePath = 'link\target.bin' }
        $below.GetType().FullName | Should -Be 'System.InvalidOperationException'
        $byPath = Get-OpenThrown @{ Path = (Join-Path $case.Root 'link\target.bin') }
        $byPath.GetType().FullName | Should -Be 'System.InvalidOperationException'
        Assert-Released $target
    }
    It 'refuses a path whose ancestor above the file is a junction, with the ancestor message' {
        $case = New-Case
        $real = Join-Path $case.Dir 'real'
        New-TestFile (Join-Path $real 'sub\f.bin') $script:Bytes
        (New-TestLink (Join-Path $case.Dir 'anc') $real 'Junction') | Should -BeTrue
        $ex = Get-OpenThrown @{ Path = (Join-Path $case.Dir 'anc\sub\f.bin') }
        $ex.GetType().FullName | Should -Be 'System.InvalidOperationException'
        $ex.Message | Should -Match "ancestor directory '.*' is a reparse point"
        $contained = Get-OpenThrown @{ Root = (Join-Path $case.Dir 'anc\sub'); RelativePath = 'f.bin' }
        $contained.GetType().FullName | Should -Be 'System.InvalidOperationException'
        Assert-Released (Join-Path $real 'sub\f.bin')
    }
    It 'refuses a file whose handle resolves to another final path (a subst alias) and releases the handle' {
        $case = New-Case
        $file = Join-Path $case.Root 'sub\f.bin'
        New-TestFile $file $script:Bytes
        $used = [System.IO.DriveInfo]::GetDrives() | ForEach-Object { $_.Name.Substring(0, 1).ToUpperInvariant() }
        $letter = [string[]][char[]](90..68) | Where-Object { $used -notcontains $_ } | Select-Object -First 1
        if (-not $letter) { Set-ItResult -Skipped -Because 'no free drive letter'; return }
        $null = & subst.exe "${letter}:" $case.Root 2>&1
        if ($LASTEXITCODE -ne 0) { Set-ItResult -Skipped -Because 'subst could not create a drive'; return }
        try {
            $ex = Get-OpenThrown @{ Path = "${letter}:\sub\f.bin" }
            $ex | Should -Not -BeNullOrEmpty
            $ex.GetType().FullName | Should -Be 'System.InvalidOperationException'
            $ex.Message | Should -Match 'resolves to'
            Assert-Released $file
        }
        finally {
            $null = & subst.exe "${letter}:" /d 2>&1
            $removeExit = $LASTEXITCODE
            if ($removeExit -ne 0) { Write-Warning "subst ${letter}: /d failed with exit code $removeExit; remove the drive mapping by hand." }
        }
        $removeExit | Should -Be 0 -Because "the test must not leave the ${letter}: mapping behind"
    }
}

Describe 'Open-CtsPinnedFile: the pin blocks writers, deleters and renamers' {
    BeforeAll {
        $script:Case = New-Case
        $script:Dir = Join-Path $script:Case.Root 'held'
        $script:FilePath = Join-Path $script:Dir 'f.bin'
        $script:OtherPath = Join-Path $script:Case.Root 'other.bin'
        $script:Original = [System.Text.Encoding]::ASCII.GetBytes('original content that must not change')
        New-TestFile $script:FilePath $script:Original
        New-TestFile $script:OtherPath ([System.Text.Encoding]::ASCII.GetBytes('replacement content'))
        $script:Held = Open-Pinned @{ Path = $script:FilePath }
    }
    AfterAll { Close-Pinned $script:Held }
    It 'blocks a writer: <Name>' -ForEach @(
        @{ Name = 'open for write, share ReadWrite'; Mode = 'Open'; Access = 'Write'; Share = 'ReadWrite' }
        @{ Name = 'open for write, share Read'; Mode = 'Open'; Access = 'Write'; Share = 'Read' }
        @{ Name = 'open for write, share None'; Mode = 'Open'; Access = 'Write'; Share = 'None' }
        @{ Name = 'open for read and write'; Mode = 'Open'; Access = 'ReadWrite'; Share = 'ReadWrite' }
        @{ Name = 'append'; Mode = 'Append'; Access = 'Write'; Share = 'Read' }
        @{ Name = 'truncate'; Mode = 'Truncate'; Access = 'Write'; Share = 'ReadWrite' }
        @{ Name = 'create (overwrite)'; Mode = 'Create'; Access = 'Write'; Share = 'ReadWrite' }
        @{ Name = 'open for read, share None'; Mode = 'Open'; Access = 'Read'; Share = 'None' }
    ) {
        $thrown = $null
        try { [System.IO.File]::Open($script:FilePath, $Mode, $Access, $Share).Dispose() } catch { $thrown = $_.Exception }
        $thrown | Should -Not -BeNullOrEmpty
        $root = $thrown; while ($root.InnerException) { $root = $root.InnerException }
        $root | Should -BeOfType [System.IO.IOException]
        ($root.HResult -band 0xFFFF) | Should -Be 32 -Because 'ERROR_SHARING_VIOLATION'
    }
    It 'blocks Set-Content and WriteAllBytes' {
        { [System.IO.File]::WriteAllBytes($script:FilePath, [byte[]](1, 2, 3)) } | Should -Throw
        { Set-Content -LiteralPath $script:FilePath -Value 'x' -ErrorAction Stop } | Should -Throw
    }
    It 'blocks deleting the file' {
        { [System.IO.File]::Delete($script:FilePath) } | Should -Throw
        { Remove-Item -LiteralPath $script:FilePath -Force -ErrorAction Stop } | Should -Throw
        Test-Path -LiteralPath $script:FilePath | Should -BeTrue
    }
    It 'blocks renaming the file and replacing it with another file' {
        { [System.IO.File]::Move($script:FilePath, (Join-Path $script:Dir 'renamed.bin')) } | Should -Throw
        { Move-Item -LiteralPath $script:FilePath -Destination (Join-Path $script:Dir 'moved.bin') -ErrorAction Stop } | Should -Throw
        { Move-Item -LiteralPath $script:OtherPath -Destination $script:FilePath -Force -ErrorAction Stop } | Should -Throw
        { Copy-Item -LiteralPath $script:OtherPath -Destination $script:FilePath -Force -ErrorAction Stop } | Should -Throw
        { [System.IO.File]::Replace($script:OtherPath, $script:FilePath, $null) } | Should -Throw
        Test-Path -LiteralPath (Join-Path $script:Dir 'renamed.bin') | Should -BeFalse
        Test-Path -LiteralPath $script:OtherPath | Should -BeTrue
    }
    It 'blocks renaming and deleting the directory that holds the file, and the root above it' {
        { [System.IO.Directory]::Move($script:Dir, (Join-Path $script:Case.Root 'held2')) } | Should -Throw
        { Rename-Item -LiteralPath $script:Dir -NewName 'held3' -ErrorAction Stop } | Should -Throw
        { [System.IO.Directory]::Delete($script:Dir, $true) } | Should -Throw
        { [System.IO.Directory]::Move($script:Case.Root, (Join-Path $script:Case.Dir 'root2')) } | Should -Throw
        Test-Path -LiteralPath $script:FilePath | Should -BeTrue
    }
    It 'still verifies after every refused attempt: unchanged bytes on disk, Assert passes with and without -Rehash' {
        [System.BitConverter]::ToString([System.IO.File]::ReadAllBytes($script:FilePath)) | Should -Be ([System.BitConverter]::ToString($script:Original))
        { Invoke-InLab { param($f) Assert-CtsPinnedFile -File $f } @(, $script:Held) } | Should -Not -Throw
        { Invoke-InLab { param($f) Assert-CtsPinnedFile -File $f -Rehash } @(, $script:Held) } | Should -Not -Throw
        $script:Held.Sha256 | Should -BeExactly (Get-ReferenceSha256 $script:Original)
    }
    It 'allows readers: ReadAllBytes, a shared read open and a second pin all succeed' {
        [System.BitConverter]::ToString([System.IO.File]::ReadAllBytes($script:FilePath)) | Should -Be ([System.BitConverter]::ToString($script:Original))
        $reader = [System.IO.File]::Open($script:FilePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $reader.Dispose()
        $second = Open-Pinned @{ Path = $script:FilePath }
        try {
            $second.Sha256 | Should -BeExactly $script:Held.Sha256
            Close-Pinned $second
            { Invoke-InLab { param($f) Assert-CtsPinnedFile -File $f -Rehash } @(, $script:Held) } | Should -Not -Throw -Because 'closing a second pin does not release the first'
        }
        finally { Close-Pinned $second }
    }
}

Describe 'Assert-CtsPinnedFile, Close-CtsPinnedFile' {
    BeforeAll {
        $script:Case = New-Case
        $script:FileA = Join-Path $script:Case.Root 'a.bin'
        $script:FileB = Join-Path $script:Case.Root 'b.bin'
        New-TestFile $script:FileA ([System.Text.Encoding]::ASCII.GetBytes('contents of a'))
        New-TestFile $script:FileB ([System.Text.Encoding]::ASCII.GetBytes('contents of b!'))
        function Assert-Pinned($File, [switch]$Rehash) { Invoke-InLab { param($f, $r) if ($r) { Assert-CtsPinnedFile -File $f -Rehash } else { Assert-CtsPinnedFile -File $f } } @($File, [bool]$Rehash) }
        function Get-AssertThrown($File, [switch]$Rehash) { Get-Thrown { param($f, $r) if ($r) { Assert-CtsPinnedFile -File $f -Rehash } else { Assert-CtsPinnedFile -File $f } } @($File, [bool]$Rehash) }
    }
    BeforeEach {
        $script:A = Open-Pinned @{ Path = $script:FileA }
        $script:B = Open-Pinned @{ Path = $script:FileB }
    }
    AfterEach { Close-Pinned $script:A; Close-Pinned $script:B }
    It 'passes for an untouched pin, with and without -Rehash, and returns nothing' {
        Assert-Pinned $script:A | Should -BeNullOrEmpty
        Assert-Pinned $script:A -Rehash | Should -BeNullOrEmpty
    }
    It 'passes -Rehash after the stream position was moved (it re-reads from the start through the same handle)' {
        $null = $script:A.Stream.Seek(3, [System.IO.SeekOrigin]::Begin)
        { Assert-Pinned $script:A -Rehash } | Should -Not -Throw
        $null = $script:A.Stream.Seek(0, [System.IO.SeekOrigin]::End)
        { Assert-Pinned $script:A -Rehash } | Should -Not -Throw
    }
    It 'fails closed with InvalidOperationException when <Name> (a changed pin record)' -ForEach @(
        @{ Name = 'the identity differs'; Override = @{ Identity = '00-00-00' }; Rehash = $false }
        @{ Name = 'the identity is empty'; Override = @{ Identity = '' }; Rehash = $false }
        @{ Name = 'the recorded length is one more'; Override = @{ Length = [long]14 }; Rehash = $false }
        @{ Name = 'the recorded length is zero'; Override = @{ Length = [long]0 }; Rehash = $false }
        @{ Name = 'the recorded path is another file'; Override = @{ Path = 'OTHER' }; Rehash = $false }
        @{ Name = 'the recorded path is a deeper name'; Override = @{ Path = 'DEEPER' }; Rehash = $false }
        @{ Name = 'the recorded SHA-256 differs (with -Rehash)'; Override = @{ Sha256 = ('0' * 64) }; Rehash = $true }
        @{ Name = 'the exposed Bytes were tampered with (with -Rehash)'; Override = @{ Bytes = [byte[]](1, 2, 3) }; Rehash = $true }
        @{ Name = 'the exposed Bytes have the right length but another value (with -Rehash)'; Override = @{ Bytes = [System.Text.Encoding]::ASCII.GetBytes('contents of X') }; Rehash = $true }
    ) {
        $changes = @{}
        foreach ($key in $Override.Keys) {
            $value = $Override[$key]
            $changes[$key] = if ($value -is [string] -and $value -ceq 'OTHER') { $script:FileB } elseif ($value -is [string] -and $value -ceq 'DEEPER') { $script:FileA + '\x' } else { $value }
        }
        $tampered = Copy-Pinned $script:A $changes
        $ex = Get-AssertThrown $tampered -Rehash:$Rehash
        $ex | Should -Not -BeNullOrEmpty
        $ex.GetType().FullName | Should -Be 'System.InvalidOperationException'
        $ex.Message | Should -Match 'pinned file'
    }
    It 'fails closed when the handle belongs to another file (a grafted stream)' {
        $grafted = Copy-Pinned $script:A @{ Stream = $script:B.Stream }
        $ex = Get-AssertThrown $grafted
        $ex.GetType().FullName | Should -Be 'System.InvalidOperationException'
        (Get-AssertThrown $grafted -Rehash).GetType().FullName | Should -Be 'System.InvalidOperationException'
    }
    It 'does not depend on the case of the recorded path' {
        $recased = Copy-Pinned $script:A @{ Path = $script:FileA.ToUpperInvariant() }
        { Assert-Pinned $recased } | Should -Not -Throw
    }
    It 'fails closed for a closed pin, with and without -Rehash' {
        Close-Pinned $script:A
        (Get-AssertThrown $script:A).GetType().FullName | Should -Be 'System.InvalidOperationException'
        (Get-AssertThrown $script:A -Rehash).GetType().FullName | Should -Be 'System.InvalidOperationException'
    }
    It 'rejects an object that did not come from Open-CtsPinnedFile (ArgumentException) in Assert and Close' -ForEach @(
        @{ Thing = 'a string' }, @{ Thing = 'a plain object' }
    ) {
        $thing = if ($Thing -eq 'a string') { 'C:\x' } else { [pscustomobject]@{ Path = $script:FileA; Stream = $script:A.Stream } }
        (Get-AssertThrown $thing).GetType().FullName | Should -Be 'System.ArgumentException'
        (Get-Thrown { param($f) Close-CtsPinnedFile -File $f } @(, $thing)).GetType().FullName | Should -Be 'System.ArgumentException'
        $script:A.Stream.CanRead | Should -BeTrue -Because 'a rejected Close must not close anything'
    }
    It 'closes idempotently and releases the file: the stream is disposed, the file can be rewritten, renamed and deleted' {
        Close-Pinned $script:A
        Close-Pinned $script:A
        Close-Pinned $script:A
        $script:A.Stream.CanRead | Should -BeFalse
        Assert-Released $script:FileA
        [System.IO.File]::WriteAllBytes($script:FileA, [byte[]](9, 9))
        [System.IO.File]::Move($script:FileA, ($script:FileA + '.moved'))
        [System.IO.File]::Delete($script:FileA + '.moved')
        New-TestFile $script:FileA ([System.Text.Encoding]::ASCII.GetBytes('contents of a'))
    }
    It 'keeps another pin of the same file valid after one pin is closed twice' {
        $again = Open-Pinned @{ Path = $script:FileA }
        try {
            Close-Pinned $script:A
            Close-Pinned $script:A
            { Assert-Pinned $again -Rehash } | Should -Not -Throw
        }
        finally { Close-Pinned $again }
    }
}

Describe 'Open-CtsPinnedFile never opens the path a second time' {
    BeforeAll {
        $source = Join-Path $script:Root 'src\SafePath.ps1'
        $tokens = $null; $errors = $null
        $script:Ast = [System.Management.Automation.Language.Parser]::ParseFile($source, [ref]$tokens, [ref]$errors)
        $script:SourceText = [System.IO.File]::ReadAllText($source)
        $script:OpenText = ($script:Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Open-CtsPinnedFile' }, $true) | Select-Object -First 1).Extent.Text
    }
    It 'opens the file exactly once in the whole source, through one FileStream constructor' {
        $script:OpenText | Should -Not -BeNullOrEmpty
        ([regex]::Matches($script:SourceText, '\[System\.IO\.FileStream\]::new\(')).Count | Should -Be 1
        ([regex]::Matches($script:OpenText, '\[System\.IO\.FileStream\]::new\(')).Count | Should -Be 1
    }
    It 'contains no by-name read, copy or hash of a file: <Pattern>' -ForEach @(
        @{ Pattern = 'ReadAllBytes' }, @{ Pattern = 'ReadAllText' }, @{ Pattern = 'ReadAllLines' }, @{ Pattern = 'ReadLines' }, @{ Pattern = 'Get-Content' }, @{ Pattern = 'Get-FileHash' }
        @{ Pattern = 'OpenRead' }, @{ Pattern = '\[System\.IO\.File\]::Open' }, @{ Pattern = '\[IO\.File\]::Open' }, @{ Pattern = 'Copy-Item' }, @{ Pattern = 'Move-Item' }
        @{ Pattern = 'ComputeHash\(\s*\[System\.IO\.File' }, @{ Pattern = 'New-Object\s+System\.IO\.FileStream' }
    ) {
        $stripped = [regex]::Replace($script:SourceText, '(?s)<#.*?#>', '')
        $stripped = [regex]::Replace($stripped, '(?m)#.*$', '')
        [regex]::IsMatch($stripped, $Pattern) | Should -BeFalse
    }
    It 'reads the bytes and the digest through the pinned stream' {
        $script:OpenText | Should -Match 'Read-CtsPinnedStream -Stream \$stream'
        $script:OpenText | Should -Match 'Get-CtsBytesSha256 -Bytes \$bytes'
    }
}
