#Requires -Version 5.1

<#
.SYNOPSIS
    Offline regression tests for Read-StressTail and Get-ErrorKind/$abortCode in TestScripts\ctsTraffic_DuplexStress.ps1.

.DESCRIPTION
    Purpose:
        Standalone offline regression test suite for Read-StressTail, Get-ErrorKind,
        and $abortCode in TestScripts\ctsTraffic_DuplexStress.ps1. Dot-sources the
        target script with -WorkerLibrary and verifies:
        1. >64 KB multi-chunk UTF-16LE drain (Width = 2): drains a ~200 KB
           client-connections.log in one poll across multiple 64 KB chunks, including a
           line split across the 65,536-byte chunk boundary and a final
           "**** Time-limit of <N> reached ****" marker, leaving AtEnd=$true and
           Fragment='' (and empty idempotent re-poll).
        2. >64 KB multi-chunk ASCII drain (Width = 1): drains an ~80 KB stdout/stderr
           style log across the 65,536-byte boundary with AtEnd=$true and Fragment=''.
        3. Odd-byte UTF-16LE tail boundary (Width = 2): stops before an incomplete
           trailing 1-byte UTF-16 code unit with AtEnd=$false, then emits the completed
           line intact with AtEnd=$true once the completing byte arrives.
        4. Discriminating failure - true truncation: throws "Evidence stream truncated"
           when Tail.Offset exceeds stream length.
        5. Discriminating failure - single line > 8192 chars: allows an 8192-char
           unterminated line + newline completion, and throws "Evidence line exceeded
           the polling cap" when a single line exceeds 8192 characters.
        6. Missing file: returns zero lines and sets AtEnd=$true without error.
        7. 4 MiB per-call cap and resumption (Width = 1): caps a single Read-StressTail
           poll of a ~4.5 MiB ASCII log at 4,194,304 bytes (4 MiB) with AtEnd=$false and
           the split-line prefix buffered in Fragment, then drains the remaining ~0.5 MiB
           lines on the second poll in exact sequence with AtEnd=$true and Fragment=''.
        8. Get-ErrorKind and $abortCode in Failure mode ($Baseline = $false): accepts
           10060 (WSAETIMEDOUT) for RIOSend/RIOReceive failed (10060) as 'Anonymous'
           (preserving existing abort codes 995/10053/10054) and matches
           "failed with the error 10060: ..." against "^failed with the error ${abortCode}:\s".
        9. Get-ErrorKind in Baseline mode ($Baseline = $true): preserves strict
           Baseline enforcement by returning 'Unexpected' for 10060.
        10. Discriminating failure - non-abort error codes in Failure mode
            ($Baseline = $false): returns 'Unexpected' for 10061 (WSAECONNREFUSED),
            10014 (WSAEFAULT), and prefix lookalikes (100600), and rejects 10061 in
            "^failed with the error ${abortCode}:\s".

    Preconditions:
        - Windows PowerShell 5.1 (powershell.exe) or PowerShell 7+ (pwsh.exe) on
          Windows; completely offline (no ctsTraffic.exe, cdb.exe, Hyper-V VMs,
          elevation, or network access required).
        - Target script present at -StressScriptPath (default: sibling
          TestScripts\ctsTraffic_DuplexStress.ps1).
        - Write access to create and delete an ephemeral child directory under
          [IO.Path]::GetTempPath().

    Post-conditions:
        - Prints per-case PASS/FAIL lines and a summary line; exits 0 when all cases
          pass or 1 on any test failure (throws on missing target script).
        - Removes the ephemeral temporary fixture directory in a finally block; leaves
          no background processes, registry changes, or persistent files behind.
#>
[CmdletBinding()]
param(
    [string] $StressScriptPath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($StressScriptPath)) {
    $StressScriptPath = Join-Path $PSScriptRoot 'ctsTraffic_DuplexStress.ps1'
}
if (-not (Test-Path -LiteralPath $StressScriptPath -PathType Leaf)) {
    throw "Target script not found: $StressScriptPath"
}

. $StressScriptPath -WorkerLibrary

$passed = 0
$failed = 0

function Assert-True {
    param([bool] $Condition, [string] $Message)
    if (-not $Condition) { throw $Message }
}

function Assert-Equal {
    param($Expected, $Actual, [string] $Message)
    if ($Expected -ne $Actual) { throw "$Message (expected: '$Expected', actual: '$Actual')" }
}

function Assert-ThrowsLike {
    param([scriptblock] $Action, [string] $Pattern, [string] $Message)
    $threw = $false
    $errMsg = ''
    try {
        & $Action
    } catch {
        $threw = $true
        $errMsg = $_.Exception.Message
    }
    if (-not $threw) { throw "$Message (expected exception matching '$Pattern' but succeeded)" }
    if ($Pattern -and $errMsg -notmatch $Pattern) {
        throw "$Message (threw '$errMsg', expected pattern '$Pattern')"
    }
}

function Invoke-TestCase {
    param([string] $Name, [scriptblock] $Body)
    try {
        & $Body
        $script:passed++
        Write-Host "PASS $Name"
    } catch {
        $script:failed++
        Write-Host "FAIL $Name :: $($_.Exception.Message)"
    }
}

$utf16NoBom = [Text.UnicodeEncoding]::new($false, $false)
$ascii = [Text.Encoding]::ASCII
$tempDir = Join-Path ([IO.Path]::GetTempPath()) ("ctsTraffic_DuplexStressTest_" + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $tempDir

try {
    Invoke-TestCase 'ReadStressTail_MultiChunkUtf16DrainOver64KB' {
        $logPath = Join-Path $tempDir 'client-connections.log'
        $expectedLines = [System.Collections.Generic.List[string]]::new()
        $sb = [Text.StringBuilder]::new(220000)
        $byteCount = 0
        $idx = 0

        # Emit lines up to just before the 65,536-byte (32,768 UTF-16LE chars) boundary.
        while ($byteCount -lt 65480) {
            $line = ('conn-{0:D5}: 127.0.0.1:{1} -> 127.0.0.1:50000 [00000000-0000-0000-0000-{0:D12}] ok' -f $idx, (40000 + ($idx % 10000)))
            $raw = "$line`r`n"
            $nextBytes = $utf16NoBom.GetByteCount($raw)
            if (($byteCount + $nextBytes) -gt 65520) { break }
            $expectedLines.Add($line)
            [void]$sb.Append($raw)
            $byteCount += $nextBytes
            $idx++
        }

        # Craft a line that starts before byte 65,536 and finishes after byte 65,536.
        $boundaryLine = 'BOUNDARY-SPLIT-65536-' + ('B' * 64) + '-END'
        $boundaryRaw = "$boundaryLine`r`n"
        $boundaryStart = $byteCount
        $boundaryEnd = $byteCount + $utf16NoBom.GetByteCount($boundaryRaw)
        Assert-True ($boundaryStart -lt 65536 -and $boundaryEnd -gt 65536) `
            "Boundary line must straddle 65536 bytes (start=$boundaryStart, end=$boundaryEnd)"
        $expectedLines.Add($boundaryLine)
        [void]$sb.Append($boundaryRaw)
        $byteCount = $boundaryEnd

        # Continue past 195 KB so at least three 64 KB chunks are drained, then add the Time-limit marker.
        while ($byteCount -lt 200000) {
            $line = ('conn-{0:D5}: 127.0.0.1:{1} -> 127.0.0.1:50000 [00000000-0000-0000-0000-{0:D12}] ok' -f $idx, (40000 + ($idx % 10000)))
            $raw = "$line`r`n"
            $expectedLines.Add($line)
            [void]$sb.Append($raw)
            $byteCount += $utf16NoBom.GetByteCount($raw)
            $idx++
        }
        $limitLine = '**** Time-limit of 45000 reached ****'
        $limitRaw = "$limitLine`r`n"
        $expectedLines.Add($limitLine)
        [void]$sb.Append($limitRaw)
        $byteCount += $utf16NoBom.GetByteCount($limitRaw)

        $allBytes = $utf16NoBom.GetBytes($sb.ToString())
        Assert-Equal $byteCount $allBytes.Length 'UTF-16LE byte count mismatch'
        Assert-True ($allBytes.Length -gt 200000) 'Expected >200 KB fixture'
        [IO.File]::WriteAllBytes($logPath, $allBytes)

        $tail = @{ Offset = 0L; Fragment = ''; AtEnd = $false }
        $actualLines = @(Read-StressTail $logPath $tail ([Text.Encoding]::Unicode) 2)
        Assert-Equal $expectedLines.Count $actualLines.Count 'All lines must be drained in one poll'
        for ($i = 0; $i -lt $expectedLines.Count; $i++) {
            if ($actualLines[$i] -ne $expectedLines[$i]) {
                throw "Line $i mismatch: expected '$($expectedLines[$i])', actual '$($actualLines[$i])'"
            }
        }
        Assert-Equal ([long]$allBytes.Length) $tail.Offset 'Tail.Offset must match total UTF-16LE byte length'
        Assert-True $tail.AtEnd 'Tail.AtEnd must be $true after full drain'
        Assert-Equal '' $tail.Fragment 'Tail.Fragment must be empty after trailing newline'

        # Re-polling at EOF should return no lines and keep AtEnd=$true.
        $repoll = @(Read-StressTail $logPath $tail ([Text.Encoding]::Unicode) 2)
        Assert-Equal 0 $repoll.Count 'Re-poll at EOF must emit zero lines'
        Assert-True $tail.AtEnd 'Re-poll at EOF must preserve AtEnd=$true'
        Assert-Equal ([long]$allBytes.Length) $tail.Offset 'Re-poll at EOF must preserve Offset'
    }

    Invoke-TestCase 'ReadStressTail_MultiChunkAsciiDrainOver64KB' {
        $logPath = Join-Path $tempDir 'client-stdout.log'
        $expectedLines = [System.Collections.Generic.List[string]]::new()
        $sb = [Text.StringBuilder]::new(85000)
        $idx = 0
        while ($sb.Length -lt 80000) {
            $line = ('stdout-{0:D5}: ModLoad / progress record payload padding 0123456789abcdef' -f $idx)
            $expectedLines.Add($line)
            [void]$sb.Append("$line`r`n")
            $idx++
        }
        $allBytes = $ascii.GetBytes($sb.ToString())
        Assert-True ($allBytes.Length -gt 80000) 'Expected >80 KB ASCII fixture'
        [IO.File]::WriteAllBytes($logPath, $allBytes)

        $tail = @{ Offset = 0L; Fragment = ''; AtEnd = $false }
        $actualLines = @(Read-StressTail $logPath $tail $ascii 1)
        Assert-Equal $expectedLines.Count $actualLines.Count 'All ASCII lines must drain in one poll'
        Assert-Equal $expectedLines[0] $actualLines[0] 'First ASCII line mismatch'
        Assert-Equal $expectedLines[$expectedLines.Count - 1] $actualLines[$actualLines.Count - 1] 'Last ASCII line mismatch'
        Assert-Equal ([long]$allBytes.Length) $tail.Offset 'Tail.Offset must match ASCII byte length'
        Assert-True $tail.AtEnd 'Tail.AtEnd must be $true for ASCII drain'
        Assert-Equal '' $tail.Fragment 'Tail.Fragment must be empty for ASCII drain'
    }

    Invoke-TestCase 'ReadStressTail_OddByteUtf16BoundaryWaitsThenCompletes' {
        $logPath = Join-Path $tempDir 'odd-tail-connections.log'
        $bytes1 = $utf16NoBom.GetBytes("first-complete-line`r`n")
        $bytes2 = $utf16NoBom.GetBytes("second-split-line`r`n")

        # Write line 1 plus 3 bytes of line 2 (1 complete UTF-16LE code unit + 1 incomplete byte).
        $partial = New-Object byte[] ($bytes1.Length + 3)
        [Array]::Copy($bytes1, 0, $partial, 0, $bytes1.Length)
        [Array]::Copy($bytes2, 0, $partial, $bytes1.Length, 3)
        [IO.File]::WriteAllBytes($logPath, $partial)

        $tail = @{ Offset = 0L; Fragment = ''; AtEnd = $true }
        $firstRead = @(Read-StressTail $logPath $tail ([Text.Encoding]::Unicode) 2)
        Assert-Equal 1 $firstRead.Count 'Should emit only the completed first line'
        Assert-Equal 'first-complete-line' $firstRead[0] 'First line content mismatch'
        Assert-True (-not $tail.AtEnd) 'Odd trailing UTF-16 byte must leave AtEnd=$false'
        Assert-Equal ([long]($bytes1.Length + 2)) $tail.Offset 'Offset must advance only to Width=2 boundary'
        Assert-Equal 's' $tail.Fragment 'Completed first char of partial second line must remain buffered'

        # Append the remaining bytes completing the split code unit and line 2.
        $complete = New-Object byte[] ($bytes1.Length + $bytes2.Length)
        [Array]::Copy($bytes1, 0, $complete, 0, $bytes1.Length)
        [Array]::Copy($bytes2, 0, $complete, $bytes1.Length, $bytes2.Length)
        [IO.File]::WriteAllBytes($logPath, $complete)

        $secondRead = @(Read-StressTail $logPath $tail ([Text.Encoding]::Unicode) 2)
        Assert-Equal 1 $secondRead.Count 'Should emit the completed second line'
        Assert-Equal 'second-split-line' $secondRead[0] 'Second line content must reassemble cleanly'
        Assert-True $tail.AtEnd 'Completing the odd byte must set AtEnd=$true'
        Assert-Equal '' $tail.Fragment 'Fragment must be empty after second line completes'
        Assert-Equal ([long]$complete.Length) $tail.Offset 'Offset must reach complete file length'
    }

    Invoke-TestCase 'ReadStressTail_ThrowsOnTrueTruncation' {
        $logPath = Join-Path $tempDir 'truncated-connections.log'
        [IO.File]::WriteAllBytes($logPath, $utf16NoBom.GetBytes("short-log`r`n"))

        $tail = @{ Offset = 100L; Fragment = ''; AtEnd = $false }
        Assert-ThrowsLike {
            $null = Read-StressTail $logPath $tail ([Text.Encoding]::Unicode) 2
        } '^Evidence stream truncated:\s' 'Offset past EOF must throw Evidence stream truncated'
    }

    Invoke-TestCase 'ReadStressTail_Enforces8192CharLineCap' {
        $boundaryPath = Join-Path $tempDir 'cap-boundary.log'
        $exact8192 = 'A' * 8192
        [IO.File]::WriteAllBytes($boundaryPath, $utf16NoBom.GetBytes($exact8192))

        $tailBoundary = @{ Offset = 0L; Fragment = ''; AtEnd = $false }
        $preNewline = @(Read-StressTail $boundaryPath $tailBoundary ([Text.Encoding]::Unicode) 2)
        Assert-Equal 0 $preNewline.Count 'Unterminated 8192-char line should buffer without throwing'
        Assert-Equal 8192 $tailBoundary.Fragment.Length 'Fragment length at exact cap should be 8192'
        Assert-True $tailBoundary.AtEnd 'AtEnd should be $true at 8192 boundary'

        [IO.File]::WriteAllBytes($boundaryPath, $utf16NoBom.GetBytes("$exact8192`r`n"))
        $postNewline = @(Read-StressTail $boundaryPath $tailBoundary ([Text.Encoding]::Unicode) 2)
        Assert-Equal 1 $postNewline.Count '8192-char line should emit once newline arrives'
        Assert-Equal $exact8192 $postNewline[0] '8192-char line content mismatch'

        $overCapPath = Join-Path $tempDir 'cap-exceeded.log'
        [IO.File]::WriteAllBytes($overCapPath, $utf16NoBom.GetBytes('X' * 8193))
        $tailOver = @{ Offset = 0L; Fragment = ''; AtEnd = $false }
        Assert-ThrowsLike {
            $null = Read-StressTail $overCapPath $tailOver ([Text.Encoding]::Unicode) 2
        } '^Evidence line exceeded the polling cap:\s' 'Single line > 8192 chars must throw Evidence line exceeded the polling cap'
    }

    Invoke-TestCase 'ReadStressTail_MissingFileReturnsEmptyAndAtEndTrue' {
        $missingPath = Join-Path $tempDir 'missing-connections.log'
        $tail = @{ Offset = 0L; Fragment = ''; AtEnd = $false }
        $lines = @(Read-StressTail $missingPath $tail ([Text.Encoding]::Unicode) 2)
        Assert-Equal 0 $lines.Count 'Missing file must emit zero lines'
        Assert-True $tail.AtEnd 'Missing file must set AtEnd=$true'
        Assert-Equal 0L $tail.Offset 'Missing file must leave Offset=0'
        Assert-Equal '' $tail.Fragment 'Missing file must leave Fragment empty'
    }

    Invoke-TestCase 'ReadStressTail_CapsPerCallAt4MiBAndResumesOnNextPoll' {
        $logPath = Join-Path $tempDir 'capped-stdout.log'
        $expectedLines = [System.Collections.Generic.List[string]]::new()
        $sb = [Text.StringBuilder]::new(4800000)
        $idx = 0
        $capBytes = 4194304L
        $targetBytes = 4718592L

        while ($sb.Length -lt ($capBytes - 80)) {
            $line = ('cap-{0:D6}: ModLoad / progress record payload 0123456789abcdef0123456789' -f $idx)
            $raw = "$line`r`n"
            if (($sb.Length + $raw.Length) -gt ($capBytes - 16)) { break }
            $expectedLines.Add($line)
            [void]$sb.Append($raw)
            $idx++
        }

        $splitIndex = $expectedLines.Count
        $splitLineStart = $sb.Length
        $prefixLength = [int]($capBytes - $splitLineStart)
        Assert-True ($prefixLength -gt 0 -and $prefixLength -lt 128) `
            "Expected split prefix length in (0, 128), actual=$prefixLength"
        $boundaryPrefix = ('CAP4MIB-' + ('P' * $prefixLength)).Substring(0, $prefixLength)
        $boundarySuffix = '-AFTER4MIB-END'
        $boundaryLine = $boundaryPrefix + $boundarySuffix
        $boundaryRaw = "$boundaryLine`r`n"
        Assert-True (($splitLineStart -lt $capBytes) -and (($splitLineStart + $boundaryRaw.Length) -gt $capBytes)) `
            "Boundary line must straddle $capBytes bytes"
        $expectedLines.Add($boundaryLine)
        [void]$sb.Append($boundaryRaw)

        while ($sb.Length -lt $targetBytes) {
            $line = ('cap-{0:D6}: ModLoad / progress record payload 0123456789abcdef0123456789' -f $idx)
            $expectedLines.Add($line)
            [void]$sb.Append("$line`r`n")
            $idx++
        }

        $allBytes = $ascii.GetBytes($sb.ToString())
        Assert-True ($allBytes.Length -ge $targetBytes) 'Expected ~4.5 MiB ASCII fixture'
        [IO.File]::WriteAllBytes($logPath, $allBytes)

        $tail = @{ Offset = 0L; Fragment = ''; AtEnd = $false }
        $firstRead = @(Read-StressTail $logPath $tail $ascii 1)
        Assert-Equal $splitIndex $firstRead.Count 'First poll must emit only complete lines within the 4 MiB budget'
        Assert-Equal $capBytes $tail.Offset 'First poll must cap Tail.Offset at 4,194,304 bytes'
        Assert-True (-not $tail.AtEnd) 'First poll must leave Tail.AtEnd=$false when >4 MiB remains'
        Assert-Equal $boundaryPrefix $tail.Fragment 'Partial line at 4 MiB boundary must remain buffered in Tail.Fragment'
        for ($i = 0; $i -lt $splitIndex; $i++) {
            if ($firstRead[$i] -ne $expectedLines[$i]) {
                throw "First poll line $i mismatch: expected '$($expectedLines[$i])', actual '$($firstRead[$i])'"
            }
        }

        $secondRead = @(Read-StressTail $logPath $tail $ascii 1)
        $expectedSecondCount = $expectedLines.Count - $splitIndex
        Assert-Equal $expectedSecondCount $secondRead.Count 'Second poll must drain all remaining lines without loss or duplication'
        Assert-Equal ([long]$allBytes.Length) $tail.Offset 'Second poll must advance Tail.Offset to EOF'
        Assert-True $tail.AtEnd 'Second poll must set Tail.AtEnd=$true'
        Assert-Equal '' $tail.Fragment 'Second poll must leave Tail.Fragment empty'
        for ($j = 0; $j -lt $expectedSecondCount; $j++) {
            $expectedIdx = $splitIndex + $j
            if ($secondRead[$j] -ne $expectedLines[$expectedIdx]) {
                throw "Second poll line $j (global $expectedIdx) mismatch: expected '$($expectedLines[$expectedIdx])', actual '$($secondRead[$j])'"
            }
        }
    }

    Invoke-TestCase 'GetErrorKind_Accepts10060InFailureMode' {
        $case = $matrix[0]
        Assert-Equal 'Anonymous' (Get-ErrorKind '[31.159] RIOSend failed (10060) [ctsIoPatternProtocolError]' $case $false) `
            'RIOSend failed (10060) must classify as Anonymous in Failure mode'
        Assert-Equal 'Anonymous' (Get-ErrorKind '[31.159] RIOReceive failed (10060)' $case $false) `
            'RIOReceive failed (10060) must classify as Anonymous in Failure mode'
        foreach ($existingCode in '995', '10053', '10054') {
            Assert-Equal 'Anonymous' (Get-ErrorKind "[12.345] RIOSend failed ($existingCode)" $case $false) `
                "Existing abort code $existingCode must remain Anonymous in Failure mode"
        }
        Assert-True ('failed with the error 10060: WSAETIMEDOUT' -match "^failed with the error ${abortCode}:\s") `
            'Connection error pattern must match failed with the error 10060:'
    }

    Invoke-TestCase 'GetErrorKind_Rejects10060InBaselineMode' {
        $case = $matrix[0]
        Assert-Equal 'Unexpected' (Get-ErrorKind '[31.159] RIOSend failed (10060) [ctsIoPatternProtocolError]' $case $true) `
            'Baseline mode must reject RIOSend failed (10060) as Unexpected'
        Assert-Equal 'Unexpected' (Get-ErrorKind '[31.159] RIOReceive failed (10060)' $case $true) `
            'Baseline mode must reject RIOReceive failed (10060) as Unexpected'
    }

    Invoke-TestCase 'GetErrorKind_RejectsNonAbortCodesInFailureMode' {
        $case = $matrix[0]
        Assert-Equal 'Unexpected' (Get-ErrorKind '[31.159] RIOSend failed (10061) [WSAECONNREFUSED]' $case $false) `
            'WSAECONNREFUSED (10061) must classify as Unexpected even in Failure mode'
        Assert-Equal 'Unexpected' (Get-ErrorKind '[31.159] RIOReceive failed (10014)' $case $false) `
            'WSAEFAULT (10014) must classify as Unexpected even in Failure mode'
        Assert-Equal 'Unexpected' (Get-ErrorKind '[31.159] RIOSend failed (100600)' $case $false) `
            'Prefix-matching code 100600 must classify as Unexpected'
        Assert-True ('failed with the error 10061: Connection refused' -notmatch "^failed with the error ${abortCode}:\s") `
            'Connection error pattern must reject non-abort code 10061'
    }
}
finally {
    if (Test-Path -LiteralPath $tempDir) {
        Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "Summary: $passed passed, $failed failed ($($passed + $failed) total)"
if ($failed -gt 0) { exit 1 }
exit 0
