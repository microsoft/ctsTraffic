<#
Purpose:
    Dot-sourced helper library loaded by CtsReliability.psm1 to read captured
    ctsTraffic TCP stdout, connection CSV, and status CSV files on the host
    without starting processes or modifying evidence artifacts. Exports
    Get-CtsTrafficTcpSummary, Get-CtsTrafficTcpConnectionResults, and
    Get-CtsTrafficTcpStatus via CtsReliability.psm1; Read-CtsTrafficBoundedLine,
    Initialize-CtsTrafficBoundedLineReader, and
    Initialize-CtsTrafficTcpSummaryReader remain internal to the module.

Preconditions:
    - Windows PowerShell 5.1 or PowerShell 7+ on Windows under
      Set-StrictMode -Version Latest with Add-Type C# compilation available
      on first read invocation.
    - Target artifact file exists at -Path and does not exceed -MaxArtifactBytes
      (default 256 MiB) or -MaxLineChars per line.

Post-conditions:
    - Lazily compiles CtsTrafficBoundedLineReader and CtsTrafficTcpSummaryReader
      on first call without executing I/O or starting processes on dot-source.
    - Returns structured summary/count/status objects or throws on missing
      files, non-positive bounds, oversized files/lines, or malformed CSV
      headers/records; disposes StreamReader instances in finally blocks and
      leaves no files or processes modified.
#>

function Initialize-CtsTrafficBoundedLineReader {
    if (-not ('CtsTrafficBoundedLineReader' -as [type])) {
        Add-Type -Language CSharp -ErrorAction Stop -TypeDefinition @'
using System;
using System.IO;
using System.Text;

public sealed class CtsTrafficBoundedLineResult
{
    public string Line { get; set; }
    public bool TooLong { get; set; }
    public bool Eof { get; set; }
}

public static class CtsTrafficBoundedLineReader
{
    public static CtsTrafficBoundedLineResult ReadLine(TextReader reader, int maxChars)
    {
        if (reader == null)
        {
            throw new ArgumentNullException("reader");
        }
        if (maxChars <= 0)
        {
            return new CtsTrafficBoundedLineResult { Eof = false, TooLong = true, Line = null };
        }

        int first = reader.Read();
        if (first < 0)
        {
            return new CtsTrafficBoundedLineResult { Eof = true, TooLong = false, Line = null };
        }
        if (first == 13)
        {
            if (reader.Peek() == 10)
            {
                reader.Read();
            }
            return new CtsTrafficBoundedLineResult { Eof = false, TooLong = false, Line = string.Empty };
        }
        if (first == 10)
        {
            return new CtsTrafficBoundedLineResult { Eof = false, TooLong = false, Line = string.Empty };
        }

        int capacity = maxChars < 256 ? maxChars : 256;
        var sb = new StringBuilder(capacity);
        sb.Append((char)first);
        int ch;
        while ((ch = reader.Read()) >= 0)
        {
            if (ch == 13)
            {
                if (reader.Peek() == 10)
                {
                    reader.Read();
                }
                return new CtsTrafficBoundedLineResult { Eof = false, TooLong = false, Line = sb.ToString() };
            }
            if (ch == 10)
            {
                return new CtsTrafficBoundedLineResult { Eof = false, TooLong = false, Line = sb.ToString() };
            }
            if (sb.Length >= maxChars)
            {
                return new CtsTrafficBoundedLineResult { Eof = false, TooLong = true, Line = null };
            }
            sb.Append((char)ch);
        }

        return new CtsTrafficBoundedLineResult { Eof = false, TooLong = false, Line = sb.ToString() };
    }
}
'@
    }
}

function Initialize-CtsTrafficTcpSummaryReader {
    if (-not ('CtsTrafficTcpSummaryReader' -as [type])) {
        Add-Type -Language CSharp -ErrorAction Stop -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;

public sealed class CtsTrafficTcpSummaryReadResult
{
    public bool TooLong { get; set; }
    public int HeaderCount { get; set; }
    public bool SawEnd { get; set; }
    public bool TooLarge { get; set; }
    public string Summary { get; set; }
}

public static class CtsTrafficTcpSummaryReader
{
    private static readonly Regex HeaderRegex = new Regex(
        @"^\s*Historic Connection Statistics \(all connections over the complete lifetime\)\s*$",
        RegexOptions.Compiled);

    private static readonly Regex EndRegex = new Regex(
        @"^\s*Total Time\s*:\s*-?\d+\s+ms\.\s*$",
        RegexOptions.Compiled);

    private static bool TryReadLine(TextReader reader, int maxChars, out string line, out bool eof)
    {
        line = null;
        eof = false;
        if (maxChars <= 0)
        {
            return false;
        }
        int first = reader.Read();
        if (first < 0)
        {
            eof = true;
            return true;
        }
        if (first == 13)
        {
            if (reader.Peek() == 10)
            {
                reader.Read();
            }
            line = string.Empty;
            return true;
        }
        if (first == 10)
        {
            line = string.Empty;
            return true;
        }
        int capacity = maxChars < 256 ? maxChars : 256;
        var sb = new StringBuilder(capacity);
        sb.Append((char)first);
        int ch;
        while ((ch = reader.Read()) >= 0)
        {
            if (ch == 13)
            {
                if (reader.Peek() == 10)
                {
                    reader.Read();
                }
                line = sb.ToString();
                return true;
            }
            if (ch == 10)
            {
                line = sb.ToString();
                return true;
            }
            if (sb.Length >= maxChars)
            {
                return false;
            }
            sb.Append((char)ch);
        }
        line = sb.ToString();
        return true;
    }

    public static CtsTrafficTcpSummaryReadResult ReadSummary(TextReader reader, int maxLineChars, int maxCaptureChars)
    {
        if (reader == null)
        {
            throw new ArgumentNullException("reader");
        }

        var lines = new List<string>();
        int headerCount = 0;
        bool capturing = false;
        bool sawEnd = false;
        bool tooLarge = false;
        long characters = 0;

        while (true)
        {
            string line;
            bool eof;
            if (!TryReadLine(reader, maxLineChars, out line, out eof))
            {
                return new CtsTrafficTcpSummaryReadResult
                {
                    TooLong = true,
                    HeaderCount = headerCount,
                    SawEnd = sawEnd,
                    TooLarge = tooLarge,
                    Summary = null
                };
            }
            if (eof)
            {
                break;
            }

            if (line.IndexOf("Historic Connection Statistics", StringComparison.Ordinal) >= 0 &&
                HeaderRegex.IsMatch(line))
            {
                headerCount++;
                if (headerCount == 1)
                {
                    capturing = true;
                }
            }

            if (!capturing)
            {
                continue;
            }

            characters += (long)line.Length + 2L;
            if (characters > (long)maxCaptureChars)
            {
                tooLarge = true;
                capturing = false;
                continue;
            }

            lines.Add(line);
            if (line.IndexOf("Total Time", StringComparison.Ordinal) >= 0 &&
                EndRegex.IsMatch(line))
            {
                sawEnd = true;
                capturing = false;
            }
        }

        string summary = headerCount == 1 ? string.Join(Environment.NewLine, lines.ToArray()) : null;
        return new CtsTrafficTcpSummaryReadResult
        {
            TooLong = false,
            HeaderCount = headerCount,
            SawEnd = sawEnd,
            TooLarge = tooLarge,
            Summary = summary
        };
    }
}
'@
    }
}

function Read-CtsTrafficBoundedLine {
    <#
    .SYNOPSIS
    Reads one line from a TextReader with a hard character limit per line.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.IO.TextReader]$Reader,
        [Parameter(Mandatory)][int]$MaxChars
    )

    Initialize-CtsTrafficBoundedLineReader
    $res = [CtsTrafficBoundedLineReader]::ReadLine($Reader, $MaxChars)
    return [pscustomobject]@{
        Eof     = $res.Eof
        TooLong = $res.TooLong
        Line    = $res.Line
    }
}

function Get-CtsTrafficTcpSummary {
    <#
    .SYNOPSIS
    Finds the final TCP summary in a captured ctsTraffic stdout file.
    .DESCRIPTION
    Returns the summary for display and reports whether its expected lines are
    present. This does not classify the run or replace the original stdout
    file and exit code. Multiple banners and truncated summaries are incomplete.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [long]$MaxArtifactBytes = 268435456L,
        [int]$MaxLineChars = 131072
    )

    if ($MaxArtifactBytes -le 0L) {
        throw "MaxArtifactBytes must be positive (got $MaxArtifactBytes)."
    }
    if ($MaxLineChars -le 0) {
        throw "MaxLineChars must be positive (got $MaxLineChars)."
    }
    if (-not [System.IO.File]::Exists($Path)) {
        throw [System.IO.FileNotFoundException]::new("Traffic output file not found: '$Path'.", $Path)
    }
    $fileLength = [System.IO.FileInfo]::new($Path).Length
    if ($fileLength -gt $MaxArtifactBytes) {
        throw "Traffic output file '$Path' size ($fileLength bytes) exceeds MaxArtifactBytes ($MaxArtifactBytes)."
    }

    Initialize-CtsTrafficTcpSummaryReader
    $reader = [System.IO.StreamReader]::new($Path, [System.Text.Encoding]::UTF8, $true)
    $parsed = $null
    try {
        $parsed = [CtsTrafficTcpSummaryReader]::ReadSummary($reader, $MaxLineChars, 65536)
    }
    finally {
        $reader.Dispose()
    }

    if ($parsed.TooLong) {
        throw "Line in '$Path' exceeds MaxLineChars ($MaxLineChars)."
    }

    $headerCount = $parsed.HeaderCount
    $sawEnd = $parsed.SawEnd
    $tooLarge = $parsed.TooLarge
    $summary = $parsed.Summary
    $issue = if ($headerCount -eq 0) {
        'No historic connection summary found'
    }
    elseif ($headerCount -gt 1) {
        'Multiple historic connection summaries found'
    }
    elseif ($tooLarge) {
        'Historic connection summary exceeds the extraction limit'
    }
    elseif (-not $sawEnd) {
        'Historic connection summary is truncated'
    }
    else {
        $patterns = @(
            '(?m)^\s*SuccessfulConnections\s+\[-?\d+\]\s+NetworkErrors\s+\[-?\d+\]\s+ProtocolErrors\s+\[-?\d+\]\s*$'
            '(?m)^\s*Total Bytes Recv\s*:\s*-?\d+\s*$'
            '(?m)^\s*Total Bytes Sent\s*:\s*-?\d+\s*$'
        )
        if (@($patterns | Where-Object { [regex]::Matches($summary, $_).Count -ne 1 }).Count -gt 0) {
            'Historic TCP summary is missing or repeats expected lines'
        }
        else {
            $null
        }
    }

    [pscustomobject]@{
        Path       = $Path
        Found      = $headerCount -gt 0
        Complete   = $null -eq $issue
        Summary    = $summary
        Issue      = $issue
    }
}

function Get-CtsTrafficTcpConnectionResults {
    <#
    .SYNOPSIS
    Summarizes recorded results from a collected ctsTraffic TCP connection CSV.
    .DESCRIPTION
    Counts the result strings in the native TCP CSV. This does not establish
    that the file is complete, count all attempts, or classify a run outcome.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [long]$MaxArtifactBytes = 268435456L,
        [int]$MaxLineChars = 8192
    )

    if ($MaxArtifactBytes -le 0L) {
        throw "MaxArtifactBytes must be positive (got $MaxArtifactBytes)."
    }
    if ($MaxLineChars -le 0) {
        throw "MaxLineChars must be positive (got $MaxLineChars)."
    }
    if (-not [System.IO.File]::Exists($Path)) {
        throw [System.IO.FileNotFoundException]::new("Traffic output file not found: '$Path'.", $Path)
    }
    $fileLength = [System.IO.FileInfo]::new($Path).Length
    if ($fileLength -gt $MaxArtifactBytes) {
        throw "Traffic output file '$Path' size ($fileLength bytes) exceeds MaxArtifactBytes ($MaxArtifactBytes)."
    }

    Initialize-CtsTrafficBoundedLineReader
    $header = 'TimeSlice,LocalAddress,RemoteAddress,SendBytes,SendBps,RecvBytes,RecvBps,TimeMs,Result,ConnectionId'
    $results = [System.Collections.Generic.Dictionary[string, long]]::new([StringComparer]::Ordinal)
    $reader = [System.IO.StreamReader]::new($Path, [System.Text.Encoding]::UTF8, $true)
    $count = [long]0
    try {
        $hdrRes = [CtsTrafficBoundedLineReader]::ReadLine($reader, $MaxLineChars)
        if ($hdrRes.TooLong) {
            throw "Header line in '$Path' exceeds MaxLineChars ($MaxLineChars)."
        }
        if ($hdrRes.Eof -or $hdrRes.Line -cne $header) {
            throw 'Not a supported ctsTraffic TCP connection CSV header.'
        }
        $lineNumber = 1
        while ($true) {
            $lineRes = [CtsTrafficBoundedLineReader]::ReadLine($reader, $MaxLineChars)
            if ($lineRes.TooLong) {
                throw "Line $($lineNumber + 1) in '$Path' exceeds MaxLineChars ($MaxLineChars)."
            }
            if ($lineRes.Eof) {
                break
            }
            $line = $lineRes.Line
            $lineNumber++
            $fields = $line.Split(',')
            if ($fields.Count -ne 10 -or
                $fields[0] -cnotmatch '^\d+(\.\d+)?$' -or
                $fields[3] -cnotmatch '^\d+$' -or
                $fields[4] -cnotmatch '^\d+$' -or
                $fields[5] -cnotmatch '^\d+$' -or
                $fields[6] -cnotmatch '^\d+$' -or
                $fields[7] -cnotmatch '^\d+$' -or
                [string]::IsNullOrWhiteSpace($fields[8])) {
                throw "Invalid TCP connection CSV record on line $lineNumber."
            }
            $result = $fields[8]
            if (-not $results.ContainsKey($result)) { $results[$result] = 0 }
            $results[$result]++
            $count++
        }
    }
    finally {
        $reader.Dispose()
    }

    [pscustomobject]@{
        Path          = $Path
        RecordedRows  = $count
        ResultCounts  = @($results.GetEnumerator() | Sort-Object Key | ForEach-Object {
                [pscustomobject]@{ Result = $_.Key; Count = $_.Value }
            })
    }
}

function Get-CtsTrafficTcpStatus {
    <#
    .SYNOPSIS
    Reads the last sample from a collected ctsTraffic TCP status CSV.
    .DESCRIPTION
    Rates are bytes per second for the interval; completed and error counts
    are cumulative. This does not establish file completeness or run outcome.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [long]$MaxArtifactBytes = 268435456L,
        [int]$MaxLineChars = 8192
    )

    if ($MaxArtifactBytes -le 0L) {
        throw "MaxArtifactBytes must be positive (got $MaxArtifactBytes)."
    }
    if ($MaxLineChars -le 0) {
        throw "MaxLineChars must be positive (got $MaxLineChars)."
    }
    if (-not [System.IO.File]::Exists($Path)) {
        throw [System.IO.FileNotFoundException]::new("Traffic output file not found: '$Path'.", $Path)
    }
    $fileLength = [System.IO.FileInfo]::new($Path).Length
    if ($fileLength -gt $MaxArtifactBytes) {
        throw "Traffic output file '$Path' size ($fileLength bytes) exceeds MaxArtifactBytes ($MaxArtifactBytes)."
    }

    Initialize-CtsTrafficBoundedLineReader
    $header = 'TimeSlice,SendBps,RecvBps,In-Flight,Completed,NetError,DataError'
    $reader = [System.IO.StreamReader]::new($Path, [System.Text.Encoding]::UTF8, $true)
    $count = [long]0
    $last = $null
    try {
        $hdrRes = [CtsTrafficBoundedLineReader]::ReadLine($reader, $MaxLineChars)
        if ($hdrRes.TooLong) {
            throw "Header line in '$Path' exceeds MaxLineChars ($MaxLineChars)."
        }
        if ($hdrRes.Eof -or $hdrRes.Line -cne $header) {
            throw 'Not a supported ctsTraffic TCP status CSV header.'
        }
        $lineNumber = 1
        while ($true) {
            $lineRes = [CtsTrafficBoundedLineReader]::ReadLine($reader, $MaxLineChars)
            if ($lineRes.TooLong) {
                throw "Line $($lineNumber + 1) in '$Path' exceeds MaxLineChars ($MaxLineChars)."
            }
            if ($lineRes.Eof) {
                break
            }
            $line = $lineRes.Line
            $lineNumber++
            $fields = $line.Split(',')
            $seconds = [decimal]0
            $values = [System.Collections.Generic.List[uint64]]::new()
            $valid = $fields.Count -eq 7 -and $fields[0] -cmatch '^\d+(\.\d+)?$' -and
                [decimal]::TryParse($fields[0], [Globalization.NumberStyles]::AllowDecimalPoint, [Globalization.CultureInfo]::InvariantCulture, [ref]$seconds)
            if ($valid) {
                foreach ($field in $fields[1..6]) {
                    $value = [uint64]0
                    if ($field -cnotmatch '^\d+$' -or
                        -not [uint64]::TryParse($field, [Globalization.NumberStyles]::None, [Globalization.CultureInfo]::InvariantCulture, [ref]$value)) {
                        $valid = $false
                        break
                    }
                    $values.Add($value)
                }
            }
            if (-not $valid) { throw "Invalid TCP status CSV record on line $lineNumber." }
            $last = [pscustomobject]@{
                TimeSliceSeconds = $seconds
                SendBytesPerSecond = $values[0]
                ReceiveBytesPerSecond = $values[1]
                InFlight = $values[2]
                Completed = $values[3]
                NetworkErrors = $values[4]
                DataErrors = $values[5]
            }
            $count++
        }
    }
    finally {
        $reader.Dispose()
    }
    [pscustomobject]@{ Path = $Path; RecordedSamples = $count; LastSample = $last }
}
