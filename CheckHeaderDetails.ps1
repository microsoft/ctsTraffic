# A details namespace in a header is private to that header:
# it is named details_<FileName>, and no other product file may refer to it (MSTest may).
$ErrorActionPreference = 'Stop'

$sources = 'ctl', 'ctsTraffic', 'ctsPerf' | ForEach-Object {
    Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot $_) -Recurse -File |
        Where-Object Extension -In '.h', '.hpp', '.cpp'
}

$violations = foreach ($file in $sources) {
    $text = Get-Content -LiteralPath $file.FullName -Raw
    foreach ($match in [regex]::Matches($text, '\bdetails_(\w+)')) {
        $owner = $match.Groups[1].Value
        if ($owner -cne $file.BaseName) {
            "$($file.FullName): error DETAILS001: details_$owner is private to the header $owner"
        }
    }
    if ($file.Extension -ne '.cpp' -and $text -cmatch '(?m)^[ \t]*(inline[ \t]+)?namespace[ \t]+(\w+::)*[Dd]etails?\b') {
        "$($file.FullName): error DETAILS002: a details namespace in this header must be named details_$($file.BaseName)"
    }
}

if ($violations) {
    $violations | Sort-Object -Unique
    exit 1
}
