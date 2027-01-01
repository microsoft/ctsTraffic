<#
Purpose:
    Host bootstrap guard (roadmap decision G). The host and the test runner require PowerShell 7 (Core); guests stay on
    in-box Windows PowerShell 5.1 and never load this file. Dot-source it and call Assert-CtsHostPowerShell first in every
    host entry point, so a Windows PowerShell 5.1 or too-old pwsh session fails early with an actionable message instead
    of a parse error or a later missing-feature failure.

    This file must stay parseable by Windows PowerShell 5.1 and must not carry a '#Requires -Version 7.x' line: the
    guard has to run under 5.1 to report the problem. '#Requires -Version' lines on host-only files use the same minimum.

Minimum version:
    7.5. ApprovalEnvelope.ps1 parses envelopes with 'ConvertFrom-Json -DateKind String', which exists from PowerShell 7.5;
    PowerShell 7.0-7.4 fail such envelopes closed as 'Shape' (accepted residual S14). Version ordering is semantic:
    a prerelease of the minimum (7.5.0-preview.N) is rejected; a prerelease of a later version (7.6.0-preview.N) passes.

Preconditions:
    - None beyond a PowerShell session able to dot-source this file.

Post-conditions:
    - Defines $script:CtsMinimumHostPowerShell and Assert-CtsHostPowerShell only. No environment, location, variable or file
      changes. Assert-CtsHostPowerShell returns nothing on success, or the resolved pwsh.exe path with -RequirePwsh, and
      throws a single System.InvalidOperationException otherwise.
#>
$script:CtsMinimumHostPowerShell = [version]'7.5'

function Assert-CtsHostPowerShell {
    [CmdletBinding()]
    param(
        [version]$MinimumVersion = $script:CtsMinimumHostPowerShell,
        [System.Collections.IDictionary]$VersionTable = $PSVersionTable,
        [switch]$RequirePwsh,
        [scriptblock]$PwshResolver = { (Get-Command -Name 'pwsh.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Source }
    )
    $found = $VersionTable['PSVersion']
    $edition = [string]$VersionTable['PSEdition']
    # PSVersion is a SemanticVersion on PowerShell 7 and a Version on 5.1; compare Major.Minor.Patch, then apply
    # semantic-version ordering for a prerelease label: a prerelease of the minimum itself (for example
    # 7.5.0-preview.3) sorts below the minimum and is rejected; a prerelease of a later version (7.6.0-preview.2) passes.
    $patch = if ($null -ne $found.PSObject.Properties['Patch']) { [int]$found.Patch } elseif ($found.Build -ge 0) { [int]$found.Build } else { 0 }
    $foundNumeric = [version]::new([int]$found.Major, [int]$found.Minor, $patch)
    $requiredNumeric = [version]::new($MinimumVersion.Major, $MinimumVersion.Minor, [Math]::Max($MinimumVersion.Build, 0))
    $preRelease = if ($null -ne $found.PSObject.Properties['PreReleaseLabel']) { [string]$found.PreReleaseLabel } else { '' }
    $belowMinimum = ($foundNumeric -lt $requiredNumeric) -or
        (($foundNumeric -eq $requiredNumeric) -and -not [string]::IsNullOrEmpty($preRelease))
    $install = 'winget install --id Microsoft.PowerShell'
    if ($edition -ne 'Core' -or $belowMinimum) {
        throw [System.InvalidOperationException]::new(
            "This script requires PowerShell $MinimumVersion or later (Core edition) on the host, but this session is $edition $found. " +
            "Install PowerShell 7 ('$install') and run it with pwsh.exe. Guests stay on Windows PowerShell 5.1.")
    }
    if ($RequirePwsh) {
        $pwsh = & $PwshResolver
        if ([string]::IsNullOrWhiteSpace([string]$pwsh)) {
            throw [System.InvalidOperationException]::new(
                "pwsh.exe was not found on PATH. Install PowerShell $MinimumVersion or later ('$install') and reopen the terminal.")
        }
        return [string]$pwsh
    }
}
