# Resolves the finite pilot commands; does not validate the environment or start traffic.

function New-CtsPilotProcessSpec {
    param(
        [Parameter(Mandatory)][ValidateSet('Server', 'Client')][string]$Role,
        [Parameter(Mandatory)][string]$Executable,
        [Parameter(Mandatory)][string]$RunDirectory,
        [Parameter(Mandatory)][string]$ServerAddress,
        [string]$ClientAddress
    )

    foreach ($path in @($Executable, $RunDirectory)) {
        if ($path -notmatch '^[A-Za-z]:\\' -or $path -match '[\s"<>|?*\x00-\x1f]' -or
            $path.Substring(2) -match ':' -or
            @($path.Substring(3).Split('\') | Where-Object { $_ -eq '.' -or $_ -eq '..' }).Count -gt 0) {
            throw 'Pilot paths must be absolute local paths without whitespace, quotes, wildcards, or dot segments.'
        }
    }

    try { $server = ConvertTo-CtsTestAddress -Address $ServerAddress }
    catch { throw 'ServerAddress must be a canonical IPv4 or IPv6 address.' }
    if ($ClientAddress) {
        try { $null = ConvertTo-CtsTestAddress -Address $ClientAddress -AddressFamily $server.AddressFamily }
        catch { throw 'ClientAddress must be a canonical address of the same family as ServerAddress.' }
        if ($ClientAddress -ceq $ServerAddress) { throw 'ClientAddress must differ from ServerAddress.' }
    }

    $prefix = 'g1b-pilot-' + $Role.ToLowerInvariant()
    $connection = [IO.Path]::Combine($RunDirectory, "$prefix-connection.csv")
    $errorLog = [IO.Path]::Combine($RunDirectory, "$prefix-error.log")
    $status = [IO.Path]::Combine($RunDirectory, "$prefix-status.csv")
    $arguments = if ($Role -eq 'Server') {
        @("-Listen:$ServerAddress", '-Pattern:duplex', '-ServerExitLimit:1024', '-TimeLimit:810000')
    }
    else {
        @("-Target:$ServerAddress") + @(if ($ClientAddress) { "-Bind:$ClientAddress" }) + @('-Pattern:duplex', '-Iterations:128', '-TimeLimit:720000')
    }
    $arguments += @('-ConsoleVerbosity:0', "-ConnectionFilename:$connection", "-ErrorFilename:$errorLog", "-StatusFilename:$status")

    [pscustomobject]@{
        Role = $Role
        FilePath = $Executable
        Arguments = $arguments
        StdoutPath = [IO.Path]::Combine($RunDirectory, "$prefix-stdout.txt")
        StderrPath = [IO.Path]::Combine($RunDirectory, "$prefix-stderr.txt")
        ConnectionPath = $connection
        ErrorPath = $errorLog
        StatusPath = $status
    }
}

function Test-CtsPilotCommandPlan {
    <#
    .SYNOPSIS
    Checks finite characterization-pilot commands against the selected templates.
    .DESCRIPTION
    Checks command and artifact paths only. The hash is syntax-checked, not read or approved.
    This preliminary check always blocks execution; it does not replace preflight,
    monitoring, lifecycle rehearsal, or operator approval.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Server,
        [Parameter(Mandatory)]$Client,
        [Parameter(Mandatory)][string]$Executable,
        [Parameter(Mandatory)][string]$ExpectedSha256,
        [Parameter(Mandatory)][string]$ServerAddress,
        [Parameter(Mandatory)][string]$ServerRunDirectory,
        [Parameter(Mandatory)][string]$ClientRunDirectory,
        [string]$ClientAddress
    )

    'Pilot execution validation is incomplete; execution is not supported'
    Test-CtsPilotCommandTemplate @PSBoundParameters
}

function Test-CtsPilotCommandTemplate {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Server,
        [Parameter(Mandatory)]$Client,
        [Parameter(Mandatory)][string]$Executable,
        [Parameter(Mandatory)][string]$ExpectedSha256,
        [Parameter(Mandatory)][string]$ServerAddress,
        [Parameter(Mandatory)][string]$ServerRunDirectory,
        [Parameter(Mandatory)][string]$ClientRunDirectory,
        [string]$ClientAddress
    )

    Assert-CtsPilotBinaryIdentity -Path $Executable -ExpectedSha256 $ExpectedSha256
    foreach ($entry in @(
            @{ Role = 'Server'; Actual = $Server; Directory = $ServerRunDirectory }
            @{ Role = 'Client'; Actual = $Client; Directory = $ClientRunDirectory }
        )) {
        $expected = New-CtsPilotProcessSpec -Role $entry.Role -Executable $Executable `
            -RunDirectory $entry.Directory -ServerAddress $ServerAddress -ClientAddress $ClientAddress
        foreach ($name in 'Role', 'FilePath', 'StdoutPath', 'StderrPath', 'ConnectionPath', 'ErrorPath', 'StatusPath') {
            $actual = Get-CtsProp $entry.Actual $name
            if ($actual -isnot [string] -or $actual -cne (Get-CtsProp $expected $name)) {
                "$($entry.Role) $name does not match the selected pilot template"
            }
        }

        $actualArgs = @(Get-CtsProp $entry.Actual 'Arguments')
        $expectedArgs = @($expected.Arguments)
        $matches = $actualArgs.Count -eq $expectedArgs.Count
        if ($matches) {
            for ($i = 0; $i -lt $expectedArgs.Count; $i++) {
                if ($actualArgs[$i] -isnot [string] -or $actualArgs[$i] -cne $expectedArgs[$i]) {
                    $matches = $false
                    break
                }
            }
        }
        if (-not $matches) { "$($entry.Role) arguments do not match the selected pilot template" }
    }
}

function Get-CtsPilotApprovalVersion {
    param([Parameter(Mandatory)]$Approval)

    if (-not (Test-CtsHasProp $Approval 'SchemaVersion')) {
        if ((Test-CtsHasProp $Approval 'HostRunDirectory') -or (Test-CtsHasProp $Approval 'GuestRunDirectory')) {
            throw 'Split pilot paths require approval SchemaVersion 2.'
        }
        return 1
    }

    $version = Get-CtsProp $Approval 'SchemaVersion'
    if (($version -isnot [int] -and $version -isnot [long]) -or $version -ne 2) {
        throw 'Unsupported finite pilot approval SchemaVersion.'
    }
    $allowed = @('SchemaVersion', 'HostRunDirectory', 'GuestRunDirectory', 'ServerVMName', 'ClientVMName',
        'ServerAddress', 'ClientAddress', 'AddressFamily', 'Link', 'Sha256', 'ServerCommand', 'ClientCommand')
    $fields = @(if ($Approval -is [Collections.IDictionary]) { $Approval.psbase.Keys } else { $Approval.PSObject.Properties.Name })
    if ($fields.Count -ne $allowed.Count -or @($fields | Where-Object { $_ -cnotin $allowed }).Count) {
        throw 'Finite pilot approval SchemaVersion 2 requires exactly the split-path fields and workload bindings; RunDirectory is not supported.'
    }
    return 2
}

function Get-CtsPilotPlanPaths {
    param(
        [Parameter(Mandatory)]$Approval,
        [Parameter(Mandatory)]$Definition
    )
    $version = Get-CtsPilotApprovalVersion -Approval $Approval
    $labRoot = Get-CtsProp $Definition 'labRoot'
    $guestLabRoot = Get-CtsProp (Get-CtsProp $Definition 'guest') 'rootPath'
    $guestRoot = 'C:\ctsReliability\runs'
    if ($version -eq 1) {
        if ($labRoot -isnot [string] -or $guestLabRoot -isnot [string] -or
            -not [string]::Equals($labRoot, 'C:\ctsReliability', [StringComparison]::OrdinalIgnoreCase) -or
            -not [string]::Equals($guestLabRoot, 'C:\ctsReliability', [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Finite pilot requires the defined host lab root and C:\ctsReliability in each guest; legacy approval requires a C: host lab.'
        }
        $hostRoot = $guestRoot
    }
    else {
        if ($labRoot -isnot [string] -or $guestLabRoot -isnot [string] -or $guestLabRoot -cne 'C:\ctsReliability') {
            throw 'Finite pilot requires the defined host lab root and C:\ctsReliability in each guest; legacy approval requires a C: host lab.'
        }
        Assert-CtsPilotHostDirectorySyntax -Directory $labRoot
        $hostRoot = [IO.Path]::Combine($labRoot, 'runs')
    }
    $guestDirectory = Get-CtsProp $Approval $(if ($version -eq 2) { 'GuestRunDirectory' } else { 'RunDirectory' })
    if ($guestDirectory -isnot [string] -or $guestDirectory -cnotmatch '\AC:\\ctsReliability\\runs\\pilot-[0-9a-f]{32}\z') {
        throw 'Pilot directory must be a run-token path under C:\ctsReliability\runs.'
    }
    $token = $guestDirectory.Substring($guestDirectory.Length - 32)
    $hostDirectory = [IO.Path]::Combine($hostRoot, "pilot-$token")
    if ($version -eq 2) {
        $approvedHostDirectory = Get-CtsProp $Approval 'HostRunDirectory'
        if ($approvedHostDirectory -isnot [string] -or $approvedHostDirectory -cne $hostDirectory) {
            throw 'Approval HostRunDirectory must match the defined host runs root and approved guest path token.'
        }
    }
    [pscustomobject]@{
        Version = $version; HostRoot = $hostRoot; GuestRoot = $guestRoot
        HostRunDirectory = $hostDirectory; GuestRunDirectory = $guestDirectory; PathToken = $token
    }
}

function Test-CtsPilotApprovedPlan {
    param(
        [Parameter(Mandatory)]$Approval,
        [Parameter(Mandatory)]$Server,
        [Parameter(Mandatory)]$Client,
        [Parameter(Mandatory)][string]$Executable,
        [Parameter(Mandatory)][string]$ExpectedSha256,
        [Parameter(Mandatory)][string]$ServerVMName,
        [Parameter(Mandatory)][string]$ClientVMName,
        [Parameter(Mandatory)][string]$ServerAddress,
        [Parameter(Mandatory)][string]$ClientAddress,
        [Parameter(Mandatory)][string]$RunDirectory,
        $Endpoint,
        [string]$HostRunDirectory
    )

    $version = Get-CtsPilotApprovalVersion -Approval $Approval
    if (($version -eq 2) -ne $PSBoundParameters.ContainsKey('HostRunDirectory')) {
        'Approval schema does not match the proposed pilot path contract'
    }
    foreach ($finding in @(Test-CtsPilotCommandTemplate -Server $Server -Client $Client `
            -Executable $Executable -ExpectedSha256 $ExpectedSha256 -ServerAddress $ServerAddress `
            -ServerRunDirectory $RunDirectory -ClientRunDirectory $RunDirectory -ClientAddress $ClientAddress)) {
        "Command: $finding"
    }
    Assert-CtsPilotListenerAddress -Address $ClientAddress
    if ($ServerAddress -ceq $ClientAddress -or [string]::IsNullOrWhiteSpace($ServerVMName) -or
        [string]::IsNullOrWhiteSpace($ClientVMName) -or $ServerVMName -ieq $ClientVMName) {
        'Pilot endpoints must have distinct VM names and addresses'
    }
    if (-not $Endpoint -or (Get-CtsProp $Endpoint 'ServerAddress') -cne $ServerAddress -or (Get-CtsProp $Endpoint 'ClientAddress') -cne $ClientAddress -or
        (Get-CtsProp $Endpoint 'ServerVmName') -ine $ServerVMName -or (Get-CtsProp $Endpoint 'ClientVmName') -ine $ClientVMName) {
        'Pilot endpoints must be the two ends of one declared test link'
    }
    if ($RunDirectory -cnotmatch '\AC:\\ctsReliability\\runs\\pilot-[0-9a-f]{32}\z') {
        'Pilot directory must be a run-token path under C:\ctsReliability\runs'
    }
    $pathEntries = if ($version -eq 2) {
        @{ Name = 'HostRunDirectory'; Expected = $HostRunDirectory }
        @{ Name = 'GuestRunDirectory'; Expected = $RunDirectory }
    }
    else { @{ Name = 'RunDirectory'; Expected = $RunDirectory } }
    foreach ($entry in @(
        @{ Name = 'ServerVMName'; Expected = $ServerVMName },
        @{ Name = 'ClientVMName'; Expected = $ClientVMName },
        @{ Name = 'ServerAddress'; Expected = $ServerAddress },
        @{ Name = 'ClientAddress'; Expected = $ClientAddress },
        @{ Name = 'AddressFamily'; Expected = [string](Get-CtsProp $Endpoint 'AddressFamily') },
        @{ Name = 'Link'; Expected = [string](Get-CtsProp $Endpoint 'Link') },
        @{ Name = 'Sha256'; Expected = $ExpectedSha256.ToUpperInvariant() },
        @{ Name = 'ServerCommand'; Expected = "$((Get-CtsProp $Server 'FilePath')) $(@(Get-CtsProp $Server 'Arguments') -join ' ')" },
        @{ Name = 'ClientCommand'; Expected = "$((Get-CtsProp $Client 'FilePath')) $(@(Get-CtsProp $Client 'Arguments') -join ' ')" }
    ) + @($pathEntries)) {
        $actual = Get-CtsProp $Approval $entry.Name
        if ($actual -isnot [string] -or $actual -cne $entry.Expected) {
            "Approval $($entry.Name) does not match the proposed pilot"
        }
    }
}
