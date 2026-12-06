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
    $connection = Join-Path $RunDirectory "$prefix-connection.csv"
    $errorLog = Join-Path $RunDirectory "$prefix-error.log"
    $status = Join-Path $RunDirectory "$prefix-status.csv"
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
        StdoutPath = Join-Path $RunDirectory "$prefix-stdout.txt"
        StderrPath = Join-Path $RunDirectory "$prefix-stderr.txt"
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
        $Endpoint
    )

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
    if ($RunDirectory -cnotmatch '^C:\\ctsReliability\\runs\\pilot-[0-9a-f]{32}$') {
        'Pilot directory must be a run-token path under C:\ctsReliability\runs'
    }
    foreach ($entry in @(
        @{ Name = 'ServerVMName'; Expected = $ServerVMName },
        @{ Name = 'ClientVMName'; Expected = $ClientVMName },
        @{ Name = 'ServerAddress'; Expected = $ServerAddress },
        @{ Name = 'ClientAddress'; Expected = $ClientAddress },
        @{ Name = 'AddressFamily'; Expected = [string](Get-CtsProp $Endpoint 'AddressFamily') },
        @{ Name = 'Link'; Expected = [string](Get-CtsProp $Endpoint 'Link') },
        @{ Name = 'RunDirectory'; Expected = $RunDirectory },
        @{ Name = 'Sha256'; Expected = $ExpectedSha256.ToUpperInvariant() },
        @{ Name = 'ServerCommand'; Expected = "$((Get-CtsProp $Server 'FilePath')) $(@(Get-CtsProp $Server 'Arguments') -join ' ')" },
        @{ Name = 'ClientCommand'; Expected = "$((Get-CtsProp $Client 'FilePath')) $(@(Get-CtsProp $Client 'Arguments') -join ' ')" }
    )) {
        $actual = Get-CtsProp $Approval $entry.Name
        if ($actual -isnot [string] -or $actual -cne $entry.Expected) {
            "Approval $($entry.Name) does not match the proposed pilot"
        }
    }
}
