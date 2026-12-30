#Requires -Version 5.1
<#
Purpose:
    Dot-sourced helper library with the exported scenario validator Test-CtsScenario. It validates one schemaVersion 2
    scenario (a file or an already parsed object) through Test-CtsScenarioSchema (ScenarioSchema.ps1) and reports
    the result as blocker strings for Test-CtsPilotPreflight. There is no dispatch to another schema version:
    schemaVersion 1 is reported as SCN-SCHEMA-LEGACY. Execution remains blocked until the translator and run
    orchestration land, so the first line is always the execution-unsupported line.

Preconditions:
    - Windows PowerShell 5.1 or PowerShell 7+; ScenarioSchema.ps1 loaded in the same module.
    - -Path must name a readable file; -Definition (a lab definition object) is optional and enables the
      lab-dependent checks.

Post-conditions:
    - Content problems (including malformed JSON and an oversize file) are returned as strings, never thrown. A -Path
      that cannot be read (missing, locked, a directory, or not a local disk file: UNC, \\.\ and \\?\ paths, DOS
      device names and pipes are refused) is an environment fault, not content: it throws exactly one terminating
      error (CtsScenarioUnreadable) before any output. A relative -Path follows the PowerShell location. At most
      1 MiB plus one byte is read, so a larger file is reported as SCN-JSON-TOO-LARGE without reading it whole.
      Nothing is written and no state changes.
    - Output order: the execution-unsupported line, then one '<code> <path>: <message>' line per schema fault,
      then one 'scenario unresolved requirement: <id>: <note>' line per unresolved[] entry of a valid shape.
      Operator text in the lines (pointer paths, messages, ids, notes) goes through Format-CtsMessageValue (control,
      bidi and format characters become \uXXXX). A path is cut at 256 characters and a message at 512, then '...',
      before escaping, so the work is bounded by the cap and not by the input; an unresolved note is cut at 1024, and
      the id must match the schema id grammar. The structured pointer paths returned by Test-CtsScenarioSchema stay
      raw RFC 6901 pointers (bounded at 512 characters; see ScenarioSchema.ps1).
    - Ids are ordinal and case-sensitive (see ScenarioSchema.ps1): the translator and file-name consumers must reject
      case-insensitive collisions before using an id as a path segment.
#>

$script:CtsScnPathDeviceNames = @('CON', 'PRN', 'AUX', 'NUL', 'CLOCK$', 'CONIN$', 'CONOUT$') + @(1..9 | ForEach-Object { "COM$_"; "LPT$_" })

function Test-CtsScenario {
    <#
    .SYNOPSIS
    Reports scenario blockers for a schemaVersion 2 scenario.
    .DESCRIPTION
    Reads a scenario file or object and reports every schema fault. Execution is not supported yet, so the first
    line is always the execution-unsupported line; it is not a substitute for run-definition and preflight validation.
    .PARAMETER Definition
    Optional lab definition; enables the participant VM, link and address-count checks.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Object')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Object')]$Scenario,
        [Parameter(Mandatory, ParameterSetName = 'Path')][string]$Path,
        $Definition
    )

    $arguments = @{}
    if ($null -ne $Definition) { $arguments.Definition = $Definition }
    if ([string]::Equals($PSCmdlet.ParameterSetName, 'Path', [System.StringComparison]::Ordinal)) {
        $bytes = Read-CtsScenarioFileBytes -Cmdlet $PSCmdlet -Path $Path
        $result = Invoke-CtsScenarioSchema -ScenarioBytes $bytes @arguments
    }
    else {
        $result = Invoke-CtsScenarioSchema -Scenario $Scenario @arguments
    }

    'scenario execution validation is incomplete; execution is not supported'
    foreach ($fault in $result.Errors) {
        # The pointer path and message carry operator text: cut first (bounded work), then escape control, bidi and format characters.
        '{0} {1}: {2}' -f $fault.code, (Format-CtsMessageValue $fault.path 256), (Format-CtsMessageValue $fault.message 512)
    }

    $tree = $result.Tree
    if ($tree -is [System.Collections.IDictionary] -and $tree.Contains('unresolved') -and
        $tree['unresolved'] -is [System.Collections.IList]) {
        $items = $tree['unresolved']
        for ($i = 0; $i -lt [Math]::Min($items.Count, $script:CtsScnMaxListEntries); $i++) {
            $item = $items[$i]
            if ($item -is [System.Collections.IDictionary] -and $item['id'] -is [string] -and $item['note'] -is [string] -and
                (Test-CtsScnIdText $item['id'])) {
                'scenario unresolved requirement: {0}: {1}' -f (Format-CtsMessageValue $item['id']), (Format-CtsMessageValue $item['note'] 1024)
            }
        }
    }
}

function Read-CtsScenarioFileBytes {
    # Reads at most CtsScnMaxBytes + 1 bytes of a local disk file, so an oversize file is reported by the schema as
    # SCN-JSON-TOO-LARGE without reading it whole. UNC, device (\\.\), extended (\\?\) and pipe paths are refused.
    param([System.Management.Automation.PSCmdlet]$Cmdlet, [string]$Path)
    $stream = $null
    try {
        # Resolve through the provider so a relative path follows the PowerShell location, not the process directory.
        $fullPath = $Cmdlet.GetUnresolvedProviderPathFromPSPath($Path)
        if ($fullPath.StartsWith('\\', [System.StringComparison]::Ordinal) -or $fullPath.StartsWith('//', [System.StringComparison]::Ordinal)) {
            throw [System.IO.IOException]::new('only a local disk file path is accepted (no UNC, device or extended-length path).')
        }
        $baseName = [System.IO.Path]::GetFileName($fullPath).Split('.')[0].TrimEnd(' ').ToUpperInvariant()
        if (Test-CtsScnOrdinalIn $baseName $script:CtsScnPathDeviceNames) {
            throw [System.IO.IOException]::new('a DOS device name is not a disk file.')
        }
        $stream = [System.IO.FileStream]::new($fullPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
        if (-not $stream.CanSeek) { throw [System.IO.IOException]::new('the path is not a disk file.') }
        $limit = $script:CtsScnMaxBytes + 1
        $buffer = [byte[]]::new($limit)
        $total = 0
        while ($total -lt $limit) {
            $read = $stream.Read($buffer, $total, $limit - $total)
            if ($read -le 0) { break }
            $total += $read
        }
        if ($total -eq $limit) { return , $buffer }
        $bytes = [byte[]]::new($total)
        [System.Array]::Copy($buffer, $bytes, $total)
        return , $bytes
    }
    catch {
        $Cmdlet.ThrowTerminatingError([System.Management.Automation.ErrorRecord]::new(
                [System.IO.IOException]::new("Cannot read the scenario file '$(Format-CtsMessageValue $Path 260)': $(Format-CtsMessageValue $_.Exception.Message 400)", $_.Exception),
                'CtsScenarioUnreadable', [System.Management.Automation.ErrorCategory]::ReadError, $Path))
    }
    finally {
        if ($null -ne $stream) { $stream.Dispose() }
    }
}
