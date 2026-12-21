. (Join-Path $PSScriptRoot 'PilotHarnessFixture.ps1')
Initialize-PilotHarnessProcessInterop

function New-TestTrackedProcess {
    param([string]$Token, [string]$Arguments, [string]$Stdout, [string]$Stderr)

    if ($env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK) { throw 'Earlier integrated actor custody is unconfirmed; no further fixture started.' }
    $process = [Diagnostics.Process]::new()
    $process.StartInfo.FileName = (Get-Command powershell.exe).Source
    $process.StartInfo.Arguments = $Arguments
    $process.StartInfo.UseShellExecute = $false
    $process.StartInfo.CreateNoWindow = $true
    $process.StartInfo.RedirectStandardOutput = $true
    $process.StartInfo.RedirectStandardError = $true
    $record = @{
        Process = $process; PinnedHandle = $null; HandlePinned = $false
        Stdout = $null; Stderr = $null; StdoutTask = $null; StderrTask = $null
    }
    $started = $false
    try {
        $record.Stdout = [IO.File]::Open($Stdout, 'CreateNew', 'Write', 'Read')
        $record.Stderr = [IO.File]::Open($Stderr, 'CreateNew', 'Write', 'Read')
        $started = $process.Start()
        if (-not $started) { throw 'Fixture did not start.' }
        $record.PinnedHandle = $process.SafeHandle
        $pinned = $false
        $record.PinnedHandle.DangerousAddRef([ref]$pinned)
        $record.HandlePinned = $pinned
        $record.StdoutTask = $process.StandardOutput.BaseStream.CopyToAsync($record.Stdout)
        $record.StderrTask = $process.StandardError.BaseStream.CopyToAsync($record.Stderr)
        $global:CtsReliabilityPilotProcesses.Add($Token, $record)
        return $process.Id
    }
    catch {
        if ($started) {
            try {
                if (-not $record.PinnedHandle) { throw 'Original fixture handle unavailable.' }
                if (-not [CtsPilotHarnessProcess]::Wait($record.PinnedHandle, 0)) { [CtsPilotHarnessProcess]::Terminate($record.PinnedHandle) }
                if (-not [CtsPilotHarnessProcess]::Wait($record.PinnedHandle, 10000)) { throw 'Original fixture handle did not signal.' }
            }
            catch { Set-PilotHarnessCustodyBlock ([IO.Path]::GetDirectoryName($Stdout)) }
            finally { Remove-TestTrackedRecord $record }
            throw
        }
        Remove-TestTrackedRecord $record
        throw
    }
}

function Remove-TestTrackedRecord($Record) {
    foreach ($stream in $Record.Stdout, $Record.Stderr) {
        if ($null -ne $stream) { $stream.Dispose() }
    }
    if ($Record.HandlePinned) { $Record.PinnedHandle.DangerousRelease() }
    $Record.Process.Dispose()
}

function Clear-TestTrackedProcesses([string]$Evidence = $TestDrive, [hashtable]$Registry = $global:CtsReliabilityPilotProcesses) {
    $uncertain = $false
    if ($null -ne $Registry) {
        foreach ($record in $Registry.Values) {
            try {
                if (-not [CtsPilotHarnessProcess]::Wait($record.PinnedHandle, 0)) {
                    [CtsPilotHarnessProcess]::Terminate($record.PinnedHandle)
                }
                if (-not [CtsPilotHarnessProcess]::Wait($record.PinnedHandle, 10000)) { throw 'Original fixture handle did not signal.' }
                foreach ($task in $record.StdoutTask, $record.StderrTask) {
                    if ($null -ne $task) {
                        try { $null = $task.Wait(10000) } catch { } # Capture failure is an intentional test input.
                        if (-not $task.IsCompleted) { throw 'Fixture capture did not settle.' }
                    }
                }
            }
            catch { $uncertain = $true }
            finally {
                try { Remove-TestTrackedRecord $record }
                catch { $uncertain = $true }
            }
        }
    }
    if ($uncertain) { Set-PilotHarnessCustodyBlock $Evidence }
}
