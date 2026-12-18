Describe 'Standalone offline session fixture' -Skip:([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    BeforeAll {
        $script:sessionFixture = Join-Path (Split-Path -Parent $PSScriptRoot) 'offline\Invoke-PilotOfflineSessionFixture.ps1'
        $script:sessionCustodyUnverified = $false
        $self = [Diagnostics.Process]::GetCurrentProcess()
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try {
            $script:sessionImage = $self.MainModule.FileName
            $script:sessionId = $self.SessionId
            $script:sessionSid = $identity.User.Value
            $principal = [Security.Principal.WindowsPrincipal]::new($identity)
            $script:sessionTokenUnsupported = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
                $identity.IsSystem -or $identity.User.IsWellKnown([Security.Principal.WellKnownSidType]::LocalServiceSid) -or
                $identity.User.IsWellKnown([Security.Principal.WellKnownSidType]::NetworkServiceSid)
        }
        finally { $identity.Dispose(); $self.Dispose() }

        function Assert-EndpointExited([string]$Pin) {
            if ($Pin -cnotmatch '\A([1-9][0-9]*)\|([1-9][0-9]*)\z') { throw "Invalid endpoint pin: $Pin" }
            $childId, $creation = [int]$Matches[1], [long]$Matches[2]
            try { $child = [Diagnostics.Process]::GetProcessById($childId) }
            catch [ArgumentException] { return }
            try {
                if (-not $child.HasExited -and $child.StartTime.ToUniversalTime().ToFileTimeUtc() -eq $creation) {
                    throw "Pinned endpoint has not exited: $Pin"
                }
            }
            finally { $child.Dispose() }
        }

        function Invoke-SessionCase([string]$Fault = '', [switch]$ObserveEndpoints) {
            if ($env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK) { throw 'Earlier integrated actor custody is unconfirmed; no further fixture started.' }
            if ($script:sessionCustodyUnverified) { throw 'Earlier endpoint custody was not verified; no further launcher started.' }
            $scratch = Join-Path $PSScriptRoot ('.pilot-offline-session-' + [guid]::NewGuid().ToString('N'))
            $null = [IO.Directory]::CreateDirectory($scratch)
            $process = [Diagnostics.Process]::new()
            $observed = @{}
            $custodyConfirmed = $false
            $started = $false
            try {
                $info = [Diagnostics.ProcessStartInfo]::new()
                $info.FileName = $script:sessionImage
                $info.Arguments = '-NoLogo -NoProfile -NonInteractive -Command "& ''{0}'' -ScratchDirectory ''{1}''{2} -ErrorAction Stop | ConvertTo-Json -Depth 4 -Compress"' -f
                    $script:sessionFixture.Replace("'", "''"), $scratch.Replace("'", "''"), $(if ($Fault) { " -FixtureFault $Fault" })
                $info.UseShellExecute = $false
                $info.CreateNoWindow = $true
                $info.RedirectStandardOutput = $true
                $info.RedirectStandardError = $true
                $info.WorkingDirectory = $scratch
                $info.EnvironmentVariables['TEMP'] = $scratch
                $info.EnvironmentVariables['TMP'] = $scratch
                $process.StartInfo = $info
                Write-Host "`"$($info.FileName)`" $($info.Arguments)"
                $clock = [Diagnostics.Stopwatch]::StartNew()
                $started = $process.Start()
                if (-not $started) { throw 'Session launcher did not start.' }
                $stdout = $process.StandardOutput.ReadToEndAsync()
                $stderr = $process.StandardError.ReadToEndAsync()
                if ($ObserveEndpoints) {
                    # The positive run corroborates the launcher-reported pins using OS process records.
                    while ($observed.Count -lt 2 -and -not $process.HasExited -and $clock.ElapsedMilliseconds -lt 20000) {
                        foreach ($entry in Get-CimInstance Win32_Process -Filter "ParentProcessId = $($process.Id)" -ErrorAction Stop) {
                            if ($entry.CommandLine -notmatch ' -Endpoint (Receiver|Requester)( |$)' -or
                                $entry.ExecutablePath -ine $script:sessionImage -or
                                $entry.CommandLine.IndexOf($script:sessionFixture, [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
                            $role = $Matches[1]
                            if ($observed.ContainsKey($role)) { continue }
                            $owner = Invoke-CimMethod -InputObject $entry -MethodName GetOwnerSid -ErrorAction Stop
                            if ($owner.ReturnValue -ne 0) { continue }
                            try { $endpoint = [Diagnostics.Process]::GetProcessById($entry.ProcessId) }
                            catch [ArgumentException] { continue }
                            try {
                                $pin = '{0}|{1}' -f $endpoint.Id, $endpoint.StartTime.ToUniversalTime().ToFileTimeUtc()
                                $observed[$role] = [pscustomobject]@{
                                    Pin = $pin; Image = $entry.ExecutablePath; Session = $entry.SessionId; Sid = $owner.Sid
                                    Command = $entry.CommandLine
                                }
                            }
                            finally { $endpoint.Dispose() }
                        }
                        if ($observed.Count -lt 2) { Start-Sleep -Milliseconds 50 }
                    }
                }
                $remaining = [int][Math]::Max(0, 45000 - $clock.ElapsedMilliseconds)
                if (-not $process.WaitForExit($remaining) -or -not $stdout.Wait(1000) -or -not $stderr.Wait(1000)) {
                    throw 'Bounded launcher exit or redirected output unconfirmed.'
                }
                $raw = $stdout.Result
                Write-Host ("launcher exit={0}; elapsedMs={1}; stdout={2}; stderr={3}; observed={4}" -f
                    $process.ExitCode, $clock.ElapsedMilliseconds, $raw.Trim(), $stderr.Result.Trim(),
                    (ConvertTo-Json -InputObject $observed -Compress))
                $process.ExitCode | Should -Be 0
                $stderr.Result | Should -BeNullOrEmpty
                $report = ConvertFrom-Json -InputObject $raw -ErrorAction Stop
                # Exercise the pins only as process identities; never terminate a PID from fixture output.
                $report.Receiver.Pin | Should -Not -Be $report.Requester.Pin
                Assert-EndpointExited $report.Receiver.Pin
                Assert-EndpointExited $report.Requester.Pin
                $custodyConfirmed = $true
                if ($ObserveEndpoints) {
                    foreach ($role in 'Receiver', 'Requester') {
                        $observed.ContainsKey($role) | Should -BeTrue -Because "the native $role process should be observed independently"
                        $observed[$role].Pin | Should -BeExactly $report.$role.Pin
                        $observed[$role].Session | Should -Be $script:sessionId
                        $observed[$role].Sid | Should -BeExactly $script:sessionSid
                    }
                }
                @([IO.Directory]::EnumerateFileSystemEntries($scratch)).Count | Should -Be 0
                $report.ElapsedMilliseconds | Should -BeLessThan 30000
                return $report
            }
            finally {
                try {
                    if ($custodyConfirmed) {
                        # Do not recursively remove unexpected side effects.
                        [IO.Directory]::Delete($scratch, $false)
                        Write-Host "Verified endpoint exit; empty scratch removed: $scratch"
                    }
                    else {
                        $script:sessionCustodyUnverified = $true
                        Write-Warning "Endpoint custody unverified; retaining $scratch"
                        if ($started -and -not $process.HasExited) {
                            # Terminate only this test's original launcher handle; do not touch endpoint PIDs.
                            $process.Kill()
                            $null = $process.WaitForExit(1000)
                        }
                    }
                }
                finally { $process.Dispose() }
            }
        }

        function Assert-SessionEndpoint($Report, [bool]$Authenticated, [int]$Sequence, [int]$Requests, [int]$Observations) {
            $Report.PeerAuthenticated | Should -Be $Authenticated
            $Report.LastAcceptedSequence | Should -Be $Sequence
            $Report.RequestsReceived | Should -Be $Requests
            $Report.ObservationsSent | Should -Be $Observations
        }
    }

    It 'authenticates both actual pinned endpoints and accepts the complete inert exchange' {
        if ($script:sessionTokenUnsupported) { Set-ItResult -Skipped -Because 'requires an unelevated user token'; return }
        $report = Invoke-SessionCase -ObserveEndpoints
        $report.Result | Should -BeExactly 'SessionAccepted'
        foreach ($endpoint in $report.Receiver, $report.Requester) {
            $endpoint.Result | Should -BeExactly 'Accepted'
            $endpoint.ExitCode | Should -Be 0
        }
        Assert-SessionEndpoint $report.Receiver $true 11 4 4
        Assert-SessionEndpoint $report.Requester $true 12 0 0
    }

    It 'refuses a connected owned peer whose creation pin is not exact before accepting any frame' {
        if ($script:sessionTokenUnsupported) { Set-ItResult -Skipped -Because 'requires an unelevated user token'; return }
        $report = Invoke-SessionCase -Fault WrongPeerPin
        $report.Result | Should -BeExactly 'SessionFault'
        $report.Receiver.Result | Should -BeExactly 'PeerOrPipeRejected'
        $report.Receiver.ExitCode | Should -Be 22
        Assert-SessionEndpoint $report.Receiver $false 0 0 0
        $report.Requester.ExitCode | Should -Be 22
        $report.Requester.LastAcceptedSequence | Should -Be 0
        $report.Requester.ObservationsSent | Should -Be 0
    }

    It 'refuses an inexact requester self pin before connecting and bounds the receiver wait' {
        if ($script:sessionTokenUnsupported) { Set-ItResult -Skipped -Because 'requires an unelevated user token'; return }
        $report = Invoke-SessionCase -Fault WrongSelfPin
        $report.Result | Should -BeExactly 'SessionFault'
        $report.Requester.ExitCode | Should -Be 21
        $report.Requester.Result | Should -BeExactly 'NoValidReport'
        $report.Requester.LastAcceptedSequence | Should -BeNullOrEmpty
        $report.Receiver.Result | Should -BeExactly 'Timeout'
        $report.Receiver.ExitCode | Should -Be 22
        Assert-SessionEndpoint $report.Receiver $false 0 0 0
    }

    It 'does not advance or send a second observation for <Fault>' -ForEach @(
        @{ Fault = 'WrongSession';   Rejection = 'Session' }
        @{ Fault = 'WrongRole';      Rejection = 'Role' }
        @{ Fault = 'WrongDirection'; Rejection = 'Direction' }
        @{ Fault = 'WrongSequence';  Rejection = 'Sequence' }
        @{ Fault = 'WrongPhase';     Rejection = 'Phase' }
        @{ Fault = 'WrongStore';     Rejection = 'Correlation' }
        @{ Fault = 'WrongRun';       Rejection = 'Correlation' }
        @{ Fault = 'WrongAttempt';   Rejection = 'Correlation' }
        @{ Fault = 'WrongEpoch';     Rejection = 'Correlation' }
        @{ Fault = 'WrongId';        Rejection = 'Correlation' }
        @{ Fault = 'WrongParent';    Rejection = 'Correlation' }
        @{ Fault = 'Replay';         Rejection = 'Sequence' }
        @{ Fault = 'Short';          Rejection = 'ShortFrame' }
        @{ Fault = 'Oversized';      Rejection = 'Oversized' }
        @{ Fault = 'Disconnect';    Rejection = 'Disconnected'; RequesterResult = 'InjectedDisconnect' }
        @{ Fault = 'Stall';         Rejection = 'Timeout';      RequesterResult = 'InjectedStall' }
    ) {
        if ($script:sessionTokenUnsupported) { Set-ItResult -Skipped -Because 'requires an unelevated user token'; return }
        $report = Invoke-SessionCase -Fault $Fault
        $report.Result | Should -BeExactly 'SessionFault'
        $report.Receiver.Result | Should -BeExactly $Rejection
        $report.Receiver.ExitCode | Should -Be 22
        $report.Requester.ExitCode | Should -Be 22
        if ($Fault -in 'Disconnect', 'Stall') {
            $report.Requester.Result | Should -BeExactly $RequesterResult
        }
        else {
            $report.Requester.Result | Should -BeExactly 'Disconnected'
        }
        Assert-SessionEndpoint $report.Receiver $true 3 1 1
        Assert-SessionEndpoint $report.Requester $true 4 0 0
    }
}
