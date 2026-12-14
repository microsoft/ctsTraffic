<#
.SYNOPSIS
    Supplemental TCP loopback acceptance; does not repeat the baseline cmd suite.
.DESCRIPTION
    Use builds from the same source revision. The default order is legacy then template,
    with the same engine on both peers. Each group runs Release/Debug x64, Release/Debug
    x86, then Release x64/x86 under the existing Application Verifier configuration.
    No verifier settings are changed. Every run creates a private directory under
    LocalApplicationData. The CMD launcher honors the local PowerShell execution policy.

    Both peers retain debugger stdout/stderr, connection settings and totals, sampled
    status CSV, and error logs. Rate/burst cases check transfer correctness only.
    Timing is NOT VERIFIED under CDB; use a separate non-CDB run for pacing evidence.
.EXAMPLE
    TestScripts\ctsTraffic_acceptance_test.cmd overnight
.EXAMPLE
    TestScripts\ctsTraffic_acceptance_test.cmd overnight -Smoke
.EXAMPLE
    TestScripts\ctsTraffic_acceptance_test.cmd overnight -Flavor x86-verifier
.EXAMPLE
    TestScripts\ctsTraffic_acceptance_test.cmd overnight -List
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('overnight')]
    [string] $Mode = 'overnight',
    [ValidateSet('x64-release', 'x64-debug', 'x86-release', 'x86-debug', 'x64-verifier', 'x86-verifier')]
    [string] $Flavor,
    [switch] $Smoke,
    [switch] $List,
    [ValidateRange(1, 3600)]
    [int] $TimeoutSeconds = 120,
    [string] $Debugger = 'C:\debuggers\cdb.exe'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$resumeMarker = 'CTS_ACCEPTANCE_INITIAL_BREAK_RESUME'

$flavors = [ordered]@{
    'x64-release'  = @{ Path = 'x64\Release\ctsTraffic.exe'; Machine = 0x8664; Verifier = $false }
    'x64-debug'    = @{ Path = 'x64\Debug\ctsTraffic.exe'; Machine = 0x8664; Verifier = $false }
    'x86-release'  = @{ Path = 'Release\ctsTraffic.exe'; Machine = 0x014c; Verifier = $false }
    'x86-debug'    = @{ Path = 'Debug\ctsTraffic.exe'; Machine = 0x014c; Verifier = $false }
    'x64-verifier' = @{ Path = 'x64\Release\ctsTraffic.exe'; Machine = 0x8664; Verifier = $true }
    'x86-verifier' = @{ Path = 'Release\ctsTraffic.exe'; Machine = 0x014c; Verifier = $true }
}
$selectedFlavors = if ($Flavor) { $Flavor.ToLowerInvariant() } elseif ($Smoke) { 'x64-release' } else { $flavors.Keys }

function New-Case {
    param(
        [string] $Id, [string] $Io, [string] $Pattern = 'Duplex',
        [int] $Transfer = 1048576, [int] $Buffer = 4096, [int] $Connections = 1,
        [string[]] $Options = @(), [string] $Policy, [int] $ExpectedExit = 0,
        [switch] $Pacing
    )
    @{
        Id = $Id; Io = $Io; Pattern = $Pattern; Connections = $Connections; Transfer = $Transfer
        Buffer = $Buffer; Pacing = $Pacing.IsPresent
        Args = @("-IO:$Io", "-Pattern:$Pattern", "-Buffer:$Buffer", "-Transfer:$Transfer", '-Verify:data') + $Options
        Policy = $Policy; ExpectedExit = $ExpectedExit
    }
}

$common = @(
    foreach ($io in 'rioiocp', 'readwritefile') {
        foreach ($pattern in 'Push', 'Pull', 'Duplex') {
            New-Case "normal-$io-$($pattern.ToLowerInvariant())" $io $pattern -Connections 4
        }
    }
    $rate = @('-RateLimit:100000', '-RateLimitPeriod:100')
    foreach ($io in 'iocp', 'rioiocp', 'readwritefile') {
        New-Case "rate-$io" $io -Transfer 204800 -Options ($rate + '-PrePostSends:2') -Pacing
        New-Case "burst-$io" $io -Transfer 20000 -Buffer 1000 -Options @('-BurstCount:2', '-BurstDelay:500') -Pacing
    }
    New-Case 'rate-rioiocp-defaultposts' 'rioiocp' -Transfer 204800 -Options $rate -Pacing
)
$templateOnly = @(
    # Each Duplex direction ends with a partial 4096-byte buffer.
    $transfer = 1048578
    $multiRecvOptions = @('-PrePostRecvs:4', '-PrePostSends:2')
    $queuedPolicy = 'queued verification (out-of-order receives held until verified)'
    foreach ($io in 'iocp', 'rioiocp') {
        foreach ($waitAll in 'on', 'off', 'auto') {
            $options = $multiRecvOptions
            if ($waitAll -ne 'auto') { $options += "-MsgWaitAll:$waitAll" }
            $policy = if ($waitAll -eq 'off') { $queuedPolicy } else { 'MsgWaitAll verification (each receive verified at completion)' }
            New-Case "multirecv-$io-$waitAll" $io -Transfer $transfer -Options $options -Policy $policy
        }
    }
    New-Case 'multirecv-readwritefile-auto' 'readwritefile' -Transfer $transfer -Options $multiRecvOptions `
        -Policy "$queuedPolicy (MsgWaitAll defaulted off: ReadFile cannot pass MSG_WAITALL)"
    New-Case 'reject-readwritefile-waitall' 'readwritefile' -Transfer $transfer `
        -Options ($multiRecvOptions + '-MsgWaitAll:on') -ExpectedExit 13
)
$smokeCases = @('rate-rioiocp-defaultposts', 'multirecv-readwritefile-auto', 'reject-readwritefile-waitall')
$matrix = @(
    foreach ($engine in 'legacy', 'template') {
        $cases = if ($engine -eq 'legacy') { $common } else { $common + $templateOnly }
        foreach ($name in $selectedFlavors) {
            foreach ($case in $cases) {
                if (-not $Smoke -or $case.Id -in $smokeCases) {
                    [pscustomobject]@{
                        Flavor = $name; Engine = $engine; Id = $case.Id; Case = $case
                    }
                }
            }
        }
    }
)
if ($List) {
    $matrix | Select-Object Flavor, Engine, Id | Format-Table -AutoSize
    Write-Host "$($matrix.Count) planned cases (no binaries started)"
    exit 0
}

function Assert-PeMachine {
    param([string] $Path, [int] $Machine)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "Missing required binary: $Path" }
    $reader = [System.IO.BinaryReader]::new([System.IO.File]::OpenRead($Path))
    try {
        if ($reader.ReadUInt16() -ne 0x5a4d) { throw "Not a PE binary: $Path" }
        $reader.BaseStream.Position = 0x3c
        $reader.BaseStream.Position = $reader.ReadUInt32()
        if ($reader.ReadUInt32() -ne 0x4550 -or $reader.ReadUInt16() -ne $Machine) {
            throw ('Expected PE machine {0:x4}: {1}' -f $Machine, $Path)
        }
    }
    finally { $reader.Dispose() }
}

function Get-FreePort {
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    try {
        $listener.Start()
        return $listener.LocalEndpoint.Port
    }
    finally { $listener.Stop() }
}

function Get-ServerListenerOwner {
    param([System.Diagnostics.Process] $DebuggerProcess, [int] $Port, [string] $Exe)
    if ($DebuggerProcess.HasExited) { return }
    $filter = "LocalAddress = '127.0.0.1' AND LocalPort = $Port AND State = 2"
    # A provider query returns no rows (rather than a cmdlet error) for an unbound port.
    $listeners = @(Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_NetTCPConnection -Filter $filter)
    if ($listeners.Count -eq 0) { return }
    if ($listeners.Count -ne 1 -or $listeners[0].OwningProcess -le 0) {
        throw 'Startup: loopback listener identity is ambiguous'
    }

    $owner = [uint32]$listeners[0].OwningProcess
    $processFilter = "ProcessId = $owner AND ParentProcessId = $($DebuggerProcess.Id)"
    $child = @(Get-CimInstance -ClassName Win32_Process -Filter $processFilter)
    if ($child.Count -ne 1 -or $child[0].ExecutablePath -ne $Exe -or
        -not $child[0].CreationDate -or $child[0].CreationDate -lt $DebuggerProcess.StartTime) {
        throw 'Startup: loopback listener is not the launched server debuggee'
    }
    $listeners = @(Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_NetTCPConnection -Filter $filter)
    $confirmed = @(Get-CimInstance -ClassName Win32_Process -Filter $processFilter)
    if ($DebuggerProcess.HasExited -or $listeners.Count -ne 1 -or $listeners[0].OwningProcess -ne $owner -or
        $confirmed.Count -ne 1 -or $confirmed[0].ExecutablePath -ne $Exe -or
        $confirmed[0].CreationDate -ne $child[0].CreationDate) {
        throw 'Startup: loopback listener identity changed during validation'
    }
    return $owner
}

function New-PrivateRunDirectory {
    $base = [Environment]::GetFolderPath('LocalApplicationData')
    if ($base -notmatch '^[a-zA-Z]:\\' -or
        [System.IO.DriveInfo]::new([System.IO.Path]::GetPathRoot($base)).DriveType -ne 'Fixed') {
        throw 'LocalApplicationData must be on a fixed local drive.'
    }
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    try { $user = $identity.User } finally { $identity.Dispose() }
    $trusted = @($user.Value, 'S-1-5-18', 'S-1-5-32-544', # System and Administrators
        'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464') # TrustedInstaller
    $sidType = [System.Security.Principal.SecurityIdentifier]
    $aclSections = [System.Security.AccessControl.AccessControlSections]'Owner, Access'
    $replacementRights = [System.Security.AccessControl.FileSystemRights]'CreateFiles, Delete, DeleteSubdirectoriesAndFiles, WriteAttributes, ChangePermissions, TakeOwnership'
    $replacementRights = [int]$replacementRights -bor 0x50000000 # GENERIC_WRITE | GENERIC_ALL
    for ($dir = [System.IO.DirectoryInfo]::new($base); $dir; $dir = $dir.Parent) {
        if (-not $dir.Exists -or ($dir.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
            throw 'LocalApplicationData must have an existing, non-reparse directory chain.'
        }
        # A private child DACL cannot protect against replacement through an unsafe ancestor.
        $acl = $dir.GetAccessControl($aclSections)
        if ($acl.GetOwner($sidType).Value -notin $trusted -or @($acl.GetAccessRules($true, $true, $sidType) |
                Where-Object { $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $trusted -and
                    -not ($_.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -and
                    ($_.FileSystemRights -band $replacementRights) }).Count) {
            throw "LocalApplicationData ancestry is not protected from replacement: $($dir.FullName)"
        }
    }
    $run = Join-Path $base ('ctsTraffic-overnight-{0}-{1}' -f [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ'), [guid]::NewGuid().ToString('N'))
    $privateAcl = [System.Security.AccessControl.DirectorySecurity]::new()
    $privateAcl.SetOwner($user)
    $privateAcl.SetAccessRuleProtection($true, $false)
    $privateAcl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
        $user, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
    # Apply the private DACL during creation, before writing commands or staging images.
    [void][System.IO.Directory]::CreateDirectory($run, $privateAcl)
    $createdAcl = [System.IO.DirectoryInfo]::new($run).GetAccessControl($aclSections)
    $rules = @($createdAcl.GetAccessRules($true, $true, $sidType))
    if (-not $createdAcl.AreAccessRulesProtected -or $createdAcl.GetOwner($sidType) -ne $user -or
        $rules.Count -ne 1 -or $rules[0].IdentityReference -ne $user -or $rules[0].FileSystemRights -ne 'FullControl' -or
        $rules[0].AccessControlType -ne 'Allow' -or $rules[0].InheritanceFlags -ne 'ContainerInherit, ObjectInherit' -or
        $rules[0].PropagationFlags -ne 'None' -or
        ((Get-Item -LiteralPath $run).Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        throw 'Fresh run directory did not receive the private owner and DACL.'
    }
    return $run
}

function Start-Peer {
    param([string] $Role, [string] $Directory, [string] $Exe, [string[]] $Arguments)
    $symbolPath = Split-Path -Parent $Exe
    $debuggerArgs = @('-snul', '-sins', '-failinc', '-noshell', '-nosqm', '-netsyms:no', '-o', '-y', $symbolPath, '-cf', $debugCommands, $Exe)
    $psi = [System.Diagnostics.ProcessStartInfo]::new($Debugger)
    # Only paths and harness-generated options are passed; none ends in a backslash.
    $psi.Arguments = (($debuggerArgs + $Arguments) | ForEach-Object {
        if ($_ -match '\s') { '"' + $_ + '"' } else { $_ }
    }) -join ' '
    $psi.WorkingDirectory = $Directory
    $psi.EnvironmentVariables['PATH'] = "$symbolPath;$debuggerBin;$env:PATH"
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    Set-Content -LiteralPath (Join-Path $Directory "$Role-command.txt") -Value ('"{0}" {1}' -f $Debugger, $psi.Arguments)

    $process = [System.Diagnostics.Process]::Start($psi)
    $peer = @{ Role = $Role; Process = $process; Directory = $Directory; Streams = @(); Pumps = @(); DebuggeeId = 0 }
    try {
        foreach ($capture in 'stdout', 'stderr') {
            $stream = [System.IO.File]::Create((Join-Path $Directory "$Role-$capture.log"))
            $peer.Streams += $stream
            $source = if ($capture -eq 'stdout') { $process.StandardOutput } else { $process.StandardError }
            $peer.Pumps += $source.BaseStream.CopyToAsync($stream)
        }
        # Keep stdin open but send no input. Debugger stops cannot resume interactively.
        return $peer
    }
    catch {
        Close-Peer $peer
        throw
    }
}

function Close-Peer {
    param($Peer)
    try {
        if (-not $Peer.Process.HasExited) {
            # CDB owns the debuggee (and its children via -o); debug kill-on-exit is not disabled.
            try { $Peer.Process.Kill() } catch [System.InvalidOperationException] {
                if (-not $Peer.Process.HasExited) { throw }
            }
            if (-not $Peer.Process.WaitForExit(5000)) { throw "Debugger $($Peer.Process.Id) did not terminate" }
        }
        if (-not [System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]$Peer.Pumps, 5000)) {
            throw "$($Peer.Role) output did not drain"
        }
    }
    finally {
        foreach ($stream in $Peer.Streams) { $stream.Dispose() }
        $Peer.Process.Dispose()
    }
}

function Test-Peer {
    param($Peer, $Case, [string] $Engine, [bool] $Verifier, [int] $DebuggerExit)
    $prefix = Join-Path $Peer.Directory $Peer.Role
    $stdout = [string](Get-Content -Raw -LiteralPath "$prefix-stdout.log")
    $stderr = [string](Get-Content -Raw -LiteralPath "$prefix-stderr.log")
    $markers = [regex]::Matches($stdout, "(?m)^[ \t]*${resumeMarker}[ \t]*\r?$")
    $initial = [regex]::Matches($stdout, '(?im)^[ \t]*\(([0-9a-f]+)\.[0-9a-f]+\): Break instruction exception - code (?:0x)?80000003 \(first chance\)[ \t]*\r?$')
    if ($markers.Count -ne 1 -or $initial.Count -eq 0 -or $initial[0].Index -ge $markers[0].Index) {
        return 'Debugger: normal initial breakpoint and resume marker not confirmed'
    }
    # Exempt only the first documented initial-break record, before the command file resumes execution.
    $debugLog = $stdout.Remove($initial[0].Index, $initial[0].Length) + "`n$stderr"
    if ($debugLog -match 'VERIFIER STOP|Assertion (?:failed|failure)|code\s+(?:0x)?(?:80000003|4000001f|c0000409|c0000420)\b|\(second chance\)|Break instruction exception|Breakpoint\s+\d+\s+hit') {
        return 'Diagnostics: unexpected break, assertion, verifier stop or exception'
    }
    if ($Verifier -and $debugLog -notmatch '(?im)^\s*ModLoad:\s+[^\r\n]*[\\ ]verifier\.dll[ \t]*\r?$') {
        return 'Setup: verifier.dll module load not confirmed'
    }
    $exitEvents = [regex]::Matches($stdout, '(?im)^[ \t]*Last event:[ \t]*([0-9a-f]+)\.[0-9a-f]+:[ \t]*(?:Exit process|Process exited)\b[^\r\n]*?\bcode\s+(?:0x)?([0-9a-f]+)\b')
    if ($exitEvents.Count -ne 1 -or $exitEvents[0].Index -le $markers[0].Index -or
        $exitEvents[0].Groups[1].Value -ne $initial[0].Groups[1].Value -or
        ($Peer.DebuggeeId -and [Convert]::ToUInt32($exitEvents[0].Groups[1].Value, 16) -ne $Peer.DebuggeeId)) {
        return 'Debugger: unconfirmed debuggee process-exit event'
    }
    $targetExit = [Convert]::ToUInt32($exitEvents[0].Groups[2].Value, 16)
    if ($targetExit -ne $Case.ExpectedExit) { return "Product: exit $targetExit (expected $($Case.ExpectedExit))" }
    if ($DebuggerExit -ne 0 -and $DebuggerExit -ne $targetExit) { return "Debugger: CDB exit $DebuggerExit" }
    if (-not (Test-Path -LiteralPath "$prefix-errors.log" -PathType Leaf)) { return 'Setup: product error log missing' }
    $errors = Get-Content -Raw -LiteralPath "$prefix-errors.log"
    if ($null -eq $errors) { $errors = '' }

    if ($Case.ExpectedExit -eq 13) {
        $expected = 'Invalid argument specified: -MsgWaitAll:on cannot be used with -io:ReadWriteFile and -PatternEngine:template: ReadFile cannot pass MSG_WAITALL; use -io:iocp or -io:rioiocp, remove -MsgWaitAll, or use -PatternEngine:legacy'
        if ($errors.Trim() -notmatch "^\[\d+[.,]\d{3}\][ \t]+$([regex]::Escape($expected))$") {
            return 'Product: missing exact configuration rejection or additional product errors'
        }
        if ($stderr.Trim() -and $stderr.Trim() -ne $expected) { return 'Diagnostics: unexpected stderr during configuration rejection' }
        return
    }
    if ($errors.Trim()) { return 'Product: error log is not empty' }
    if ($stderr -and $stderr.Trim()) { return 'Diagnostics: unexpected stderr' }
    foreach ($file in "$prefix-connections.log", "$prefix-status.csv") {
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { return "Setup: missing $file" }
    }
    $connectionLog = [string](Get-Content -Raw -LiteralPath "$prefix-connections.log")
    if ($connectionLog -notmatch "(?m)^\s*PatternEngine: $Engine\s*$" -or
        $connectionLog -notmatch "(?m)^\s*IO function: $($Case.Io) \(" -or
        $connectionLog -notmatch "(?m)^\s*IoPattern: $($Case.Pattern) " -or
        $connectionLog -notmatch '(?m)^[ \t]*Level of verification: Connections & Data[ \t]*\r?$') {
        return 'Product: wrong engine, IO executor, pattern or verification level in settings'
    }
    if ($connectionLog -notmatch "(?m)^[ \t]*SuccessfulConnections \[$($Case.Connections)\][ \t]+NetworkErrors \[0\][ \t]+ProtocolErrors \[0\][ \t]*\r?$") {
        return "Product: expected $($Case.Connections) completed connections and zero errors"
    }
    $sent = [regex]::Match($connectionLog, 'Total Bytes Sent : (\d+)')
    $received = [regex]::Match($connectionLog, 'Total Bytes Recv : (\d+)')
    $sendsPayload = ($Case.Pattern -eq 'Push' -and $Peer.Role -eq 'client') -or
        ($Case.Pattern -eq 'Pull' -and $Peer.Role -eq 'server')
    $expectedSent = if ($Case.Pattern -eq 'Duplex') { $Case.Transfer / 2 } elseif ($sendsPayload) { $Case.Transfer } else { 0 }
    $expectedReceived = $Case.Transfer - $expectedSent
    # Per-connection counters are payload-only in both engines; process totals also include control traffic.
    $rows = [regex]::Matches($connectionLog, '(?im)^\[\d+[.,]\d{3}\][ \t]+TCP connection (?:succeeded|failed)\b[^\r\n]*')
    if ($rows.Count -ne $Case.Connections) { return "Product: expected $($Case.Connections) TCP connection records" }
    $ids = @{}
    foreach ($row in $rows) {
        if ($row.Value -notmatch '(?i)\bTCP connection succeeded : \[.+\] \[([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\]: SendBytes\[(\d+)\][ \t]+SendBps\[\d+\][ \t]+RecvBytes\[(\d+)\][ \t]+RecvBps\[\d+\][ \t]+Time\[\d+ ms\][ \t]*$') {
            return 'Product: failed or malformed TCP connection record'
        }
        if ($ids.ContainsKey($Matches[1]) -or [long]$Matches[2] -ne $expectedSent -or
            [long]$Matches[3] -ne $expectedReceived) {
            return 'Product: duplicate connection record or incorrect per-connection byte counts'
        }
        $ids[$Matches[1]] = $true
    }
    if (-not $sent.Success -or -not $received.Success -or
        [long]$sent.Groups[1].Value -lt ($expectedSent * $Case.Connections) -or
        [long]$received.Groups[1].Value -lt ($expectedReceived * $Case.Connections)) {
        return 'Product: transfer totals below expected payload'
    }
    if ($Case.Policy -and ($Case.Pattern -ne 'Duplex' -or $Case.Transfer % 2 -ne 0 -or
            ($Case.Transfer / 2) % $Case.Buffer -eq 0)) {
        return 'Harness: multi-receive case must exercise a partial buffer in both directions'
    }
    if ($Case.Policy -and ($connectionLog -notmatch '(?m)^[ \t]*PrePostRecvs: 4[ \t]*\r?$' -or
            $connectionLog -notmatch "(?m)^[ \t]*Buffer used for each IO request: $($Case.Buffer) \[0x[0-9a-f]+\] bytes\r?$" -or
            $connectionLog -notmatch "(?m)^[ \t]*Total transfer per connection: $($Case.Transfer) bytes\r?$" -or
            $connectionLog -notmatch "(?m)^[ \t]*verification policy: template engine, $([regex]::Escape($Case.Policy))[ \t]*\r?$")) {
        return "Product: expected four preposted receives, configured sizes and $($Case.Policy)"
    }
}

function Invoke-Case {
    param($Entry, [string] $Directory)
    $case = $Entry.Case
    $peers = @()
    $exits = @{}
    $failures = [System.Collections.Generic.List[string]]::new()
    $timer = [System.Diagnostics.Stopwatch]::StartNew()
    $exe = $artifacts[$Entry.Flavor]
    try {
        $port = Get-FreePort
        foreach ($role in 'server', 'client') {
            if ($role -eq 'server' -and $case.ExpectedExit -ne 0) { continue }
            $endpoint = if ($role -eq 'server') { @('-Listen:127.0.0.1', "-ServerExitLimit:$($case.Connections)") } else {
                @('-Target:127.0.0.1', "-Connections:$($case.Connections)", '-Iterations:1', '-Conn:ConnectEx')
            }
            $arguments = $endpoint + @(
                "-Port:$port", "-PatternEngine:$($Entry.Engine)", "-ErrorFilename:$role-errors.log",
                "-ConnectionFilename:$role-connections.log", "-StatusFilename:$role-status.csv", '-StatusUpdate:100'
            ) + $case.Args
            $peer = Start-Peer $role $Directory $exe $arguments
            $peers += $peer
            if ($role -eq 'server') {
                # Do not consume a ServerExitLimit slot by opening a probe connection.
                while (-not $peer.Process.HasExited -and $timer.Elapsed.TotalSeconds -lt $TimeoutSeconds) {
                    $peer.DebuggeeId = Get-ServerListenerOwner $peer.Process $port $exe
                    if ($peer.DebuggeeId) { break }
                    Start-Sleep -Milliseconds 50
                }
                if (-not $peer.DebuggeeId -or $peer.Process.HasExited -or $timer.Elapsed.TotalSeconds -ge $TimeoutSeconds) {
                    $failures.Add('Startup: server exited or watchdog expired before its loopback listener was confirmed')
                    break
                }
            }
        }
        foreach ($peer in $peers) {
            $remaining = if ($failures.Count) { 0 } else { [Math]::Max(0, $TimeoutSeconds * 1000 - [int]$timer.ElapsedMilliseconds) }
            if ($peer.Process.WaitForExit($remaining)) {
                $exits[$peer.Role] = $peer.Process.ExitCode
            } elseif (-not $failures.Count) {
                $failures.Add("Watchdog: $($peer.Role) did not exit within $TimeoutSeconds seconds")
            }
        }
    }
    catch {
        $failures.Add("Harness: $($_.Exception.Message)")
    }
    finally {
        foreach ($peer in $peers) {
            try { Close-Peer $peer } catch { $failures.Add("Cleanup: $($_.Exception.Message)") }
        }
    }
    foreach ($peer in $peers) {
        if ($exits.ContainsKey($peer.Role)) {
            try {
                $failure = Test-Peer $peer $case $Entry.Engine $flavors[$Entry.Flavor].Verifier $exits[$peer.Role]
                if ($failure) { $failures.Add("$($peer.Role) $failure") }
            }
            catch { $failures.Add("$($peer.Role) Harness: $($_.Exception.Message)") }
        }
    }
    return $failures -join '; '
}

try {
    $Debugger = [System.IO.Path]::GetFullPath($Debugger)
    Assert-PeMachine $Debugger 0x8664
    $debuggerBin = Split-Path -Parent $Debugger
    foreach ($name in $selectedFlavors) {
        Assert-PeMachine (Join-Path $repoRoot $flavors[$name].Path) $flavors[$name].Machine
    }

    $run = New-PrivateRunDirectory
    $debugCommands = Join-Path $run 'debugger.txt'
    # Resume only the initial breakpoint. Obtain the target's exit separately from CDB's exit.
    Set-Content -Encoding Ascii -LiteralPath $debugCommands -Value (
        'sxe -c ".lastevent; q" epr; sxe -c ".lastevent; k; q" bpe; .echo {0}; g' -f $resumeMarker)

    $artifacts = @{}
    $manifest = foreach ($name in $selectedFlavors) {
        $source = Join-Path $repoRoot $flavors[$name].Path
        $exe = $source
        if ($flavors[$name].Verifier) {
            $stage = Join-Path $run $name
            New-Item -ItemType Directory -Path $stage | Out-Null
            $exe = Join-Path $stage 'ctstraffic_verifier.exe'
            Copy-Item -LiteralPath $source -Destination $exe
            $pdb = [System.IO.Path]::ChangeExtension($source, '.pdb')
            if (Test-Path -LiteralPath $pdb -PathType Leaf) {
                Copy-Item -LiteralPath $pdb -Destination ([System.IO.Path]::ChangeExtension($exe, '.pdb'))
            }
        }
        $artifacts[$name] = $exe
        [pscustomobject]@{ Flavor = $name; Source = $source; Image = $exe; SHA256 = (Get-FileHash -LiteralPath $exe).Hash }
    }
    $manifest | Export-Csv -NoTypeInformation -LiteralPath (Join-Path $run 'artifacts.csv')
    Set-Content -LiteralPath (Join-Path $run 'environment.txt') -Value @(
        "Debugger: $Debugger", "Debugger version: $((Get-Item -LiteralPath $Debugger).VersionInfo.FileVersion)",
        "Timeout per case: $TimeoutSeconds seconds", "Planned cases: $($matrix.Count)"
    )
    Write-Host "Running $($matrix.Count) supplemental cases. Logs: $run"
    $summary = Join-Path $run 'summary.csv'
    $failed = 0
    $transferOnly = 0
    foreach ($entry in $matrix) {
        $directory = Join-Path $run "$($entry.Engine)\$($entry.Flavor)\$($entry.Id)"
        New-Item -ItemType Directory -Path $directory | Out-Null
        $reason = Invoke-Case $entry $directory
        $timing = if ($entry.Case.Pacing) { 'NOT VERIFIED (separate non-CDB run required)' } else { 'N/A' }
        $result = if ($reason) { $failed++; 'FAIL' } elseif ($entry.Case.Pacing) {
            $transferOnly++
            'PASS_TRANSFER_ONLY'
        } else { 'PASS' }
        $timingNote = if ($entry.Case.Pacing) { " Timing: $timing" } else { '' }
        Write-Host "$result $($entry.Flavor) $($entry.Engine) $($entry.Id) $reason$timingNote"
        [pscustomobject]@{
            Flavor = $entry.Flavor; Engine = $entry.Engine
            Case = $entry.Id; Result = $result; Timing = $timing; Reason = $reason; Directory = $directory
        } | Export-Csv -Append -NoTypeInformation -LiteralPath $summary
    }
    Write-Host "$($matrix.Count - $failed - $transferOnly) passed, $transferOnly transfer-only passes, $failed failed. Summary: $summary"
    if (@($matrix | Where-Object { $_.Case.Pacing }).Count) {
        Write-Host 'Pacing timing: NOT VERIFIED; a separate non-CDB run is required.'
    }
    if ($failed) { exit 1 }
    exit 0
}
catch {
    [Console]::Error.WriteLine("Overnight harness failed: $($_.Exception.Message)")
    exit 2
}
