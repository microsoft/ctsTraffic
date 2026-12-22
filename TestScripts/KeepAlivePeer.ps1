<#
.SYNOPSIS
    Test-only TCP peer for ctsTraffic keep-alive runtime tests. It never enables keep-alive.

.DESCRIPTION
    Purpose:
      Standalone helper peer invoked by TestScripts\ctsTraffic_KeepAliveRuntimeTest.ps1
      (or run manually) to hold one idle TCP connection with SO_KEEPALIVE explicitly
      disabled (SocketOptionName.KeepAlive = false, verified via GetSocketOption before
      and after connection establishment), ensuring every keep-alive probe on the wire
      originates from the ctsTraffic endpoint under test. After connect/accept the peer
      never sends or reads; it sleeps until -HoldSeconds elapses, then closes the socket
      and exits. Received bytes remain unread in the receive buffer and are ACKed by the
      peer's TCP stack.
      -Listen  : accept one connection on -Port (dual-mode, any address); acts as peer
                 for a ctsTraffic client (which waits in Recv for a connection ID that
                 never arrives).
      -Connect : connect to -Target:-Port with 200 ms retries up to -ConnectRetrySeconds;
                 acts as peer for a ctsTraffic server (which sends its connection ID,
                 then waits in Recv for client data that never arrives).

    Preconditions:
      - Windows PowerShell 5.1 or PowerShell 7+ (standard .NET System.Net.Sockets APIs;
        no elevation or external modules required).
      - Mandatory parameters: -Port <int>, -HoldSeconds <int>, and either -Listen or
        (-Connect and -Target <literal IPv4/IPv6 address>). Optional: -ConnectRetrySeconds
        (default 10; used only with -Connect).
      - For -Listen: -Port must be free to bind; a client must connect within -HoldSeconds.
      - For -Connect: -Target must parse with [System.Net.IPAddress]::Parse (literal IP,
        not a hostname) and accept connections within -ConnectRetrySeconds.

    Post-conditions:
      - Writes timestamped single-line events to stdout ("listening on port <Port>",
        "connected <local> -> <remote> keepalive=0", "closed", or failure text) and
        flushes stdout after each line.
      - Disposes the Socket and stops any TcpListener in finally; writes no files and
        leaves no persistent system state.
      - Exit code 0 on normal hold and close; exit code 1 if no connection is accepted
        within -HoldSeconds or if -Connect retries are exhausted; throws if SO_KEEPALIVE
        cannot be confirmed as 0 or on invalid parameters/socket errors.

.EXAMPLE
    powershell -NoProfile -File TestScripts\KeepAlivePeer.ps1 -Listen -Port 4445 -HoldSeconds 17
.EXAMPLE
    powershell -NoProfile -File TestScripts\KeepAlivePeer.ps1 -Connect -Target 127.0.0.1 -Port 4445 -HoldSeconds 17
#>
[CmdletBinding(DefaultParameterSetName = 'Listen')]
param(
    [Parameter(ParameterSetName = 'Listen', Mandatory)] [switch] $Listen,
    [Parameter(ParameterSetName = 'Connect', Mandatory)] [switch] $Connect,
    [Parameter(ParameterSetName = 'Connect', Mandatory)] [string] $Target,
    [Parameter(Mandatory)] [int] $Port,
    [Parameter(Mandatory)] [int] $HoldSeconds,
    # -Connect only: how long to keep retrying while the server starts listening.
    [int] $ConnectRetrySeconds = 10
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Write-PeerLine([string] $Text) {
    [Console]::Out.WriteLine(('{0:HH:mm:ss.fff} {1}' -f [DateTime]::Now, $Text))
    [Console]::Out.Flush()
}

function Disable-KeepAlive([System.Net.Sockets.Socket] $Socket) {
    $Socket.SetSocketOption([System.Net.Sockets.SocketOptionLevel]::Socket, [System.Net.Sockets.SocketOptionName]::KeepAlive, $false)
    $value = [int]$Socket.GetSocketOption([System.Net.Sockets.SocketOptionLevel]::Socket, [System.Net.Sockets.SocketOptionName]::KeepAlive)
    if ($value -ne 0) { throw "SO_KEEPALIVE is still $value after disabling it" }
}

$deadline = [DateTime]::UtcNow.AddSeconds($HoldSeconds)
$socket = $null
$listener = $null
try {
    if ($Listen) {
        $listener = [System.Net.Sockets.TcpListener]::Create($Port)
        Disable-KeepAlive $listener.Server
        $listener.Start(1)
        Write-PeerLine "listening on port $Port"
        $acceptTask = $listener.AcceptSocketAsync()
        if (-not $acceptTask.Wait([TimeSpan]::FromSeconds($HoldSeconds))) {
            Write-PeerLine 'no connection accepted'
            exit 1
        }
        $socket = $acceptTask.Result
        $listener.Stop()
        $listener = $null
    }
    else {
        $retryUntil = [DateTime]::UtcNow.AddSeconds($ConnectRetrySeconds)
        while ($true) {
            $address = [System.Net.IPAddress]::Parse($Target)
            $socket = [System.Net.Sockets.Socket]::new($address.AddressFamily, [System.Net.Sockets.SocketType]::Stream, [System.Net.Sockets.ProtocolType]::Tcp)
            Disable-KeepAlive $socket
            try {
                $socket.Connect($address, $Port)
                break
            }
            catch [System.Net.Sockets.SocketException] {
                $socket.Dispose()
                $socket = $null
                if ([DateTime]::UtcNow -ge $retryUntil) {
                    Write-PeerLine "connect failed: $($_.Exception.Message)"
                    exit 1
                }
                Start-Sleep -Milliseconds 200
            }
        }
        $deadline = [DateTime]::UtcNow.AddSeconds($HoldSeconds)
    }

    # Recheck on the connected socket: accepted sockets inherit options, but verify rather than assume.
    Disable-KeepAlive $socket
    Write-PeerLine "connected $($socket.LocalEndPoint) -> $($socket.RemoteEndPoint) keepalive=0"

    $remaining = $deadline - [DateTime]::UtcNow
    if ($remaining -gt [TimeSpan]::Zero) { Start-Sleep -Milliseconds ([int]$remaining.TotalMilliseconds) }
    Write-PeerLine 'closed'
    exit 0
}
finally {
    if ($socket) { $socket.Dispose() }
    if ($listener) { $listener.Stop() }
}
