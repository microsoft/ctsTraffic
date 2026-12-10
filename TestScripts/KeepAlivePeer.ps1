<#
.SYNOPSIS
    Test-only TCP peer for ctsTraffic keep-alive runtime tests. It never enables keep-alive.

.DESCRIPTION
    Holds one idle TCP connection with keep-alive explicitly turned off
    (SocketOptionName.KeepAlive = false), so every keep-alive probe seen on the
    connection comes from the ctsTraffic endpoint under test. After the connection is
    established the peer never sends or reads; it waits -HoldSeconds, then closes the
    socket and exits. Received bytes stay in the peer's receive buffer and are ACKed by
    its TCP stack.

    -Listen  : accept one connection on -Port (dual-mode, any address); the peer for a
               ctsTraffic client. The client then waits in a Recv for the server's
               connection ID, which never arrives.
    -Connect : connect to -Target:-Port; the peer for a ctsTraffic server. The server sends
               its connection ID, then waits in a Recv for client data that never arrives.

    Writes one line per event to stdout ("listening", "connected <local> -> <remote>",
    "closed"). Exit code 0 on success, 1 if no connection was made within -HoldSeconds.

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
