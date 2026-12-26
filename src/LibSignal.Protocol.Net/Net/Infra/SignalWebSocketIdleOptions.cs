// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/ws.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Threading;

namespace LibSignal.Net;

/// <summary>Sets independent local and remote WebSocket inactivity limits.</summary>
/// <param name="LocalPingInterval">How long the client can go without sending a message before it sends a Ping.</param>
/// <param name="RemotePingInterval">How long the peer can go without sending a message or the client sending a Ping.</param>
/// <param name="RemoteDisconnectTimeout">How long the peer can remain silent before the client closes the connection.</param>
/// <remarks>Each interval must be positive or <see cref="Timeout.InfiniteTimeSpan"/>.</remarks>
public sealed record SignalWebSocketIdleOptions(TimeSpan LocalPingInterval, TimeSpan RemotePingInterval,
    TimeSpan RemoteDisconnectTimeout)
{
    internal void Validate()
    {
        ValidateInterval(LocalPingInterval, nameof(LocalPingInterval));
        ValidateInterval(RemotePingInterval, nameof(RemotePingInterval));
        ValidateInterval(RemoteDisconnectTimeout, nameof(RemoteDisconnectTimeout));
    }

    private static void ValidateInterval(TimeSpan interval, string name)
    {
        if (interval <= TimeSpan.Zero && interval != Timeout.InfiniteTimeSpan)
            throw new ArgumentOutOfRangeException(name);
    }
}
