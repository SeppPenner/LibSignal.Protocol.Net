// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/api.rs and rust/net/src/chat/error.rs (libsignal v0.110.0).

#nullable enable

namespace LibSignal.Net;

/// <summary>Classifies failures reported by the Signal chat protocols.</summary>
public enum ChatFailureKind
{
    /// <summary>The peer returned an unexpected status or response.</summary>
    Unexpected,
    /// <summary>The request exceeded its deadline.</summary>
    Timeout,
    /// <summary>The connection closed.</summary>
    Closed,
    /// <summary>The connection failed at the transport or gRPC layer.</summary>
    Transport,
    /// <summary>The server invalidated the connection.</summary>
    ConnectionInvalidated,
    /// <summary>Another connection replaced this connection.</summary>
    ConnectedElsewhere,
    /// <summary>The server requested a retry after a delay.</summary>
    RetryLater,
    /// <summary>The server requires a rate limit challenge.</summary>
    Challenge,
    /// <summary>The server failed to complete a request that can be retried with backoff.</summary>
    ServerSideError,
    /// <summary>The installed app version has expired.</summary>
    AppExpired,
    /// <summary>The server no longer recognizes the device registration.</summary>
    DeviceDeregistered,
    /// <summary>The response carries an error defined by the particular service method.</summary>
    ServiceSpecific,
}
