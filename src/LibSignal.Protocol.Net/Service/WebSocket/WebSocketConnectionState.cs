// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/websocket/WebSocketConnectionState.java
// (Signal-Android v8.40.2).

#nullable enable

namespace LibSignal.Service.WebSocket;

/// <summary>The current state of a service WebSocket connection.</summary>
public enum WebSocketConnectionState
{
    /// <summary>No connection is open.</summary>
    Disconnected,
    /// <summary>An upgrade is in progress.</summary>
    Connecting,
    /// <summary>The connection can send requests.</summary>
    Connected,
    /// <summary>The connection is closing.</summary>
    Disconnecting,
    /// <summary>The server rejected the device's credentials during the upgrade.</summary>
    AuthenticationFailed,
    /// <summary>The server requires an updated client.</summary>
    RemoteDeprecated,
    /// <summary>The connection failed for another reason.</summary>
    Failed
}
