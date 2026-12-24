// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/websocket/HealthMonitor.kt
// (Signal-Android v8.40.2).

#nullable enable

using System.Collections.Generic;

namespace LibSignal.Service.WebSocket;

/// <summary>Receives service WebSocket health notifications.</summary>
public interface IHealthMonitor
{
    /// <summary>Reports a successful keepalive and its send time in Unix epoch milliseconds.</summary>
    void OnKeepAliveResponse(long sentTimestamp, bool identified);

    /// <summary>Reports a 4xx or 5xx service response.</summary>
    void OnMessageError(int status, bool identified);

    /// <summary>Reports alerts received during connection setup.</summary>
    void OnReceivedAlerts(IReadOnlyList<string> alerts, bool identified);

    /// <summary>Reports the server clock in Unix epoch milliseconds.</summary>
    void OnServerTimestamp(ulong timestamp, bool identified);
}
