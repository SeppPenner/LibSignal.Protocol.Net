// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/src/chat/server_requests.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace LibSignal.Net;

/// <summary>A notification from the chat server.</summary>
public abstract record ChatEvent;

/// <summary>The server finished delivering queued messages.</summary>
public sealed record ChatQueueEmpty : ChatEvent;

/// <summary>Alerts included in the server's upgrade response.</summary>
/// <param name="Alerts">The alerts in the order received.</param>
public sealed record ChatAlerts(IReadOnlyList<string> Alerts) : ChatEvent;

/// <summary>The server clock included in the upgrade response.</summary>
/// <param name="Timestamp">The time in Unix epoch milliseconds.</param>
public sealed record ChatServerTimestamp(ulong Timestamp) : ChatEvent;

/// <summary>A delivery received on the authenticated socket.</summary>
/// <param name="RequestId">The ID to echo in the acknowledgement.</param>
/// <param name="Envelope">The received envelope bytes.</param>
/// <param name="Timestamp">The delivery time in Unix epoch milliseconds, or zero when absent.</param>
/// <param name="AcknowledgeAsync">Acknowledges the delivery once with an HTTP status code.</param>
public sealed record ChatIncomingMessage(ulong RequestId, ReadOnlyMemory<byte> Envelope, ulong Timestamp,
    Func<int, CancellationToken, Task> AcknowledgeAsync) : ChatEvent;

/// <summary>A server-initiated chat request that has no built-in typed notification.</summary>
/// <param name="RequestId">The ID to echo in the response.</param>
/// <param name="Method">The HTTP method carried by the request.</param>
/// <param name="Path">The request path and optional query.</param>
/// <param name="Headers">The headers encoded as name and value lines.</param>
/// <param name="Body">The raw request payload when present.</param>
/// <param name="RespondAsync">Responds once with an HTTP status code on the delivering connection.</param>
public sealed record ChatServerRequest(ulong RequestId, string Method, string Path, IReadOnlyList<string> Headers,
    ReadOnlyMemory<byte>? Body, Func<int, CancellationToken, Task> RespondAsync) : ChatEvent;
