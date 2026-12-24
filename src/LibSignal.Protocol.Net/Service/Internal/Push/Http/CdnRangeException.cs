// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/internal/push/PushServiceSocket.java
// and api/push/exceptions/RangeException.java (Signal-Android v8.40.2).

#nullable enable

using LibSignal.Net;

namespace LibSignal.Service;

/// <summary>The CDN rejected the requested download byte range with HTTP 416.</summary>
public sealed class CdnRangeException : ServiceStatusException
{
    internal CdnRangeException(ChatResponse response, long offset) : base(response) => Offset = offset;

    /// <summary>The requested starting offset.</summary>
    public long Offset { get; }
}
