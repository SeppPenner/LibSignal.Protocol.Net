// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/internal/websocket/DefaultErrorMapper.java
// (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using LibSignal.Net;

namespace LibSignal.Service;

/// <summary>A status rejected by a Signal service endpoint.</summary>
public sealed class ServiceStatusException : IOException
{
    internal ServiceStatusException(ChatResponse response)
        : base($"The service returned HTTP {response.StatusCode}.")
    {
        StatusCode = response.StatusCode;
        ReasonPhrase = response.Message;
        Body = response.Body;
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (string line in response.Headers)
        {
            int delimiter = line.IndexOf(':', StringComparison.Ordinal);
            if (delimiter > 0)
                headers[line[..delimiter]] = line[(delimiter + 1)..].Trim();
        }
        Headers = new ReadOnlyDictionary<string, string>(headers);
    }

    /// <summary>The HTTP status returned by the server.</summary>
    public int StatusCode { get; }

    /// <summary>The optional reason phrase returned by the server.</summary>
    public string? ReasonPhrase { get; }

    /// <summary>The response headers with case-insensitive lookup.</summary>
    public IReadOnlyDictionary<string, string> Headers { get; }

    /// <summary>The original response bytes, when present.</summary>
    public ReadOnlyMemory<byte>? Body { get; }

    /// <summary>The retry delay in seconds, when supplied as a nonnegative integer.</summary>
    public long? RetryAfterSeconds =>
        Headers.TryGetValue("retry-after", out string? value) &&
        long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out long delay) ? delay : null;

    /// <summary>Decodes the endpoint-specific JSON error payload.</summary>
    public T ReadJson<T>() => ServiceResponseMapper.ReadJson<T>(Body);
}
