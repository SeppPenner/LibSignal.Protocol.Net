// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/network/src/main/java/org/signal/network/api/RemoteConfigApi.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Linq;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Net;
using SignalWebSocket = LibSignal.Service.WebSocket.SignalWebSocket;

namespace LibSignal.Service;

/// <summary>A remote setting returned as text or a Boolean.</summary>
/// <param name="Text">The text value for a non-Boolean setting.</param>
/// <param name="Boolean">The Boolean value for a Boolean setting.</param>
public sealed record RemoteConfigValue(string? Text, bool? Boolean);

/// <summary>The result of a conditional request for the service configuration.</summary>
/// <param name="ServerEpochTimeMilliseconds">The server time supplied with the response, or the local receive time.</param>
public abstract record RemoteConfigResult(long ServerEpochTimeMilliseconds)
{
    /// <summary>The current configuration and its entity tag.</summary>
    /// <param name="Config">The settings by their namespaced keys.</param>
    /// <param name="ServerEpochTimeMilliseconds">The time associated with the response.</param>
    /// <param name="ETag">The entity tag for later conditional requests.</param>
    public sealed record Updated(IReadOnlyDictionary<string, RemoteConfigValue> Config, long ServerEpochTimeMilliseconds,
        string? ETag) : RemoteConfigResult(ServerEpochTimeMilliseconds);

    /// <summary>The supplied entity tag matches the current server configuration.</summary>
    /// <param name="ServerEpochTimeMilliseconds">The time associated with the response.</param>
    public sealed record NotModified(long ServerEpochTimeMilliseconds) : RemoteConfigResult(ServerEpochTimeMilliseconds);
}

/// <summary>Fetches a conditional update to the Android service's remote configuration.</summary>
public sealed class RemoteConfigApi(SignalWebSocket authenticated, TimeProvider? timeProvider = null)
{
    /// <summary>Gets the current configuration or reports that it still matches the supplied entity tag.</summary>
    public async Task<RemoteConfigResult> GetRemoteConfigAsync(string? eTag = null, CancellationToken cancellationToken = default)
    {
        var headers = string.IsNullOrEmpty(eTag) ? null : new Dictionary<string, string> { ["If-None-Match"] = eTag };
        ChatResponse response = await authenticated.RequestAsync(HttpMethod.Get, "/v2/config", headers: headers,
            cancellationToken: cancellationToken).ConfigureAwait(false);
        if (response.StatusCode is not (200 or 304))
            throw LegacyServiceStatusException.Map(response);
        long timestamp = long.TryParse(Header(response, "X-Signal-Timestamp"), NumberStyles.Integer, CultureInfo.InvariantCulture,
            out long parsed) ? parsed : (timeProvider ?? TimeProvider.System).GetUtcNow().ToUnixTimeMilliseconds();
        if (response.StatusCode == 304)
            return new RemoteConfigResult.NotModified(timestamp);

        var payload = ServiceResponseMapper.ReadJson<RemoteConfigBody>(response.Body);
        var config = (payload.Config ?? []).ToDictionary(pair => pair.Key, pair => pair.Value?.ToLowerInvariant() switch
        {
            "true" => new RemoteConfigValue(null, true),
            "false" => new RemoteConfigValue(null, false),
            null => throw new MalformedServiceResponseException("The remote configuration contains a null entry."),
            _ => new RemoteConfigValue(pair.Value, null)
        });
        return new RemoteConfigResult.Updated(new ReadOnlyDictionary<string, RemoteConfigValue>(config), timestamp,
            Header(response, "ETag"));
    }

    private static string? Header(ChatResponse response, string name) =>
        response.Headers.LastOrDefault(line => line.StartsWith(name + ":", StringComparison.OrdinalIgnoreCase))?
            [(name.Length + 1)..].Trim();

    private sealed record RemoteConfigBody(Dictionary<string, string?>? Config);
}
