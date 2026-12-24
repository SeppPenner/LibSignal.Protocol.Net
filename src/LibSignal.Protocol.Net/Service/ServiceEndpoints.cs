// SPDX-License-Identifier: AGPL-3.0-only
// Port of app/build.gradle.kts and app/src/main/java/org/thoughtcrime/securesms/push/SignalServiceNetworkAccess.kt
// (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using LibSignal.Net;

namespace LibSignal.Service;

/// <summary>The direct HTTPS authorities used by the Signal-Android service and CDN APIs.</summary>
public sealed class ServiceEndpoints
{
    private ServiceEndpoints(string service, string storage, string cdn0, string cdn2, string cdn3)
    {
        Service = new SignalServiceEndpoint(new Uri(service));
        Storage = new SignalServiceEndpoint(new Uri(storage));
        Cdns = new ReadOnlyDictionary<uint, SignalServiceEndpoint>(new Dictionary<uint, SignalServiceEndpoint>
        {
            [0] = new(new Uri(cdn0)),
            [2] = new(new Uri(cdn2)),
            [3] = new(new Uri(cdn3))
        });
    }

    /// <summary>The direct production service, storage and CDN authorities.</summary>
    public static ServiceEndpoints Production { get; } = new("https://chat.signal.org", "https://storage.signal.org",
        "https://cdn.signal.org", "https://cdn2.signal.org", "https://cdn3.signal.org");

    /// <summary>The direct staging service, storage and CDN authorities.</summary>
    public static ServiceEndpoints Staging { get; } = new("https://chat.staging.signal.org", "https://storage-staging.signal.org",
        "https://cdn-staging.signal.org", "https://cdn2-staging.signal.org", "https://cdn3-staging.signal.org");

    /// <summary>The HTTPS authority for service requests such as account registration.</summary>
    public SignalServiceEndpoint Service { get; }

    /// <summary>The HTTPS authority for storage and Groups v2 requests.</summary>
    public SignalServiceEndpoint Storage { get; }

    /// <summary>CDN hosts keyed by the numbers used in service responses.</summary>
    public IReadOnlyDictionary<uint, SignalServiceEndpoint> Cdns { get; }
}
