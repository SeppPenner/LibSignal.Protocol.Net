// SPDX-License-Identifier: AGPL-3.0-only
// Port of app/build.gradle.kts and app/src/main/java/org/thoughtcrime/securesms/push/SignalServiceNetworkAccess.kt
// (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using LibSignal.Net;

namespace LibSignal.Service;

/// <summary>The HTTPS authorities and route catalogs used by the Signal-Android service and CDN APIs.</summary>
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

    private ServiceEndpoints(int? countryCallingCode)
    {
        Service = new(Production.Service, AndroidServiceFronts.Routes(countryCallingCode, "/service", "chat-signal.global.ssl.fastly.net"));
        Storage = new(Production.Storage, AndroidServiceFronts.Routes(countryCallingCode, "/storage", "storage.signal.org.global.prod.fastly.net"));
        var routes = new (uint Number, string GooglePath, string FastlyHost)[]
        {
            (0, "/cdn", "cdn.signal.org.global.prod.fastly.net"),
            (2, "/cdn2", "cdn2.signal.org.global.prod.fastly.net"),
            (3, "/cdn3", "cdn3-signal.global.ssl.fastly.net")
        };
        Cdns = new ReadOnlyDictionary<uint, SignalServiceEndpoint>(routes.ToDictionary(route => route.Number,
            route => new SignalServiceEndpoint(Production.Cdns[route.Number],
                AndroidServiceFronts.Routes(countryCallingCode, route.GooglePath, route.FastlyHost))));
    }

    /// <summary>The direct production service, storage and CDN authorities.</summary>
    public static ServiceEndpoints Production { get; } = new("https://chat.signal.org", "https://storage.signal.org",
        "https://cdn.signal.org", "https://cdn2.signal.org", "https://cdn3.signal.org");

    /// <summary>The direct staging service, storage and CDN authorities.</summary>
    public static ServiceEndpoints Staging { get; } = new("https://chat.staging.signal.org", "https://storage-staging.signal.org",
        "https://cdn-staging.signal.org", "https://cdn2-staging.signal.org", "https://cdn3-staging.signal.org");

    /// <summary>Returns the Android production HTTPS front catalog for an explicitly enabled circumvention configuration.</summary>
    /// <param name="countryCallingCode">The phone number's international calling code, or null for the combined catalog.</param>
    /// <remarks>Use the resulting endpoints with <see cref="SignalNetwork.CreateHttpClient"/> to apply the front routes.</remarks>
    public static ServiceEndpoints ForCensorshipCircumvention(int? countryCallingCode = null) => new(countryCallingCode);

    /// <summary>Checks whether Android enables censorship circumvention by default for an international calling code.</summary>
    public static bool IsCensoredByDefault(int countryCallingCode) =>
        AndroidServiceFronts.GoogleCountryDomain(countryCallingCode) is not null || AndroidServiceFronts.UsesFastlyOnly(countryCallingCode);

    /// <summary>The HTTPS authority for service requests such as account registration.</summary>
    public SignalServiceEndpoint Service { get; }

    /// <summary>The HTTPS authority for storage and Groups v2 requests.</summary>
    public SignalServiceEndpoint Storage { get; }

    /// <summary>CDN hosts keyed by the numbers used in service responses.</summary>
    public IReadOnlyDictionary<uint, SignalServiceEndpoint> Cdns { get; }
}
