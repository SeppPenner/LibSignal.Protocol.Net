// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/src/env.rs and rust/net/infra/src/route/{http,proxy}.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;

namespace LibSignal.Net;

/// <summary>Controls how many upstream domain front names each route provider offers.</summary>
public enum SignalDomainFronting
{
    /// <summary>Use the service's own HTTP authority and TLS name.</summary>
    Disabled,
    /// <summary>Select one TLS name per upstream fronting provider for each connection.</summary>
    OneDomainPerProxy,
    /// <summary>Offer every upstream TLS name for each fronting provider.</summary>
    AllDomains,
}

internal static class SignalCensorshipRoutes
{
    private static readonly string[] FastlyNames = ["github.githubassets.com", "pinterest.com", "www.redditstatic.com"];
    private static readonly string[] GoogleNames =
        ["www.google.com", "android.clients.google.com", "clients3.google.com", "clients4.google.com", "googlemail.com"];

    internal sealed record Front(string TlsName, string HttpHost, string PathPrefix, SignalTlsPolicy Trust, int Port = 443,
        bool Http2 = false, string? Name = null)
    {
        internal Uri Address(string scheme, string path) =>
            new UriBuilder(scheme, TlsName, Port, PathPrefix + path).Uri;
    }

    internal sealed record FrontProvider(string HttpHost, string PathPrefix, SignalTlsPolicy Trust,
        IReadOnlyList<string> TlsNames, bool UseAllDomains = false, bool Http2 = false, string? Name = null);

    internal sealed record DirectRoute(string DnsName, string TlsName, int Port, SignalTlsPolicy Trust, bool Http2,
        string? HttpHost = null);

    internal sealed record Route(Front? DomainFront = null, Front? Reflector = null, bool BypassExplicitProxy = false,
        DirectRoute? Direct = null)
    {
        internal string Host(Uri service) => DomainFront?.TlsName ?? Direct?.DnsName ?? service.IdnHost;
        internal string TlsName(Uri service) => DomainFront?.TlsName ?? Direct?.TlsName ?? service.IdnHost;
        internal int Port(Uri service) => DomainFront?.Port ?? Direct?.Port ?? service.Port;
        internal bool UseHttp2(bool serviceHttp2) => DomainFront?.Http2 ?? Direct?.Http2 ?? serviceHttp2;
        internal SignalTlsPolicy Trust(SignalTlsPolicy serviceTrust) => DomainFront?.Trust ?? Direct?.Trust ?? serviceTrust;
        internal string? HttpHost => DomainFront?.HttpHost ?? Direct?.HttpHost;
    }

    internal static IReadOnlyList<Route> ForService(Uri service, SignalNetworkOptions options, Func<int> randomIndex)
    {
        var direct = new Route();
        string host = service.IdnHost;
        bool staging = host.EndsWith(".staging.signal.org", StringComparison.Ordinal);
        string? prefix = host switch
        {
            "grpc.chat.signal.org" or "grpc.chat.staging.signal.org" => "/service",
            "cdsi.signal.org" or "cdsi.staging.signal.org" => "/cdsi",
            "svr2.signal.org" or "svr2.staging.signal.org" => "/svr2",
            "svrb.signal.org" or "svrb.staging.signal.org" => "/svrb",
            "bts.signal.org" or "bts.staging.signal.org" => "/bts",
            _ => null,
        };
        if (prefix is null)
            return WithExplicitProxy([direct], options);

        string suffix = staging ? "-staging" : "";
        string fastlyHost = $"reflector{suffix}-signal.global.ssl.fastly.net";
        const string googleHost = "reflector-nrgwuv7kwq-uc.a.run.app";
        IReadOnlyList<Route> routes = WithDomainFronts(direct,
        [
            new FrontProvider(fastlyHost, prefix + suffix, SignalTlsPolicy.SystemTrust, FastlyNames, Name: "proxyf"),
            new FrontProvider(googleHost, prefix + suffix, SignalTlsPolicy.GoogleReflectorRoots, GoogleNames, Name: "proxyg"),
        ], options.DomainFronting, randomIndex);
        if (!options.EnableCensorshipCircumvention || options.Proxy is not null)
            return WithExplicitProxy(routes, options);

        int reflectorIndex = randomIndex();
        string tunnel = "/tls-tunnel" + suffix;
        var fastly = new Front(FastlyNames[reflectorIndex % FastlyNames.Length], fastlyHost, tunnel, SignalTlsPolicy.SystemTrust, Name: "proxyf");
        var google = new Front(GoogleNames[reflectorIndex % GoogleNames.Length], googleHost, tunnel, SignalTlsPolicy.GoogleReflectorRoots, Name: "proxyg");
        return WithReflectors(routes, [fastly, google]);
    }

    internal static IReadOnlyList<Route> WithDomainFronts(Route direct, IReadOnlyList<FrontProvider> providers,
        SignalDomainFronting fronting, Func<int> randomIndex)
    {
        if (fronting == SignalDomainFronting.Disabled)
            return [direct];
        int index = randomIndex();
        return [direct, .. providers.SelectMany(provider =>
        {
            bool useAll = provider.UseAllDomains || fronting == SignalDomainFronting.AllDomains;
            return Names(provider.TlsNames, index, useAll).Select(name => direct with
            {
                DomainFront = new Front(name, provider.HttpHost, provider.PathPrefix, provider.Trust, Http2: provider.Http2,
                    Name: provider.Name),
            });
        })];
    }

    internal static IReadOnlyList<Route> WithExplicitProxy(IReadOnlyList<Route> routes, SignalNetworkOptions options)
    {
        if (options.Proxy is null || options.ProxyRouteOrder == SignalProxyRouteOrder.ProxyOnly)
            return routes;
        var direct = routes.Select(route => route with { BypassExplicitProxy = true });
        return options.ProxyRouteOrder switch
        {
            SignalProxyRouteOrder.DirectThenProxy => [.. direct, .. routes],
            SignalProxyRouteOrder.ProxyThenDirect => [.. routes, .. direct],
            _ => throw new ArgumentOutOfRangeException(nameof(options), "Unknown proxy route order."),
        };
    }

    internal static IReadOnlyList<Route> WithReflectors(IReadOnlyList<Route> routes, IReadOnlyList<Front> reflectors) =>
        [.. routes, .. reflectors.SelectMany(reflector => routes.Select(route => route with { Reflector = reflector }))];

    private static IEnumerable<string> Names(IReadOnlyList<string> names, int index, bool all) =>
        all ? names : [names[index % names.Count]];
}
