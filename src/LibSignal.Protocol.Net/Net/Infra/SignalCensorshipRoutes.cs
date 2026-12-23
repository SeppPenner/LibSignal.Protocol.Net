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
        bool Http2 = false)
    {
        internal Uri Address(string scheme, string path) =>
            new UriBuilder(scheme, TlsName, Port, PathPrefix + path).Uri;
    }

    internal sealed record Route(Front? DomainFront = null, Front? Reflector = null)
    {
        internal string Host(Uri service) => DomainFront?.TlsName ?? service.IdnHost;
        internal int Port(Uri service) => DomainFront?.Port ?? service.Port;
    }

    internal static IReadOnlyList<Route> ForService(Uri service, SignalNetworkOptions options, Func<int> randomIndex)
    {
        List<Route> direct = [new Route()];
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
            return direct;

        string suffix = staging ? "-staging" : "";
        string fastlyHost = $"reflector{suffix}-signal.global.ssl.fastly.net";
        const string googleHost = "reflector-nrgwuv7kwq-uc.a.run.app";
        if (options.DomainFronting != SignalDomainFronting.Disabled)
        {
            int index = randomIndex();
            bool all = options.DomainFronting == SignalDomainFronting.AllDomains;
            direct.AddRange(Names(FastlyNames, index, all).Select(name => new Route(
                new Front(name, fastlyHost, prefix + suffix, SignalTlsPolicy.SystemTrust))));
            direct.AddRange(Names(GoogleNames, index, all).Select(name => new Route(
                new Front(name, googleHost, prefix + suffix, SignalTlsPolicy.GoogleReflectorRoots))));
        }
        if (!options.EnableCensorshipCircumvention || options.Proxy is not null)
            return direct;

        int reflectorIndex = randomIndex();
        string tunnel = "/tls-tunnel" + suffix;
        var fastly = new Front(FastlyNames[reflectorIndex % FastlyNames.Length], fastlyHost, tunnel, SignalTlsPolicy.SystemTrust);
        var google = new Front(GoogleNames[reflectorIndex % GoogleNames.Length], googleHost, tunnel, SignalTlsPolicy.GoogleReflectorRoots);
        return [.. direct, .. direct.Select(route => route with { Reflector = fastly }),
            .. direct.Select(route => route with { Reflector = google })];
    }

    private static IEnumerable<string> Names(string[] names, int index, bool all) =>
        all ? names : [names[index % names.Length]];
}
