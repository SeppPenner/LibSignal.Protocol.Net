// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/timeouts.rs and rust/net/infra/src/route/proxy.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace LibSignal.Net;

/// <summary>Chooses how service routes use an explicitly configured proxy.</summary>
public enum SignalProxyRouteOrder
{
    /// <summary>Offer only routes through the configured proxy.</summary>
    ProxyOnly,
    /// <summary>Offer the direct route set first, followed by the same set through the proxy.</summary>
    DirectThenProxy,
    /// <summary>Offer the route set through the proxy first, followed by the direct set.</summary>
    ProxyThenDirect,
}

/// <summary>Controls TLS, DNS, proxy routing and connection timeouts.</summary>
public sealed class SignalNetworkOptions
{
    private SignalDns? resolver;
    private RouteHistory? routes;
    private RouteHistory? services;
    private TlsPreconnectCache<SignalSockets.TlsRoute, SignalSockets.TlsConnection>? preconnected;
    private readonly object networkChanges = new();
    private long? lastNetworkChange;

    internal SignalDns Resolver
    {
        get => LazyInitializer.EnsureInitialized(ref resolver, () => new SignalDns(UseIpv6, UseDnsOverHttps, TimeProvider));
        init => resolver = value;
    }

    internal RouteHistory Routes => LazyInitializer.EnsureInitialized(ref routes, () => new RouteHistory(TimeProvider));

    internal RouteHistory Services => LazyInitializer.EnsureInitialized(ref services, () => new RouteHistory(TimeProvider));

    internal TlsPreconnectCache<SignalSockets.TlsRoute, SignalSockets.TlsConnection> Preconnected =>
        LazyInitializer.EnsureInitialized(ref preconnected, () => new(TimeProvider));

    internal Func<IPAddress, IPAddress> PreferredChatInterface { get; init; } = RouteInterfaceMonitor.PreferredAddress;
    internal Func<Socket, IPEndPoint, CancellationToken, ValueTask>? ConnectSocketAsync { get; init; }

    internal void StartNetworkChangeTracking()
    {
        lock (networkChanges)
            lastNetworkChange ??= TimeProvider.GetTimestamp();
    }

    internal bool NotifyNetworkChanged()
    {
        lock (networkChanges)
        {
            long now = TimeProvider.GetTimestamp();
            if (lastNetworkChange is { } last && TimeProvider.GetElapsedTime(last, now) < TimeSpan.FromSeconds(1))
                return false;
            lastNetworkChange = now;
            Resolver.OnNetworkChanged();
            Routes.Reset();
            return true;
        }
    }

    /// <summary>The certificate trust policy for destination TLS.</summary>
    public SignalTlsPolicy Tls { get; init; } = SignalTlsPolicy.SignalRoots();

    /// <summary>An HTTP, HTTPS, SOCKS4, SOCKS4a, SOCKS, SOCKS5, SOCKS5h, or org.signal.tls proxy address.</summary>
    public Uri? Proxy { get; init; }

    /// <summary>Controls whether direct service routes may be offered alongside the explicit proxy.</summary>
    public SignalProxyRouteOrder ProxyRouteOrder { get; init; }

    /// <summary>Enables the upstream development-only UNENCRYPTED_FOR_TESTING Signal proxy URL.</summary>
    public bool AllowUnencryptedSignalProxyForTesting { get; init; }

    /// <summary>The environment's HTTP/1.1 domain-fronted fallback routes to offer.</summary>
    public SignalDomainFronting DomainFronting { get; init; }

    /// <summary>Offers the environment's TLS-over-WebSocket CDN reflector routes when there is no explicit proxy.</summary>
    public bool EnableCensorshipCircumvention { get; init; }

    /// <summary>The TLS trust policy for an HTTPS or transparent Signal proxy.</summary>
    public SignalTlsPolicy ProxyTls { get; init; } = SignalTlsPolicy.SystemTrust;

    /// <summary>Whether routes may use IPv6.</summary>
    public bool UseIpv6 { get; init; } = true;

    /// <summary>Disables the Nagle algorithm for service and proxy TCP connections.</summary>
    public bool DisableNagleAlgorithm { get; init; }

    /// <summary>Whether a failed system lookup may fall back to Cloudflare DNS over HTTPS.</summary>
    public bool UseDnsOverHttps { get; init; } = true;

    /// <summary>The clock used for route delays, DNS deadlines and cache expiration.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    /// <summary>The timeout for opening a connection, including the HTTP upgrade.</summary>
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(60);

    /// <summary>The interval between WebSocket keep alive pings.</summary>
    public TimeSpan KeepAliveInterval { get; init; } = TimeSpan.FromSeconds(31);

    /// <summary>How long to wait for the peer to answer a keep alive ping.</summary>
    public TimeSpan KeepAliveTimeout { get; init; } = TimeSpan.FromSeconds(14);

    /// <summary>Independent WebSocket inactivity limits. When supplied, these replace the keep alive interval and timeout.</summary>
    public SignalWebSocketIdleOptions? WebSocketIdle { get; init; }

    /// <summary>The default timeout for chat and HTTP requests.</summary>
    public TimeSpan RequestTimeout { get; init; } = TimeSpan.FromSeconds(60);

    /// <summary>The overall deadline for gRPC streaming calls. The default lets the server or caller close the stream.</summary>
    public TimeSpan StreamingRequestTimeout { get; init; } = Timeout.InfiniteTimeSpan;

    /// <summary>The maximum reassembled inbound WebSocket message size.</summary>
    public int MaxWebSocketMessageBytes { get; init; } = 64 * 1024 * 1024;
}
