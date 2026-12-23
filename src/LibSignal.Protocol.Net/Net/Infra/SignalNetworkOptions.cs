// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/timeouts.rs and rust/net/infra/src/route/proxy.rs (libsignal v0.110.0).

#nullable enable

using System;

namespace LibSignal.Net;

/// <summary>Controls TLS, DNS, proxy routing and connection timeouts.</summary>
public sealed class SignalNetworkOptions
{
    /// <summary>The certificate trust policy for destination TLS.</summary>
    public SignalTlsPolicy Tls { get; init; } = SignalTlsPolicy.SignalRoots();

    /// <summary>An HTTP, HTTPS, SOCKS4, SOCKS4a, SOCKS, SOCKS5, SOCKS5h, or org.signal.tls proxy address.</summary>
    public Uri? Proxy { get; init; }

    /// <summary>Enables the upstream development-only UNENCRYPTED_FOR_TESTING Signal proxy URL.</summary>
    public bool AllowUnencryptedSignalProxyForTesting { get; init; }

    /// <summary>The TLS trust policy for an HTTPS or transparent Signal proxy.</summary>
    public SignalTlsPolicy ProxyTls { get; init; } = SignalTlsPolicy.SystemTrust;

    /// <summary>Whether routes may use IPv6.</summary>
    public bool UseIpv6 { get; init; } = true;

    /// <summary>Whether a failed system lookup may fall back to Cloudflare DNS over HTTPS.</summary>
    public bool UseDnsOverHttps { get; init; } = true;

    /// <summary>The timeout for opening a connection, including the HTTP upgrade.</summary>
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(60);

    /// <summary>The interval between WebSocket keep alive pings.</summary>
    public TimeSpan KeepAliveInterval { get; init; } = TimeSpan.FromSeconds(31);

    /// <summary>How long to wait for the peer to answer a keep alive ping.</summary>
    public TimeSpan KeepAliveTimeout { get; init; } = TimeSpan.FromSeconds(14);

    /// <summary>The default timeout for chat and HTTP requests.</summary>
    public TimeSpan RequestTimeout { get; init; } = TimeSpan.FromSeconds(60);

    /// <summary>The maximum reassembled inbound WebSocket message size.</summary>
    public int MaxWebSocketMessageBytes { get; init; } = 64 * 1024 * 1024;
}
