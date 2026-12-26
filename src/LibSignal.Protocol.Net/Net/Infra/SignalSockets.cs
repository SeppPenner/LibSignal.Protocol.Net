// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/{http_client,tcp_ssl}.rs and rust/net/infra/src/tcp_ssl/proxy/{https,socks}.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace LibSignal.Net;

internal sealed class SignalSockets(SignalNetworkOptions options, IReadOnlyList<IPAddress> fallback, string? fallbackHost = null,
    IPAddress? fixedAddress = null, IPAddress? fixedProxyTarget = null)
{
    private readonly SignalDns resolver = options.Resolver;

    internal readonly record struct Peer(IPAddress Address, IPAddress? ProxyTarget = null, SignalDnsSource DnsSource = SignalDnsSource.Literal);

    internal enum ProxyMode { Http, Https, Socks4, Socks5, SignalTls, SignalTcp }

    internal sealed record ProxyRoute(string Host, int Port, ProxyMode Mode, bool ResolveTargetLocally, NetworkCredential? Credentials)
    {
        /// <inheritdoc/>
        public override string ToString() => $"{Mode} at {Host}:{Port}";
    }

    internal readonly record struct TlsRoute(RouteHistory.RouteKey Key, bool Http2);

    internal sealed record HttpRoute(SignalCensorshipRoutes.Route Route, Stream Stream) : IAsyncDisposable
    {
        /// <inheritdoc/>
        public ValueTask DisposeAsync() => Stream.DisposeAsync();
    }

    internal sealed record TlsConnection(Stream Stream, IPAddress? LocalAddress) : IDisposable, IAsyncDisposable
    {
        /// <inheritdoc/>
        public void Dispose() => Stream.Dispose();

        /// <inheritdoc/>
        public ValueTask DisposeAsync() => Stream.DisposeAsync();
    }

    internal IPAddress? LocalAddress { get; private set; }

    internal SignalSockets ForPeer(Peer peer) => new(options, fallback, fallbackHost, peer.Address, peer.ProxyTarget);

    internal RouteHistory.RouteKey RouteKey(Uri service, SignalCensorshipRoutes.Route route, Peer peer) =>
        new(route.Host(service), route.Port(service), peer.Address.ToString(),
            route.Reflector?.TlsName ?? (route.BypassExplicitProxy ? null : options.Proxy?.Scheme), peer.ProxyTarget,
            route.DomainFront is null ? route.Direct?.TlsName : null);

    internal SignalConnectionInfo Describe(SignalCensorshipRoutes.Route route, Peer peer)
    {
        string name = GetProxyRoute(route)?.Mode switch
        {
            ProxyMode.SignalTls or ProxyMode.SignalTcp => "tlsproxy",
            ProxyMode.Socks4 or ProxyMode.Socks5 => "socksproxy",
            ProxyMode.Http or ProxyMode.Https => "httpproxy",
            _ => route.Reflector is { } reflector ? reflector.Name ?? "reflector"
                : route.DomainFront is { } front ? front.Name ?? "front" : "direct",
        };
        return new SignalConnectionInfo(name, peer.DnsSource, peer.Address.ToString());
    }

    internal async Task<Peer[]> ResolvePeersAsync(Uri service, SignalCensorshipRoutes.Route route, CancellationToken token)
    {
        ProxyRoute? proxy = GetProxyRoute(route);
        Task<SignalDns.LookupResult> peers = ResolveRouteAsync(service, route, proxy, token);
        if (proxy?.ResolveTargetLocally != true ||
            IPAddress.TryParse(route.Host(service), out _))
        {
            var resolved = await peers.ConfigureAwait(false);
            return resolved.Addresses.Select(ip => new Peer(ip, DnsSource: resolved.Source)).ToArray();
        }

        string host = route.Host(service);
        Task<IPAddress[]> targets = resolver.ResolveAsync(host, route.DomainFront is null ? FallbackFor(host) : [], token);
        await Task.WhenAll(peers, targets).ConfigureAwait(false);
        var targetAddresses = await targets.ConfigureAwait(false);
        if (proxy.Mode == ProxyMode.Socks4)
            targetAddresses = targetAddresses.Where(address => address.AddressFamily == AddressFamily.InterNetwork).ToArray();

        var proxyAddresses = await peers.ConfigureAwait(false);
        Peer[] pairs = proxyAddresses.Addresses.SelectMany(ip =>
            targetAddresses.Select(target => new Peer(ip, target, proxyAddresses.Source))).ToArray();
        var v6 = pairs.Where(pair => pair.Address.AddressFamily == AddressFamily.InterNetworkV6 &&
            pair.ProxyTarget!.AddressFamily == AddressFamily.InterNetworkV6).Select((pair, index) => (Pair: pair, Index: index));
        var v4 = pairs.Where(pair => pair.Address.AddressFamily == AddressFamily.InterNetwork &&
            pair.ProxyTarget!.AddressFamily == AddressFamily.InterNetwork).Select((pair, index) => (Pair: pair, Index: index));
        return [.. v6.Concat(v4).OrderBy(entry => entry.Index).Select(entry => entry.Pair),
            .. pairs.Where(pair => pair.Address.AddressFamily != pair.ProxyTarget!.AddressFamily)];
    }

    private Task<SignalDns.LookupResult> ResolveRouteAsync(Uri service, SignalCensorshipRoutes.Route route, ProxyRoute? proxy,
        CancellationToken token)
    {
        string host = proxy?.Host ?? route.Reflector?.TlsName ?? route.Host(service);
        return resolver.ResolveWithSourceAsync(host, proxy is null && route.Reflector is null && route.DomainFront is null
            ? FallbackFor(host) : [], token);
    }

    internal HttpMessageHandler CreateHttpServiceHandler(Uri service, string? userAgent = null,
        IReadOnlyList<SignalCensorshipRoutes.Route>? configuredRoutes = null)
    {
        IReadOnlyList<SignalCensorshipRoutes.Route> Routes() => configuredRoutes ??
            SignalCensorshipRoutes.ForService(service, options, () => RandomNumberGenerator.GetInt32(int.MaxValue));

        SocketsHttpHandler handler = CreateHandler();
        var preface = new Http2ClientPreface();
        preface.AttachTo(handler);
        var direct = handler.ConnectCallback!;
        handler.ConnectCallback = async (context, token) =>
        {
            if (!context.DnsEndPoint.Host.Equals(service.IdnHost, StringComparison.OrdinalIgnoreCase) ||
                context.DnsEndPoint.Port != service.Port)
                return await direct(context, token).ConfigureAwait(false);

            HttpRoute connected = await ConnectHttpRoutesAsync(service, userAgent, Routes().Where(route => route.DomainFront is null),
                context.InitialRequestMessage.Version.Major >= 2, token, preface.WriteAsync).ConfigureAwait(false);
            return connected.Stream;
        };
        bool[] frontProtocols = Routes().Where(route => route.DomainFront is not null)
            .Select(route => route.DomainFront!.Http2).Distinct().ToArray();
        return frontProtocols.Length != 0
            ? new SignalHttpServiceHandler(this, options, service, userAgent, Routes, handler, frontProtocols)
            : handler;
    }

    internal async Task<HttpRoute> ConnectHttpRoutesAsync(Uri service, string? userAgent,
        IEnumerable<SignalCensorshipRoutes.Route> routes, bool http2, CancellationToken cancellationToken,
        Func<SslStream, CancellationToken, ValueTask>? writeHttp2Preface = null)
    {
        var tlsHandshake = new SemaphoreSlim(1);
        var interfaceMonitor = new RouteInterfaceMonitor(options.TimeProvider, options.Routes);
        var providers = routes.Select(route =>
            (Func<CancellationToken, Task<RouteConnector.Candidate<HttpRoute>[]>>)(stop => Resolve(route, stop))).ToArray();
        return await RouteConnector.RaceAsync(providers, options.TimeProvider, options.Routes, cancellationToken,
            diagnoseUntrustedCertificate: true).ConfigureAwait(false);

        async Task<RouteConnector.Candidate<HttpRoute>[]> Resolve(SignalCensorshipRoutes.Route route, CancellationToken token)
        {
            Peer[] candidates = await ResolvePeersAsync(service, route, token).ConfigureAwait(false);
            return candidates.Select(peer => new RouteConnector.Candidate<HttpRoute>(
                RouteKey(service, route, peer),
                stop => interfaceMonitor.ConnectAsync(peer.Address, attempt => ConnectAsync(peer, attempt), stop))).ToArray();

            async Task<HttpRoute> ConnectAsync(Peer peer, CancellationToken attempt)
            {
                TlsConnection connection = await ForPeer(peer).ConnectServiceTlsAsync(route, service, userAgent,
                    http2, false, attempt, tlsHandshake).ConfigureAwait(false);
                if (writeHttp2Preface is not null && connection.Stream is SslStream tls &&
                    tls.NegotiatedApplicationProtocol == SslApplicationProtocol.Http2)
                {
                    try
                    {
                        await writeHttp2Preface(tls, attempt).ConfigureAwait(false);
                    }
                    catch
                    {
                        await connection.DisposeAsync().ConfigureAwait(false);
                        throw;
                    }
                }
                return new HttpRoute(route, connection.Stream);
            }
        }
    }

    internal SocketsHttpHandler CreateHandler(SignalCensorshipRoutes.Route? route = null, Uri? service = null,
        string? userAgent = null, bool http2 = false, bool usePreconnect = false, SemaphoreSlim? tlsHandshake = null)
    {
        var connect = CreateTransportConnector(route, service, userAgent);
        return new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            UseProxy = false,
            ConnectTimeout = options.ConnectTimeout,
            SslOptions = options.Tls.CreateOptions(),
            ConnectCallback = service is null
                ? (context, token) => connect(context.DnsEndPoint, token)
                : async (_, token) => (await ConnectServiceTlsAsync(route ?? new(), service, connect,
                    http2, usePreconnect, token, tlsHandshake).ConfigureAwait(false)).Stream,
            PlaintextStreamFilter = (context, _) =>
            {
                if (context.PlaintextStream is SslStream tls)
                    SignalTlsPolicy.ValidateNegotiatedCipher(tls);
                return ValueTask.FromResult(context.PlaintextStream);
            },
        };
    }

    internal Func<DnsEndPoint, CancellationToken, ValueTask<Stream>> CreateTransportConnector(
        SignalCensorshipRoutes.Route? route, Uri? service, string? userAgent)
    {
        if (GetProxyRoute(route) is { } proxy)
        {
            return proxy.Mode switch
            {
                ProxyMode.Http or ProxyMode.Https => (endpoint, token) => ConnectHttpProxyAsync(endpoint, proxy, token),
                ProxyMode.Socks4 or ProxyMode.Socks5 => (endpoint, token) => ConnectSocksAsync(endpoint, proxy, token),
                ProxyMode.SignalTls => (_, token) => ConnectTransparentAsync(proxy, token),
                ProxyMode.SignalTcp => (_, token) => ConnectTcpAsync(new DnsEndPoint(proxy.Host, proxy.Port), [], token),
                _ => throw new ArgumentException("Unsupported Signal proxy configuration."),
            };
        }
        if (route?.Reflector is { } reflector && service is not null)
        {
            return async (_, token) =>
            {
                SignalReflectorStream transport = await SignalReflectorStream.ConnectAsync(reflector,
                    route.Host(service), route.Port(service), userAgent, options, fixedAddress, token).ConfigureAwait(false);
                LocalAddress = transport.LocalAddress;
                return transport;
            };
        }
        return (endpoint, token) => ConnectTcpAsync(endpoint, FallbackFor(endpoint.Host), token);
    }

    internal ValueTask<TlsConnection> ConnectServiceTlsAsync(SignalCensorshipRoutes.Route route, Uri service,
        string? userAgent, bool http2, bool usePreconnect, CancellationToken token, SemaphoreSlim? tlsHandshake = null) =>
        ConnectServiceTlsAsync(route, service, CreateTransportConnector(route, service, userAgent), http2, usePreconnect, token, tlsHandshake);

    private async ValueTask<TlsConnection> ConnectServiceTlsAsync(SignalCensorshipRoutes.Route route, Uri service,
        Func<DnsEndPoint, CancellationToken, ValueTask<Stream>> connect, bool http2, bool usePreconnect, CancellationToken token,
        SemaphoreSlim? tlsHandshake)
    {
        bool requireHttp2 = route.UseHttp2(http2);
        TlsConnection connected = usePreconnect && fixedAddress is not null
            ? await options.Preconnected.ConnectAsync(
                new TlsRoute(RouteKey(service, route, new Peer(fixedAddress, fixedProxyTarget)), requireHttp2),
                true, OpenAsync, token).ConfigureAwait(false)
            : await OpenAsync(token).ConfigureAwait(false);
        LocalAddress = connected.LocalAddress;
        return connected;

        async ValueTask<TlsConnection> OpenAsync(CancellationToken stop)
        {
            long started = options.TimeProvider.GetTimestamp();
            var destination = new DnsEndPoint(route.Host(service), route.Port(service));
            Stream transport = await connect(destination, stop).ConfigureAwait(false);
            SslStream tls = await AuthenticateWithTimeoutAsync(transport, route.Trust(options.Tls),
                route.TlsName(service), requireHttp2 ? SslApplicationProtocol.Http2 : SslApplicationProtocol.Http11,
                started, stop, requireHttp2, tlsHandshake).ConfigureAwait(false);
            return new TlsConnection(tls, LocalAddress);
        }
    }

    private ProxyRoute? GetProxyRoute(SignalCensorshipRoutes.Route? route) =>
        route?.BypassExplicitProxy != true && options.Proxy is { } address
        ? ParseProxyAddress(address, options.AllowUnencryptedSignalProxyForTesting) : null;

    internal static ProxyRoute ParseProxyAddress(Uri proxy, bool allowUnencrypted = false)
    {
        if (!proxy.IsAbsoluteUri || proxy.Host.Length == 0 || proxy.AbsolutePath is not ("" or "/") ||
            proxy.Query.Length != 0 || proxy.Fragment.Length != 0 || proxy.Port == 0)
            throw new ArgumentException("Invalid Signal proxy authority.");
        var credentials = ProxyCredentials(proxy);
        if (proxy.Scheme is "socks4" or "socks4a" && credentials?.Password.Length > 0)
            throw new ArgumentException("SOCKS4 does not support a proxy password.");
        if (proxy.Scheme == "org.signal.tls" && credentials is not null &&
            (!allowUnencrypted || credentials.UserName != "UNENCRYPTED_FOR_TESTING"))
            throw new ArgumentException("The Signal TLS proxy scheme does not accept credentials.");

        (ProxyMode mode, int defaultPort, bool localTarget) = proxy.Scheme switch
        {
            "http" => (ProxyMode.Http, 80, false),
            "https" => (ProxyMode.Https, 443, false),
            "socks4" => (ProxyMode.Socks4, 1080, true),
            "socks4a" => (ProxyMode.Socks4, 1080, false),
            "socks" or "socks5" => (ProxyMode.Socks5, 1080, true),
            "socks5h" => (ProxyMode.Socks5, 1080, false),
            "org.signal.tls" when credentials is null => (ProxyMode.SignalTls, 443, false),
            "org.signal.tls" => (ProxyMode.SignalTcp, 80, false),
            _ => throw new ArgumentException("Unsupported Signal proxy configuration."),
        };
        return new ProxyRoute(proxy.IdnHost, proxy.Port == -1 ? defaultPort : proxy.Port, mode, localTarget,
            mode == ProxyMode.SignalTcp ? null : credentials);
    }

    private IReadOnlyList<IPAddress> FallbackFor(string host) =>
        fallbackHost is null || host.Equals(fallbackHost, StringComparison.OrdinalIgnoreCase) ? fallback : [];

    private async ValueTask<Stream> ConnectTcpAsync(DnsEndPoint endpoint, IReadOnlyList<IPAddress> staticAddresses,
        CancellationToken token)
    {
        if (fixedAddress is not null)
        {
            Stream connected = await RouteConnector.ConnectTcpAsync(fixedAddress, endpoint.Port, options.TimeProvider, token,
                options.DisableNagleAlgorithm, options.ConnectSocketAsync).ConfigureAwait(false);
            LocalAddress = (((NetworkStream)connected).Socket.LocalEndPoint as IPEndPoint)?.Address;
            return connected;
        }
        IPAddress[] addresses = await resolver.ResolveAsync(endpoint.Host, staticAddresses, token).ConfigureAwait(false);
        return await RouteConnector.RaceTcpAsync(addresses, endpoint.Host, endpoint.Port, options.TimeProvider, options.Routes,
            token, options.DisableNagleAlgorithm, options.ConnectSocketAsync).ConfigureAwait(false);
    }

    private async ValueTask<Stream> ConnectTransparentAsync(ProxyRoute proxy, CancellationToken token)
    {
        long started = options.TimeProvider.GetTimestamp();
        Stream transport = await ConnectTcpAsync(new DnsEndPoint(proxy.Host, proxy.Port), [], token).ConfigureAwait(false);
        return await ConnectProxyTlsAsync(transport, proxy.Host, started, token).ConfigureAwait(false);
    }

    private async ValueTask<Stream> ConnectProxyTlsAsync(Stream transport, string host, long started, CancellationToken token,
        bool http = false)
    {
        var tls = await AuthenticateWithTimeoutAsync(transport, options.ProxyTls, host,
            http ? SslApplicationProtocol.Http11 : null, started, token).ConfigureAwait(false);
        // SocketsHttpHandler treats an SslStream from ConnectCallback as destination TLS.
        return new ProxyTunnel(tls);
    }

    private ValueTask<SslStream> AuthenticateWithTimeoutAsync(Stream transport, SignalTlsPolicy trust, string host,
        SslApplicationProtocol? protocol, long started, CancellationToken token, bool requireAlpn = false,
        SemaphoreSlim? tlsHandshake = null)
    {
        TimeProvider clock = options.TimeProvider;
        TimeSpan timeout = RouteConnector.TlsTimeout(clock.GetElapsedTime(started));
        var connecting = RouteConnector.ConnectWithDeadlineAsync(AuthenticateAsync,
            timeout, clock, token, "The TLS handshake timed out.");
        return RouteConnector.ObserveConnectAsync(connecting, TimeSpan.FromSeconds(3), clock, "TLS");

        async ValueTask<SslStream> AuthenticateAsync(CancellationToken stop)
        {
            if (tlsHandshake is null)
                return await AuthenticateTlsAsync(transport, trust, host, protocol, stop, requireAlpn).ConfigureAwait(false);
            try
            {
                await tlsHandshake.WaitAsync(stop).ConfigureAwait(false);
            }
            catch
            {
                await transport.DisposeAsync().ConfigureAwait(false);
                throw;
            }
            try
            {
                return await AuthenticateTlsAsync(transport, trust, host, protocol, stop, requireAlpn).ConfigureAwait(false);
            }
            finally
            {
                tlsHandshake.Release();
            }
        }
    }

    internal static async ValueTask<SslStream> AuthenticateTlsAsync(Stream transport, SignalTlsPolicy trust, string host,
        SslApplicationProtocol? protocol, CancellationToken token, bool requireAlpn = false)
    {
        var tls = new SslStream(transport);
        bool untrustedSelfIssuedChain = false;
        IReadOnlyList<string>? rejectedFingerprints = null;
        try
        {
            SslClientAuthenticationOptions auth = trust.CreateOptions();
            auth.TargetHost = host;
            var validate = auth.RemoteCertificateValidationCallback!;
            auth.RemoteCertificateValidationCallback = (sender, certificate, chain, errors) =>
            {
                bool accepted = validate(sender, certificate, chain, errors);
                if (!accepted)
                {
                    rejectedFingerprints = SignalTlsPolicy.CertificateFingerprints(certificate, chain);
                    Trace.TraceInformation("TLS certificate validation failed. Chain SHA-256 fingerprints: {0}",
                        string.Join(", ", rejectedFingerprints));
                }
                if (!accepted && chain is { ChainElements.Count: > 0 } &&
                    (errors & SslPolicyErrors.RemoteCertificateChainErrors) != 0)
                {
                    X509ChainElement root = chain.ChainElements[^1];
                    untrustedSelfIssuedChain = root.Certificate.SubjectName.RawData.AsSpan()
                        .SequenceEqual(root.Certificate.IssuerName.RawData) &&
                        root.ChainElementStatus.Any(status => status.Status.HasFlag(X509ChainStatusFlags.UntrustedRoot)) &&
                        !root.ChainElementStatus.Any(status => status.Status.HasFlag(X509ChainStatusFlags.NotSignatureValid));
                }
                return accepted;
            };
            if (protocol is { } alpn)
                auth.ApplicationProtocols = [alpn];
            await tls.AuthenticateAsClientAsync(auth, token).ConfigureAwait(false);
            SignalTlsPolicy.ValidateNegotiatedCipher(tls);
            if (requireAlpn && tls.NegotiatedApplicationProtocol != protocol)
                throw new AuthenticationException("The peer did not negotiate the required application protocol.");
            return tls;
        }
        catch (AuthenticationException error) when (untrustedSelfIssuedChain)
        {
            await tls.DisposeAsync().ConfigureAwait(false);
            throw new SignalUntrustedCertificateException(error, rejectedFingerprints);
        }
        catch
        {
            await tls.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private async ValueTask<Stream> ConnectHttpProxyAsync(DnsEndPoint destination, ProxyRoute proxy, CancellationToken token)
    {
        long started = options.TimeProvider.GetTimestamp();
        Stream proxyStream = await ConnectTcpAsync(new DnsEndPoint(proxy.Host, proxy.Port), [], token).ConfigureAwait(false);
        if (proxy.Mode == ProxyMode.Https)
            proxyStream = await ConnectProxyTlsAsync(proxyStream, proxy.Host, started, token, http: true).ConfigureAwait(false);
        try
        {
            string host = destination.Host;
            if (host.Contains(':', StringComparison.Ordinal) && !host.StartsWith('['))
                host = $"[{host}]";
            string authority = string.Create(CultureInfo.InvariantCulture, $"{host}:{destination.Port}");
            NetworkCredential? credentials = proxy.Credentials;
            string authorization = credentials is null ? "" : "Proxy-Authorization: " +
                SignalCredentials.BasicAuthorization(credentials.UserName, credentials.Password) + "\r\n";
            await proxyStream.WriteAsync(Encoding.ASCII.GetBytes(
                $"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n{authorization}\r\n"), token).ConfigureAwait(false);
            byte[] header = new byte[8192];
            for (int i = 0; i < header.Length; i++)
            {
                await proxyStream.ReadExactlyAsync(header.AsMemory(i, 1), token).ConfigureAwait(false);
                if (i < 3 || !header.AsSpan(i - 3, 4).SequenceEqual("\r\n\r\n"u8))
                    continue;
                string status = Encoding.ASCII.GetString(header, 0, Array.IndexOf(header, (byte)'\r', 0, i + 1));
                string[] fields = status.Split(' ', 3);
                if (fields.Length < 2 || fields[0] is not ("HTTP/1.1" or "HTTP/1.0") ||
                    !int.TryParse(fields[1], NumberStyles.None, CultureInfo.InvariantCulture, out int code))
                    throw new IOException("Invalid HTTP proxy response.");
                if (code is < 200 or >= 300)
                    throw new HttpRequestException($"The HTTP proxy rejected CONNECT with status {code}.",
                        inner: null, (HttpStatusCode)code);
                return proxyStream;
            }
            throw new IOException("The HTTP proxy response headers exceed the size limit.");
        }
        catch
        {
            await proxyStream.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private async ValueTask<Stream> ConnectSocksAsync(DnsEndPoint destination, ProxyRoute proxy, CancellationToken token)
    {
        bool socks4 = proxy.Mode == ProxyMode.Socks4;
        string host = destination.Host;
        IPAddress?[] addresses = fixedProxyTarget is { } target ? [target]
            : IPAddress.TryParse(host, out IPAddress? literal) ? [literal]
            : !proxy.ResolveTargetLocally ? new IPAddress?[] { null }
            : await resolver.ResolveAsync(host, FallbackFor(host), token).ConfigureAwait(false);
        if (socks4)
            addresses = addresses.Where(address => address is null || address.AddressFamily == AddressFamily.InterNetwork).ToArray();

        NetworkCredential? credentials = proxy.Credentials;
        Exception? failure = null;
        foreach (IPAddress? address in addresses)
        {
            Stream stream = await ConnectTcpAsync(new DnsEndPoint(proxy.Host, proxy.Port), [], token).ConfigureAwait(false);
            try
            {
                if (socks4)
                    await NegotiateSocks4Async(stream, address, host, destination.Port, credentials?.UserName, token)
                        .ConfigureAwait(false);
                else
                    await NegotiateSocks5Async(stream, address, host, destination.Port, credentials, token).ConfigureAwait(false);
                return stream;
            }
            catch (Exception error) when (error is IOException or OperationCanceledException)
            {
                await stream.DisposeAsync().ConfigureAwait(false);
                token.ThrowIfCancellationRequested();
                failure = error;
            }
            catch
            {
                await stream.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }
        throw new IOException("The SOCKS proxy could not connect to the service.", failure);
    }

    private static NetworkCredential? ProxyCredentials(Uri proxy)
    {
        if (proxy.UserInfo.Length == 0)
            return null;
        string[] fields = proxy.UserInfo.Split(':', 2);
        return new NetworkCredential(Uri.UnescapeDataString(fields[0]),
            fields.Length == 2 ? Uri.UnescapeDataString(fields[1]) : "");
    }

    private static async Task NegotiateSocks4Async(Stream stream, IPAddress? address, string host, int port,
        string? userId, CancellationToken token)
    {
        byte[] user = Encoding.UTF8.GetBytes(userId ?? "");
        if (Array.IndexOf(user, (byte)0) >= 0)
            throw new ArgumentException("The SOCKS4 user ID cannot contain a NUL.");
        byte[] ip = address?.GetAddressBytes() ?? [0, 0, 0, 1];
        byte[] domain = address is null ? [.. Encoding.ASCII.GetBytes(host), 0] : [];
        byte[] request = [4, 1, 0, 0, .. ip, .. user, 0, .. domain];
        BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(2), (ushort)port);
        await stream.WriteAsync(request, token).ConfigureAwait(false);
        byte[] response = new byte[8];
        await stream.ReadExactlyAsync(response, token).ConfigureAwait(false);
        if (response[0] != 0 || response[1] != 90)
            throw new IOException("The SOCKS4 proxy rejected the connection.");
    }

    private static async Task NegotiateSocks5Async(Stream stream, IPAddress? address, string host, int port,
        NetworkCredential? credentials, CancellationToken token)
    {
        byte method = credentials is null ? (byte)0 : (byte)2;
        await stream.WriteAsync(new byte[] { 5, 1, method }, token).ConfigureAwait(false);
        byte[] response = new byte[4];
        await stream.ReadExactlyAsync(response.AsMemory(0, 2), token).ConfigureAwait(false);
        if (response[0] != 5 || response[1] != method)
            throw new IOException("The SOCKS proxy rejected the authentication method.");
        if (credentials is not null)
        {
            byte[] username = Encoding.UTF8.GetBytes(credentials.UserName);
            byte[] password = Encoding.UTF8.GetBytes(credentials.Password);
            if (username.Length is 0 or > 255 || password.Length is 0 or > 255)
                throw new ArgumentException("SOCKS5 credentials require 1 to 255 bytes per field.");
            byte[] auth = [1, (byte)username.Length, .. username, (byte)password.Length, .. password];
            await stream.WriteAsync(auth, token).ConfigureAwait(false);
            await stream.ReadExactlyAsync(response.AsMemory(0, 2), token).ConfigureAwait(false);
            if (response[0] != 1 || response[1] != 0)
                throw new IOException("The SOCKS proxy rejected the credentials.");
        }

        byte[] target;
        if (address is null)
        {
            byte[] domain = Encoding.ASCII.GetBytes(host);
            if (domain.Length is 0 or > 255)
                throw new ArgumentException("Invalid SOCKS5 destination hostname.", nameof(host));
            target = [3, (byte)domain.Length, .. domain];
        }
        else
        {
            byte[] ip = address.GetAddressBytes();
            target = [ip.Length == 4 ? (byte)1 : (byte)4, .. ip];
        }
        byte[] request = [5, 1, 0, .. target, 0, 0];
        BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(^2), (ushort)port);
        await stream.WriteAsync(request, token).ConfigureAwait(false);
        await stream.ReadExactlyAsync(response, token).ConfigureAwait(false);
        if (response[0] != 5 || response[1] != 0 || response[2] != 0)
            throw new IOException("The SOCKS proxy rejected the connection.");
        int length = response[3] switch
        {
            1 => 4,
            4 => 16,
            3 => await ReadDomainLengthAsync(stream, token).ConfigureAwait(false),
            _ => throw new IOException("Invalid address type in the SOCKS response."),
        };
        await stream.ReadExactlyAsync(new byte[length + 2], token).ConfigureAwait(false);
    }

    private static async Task<int> ReadDomainLengthAsync(Stream stream, CancellationToken token)
    {
        byte[] length = new byte[1];
        await stream.ReadExactlyAsync(length, token).ConfigureAwait(false);
        return length[0];
    }

    private sealed class ProxyTunnel(Stream stream) : Stream
    {
        /// <inheritdoc/>
        public override bool CanRead => stream.CanRead;
        /// <inheritdoc/>
        public override bool CanWrite => stream.CanWrite;
        /// <inheritdoc/>
        public override bool CanSeek => false;
        /// <inheritdoc/>
        public override long Length => throw new NotSupportedException();
        /// <inheritdoc/>
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        /// <inheritdoc/>
        public override void Flush() => stream.Flush();
        /// <inheritdoc/>
        public override Task FlushAsync(CancellationToken cancellationToken) => stream.FlushAsync(cancellationToken);
        /// <inheritdoc/>
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        /// <inheritdoc/>
        public override void SetLength(long value) => throw new NotSupportedException();
        /// <inheritdoc/>
        public override int Read(byte[] buffer, int offset, int count) => stream.Read(buffer, offset, count);
        /// <inheritdoc/>
        public override void Write(byte[] buffer, int offset, int count) => stream.Write(buffer, offset, count);
        /// <inheritdoc/>
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            stream.ReadAsync(buffer, cancellationToken);
        /// <inheritdoc/>
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            stream.WriteAsync(buffer, cancellationToken);

        /// <inheritdoc/>
        protected override void Dispose(bool disposing)
        {
            if (disposing)
                stream.Dispose();
            base.Dispose(disposing);
        }
    }
}
