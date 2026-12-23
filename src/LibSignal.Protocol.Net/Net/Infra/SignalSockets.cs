// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/{http_client,tcp_ssl}.rs and rust/net/infra/src/tcp_ssl/proxy/{https,socks}.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace LibSignal.Net;

internal sealed class SignalSockets(SignalNetworkOptions options, IReadOnlyList<IPAddress> fallback, string? fallbackHost = null,
    IPAddress? fixedAddress = null, IPAddress? fixedProxyTarget = null)
{
    private readonly SignalDns resolver = options.Resolver;

    internal readonly record struct Peer(IPAddress Address, IPAddress? ProxyTarget = null);

    internal IPAddress? LocalAddress { get; private set; }

    internal SignalSockets ForPeer(Peer peer) => new(options, fallback, fallbackHost, peer.Address, peer.ProxyTarget);

    internal async Task<Peer[]> ResolvePeersAsync(Uri service, SignalCensorshipRoutes.Route route, CancellationToken token)
    {
        Task<IPAddress[]> peers = ResolveRouteAsync(service, route, token);
        if (options.Proxy is not { Scheme: "socks4" or "socks" or "socks5" } proxy ||
            IPAddress.TryParse(route.Host(service), out _))
            return (await peers.ConfigureAwait(false)).Select(ip => new Peer(ip)).ToArray();

        string host = route.Host(service);
        Task<IPAddress[]> targets = resolver.ResolveAsync(host, route.DomainFront is null ? FallbackFor(host) : [], token);
        await Task.WhenAll(peers, targets).ConfigureAwait(false);
        var targetAddresses = await targets.ConfigureAwait(false);
        if (proxy.Scheme == "socks4")
            targetAddresses = targetAddresses.Where(address => address.AddressFamily == AddressFamily.InterNetwork).ToArray();

        Peer[] pairs = (await peers.ConfigureAwait(false)).SelectMany(ip =>
            targetAddresses.Select(target => new Peer(ip, target))).ToArray();
        var v6 = pairs.Where(pair => pair.Address.AddressFamily == AddressFamily.InterNetworkV6 &&
            pair.ProxyTarget!.AddressFamily == AddressFamily.InterNetworkV6).Select((pair, index) => (Pair: pair, Index: index));
        var v4 = pairs.Where(pair => pair.Address.AddressFamily == AddressFamily.InterNetwork &&
            pair.ProxyTarget!.AddressFamily == AddressFamily.InterNetwork).Select((pair, index) => (Pair: pair, Index: index));
        return [.. v6.Concat(v4).OrderBy(entry => entry.Index).Select(entry => entry.Pair),
            .. pairs.Where(pair => pair.Address.AddressFamily != pair.ProxyTarget!.AddressFamily)];
    }

    private Task<IPAddress[]> ResolveRouteAsync(Uri service, SignalCensorshipRoutes.Route route, CancellationToken token)
    {
        Uri? proxy = options.Proxy;
        if (proxy is not null)
            ValidateProxyAddress(proxy);
        string host = proxy?.IdnHost ?? route.Reflector?.TlsName ?? route.Host(service);
        return resolver.ResolveAsync(host, proxy is null && route.Reflector is null && route.DomainFront is null
            ? FallbackFor(host) : [], token);
    }

    internal SocketsHttpHandler CreateHttpServiceHandler(Uri service, string? userAgent = null)
    {
        SocketsHttpHandler handler = CreateHandler();
        var interfaceMonitor = new RouteInterfaceMonitor(options.TimeProvider, options.Routes);
        var direct = handler.ConnectCallback!;
        handler.ConnectCallback = async (context, token) =>
        {
            if (!context.DnsEndPoint.Host.Equals(service.IdnHost, StringComparison.OrdinalIgnoreCase) ||
                context.DnsEndPoint.Port != service.Port)
                return await direct(context, token).ConfigureAwait(false);

            var providers = SignalCensorshipRoutes.ForService(service, options, () => RandomNumberGenerator.GetInt32(int.MaxValue))
                .Where(route => route.DomainFront is null)
                .Select(route => (Func<CancellationToken, Task<RouteConnector.Candidate<Stream>[]>>)(stop => Resolve(route, context, stop)))
                .ToArray();
            return await RouteConnector.RaceAsync(providers, options.TimeProvider, options.Routes, token,
                error => error is RouteInterfaceChangedException).ConfigureAwait(false);
        };
        return handler;

        async Task<RouteConnector.Candidate<Stream>[]> Resolve(SignalCensorshipRoutes.Route route,
            SocketsHttpConnectionContext context, CancellationToken token)
        {
            Peer[] candidates = await ResolvePeersAsync(service, route, token).ConfigureAwait(false);
            return candidates.Select(peer => new RouteConnector.Candidate<Stream>(
                new RouteHistory.RouteKey(service.IdnHost, service.Port, peer.Address.ToString(),
                    route.Reflector?.TlsName ?? options.Proxy?.Scheme, peer.ProxyTarget),
                stop => interfaceMonitor.ConnectAsync(peer.Address, attempt => ConnectAsync(peer, attempt), stop))).ToArray();

            async Task<Stream> ConnectAsync(Peer peer, CancellationToken attempt)
            {
                using SocketsHttpHandler routeHandler = ForPeer(peer).CreateHandler(route, service, userAgent,
                    http2: context.InitialRequestMessage.Version.Major >= 2);
                return await routeHandler.ConnectCallback!(context, attempt).ConfigureAwait(false);
            }
        }
    }

    internal SocketsHttpHandler CreateHandler(SignalCensorshipRoutes.Route? route = null, Uri? service = null,
        string? userAgent = null, bool http2 = false)
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            UseProxy = false,
            ConnectTimeout = options.ConnectTimeout,
            SslOptions = options.Tls.CreateOptions(),
            ConnectCallback = ConnectAsync,
            PlaintextStreamFilter = (context, _) =>
            {
                if (context.PlaintextStream is SslStream tls)
                    SignalTlsPolicy.ValidateNegotiatedCipher(tls);
                return ValueTask.FromResult(context.PlaintextStream);
            },
        };
        try
        {
            if (options.Proxy is { } proxy)
            {
                ValidateProxyAddress(proxy);

                switch (proxy.Scheme)
                {
                    case "http":
                    case "https":
                        handler.ConnectCallback = (context, token) => ConnectHttpProxyAsync(context.DnsEndPoint, proxy, token);
                        break;
                    case "socks4":
                    case "socks4a":
                    case "socks":
                    case "socks5h":
                    case "socks5":
                        handler.ConnectCallback = (context, token) => ConnectSocksAsync(context.DnsEndPoint, proxy, token);
                        break;
                    case "org.signal.tls" when proxy.UserInfo.Length == 0:
                        handler.ConnectCallback = (_, token) => ConnectTransparentAsync(proxy, token);
                        break;
                    case "org.signal.tls" when options.AllowUnencryptedSignalProxyForTesting &&
                        ProxyCredentials(proxy)?.UserName == "UNENCRYPTED_FOR_TESTING":
                        handler.ConnectCallback = (_, token) =>
                            ConnectTcpAsync(new DnsEndPoint(proxy.IdnHost, proxy.Port == -1 ? 80 : proxy.Port), [], token);
                        break;
                    default:
                        throw new ArgumentException("Unsupported Signal proxy configuration.");
                }
            }
            else if (route?.Reflector is { } reflector && service is not null)
            {
                handler.ConnectCallback = async (_, token) =>
                {
                    SignalReflectorStream transport = await SignalReflectorStream.ConnectAsync(reflector,
                        route.Host(service), route.Port(service), userAgent, options, fixedAddress, token).ConfigureAwait(false);
                    LocalAddress = transport.LocalAddress;
                    return transport;
                };
            }
            if (route?.DomainFront is not null || service is not null)
            {
                var connect = handler.ConnectCallback!;
                var front = route?.DomainFront;
                bool requireHttp2 = http2 && front is null;
                handler.ConnectCallback = async (context, token) =>
                {
                    long started = options.TimeProvider.GetTimestamp();
                    Stream transport = await connect(context, token).ConfigureAwait(false);
                    return await AuthenticateWithTimeoutAsync(transport, front?.Trust ?? options.Tls,
                        front?.TlsName ?? service!.IdnHost, requireHttp2 ? SslApplicationProtocol.Http2 : SslApplicationProtocol.Http11,
                        started, token, requireHttp2).ConfigureAwait(false);
                };
            }
            return handler;
        }
        catch
        {
            handler.Dispose();
            throw;
        }
    }

    private void ValidateProxyAddress(Uri proxy)
    {
        if (!proxy.IsAbsoluteUri || proxy.Host.Length == 0 || proxy.AbsolutePath is not ("" or "/") ||
            proxy.Query.Length != 0 || proxy.Fragment.Length != 0 || proxy.Port == 0)
            throw new ArgumentException("Invalid Signal proxy authority.");
        if (proxy.Scheme is not ("http" or "https" or "socks4" or "socks4a" or "socks" or "socks5" or "socks5h" or "org.signal.tls"))
            throw new ArgumentException("Unsupported Signal proxy configuration.");
        if (proxy.Scheme is "socks4" or "socks4a" && ProxyCredentials(proxy)?.Password.Length > 0)
            throw new ArgumentException("SOCKS4 does not support a proxy password.");
        if (proxy.Scheme == "org.signal.tls" && proxy.UserInfo.Length != 0 &&
            (!options.AllowUnencryptedSignalProxyForTesting || ProxyCredentials(proxy)?.UserName != "UNENCRYPTED_FOR_TESTING"))
            throw new ArgumentException("The Signal TLS proxy scheme does not accept credentials.");
    }

    private ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext context, CancellationToken token) =>
        ConnectTcpAsync(context.DnsEndPoint, options.Proxy is null ? FallbackFor(context.DnsEndPoint.Host) : [], token);

    private IReadOnlyList<IPAddress> FallbackFor(string host) =>
        fallbackHost is null || host.Equals(fallbackHost, StringComparison.OrdinalIgnoreCase) ? fallback : [];

    private async ValueTask<Stream> ConnectTcpAsync(DnsEndPoint endpoint, IReadOnlyList<IPAddress> staticAddresses,
        CancellationToken token)
    {
        if (fixedAddress is not null)
        {
            Stream connected = await RouteConnector.ConnectTcpAsync(fixedAddress, endpoint.Port, options.TimeProvider, token,
                options.DisableNagleAlgorithm).ConfigureAwait(false);
            LocalAddress = (((NetworkStream)connected).Socket.LocalEndPoint as IPEndPoint)?.Address;
            return connected;
        }
        IPAddress[] addresses = await resolver.ResolveAsync(endpoint.Host, staticAddresses, token).ConfigureAwait(false);
        return await RouteConnector.RaceTcpAsync(addresses, endpoint.Host, endpoint.Port, options.TimeProvider, options.Routes,
            token, options.DisableNagleAlgorithm).ConfigureAwait(false);
    }

    private async ValueTask<Stream> ConnectTransparentAsync(Uri proxy, CancellationToken token)
    {
        long started = options.TimeProvider.GetTimestamp();
        Stream transport = await ConnectTcpAsync(new DnsEndPoint(proxy.IdnHost, proxy.Port == -1 ? 443 : proxy.Port),
            [], token).ConfigureAwait(false);
        return await ConnectProxyTlsAsync(transport, proxy.IdnHost, started, token).ConfigureAwait(false);
    }

    private async ValueTask<Stream> ConnectProxyTlsAsync(Stream transport, string host, long started, CancellationToken token,
        bool http = false)
    {
        var tls = await AuthenticateWithTimeoutAsync(transport, options.ProxyTls, host,
            http ? SslApplicationProtocol.Http11 : null, started, token).ConfigureAwait(false);
        // SocketsHttpHandler treats an SslStream from ConnectCallback as destination TLS.
        return new ProxyTunnel(tls);
    }

    private async ValueTask<SslStream> AuthenticateWithTimeoutAsync(Stream transport, SignalTlsPolicy trust, string host,
        SslApplicationProtocol? protocol, long started, CancellationToken token, bool requireAlpn = false)
    {
        TimeSpan timeout = RouteConnector.TlsTimeout(options.TimeProvider.GetElapsedTime(started));
        using var deadline = new CancellationTokenSource(timeout, options.TimeProvider);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(token, deadline.Token);
        try
        {
            return await AuthenticateTlsAsync(transport, trust, host, protocol, stop.Token, requireAlpn).ConfigureAwait(false);
        }
        catch (OperationCanceledException error) when (!token.IsCancellationRequested && deadline.IsCancellationRequested)
        {
            throw new TimeoutException("The TLS handshake timed out.", error);
        }
    }

    internal static async ValueTask<SslStream> AuthenticateTlsAsync(Stream transport, SignalTlsPolicy trust, string host,
        SslApplicationProtocol? protocol, CancellationToken token, bool requireAlpn = false)
    {
        var tls = new SslStream(transport);
        try
        {
            SslClientAuthenticationOptions auth = trust.CreateOptions();
            auth.TargetHost = host;
            if (protocol is { } alpn)
                auth.ApplicationProtocols = [alpn];
            await tls.AuthenticateAsClientAsync(auth, token).ConfigureAwait(false);
            SignalTlsPolicy.ValidateNegotiatedCipher(tls);
            if (requireAlpn && tls.NegotiatedApplicationProtocol != protocol)
                throw new AuthenticationException("The peer did not negotiate the required application protocol.");
            return tls;
        }
        catch
        {
            await tls.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private async ValueTask<Stream> ConnectHttpProxyAsync(DnsEndPoint destination, Uri proxy, CancellationToken token)
    {
        long started = options.TimeProvider.GetTimestamp();
        Stream proxyStream = await ConnectTcpAsync(new DnsEndPoint(proxy.IdnHost, proxy.Port), [], token).ConfigureAwait(false);
        if (proxy.Scheme == "https")
            proxyStream = await ConnectProxyTlsAsync(proxyStream, proxy.IdnHost, started, token, http: true).ConfigureAwait(false);
        try
        {
            string host = destination.Host;
            if (host.Contains(':', StringComparison.Ordinal) && !host.StartsWith('['))
                host = $"[{host}]";
            string authority = string.Create(CultureInfo.InvariantCulture, $"{host}:{destination.Port}");
            NetworkCredential? credentials = ProxyCredentials(proxy);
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

    private async ValueTask<Stream> ConnectSocksAsync(DnsEndPoint destination, Uri proxy, CancellationToken token)
    {
        bool socks4 = proxy.Scheme is "socks4" or "socks4a";
        bool remote = proxy.Scheme is "socks4a" or "socks5h";
        string host = destination.Host;
        IPAddress?[] addresses = fixedProxyTarget is { } target ? [target]
            : IPAddress.TryParse(host, out IPAddress? literal) ? [literal]
            : remote ? new IPAddress?[] { null }
            : await resolver.ResolveAsync(host, FallbackFor(host), token).ConfigureAwait(false);
        if (socks4)
            addresses = addresses.Where(address => address is null || address.AddressFamily == AddressFamily.InterNetwork).ToArray();

        NetworkCredential? credentials = ProxyCredentials(proxy);
        Exception? failure = null;
        foreach (IPAddress? address in addresses)
        {
            Stream stream = await ConnectTcpAsync(new DnsEndPoint(proxy.IdnHost, proxy.Port == -1 ? 1080 : proxy.Port),
                [], token).ConfigureAwait(false);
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
