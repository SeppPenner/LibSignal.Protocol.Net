// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/{http_client,tcp_ssl}.rs and rust/net/infra/src/tcp_ssl/proxy/{https,socks}.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace LibSignal.Net;

internal sealed class SignalSockets(SignalNetworkOptions options, IReadOnlyList<IPAddress> fallback, string? fallbackHost = null)
{
    private readonly SignalDns resolver = new(options.UseIpv6, options.UseDnsOverHttps);

    internal SocketsHttpHandler CreateHandler()
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            UseProxy = false,
            ConnectTimeout = options.ConnectTimeout,
            SslOptions = options.Tls.CreateOptions(),
            ConnectCallback = ConnectAsync,
        };
        try
        {
            if (options.Proxy is { } proxy)
            {
                if (!proxy.IsAbsoluteUri || proxy.Host.Length == 0 || proxy.AbsolutePath is not ("" or "/") ||
                    proxy.Query.Length != 0 || proxy.Fragment.Length != 0 || proxy.Port == 0)
                    throw new ArgumentException("Invalid Signal proxy authority.");

                switch (proxy.Scheme)
                {
                    case "http":
                    case "https":
                        handler.ConnectCallback = (context, token) => ConnectHttpProxyAsync(context.DnsEndPoint, proxy, token);
                        break;
                    case "socks5h":
                        var address = new UriBuilder(proxy)
                        {
                            Scheme = "socks5", Port = proxy.Port == -1 ? 1080 : proxy.Port, UserName = "", Password = "",
                        };
                        handler.Proxy = new WebProxy(address.Uri) { Credentials = ProxyCredentials(proxy) };
                        handler.UseProxy = true;
                        break;
                    case "socks":
                    case "socks5":
                        handler.ConnectCallback = (context, token) => ConnectSocksAsync(context.DnsEndPoint, proxy, token);
                        break;
                    case "org.signal.tls" when proxy.UserInfo.Length == 0:
                        handler.ConnectCallback = (_, token) => ConnectTransparentAsync(proxy, token);
                        break;
                    default:
                        throw new ArgumentException("Unsupported Signal proxy configuration.");
                }
            }
            return handler;
        }
        catch
        {
            handler.Dispose();
            throw;
        }
    }

    private ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext context, CancellationToken token) =>
        ConnectTcpAsync(context.DnsEndPoint, options.Proxy is null ? FallbackFor(context.DnsEndPoint.Host) : [], token);

    private IReadOnlyList<IPAddress> FallbackFor(string host) =>
        fallbackHost is null || host.Equals(fallbackHost, StringComparison.OrdinalIgnoreCase) ? fallback : [];

    private async ValueTask<Stream> ConnectTcpAsync(DnsEndPoint endpoint, IReadOnlyList<IPAddress> staticAddresses,
        CancellationToken token)
    {
        IPAddress[] addresses = await resolver.ResolveAsync(endpoint.Host, staticAddresses, token).ConfigureAwait(false);
        return await RouteConnector.RaceAsync(addresses, endpoint.Port, token).ConfigureAwait(false);
    }

    private async ValueTask<Stream> ConnectTransparentAsync(Uri proxy, CancellationToken token)
    {
        Stream transport = await ConnectTcpAsync(new DnsEndPoint(proxy.IdnHost, proxy.Port == -1 ? 443 : proxy.Port),
            [], token).ConfigureAwait(false);
        return await ConnectProxyTlsAsync(transport, proxy.IdnHost, token).ConfigureAwait(false);
    }

    private async ValueTask<Stream> ConnectProxyTlsAsync(Stream transport, string host, CancellationToken token)
    {
        var tls = new SslStream(transport);
        try
        {
            SslClientAuthenticationOptions auth = options.ProxyTls.CreateOptions();
            auth.TargetHost = host;
            await tls.AuthenticateAsClientAsync(auth, token).ConfigureAwait(false);
            // SocketsHttpHandler treats an SslStream from ConnectCallback as destination TLS.
            return new ProxyTunnel(tls);
        }
        catch
        {
            await tls.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private async ValueTask<Stream> ConnectHttpProxyAsync(DnsEndPoint destination, Uri proxy, CancellationToken token)
    {
        Stream proxyStream = await ConnectTcpAsync(new DnsEndPoint(proxy.IdnHost, proxy.Port), [], token).ConfigureAwait(false);
        if (proxy.Scheme == "https")
            proxyStream = await ConnectProxyTlsAsync(proxyStream, proxy.IdnHost, token).ConfigureAwait(false);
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
        IPAddress[] addresses = await resolver.ResolveAsync(destination.Host, FallbackFor(destination.Host), token).ConfigureAwait(false);
        Exception? failure = null;
        foreach (IPAddress address in addresses)
        {
            Stream stream = await ConnectTcpAsync(new DnsEndPoint(proxy.IdnHost, proxy.Port == -1 ? 1080 : proxy.Port),
                [], token).ConfigureAwait(false);
            try
            {
                await NegotiateSocksAsync(stream, address, destination.Port, ProxyCredentials(proxy), token).ConfigureAwait(false);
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

    private static async Task NegotiateSocksAsync(Stream stream, IPAddress address, int port,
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

        byte[] ip = address.GetAddressBytes();
        byte[] request = [5, 1, 0, ip.Length == 4 ? (byte)1 : (byte)4, .. ip, 0, 0];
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
