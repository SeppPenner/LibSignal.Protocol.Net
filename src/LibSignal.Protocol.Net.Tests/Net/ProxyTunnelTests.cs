// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/tcp_ssl/proxy/{https,socks}.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Net;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Exercises the raw proxy protocol and data transfer on loopback.</summary>
[TestClass]
public sealed class ProxyTunnelTests
{
    /// <summary>Checks exact HTTP CONNECT headers and bidirectional tunnel data or proxy authentication rejection.</summary>
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task HttpConnect(bool authorized)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        CancellationToken token = timeout.Token;
        string credentials = authorized ? "fake-username:fake-password" : "wrong-user:wrong-pass";
        var target = new DnsEndPoint("fake-target.example.com", 1234);
        Task server = ServeAsync();
        var proxy = new Uri($"http://{credentials}@127.0.0.1:{Port(listener)}");
        if (authorized)
        {
            await using var stream = await OpenAsync(proxy, target, token);
            await stream.WriteAsync("message from the client"u8.ToArray(), token);
            await AssertBytesAsync(stream, "sent from the fake server"u8.ToArray(), token);
        }
        else
        {
            var error = await Assert.ThrowsExactlyAsync<HttpRequestException>(() => OpenAsync(proxy, target, token).AsTask());
            Assert.AreEqual(HttpStatusCode.ProxyAuthenticationRequired, error.StatusCode);
        }
        await server;

        async Task ServeAsync()
        {
            using TcpClient peer = await listener.AcceptTcpClientAsync(token);
            using Stream pipe = peer.GetStream();
            string header = await LocalSignalWebSocket.ReadHeaderAsync(pipe, token);
            string encoding = Convert.ToBase64String(Encoding.ASCII.GetBytes(credentials));
            Assert.AreEqual("CONNECT fake-target.example.com:1234 HTTP/1.1\r\nHost: fake-target.example.com:1234\r\n" +
                $"Proxy-Authorization: Basic {encoding}\r\n\r\n", header);
            if (authorized)
            {
                await pipe.WriteAsync("HTTP/1.1 200 Connection Established\r\n\r\nsent from the fake server"u8.ToArray(), token);
                await AssertBytesAsync(pipe, "message from the client"u8.ToArray(), token);
            }
            else
            {
                await pipe.WriteAsync("HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n"u8.ToArray(), token);
                Assert.AreEqual(0, await pipe.ReadAsync(new byte[1], token));
            }
        }
    }

    /// <summary>Negotiates SOCKS5 authentication and either an IP or hostname target before relaying application bytes.</summary>
    [TestMethod]
    [DataRow(false, false)]
    [DataRow(false, true)]
    [DataRow(true, false)]
    [DataRow(true, true)]
    public async Task Socks5Connect(bool authenticated, bool useHostname)
    {
        using var proxyListener = new TcpListener(IPAddress.Loopback, 0);
        using var targetListener = new TcpListener(IPAddress.Loopback, 0);
        proxyListener.Start();
        targetListener.Start();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        CancellationToken token = timeout.Token;
        string scheme = useHostname ? "socks5h" : "socks5";
        string credentials = authenticated ? "abc:password@" : "";
        var proxy = new Uri($"{scheme}://{credentials}127.0.0.1:{Port(proxyListener)}");
        string host = useHostname ? "target.example" : "127.0.0.1";
        var target = new DnsEndPoint(host, Port(targetListener));
        Task relay = ServeAsync();
        Task<TcpClient> accept = targetListener.AcceptTcpClientAsync(token).AsTask();
        await using Stream client = await OpenAsync(proxy, target, token);
        await client.WriteAsync("hello there"u8.ToArray(), token);
        using TcpClient server = await accept;
        await AssertBytesAsync(server.GetStream(), "hello there"u8.ToArray(), token);
        await relay;

        async Task ServeAsync()
        {
            using TcpClient peer = await proxyListener.AcceptTcpClientAsync(token);
            using Stream pipe = peer.GetStream();
            await NegotiateAsync(pipe, authenticated, true, token);
            byte[] domain = Encoding.ASCII.GetBytes(host);
            byte[] expected = useHostname ? [5, 1, 0, 3, (byte)domain.Length, .. domain, 0, 0] : [5, 1, 0, 1, 127, 0, 0, 1, 0, 0];
            BinaryPrimitives.WriteUInt16BigEndian(expected.AsSpan(^2), (ushort)target.Port);
            await AssertBytesAsync(pipe, expected, token);
            await pipe.WriteAsync(new byte[] { 5, 0, 0, 1, 127, 0, 0, 1, expected[^2], expected[^1] }, token);
            using var upstream = new TcpClient();
            await upstream.ConnectAsync(IPAddress.Loopback, target.Port, token);
            var payload = new byte["hello there".Length];
            await pipe.ReadExactlyAsync(payload, token);
            await upstream.GetStream().WriteAsync(payload, token);
        }
    }

    /// <summary>Reports SOCKS5 authentication rejection and closes without sending a destination request.</summary>
    [TestMethod]
    public async Task Socks5AuthenticationRejected()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        CancellationToken token = timeout.Token;
        Task server = ServeAsync();
        var proxy = new Uri($"socks5h://abc:password@127.0.0.1:{Port(listener)}");
        var error = await Assert.ThrowsExactlyAsync<IOException>(() => OpenAsync(proxy, new DnsEndPoint("target.example", 443), token).AsTask());
        Assert.AreEqual("The SOCKS proxy could not connect to the service.", error.Message);
        Assert.AreEqual("The SOCKS proxy rejected the credentials.", error.InnerException?.Message);
        await server;

        async Task ServeAsync()
        {
            using TcpClient peer = await listener.AcceptTcpClientAsync(token);
            using Stream pipe = peer.GetStream();
            await NegotiateAsync(pipe, true, false, token);
            Assert.AreEqual(0, await pipe.ReadAsync(new byte[1], token));
        }
    }

    /// <summary>Keeps the original test username and password absent from SOCKS route diagnostics.</summary>
    [TestMethod]
    [DataRow("socks4://test@proxy.example", "Socks4")]
    [DataRow("socks5://test:test@proxy.example", "Socks5")]
    public void ProxyDiagnosticsRedactCredentials(string address, string mode)
    {
        var route = SignalSockets.ParseProxyAddress(new Uri(address));
        Assert.IsNotNull(route.Credentials);
        Assert.AreEqual("test", route.Credentials.UserName);
        Assert.AreEqual($"{mode} at proxy.example:1080", route.ToString());
    }

    private static ValueTask<Stream> OpenAsync(Uri proxy, DnsEndPoint target, CancellationToken token)
    {
        var options = new SignalNetworkOptions { Proxy = proxy, UseDnsOverHttps = false };
        return new SignalSockets(options, []).CreateTransportConnector(null, null, null)(target, token);
    }

    private static int Port(TcpListener listener) => ((IPEndPoint)listener.LocalEndpoint).Port;

    private static async Task NegotiateAsync(Stream stream, bool authenticated, bool accepted, CancellationToken token)
    {
        byte method = authenticated ? (byte)2 : (byte)0;
        await AssertBytesAsync(stream, new byte[] { 5, 1, method }, token);
        await stream.WriteAsync(new byte[] { 5, method }, token);
        if (authenticated)
        {
            await AssertBytesAsync(stream, [1, 3, (byte)'a', (byte)'b', (byte)'c', 8, .. "password"u8], token);
            await stream.WriteAsync(new byte[] { 1, accepted ? (byte)0 : (byte)1 }, token);
        }
    }

    private static async Task AssertBytesAsync(Stream stream, byte[] expected, CancellationToken token)
    {
        var actual = new byte[expected.Length];
        await stream.ReadExactlyAsync(actual, token);
        CollectionAssert.AreEqual(expected, actual);
    }
}
