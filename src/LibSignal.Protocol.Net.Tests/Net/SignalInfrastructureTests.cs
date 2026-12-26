// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/{certs,dns/dns_message,route/schedule,tcp_ssl/proxy}.rs tests and rust/net/src/certs.rs tests
// (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Net;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Exercises pinned TLS, DNS wire parsing and proxy routing with local fakes.</summary>
[TestClass]
public sealed class SignalInfrastructureTests
{
    /// <summary>Checks that retiring older roots leaves the new ML-DSA root in the trust policy.</summary>
    [TestMethod]
    [DataRow(false, false)]
    [DataRow(true, false)]
    [DataRow(false, true)]
    [DataRow(true, true)]
    public void SignalRoots(bool expireEd25519, bool expireRsa)
    {
        var roots = SignalTlsPolicy.SignalRoots(expireEd25519, expireRsa).CreateOptions().CertificateChainPolicy!.CustomTrustStore;
        string[] algorithms = roots.Select(cert => cert.PublicKey.Oid.Value!).ToArray();
        CollectionAssert.Contains(algorithms, "2.16.840.1.101.3.4.3.19");
        Assert.AreEqual(!expireEd25519, algorithms.Contains("1.3.101.112"));
        Assert.AreEqual(!expireRsa, algorithms.Contains("1.2.840.113549.1.1.1"));
        foreach (var cert in roots)
            cert.Dispose();
    }

    /// <summary>Checks all eight upstream denylist hashes against their published public keys.</summary>
    [TestMethod]
    public void DistrustedKeyHashes()
    {
        Assert.HasCount(8, SignalNativeTrust.DistrustedSpkis);
        for (int i = 0; i < SignalNativeTrust.DistrustedSpkis.Length; i++)
            CollectionAssert.AreEqual(SignalNativeTrust.DistrustedHashes[i], SHA256.HashData(SignalNativeTrust.DistrustedSpkis[i]));
    }

    /// <summary>Requires the configured root, TLS version, hostname and HTTP/2 ALPN for the local TLS connection.</summary>
    [TestMethod]
    [DataRow("valid")]
    [DataRow("wrong-root")]
    [DataRow("wrong-host")]
    [DataRow("old-version")]
    [DataRow("no-alpn")]
    public async Task TlsRoutePolicy(string scenario)
    {
        using var remote = new LocalSignalWebSocket();
        using var otherRoot = new LocalSignalWebSocket();
        int port = remote.Uri.Port;
        Task server = ServeAsync();
        Stream tcp = await RouteConnector.ConnectTcpAsync(IPAddress.Loopback, port, TimeProvider.System, remote.Token);
        SignalTlsPolicy trust = scenario == "wrong-root" ? otherRoot.Trust : remote.Trust;
        string host = scenario == "wrong-host" ? "wrong.example" : "localhost";
        async Task<SslStream> Connect() => await SignalSockets.AuthenticateTlsAsync(tcp, trust, host,
            scenario == "no-alpn" ? SslApplicationProtocol.Http2 : SslApplicationProtocol.Http11,
            remote.Token, requireAlpn: scenario == "no-alpn");

        if (scenario == "valid")
        {
            await using SslStream tls = await Connect();
            Assert.AreEqual(SslProtocols.Tls13, tls.SslProtocol);
            Assert.IsTrue(SignalTlsPolicy.IsAllowedCipher(tls.SslProtocol, tls.NegotiatedCipherSuite));
            Assert.AreEqual(42, tls.ReadByte());
        }
        else
        {
            await Assert.ThrowsAsync<AuthenticationException>(async () => await Connect());
        }
        await server;

        async Task ServeAsync()
        {
            try
            {
                await remote.RunTlsAsync(async (ssl, token) => await ssl.WriteAsync(new byte[] { 42 }, token),
                    scenario == "old-version" ? SslProtocols.Tls12 : SslProtocols.Tls13);
            }
            catch (Exception error) when (scenario != "valid" && error is AuthenticationException or IOException)
            {
                // The client may abort before the server observes a completed handshake.
            }
        }
    }

    /// <summary>Rejects both original HTTP/1.1 and HTTP/2 ALPN mismatches against a trusted TLS peer.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task OriginalTlsAlpnMismatch(bool clientUsesHttp2)
    {
        using var remote = new LocalSignalWebSocket();
        SslApplicationProtocol offered = clientUsesHttp2 ? SslApplicationProtocol.Http2 : SslApplicationProtocol.Http11;
        SslApplicationProtocol different = clientUsesHttp2 ? SslApplicationProtocol.Http11 : SslApplicationProtocol.Http2;
        Task server = ServeAsync();
        await using Stream tcp = await RouteConnector.ConnectTcpAsync(IPAddress.Loopback, remote.Uri.Port, TimeProvider.System, remote.Token);
        var error = await Assert.ThrowsAsync<AuthenticationException>(async () =>
            await SignalSockets.AuthenticateTlsAsync(tcp, remote.Trust, "localhost", offered, remote.Token, requireAlpn: true));
        Assert.IsNull(SignalUntrustedCertificateException.Find(error));
        await server;

        async Task ServeAsync()
        {
            try
            {
                await remote.RunTlsAsync((_, _) => Task.CompletedTask, alpn: different);
            }
            catch (Exception failure) when (failure is AuthenticationException or IOException)
            {
                // Some platform TLS providers fail during ALPN negotiation rather than returning an empty selection.
            }
        }
    }

    /// <summary>Uses the upstream cipher set and applies the adaptive TLS handshake deadline.</summary>
    [TestMethod]
    public void AllowedCiphersAndTlsTimeout()
    {
        Assert.IsTrue(SignalTlsPolicy.IsAllowedCipher(SslProtocols.Tls13, TlsCipherSuite.TLS_AES_256_GCM_SHA384));
        Assert.IsTrue(SignalTlsPolicy.IsAllowedCipher(SslProtocols.Tls12, TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256));
        Assert.IsFalse(SignalTlsPolicy.IsAllowedCipher(SslProtocols.Tls12, TlsCipherSuite.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256));
        Assert.IsFalse(SignalTlsPolicy.IsAllowedCipher(SslProtocols.Tls12, TlsCipherSuite.TLS_RSA_WITH_3DES_EDE_CBC_SHA));
        Assert.IsFalse(SignalTlsPolicy.IsAllowedCipher(SslProtocols.Tls13, TlsCipherSuite.TLS_AES_128_CCM_SHA256));
        Assert.AreEqual(TimeSpan.FromSeconds(3), RouteConnector.TlsTimeout(TimeSpan.FromMilliseconds(20)));
        Assert.AreEqual(TimeSpan.FromSeconds(5), RouteConnector.TlsTimeout(TimeSpan.FromSeconds(1)));
    }

    /// <summary>Checks a DNS answer with compressed names and rejects a truncated or mismatched response.</summary>
    [TestMethod]
    public void DnsPacket()
    {
        byte[] query = SignalDns.BuildQuery("local.test", 1);
        Assert.AreEqual((ushort)0, BinaryPrimitives.ReadUInt16BigEndian(query));
        byte[] response = [.. query, 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1];
        response[2] = 0x81;
        response[3] = 0x80;
        response[7] = 1;
        CollectionAssert.AreEqual(new[] { IPAddress.Parse("192.0.2.1") }, SignalDns.ReadResponse(query, response, 1));
        Assert.ThrowsExactly<InvalidDataException>(() => SignalDns.ReadResponse(query, response[..^1], 1));
        response[0] ^= 0x01;
        Assert.IsEmpty(SignalDns.ReadResponse(query, response, 1));
    }

    /// <summary>Alternates IP families and tries the next address after an immediate connection failure.</summary>
    [TestMethod]
    public async Task RaceLocalAddresses()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var timer = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        try
        {
            IPAddress[] candidates = [IPAddress.Loopback, IPAddress.IPv6Loopback, IPAddress.Loopback];
            IPAddress[] ordered = RouteConnector.Interleave(candidates, useIpv6: true).ToArray();
            CollectionAssert.AreEqual(new[] { IPAddress.IPv6Loopback, IPAddress.Loopback }, ordered);
            using Stream client = await RouteConnector.RaceTcpAsync(ordered, "localhost", ((IPEndPoint)listener.LocalEndpoint).Port,
                TimeProvider.System, new RouteHistory(TimeProvider.System), timer.Token);
            using TcpClient server = await listener.AcceptTcpClientAsync(timer.Token);
            await client.WriteAsync(new byte[] { 42 }, timer.Token);
            byte[] data = new byte[1];
            await server.GetStream().ReadExactlyAsync(data, timer.Token);
            Assert.AreEqual(42, data[0]);
        }
        finally
        {
            listener.Stop();
        }
    }

    /// <summary>Establishes an end-to-end TLS WebSocket through each supported proxy protocol on loopback.</summary>
    [TestMethod]
    [DataRow("http")]
    [DataRow("https")]
    [DataRow("socks4")]
    [DataRow("socks4a")]
    [DataRow("socks")]
    [DataRow("socks5")]
    [DataRow("socks5h")]
    [DataRow("org.signal.tls")]
    [DataRow("org.signal.tls", true)]
    public async Task ProxiedChat(string scheme, bool unencrypted = false)
    {
        using var service = new LocalSignalWebSocket();
        using var tlsProxy = new LocalSignalWebSocket();
        var tcpProxy = new TcpListener(IPAddress.Loopback, 0);
        tcpProxy.Start();
        using var relay = CancellationTokenSource.CreateLinkedTokenSource(service.Token);

        Task server = service.RunAsync(async (ssl, request, token) =>
        {
            StringAssert.StartsWith(request, "GET /v1/websocket/ HTTP/1.1");
            StringAssert.Contains(request, "Basic Y2hhdDpkZXZpY2U=");
            using var socket = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
            var ws = LibSignal.Net.Proto.Chat.WebSocketMessage.Parser.ParseFrom(await LocalSignalWebSocket.ReceiveAsync(socket, token));
            Assert.AreEqual("/health", ws.Request.Path);
            var reply = new LibSignal.Net.Proto.Chat.WebSocketMessage
            {
                Type = LibSignal.Net.Proto.Chat.WebSocketMessage.Types.Type.Response,
                Response = new LibSignal.Net.Proto.Chat.WebSocketResponseMessage { Status = 200, Id = ws.Request.Id },
            };
            await socket.SendAsync(Google.Protobuf.MessageExtensions.ToByteArray(reply).AsMemory(), WebSocketMessageType.Binary, true, token);
            await socket.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "", token);
            var close = await socket.ReceiveAsync(new ArraySegment<byte>(new byte[16]), token);
            Assert.AreEqual(WebSocketMessageType.Close, close.MessageType);
            Assert.AreEqual(WebSocketCloseStatus.NormalClosure, close.CloseStatus);
        });

        bool useOuterTls = !unencrypted && scheme is "https" or "org.signal.tls";
        int port = useOuterTls ? tlsProxy.Uri.Port : ((IPEndPoint)tcpProxy.LocalEndpoint).Port;
        string login = scheme switch
        {
            "http" => "proxy:password@",
            "socks4" or "socks4a" => "test%40proxy@",
            "org.signal.tls" when unencrypted => "UNENCRYPTED_FOR_TESTING@",
            _ => "",
        };
        Task proxy = useOuterTls ? tlsProxy.RunTlsAsync((stream, _) => RunProxyAsync(stream)) : RunTcpProxyAsync();
        try
        {
            var options = new SignalNetworkOptions
            {
                Tls = service.Trust, ProxyTls = tlsProxy.Trust, Proxy = new Uri($"{scheme}://{login}localhost:{port}"),
                UseDnsOverHttps = false, AllowUnencryptedSignalProxyForTesting = unencrypted,
            };
            Task<ChatConnection> connecting = ChatConnection.ConnectAsync(service.Uri,
                new ChatConnectionOptions { Credentials = new SignalCredentials("chat", "device") }, options, service.Token);
            Task first = await Task.WhenAny(connecting, proxy, server);
            if (first != connecting)
                await first;
            await using var chat = await connecting;
            await using var adapter = new LibSignal.Service.WebSocket.SignalWebSocket(_ => Task.FromResult(chat), true);
            await adapter.ConnectAsync(service.Token);
            Assert.IsFalse(adapter.IsConnectedDirectly);
            Assert.AreEqual(200, (await adapter.RequestAsync(HttpMethod.Get, "/health", cancellationToken: service.Token)).StatusCode);
            await Task.WhenAll(server, proxy);
        }
        finally
        {
            await relay.CancelAsync();
            tcpProxy.Stop();
        }
        await proxy;

        async Task RunTcpProxyAsync()
        {
            using TcpClient client = await tcpProxy.AcceptTcpClientAsync(relay.Token);
            await RunProxyAsync(client.GetStream());
        }

        async Task RunProxyAsync(Stream client)
        {
            using var target = new TcpClient();
            try
            {
                if (scheme is "http" or "https")
                {
                    string connect = await LocalSignalWebSocket.ReadHeaderAsync(client, relay.Token);
                    StringAssert.StartsWith(connect, $"CONNECT localhost:{service.Uri.Port} HTTP/1.1");
                    if (scheme == "http")
                        StringAssert.Contains(connect, "Proxy-Authorization: Basic cHJveHk6cGFzc3dvcmQ=");
                    Assert.IsFalse(connect.Contains("Y2hhdDpkZXZpY2U=", StringComparison.Ordinal));
                    await client.WriteAsync("HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray(), relay.Token);
                }
                else if (scheme is "socks4" or "socks4a")
                {
                    byte[] request = new byte[8];
                    await client.ReadExactlyAsync(request, relay.Token);
                    Assert.AreEqual(4, request[0]);
                    Assert.AreEqual(1, request[1]);
                    Assert.AreEqual(service.Uri.Port, BinaryPrimitives.ReadUInt16BigEndian(request.AsSpan(2)));
                    CollectionAssert.AreEqual(scheme == "socks4a" ? new byte[] { 0, 0, 0, 1 } : new byte[] { 127, 0, 0, 1 },
                        request[4..]);
                    byte[] id = new byte[11];
                    await client.ReadExactlyAsync(id, relay.Token);
                    CollectionAssert.AreEqual("test@proxy\0"u8.ToArray(), id);
                    if (scheme == "socks4a")
                    {
                        byte[] domain = new byte[10];
                        await client.ReadExactlyAsync(domain, relay.Token);
                        CollectionAssert.AreEqual("localhost\0"u8.ToArray(), domain);
                    }
                    await client.WriteAsync(new byte[] { 0, 90, 0, 0, 0, 0, 0, 0 }, relay.Token);
                }
                else if (scheme.StartsWith("socks", StringComparison.Ordinal))
                {
                    byte[] greeting = new byte[2];
                    await client.ReadExactlyAsync(greeting, relay.Token);
                    Assert.AreEqual(5, greeting[0]);
                    byte[] methods = new byte[greeting[1]];
                    await client.ReadExactlyAsync(methods, relay.Token);
                    CollectionAssert.Contains(methods, (byte)0);
                    await client.WriteAsync(new byte[] { 5, 0 }, relay.Token);
                    byte[] request = new byte[4];
                    await client.ReadExactlyAsync(request, relay.Token);
                    if (scheme == "socks5h")
                        Assert.AreEqual(3, request[3]);
                    else
                        Assert.IsTrue(request[3] is 1 or 4);
                    int length = request[3] switch
                    {
                        1 => 4,
                        4 => 16,
                        _ => await GetDomainLengthAsync(client, relay.Token),
                    };
                    byte[] address = new byte[length + 2];
                    await client.ReadExactlyAsync(address, relay.Token);
                    Assert.AreEqual(service.Uri.Port, BinaryPrimitives.ReadUInt16BigEndian(address.AsSpan(length)));
                    await client.WriteAsync(new byte[] { 5, 0, 0, 1, 127, 0, 0, 1, 0, 0 }, relay.Token);
                }

                await target.ConnectAsync(IPAddress.Loopback, service.Uri.Port, relay.Token);
                using NetworkStream remote = target.GetStream();
                Task toTarget = client.CopyToAsync(remote, relay.Token);
                Task toClient = remote.CopyToAsync(client, relay.Token);
                await Task.WhenAny(toTarget, toClient);
                await relay.CancelAsync();
                await Task.WhenAll(toTarget, toClient);
            }
            catch (OperationCanceledException) when (relay.IsCancellationRequested)
            {
                // Both directions are finished when either endpoint closes.
            }
        }
    }

    private static async Task<int> GetDomainLengthAsync(Stream stream, CancellationToken token)
    {
        byte[] length = new byte[1];
        await stream.ReadExactlyAsync(length, token);
        return length[0];
    }
}
