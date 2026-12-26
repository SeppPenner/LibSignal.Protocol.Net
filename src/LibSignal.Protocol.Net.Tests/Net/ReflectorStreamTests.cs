// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/tcp_ssl/proxy/reflector.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using System.Net;
using System.Net.WebSockets;
using System.Threading.Tasks;
using LibSignal.Net;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Exercises the reflector tunnel protocol over a localhost WebSocket.</summary>
[TestClass]
public sealed class ReflectorStreamTests
{
    /// <summary>Exchanges the reference frames and checks the reflector's authority, path and destination.</summary>
    [TestMethod]
    public async Task OriginalReflectorExchange()
    {
        using var relay = new LocalSignalWebSocket();
        Task server = relay.RunAsync(async (ssl, request, token) =>
        {
            StringAssert.StartsWith(request, "GET /tls-tunnel HTTP/1.1\r\n");
            StringAssert.Contains(request, "Host: test-proxy.signal.org.local\r\n");
            StringAssert.Contains(request, "x-signal-host: chat.signal.org\r\n");
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
            await peer.SendAsync("from reflector"u8.ToArray().AsMemory(), WebSocketMessageType.Binary, true, token);
            CollectionAssert.AreEqual("from client"u8.ToArray(), await LocalSignalWebSocket.ReceiveAsync(peer, token));
        });
        await using var stream = await Connect(relay);
        await stream.WriteAsync("from client"u8.ToArray(), relay.Token);
        await stream.FlushAsync(relay.Token);
        var buffer = new byte["from reflector"u8.Length];
        await stream.ReadExactlyAsync(buffer, relay.Token);
        CollectionAssert.AreEqual("from reflector"u8.ToArray(), buffer);
        await server;
    }

    /// <summary>Classifies an HTTP 403 from the outer proxy as tunnel failure.</summary>
    [TestMethod]
    public async Task OriginalReflectorUpgradeFailure()
    {
        using var relay = new LocalSignalWebSocket();
        Task server = relay.RunAsync(async (ssl, _, token) =>
        {
            await ssl.WriteAsync("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"u8.ToArray(), token);
            await ssl.FlushAsync(token);
        });
        var error = await Assert.ThrowsExactlyAsync<IOException>(() => Connect(relay).AsTask());
        Assert.AreEqual("The reflector proxy rejected its WebSocket upgrade.", error.Message);
        Assert.AreEqual(HttpStatusCode.Forbidden, ((SignalUpgradeException)error.InnerException!).StatusCode);
        await server;
    }

    /// <summary>Rejects unexpected text and fails all further reads, writes and flushes.</summary>
    [TestMethod]
    public async Task OriginalReflectorTextPoisoning()
    {
        using var relay = new LocalSignalWebSocket();
        var checkedFailures = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task server = relay.RunAsync(async (ssl, request, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
            await peer.SendAsync("unexpected"u8.ToArray().AsMemory(), WebSocketMessageType.Text, true, token);
            await peer.SendAsync("valid data"u8.ToArray().AsMemory(), WebSocketMessageType.Binary, true, token);
            await checkedFailures.Task.WaitAsync(token);
        });
        await using var stream = await Connect(relay);
        byte[] buffer = new byte[16];
        var error = await Assert.ThrowsExactlyAsync<InvalidDataException>(() => stream.ReadAsync(buffer, relay.Token).AsTask());
        Assert.AreEqual("The reflector stream received a non-binary frame.", error.Message);
        await Assert.ThrowsExactlyAsync<IOException>(() => stream.ReadAsync(buffer, relay.Token).AsTask());
        await Assert.ThrowsExactlyAsync<IOException>(() => stream.WriteAsync("x"u8.ToArray(), relay.Token).AsTask());
        await Assert.ThrowsExactlyAsync<IOException>(() => stream.FlushAsync(relay.Token));
        Assert.ThrowsExactly<IOException>(stream.Flush);
        checkedFailures.SetResult();
        await server;
    }

    /// <summary>Splits the original oversized write into distinct 64 KiB and 100-byte binary messages.</summary>
    [TestMethod]
    public async Task OriginalReflectorFrameLimit()
    {
        using var relay = new LocalSignalWebSocket();
        byte[] payload = new byte[64 * 1024 + 100];
        Array.Fill(payload, (byte)0xaa);
        Task server = relay.RunAsync(async (ssl, request, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
            CollectionAssert.AreEqual(payload[..(64 * 1024)], await LocalSignalWebSocket.ReceiveAsync(peer, token));
            CollectionAssert.AreEqual(payload[(64 * 1024)..], await LocalSignalWebSocket.ReceiveAsync(peer, token));
        });
        await using var stream = await Connect(relay);
        await stream.WriteAsync(payload, relay.Token);
        await stream.FlushAsync(relay.Token);
        await server;
    }

    private static ValueTask<SignalReflectorStream> Connect(LocalSignalWebSocket relay)
    {
        var front = new SignalCensorshipRoutes.Front("localhost", "test-proxy.signal.org.local", "/tls-tunnel", relay.Trust, relay.Uri.Port);
        var options = new SignalNetworkOptions { Tls = relay.Trust, UseDnsOverHttps = false, UseIpv6 = false };
        return SignalReflectorStream.ConnectAsync(front, "chat.signal.org", 443, "test", options, IPAddress.Loopback, relay.Token);
    }
}
