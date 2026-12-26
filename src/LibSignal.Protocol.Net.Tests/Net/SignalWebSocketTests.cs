// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/ws.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.WebSockets;
using System.Threading.Tasks;
using LibSignal.Net;
using Microsoft.AspNetCore.Connections.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Exercises the HTTP/2 WebSocket handshake with a loopback service.</summary>
[TestClass]
public sealed class SignalWebSocketTests
{
    /// <summary>Answers a server ping while the application is only reading.</summary>
    [TestMethod]
    public async Task RepliesToServerPing()
    {
        using var tls = new LocalSignalWebSocket();
        Task server = tls.RunAsync(async (ssl, request, token) =>
        {
            using WebSocket peer = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
            await ssl.WriteAsync(new byte[] { 0x89, 0 }, token);
            byte[] pong = new byte[6];
            await ssl.ReadExactlyAsync(pong, token);
            Assert.AreEqual(0x8a, pong[0]);
            Assert.AreEqual(0x80, pong[1]);
            await peer.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "", token);
        });
        var network = Network(tls);
        await using var socket = await SignalWebSocket.ConnectAsync(tls.Uri, new SignalSockets(network, [IPAddress.Loopback]),
            network, new Dictionary<string, string>(), tls.Token);
        Assert.AreEqual(WebSocketMessageType.Close, (await socket.ReceiveAsync(tls.Token)).Type);
        await server;
    }

    /// <summary>Checks request headers, path rewriting and the first frame after a successful extended CONNECT.</summary>
    [TestMethod]
    [DataRow(false, false)]
    [DataRow(false, true)]
    [DataRow(true, true)]
    public async Task Http2UpgradeAndPeerClose(bool fronted, bool emptyClose)
    {
        using var tls = new LocalSignalWebSocket();
        await using var app = await SignalHttpTests.StartServerAsync(tls, async context =>
        {
            Assert.AreEqual("HTTP/2", context.Request.Protocol);
            Assert.AreEqual("CONNECT", context.Request.Method);
            Assert.AreEqual(fronted ? "/service/chat" : "/", context.Request.Path.Value);
            Assert.AreEqual("test", context.Request.Headers["x-testing"].ToString());
            if (fronted)
                Assert.AreEqual("test.local", context.Request.Host.Value);
            Assert.IsTrue(context.WebSockets.IsWebSocketRequest);
            if (emptyClose)
            {
                var connect = context.Features.Get<IHttpExtendedConnectFeature>();
                Assert.IsNotNull(connect);
                await using var stream = await connect.AcceptAsync();
                await stream.WriteAsync(new byte[] { 0x88, 0 }, tls.Token);
            }
            else
            {
                using WebSocket peer = await context.WebSockets.AcceptWebSocketAsync();
                await peer.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, null, tls.Token);
            }
        }, webSockets: true);
        Uri uri = new UriBuilder(app.Urls.Single()) { Scheme = "wss", Host = "localhost", Path = fronted ? "/chat" : "/" }.Uri;
        var network = Network(tls);
        var routes = new SignalSockets(network, [IPAddress.Loopback]);
        var front = new SignalCensorshipRoutes.Front("localhost", "test.local", "/service", tls.Trust, uri.Port, Http2: true);
        await using var socket = await SignalWebSocket.ConnectAsync(uri, routes, network,
            new Dictionary<string, string> { ["x-testing"] = "test" }, tls.Token, useHttp2: true,
            configuredRoutes: fronted ? [new(front)] : [new()]);
        Assert.IsNotNull(socket.SharedHttp2Transport);
        var close = await socket.ReceiveAsync(tls.Token);
        Assert.AreEqual(WebSocketMessageType.Close, close.Type);
        // ClientWebSocket normalizes a close without a status to NormalClosure and an empty reason.
        Assert.AreEqual("", close.CloseReason);
        Assert.AreEqual((ushort)WebSocketCloseStatus.NormalClosure, close.CloseCode);
    }

    /// <summary>Preserves the HTTP error from a rejected extended CONNECT.</summary>
    [TestMethod]
    public async Task Http2UpgradeRejection()
    {
        using var tls = new LocalSignalWebSocket();
        await using var app = await SignalHttpTests.StartServerAsync(tls, context =>
        {
            Assert.IsTrue(context.WebSockets.IsWebSocketRequest);
            Assert.AreEqual("bad", context.Request.Headers["x-testing"].ToString());
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            context.Response.Headers["x-signal-timestamp"] = "1";
            return Task.CompletedTask;
        }, webSockets: true);
        Uri uri = new UriBuilder(app.Urls.Single()) { Scheme = "wss", Host = "localhost" }.Uri;
        var network = Network(tls);
        var error = await Assert.ThrowsExactlyAsync<SignalUpgradeException>(() => SignalWebSocket.ConnectAsync(uri,
            new SignalSockets(network, [IPAddress.Loopback]), network, new Dictionary<string, string> { ["x-testing"] = "bad" },
            tls.Token, useHttp2: true));
        Assert.AreEqual(HttpStatusCode.BadRequest, error.StatusCode);
        Assert.IsTrue(error.IsServerRejection);
    }

    /// <summary>Reports a connection failure if the server drops the extended CONNECT before replying.</summary>
    [TestMethod]
    public async Task Http2UpgradeConnectionLoss()
    {
        using var tls = new LocalSignalWebSocket();
        await using var app = await SignalHttpTests.StartServerAsync(tls, context =>
        {
            Assert.IsTrue(context.WebSockets.IsWebSocketRequest);
            context.Abort();
            return Task.CompletedTask;
        }, webSockets: true);
        Uri uri = new UriBuilder(app.Urls.Single()) { Scheme = "wss", Host = "localhost" }.Uri;
        var network = Network(tls);
        var error = await Assert.ThrowsExactlyAsync<WebSocketException>(() => SignalWebSocket.ConnectAsync(uri,
            new SignalSockets(network, [IPAddress.Loopback]), network, new Dictionary<string, string>(), tls.Token, useHttp2: true));
        Assert.IsNotNull(error.InnerException);
    }

    /// <summary>Rejects an unsolicited WebSocket extension in a successful HTTP/2 response.</summary>
    [TestMethod]
    public async Task Http2UnexpectedExtension()
    {
        using var tls = new LocalSignalWebSocket();
        await using var app = await SignalHttpTests.StartServerAsync(tls, async context =>
        {
            Assert.IsTrue(context.WebSockets.IsWebSocketRequest);
            context.Response.Headers["Sec-WebSocket-Extensions"] = "unexpected-extension";
            using WebSocket peer = await context.WebSockets.AcceptWebSocketAsync();
            await peer.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "", tls.Token);
        }, webSockets: true);
        Uri uri = new UriBuilder(app.Urls.Single()) { Scheme = "wss", Host = "localhost" }.Uri;
        var network = Network(tls);
        var error = await Assert.ThrowsExactlyAsync<WebSocketException>(() => SignalWebSocket.ConnectAsync(uri,
            new SignalSockets(network, [IPAddress.Loopback]), network, new Dictionary<string, string>(), tls.Token, useHttp2: true));
        Assert.AreEqual(WebSocketError.HeaderError, error.WebSocketErrorCode);
    }

    /// <summary>Keeps the upgraded stream usable while the HTTP/2 connection drains.</summary>
    [TestMethod]
    public async Task Http2UpgradeSurvivesGracefulShutdown()
    {
        using var tls = new LocalSignalWebSocket();
        var shuttingDown = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var completed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var app = await SignalHttpTests.StartServerAsync(tls, async context =>
        {
            if (context.Request.Path == "/ready")
            {
                await context.Response.WriteAsync("ready", tls.Token);
                return;
            }
            Assert.IsTrue(context.WebSockets.IsWebSocketRequest);
            using WebSocket peer = await context.WebSockets.AcceptWebSocketAsync();
            byte[] buffer = new byte[1];
            var first = await peer.ReceiveAsync(buffer.AsMemory(), tls.Token);
            Assert.AreEqual(WebSocketMessageType.Binary, first.MessageType);
            Assert.AreEqual(0, first.Count);
            var lifetime = context.Features.Get<IConnectionLifetimeNotificationFeature>();
            Assert.IsNotNull(lifetime);
            lifetime.RequestClose();
            shuttingDown.SetResult();
            var second = await peer.ReceiveAsync(buffer.AsMemory(), tls.Token);
            Assert.AreEqual(WebSocketMessageType.Binary, second.MessageType);
            Assert.AreEqual(1, second.Count);
            Assert.AreEqual(42, buffer[0]);
            await peer.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "", tls.Token);
            completed.SetResult();
        }, webSockets: true);
        Uri uri = new UriBuilder(app.Urls.Single()) { Scheme = "wss", Host = "localhost" }.Uri;
        var network = Network(tls);
        await using var socket = await SignalWebSocket.ConnectAsync(uri, new SignalSockets(network, [IPAddress.Loopback]), network,
            new Dictionary<string, string>(), tls.Token, useHttp2: true);
        HttpMessageInvoker? transport = socket.SharedHttp2Transport;
        Assert.IsNotNull(transport);
        using var request = new HttpRequestMessage(HttpMethod.Get, new UriBuilder(uri) { Scheme = "https", Path = "/ready" }.Uri)
        {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
        using (HttpResponseMessage response = await transport.SendAsync(request, tls.Token))
            Assert.AreEqual("ready", await response.Content.ReadAsStringAsync(tls.Token));

        await socket.SendAsync(ReadOnlyMemory<byte>.Empty, tls.Token);
        await shuttingDown.Task.WaitAsync(tls.Token);
        await socket.SendAsync(new byte[] { 42 }, tls.Token);
        Assert.AreEqual(WebSocketMessageType.Close, (await socket.ReceiveAsync(tls.Token)).Type);
        await completed.Task.WaitAsync(tls.Token);
    }

    private static SignalNetworkOptions Network(LocalSignalWebSocket tls) =>
        new() { Tls = tls.Trust, UseIpv6 = false, UseDnsOverHttps = false };
}
