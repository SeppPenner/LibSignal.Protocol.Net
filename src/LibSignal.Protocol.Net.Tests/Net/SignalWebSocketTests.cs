// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/ws.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.WebSockets;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Net;
using LibSignal.Net.Proto.Chat;
using Microsoft.AspNetCore.Connections.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Time.Testing;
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

    /// <summary>Sends an independent idle Ping through extended CONNECT while retaining the shared HTTP/2 transport.</summary>
    [TestMethod]
    public async Task Http2IndependentIdlePing()
    {
        using var tls = new LocalSignalWebSocket();
        var clock = new FakeTimeProvider(DateTimeOffset.UnixEpoch);
        await using var app = await SignalHttpTests.StartServerAsync(tls, async context =>
        {
            if (context.Request.Path == "/ready")
            {
                await context.Response.WriteAsync("ready", tls.Token);
                return;
            }
            Assert.AreEqual("HTTP/2", context.Request.Protocol);
            Assert.IsTrue(context.WebSockets.IsWebSocketRequest);
            var connect = context.Features.Get<IHttpExtendedConnectFeature>();
            Assert.IsNotNull(connect);
            await using var stream = await connect.AcceptAsync();
            byte[] frame = new byte[7];
            await stream.ReadExactlyAsync(frame, tls.Token);
            Assert.AreEqual(0x89, frame[0]);
            Assert.AreEqual(0x81, frame[1]);
            Assert.AreEqual(1, frame[2] ^ frame[6]);
            await stream.WriteAsync(new byte[] { 0x82, 1, 42 }, tls.Token);
            await stream.WriteAsync(new byte[] { 0x88, 0 }, tls.Token);
            await stream.FlushAsync(tls.Token);
        }, webSockets: true);
        Uri uri = new UriBuilder(app.Urls.Single()) { Scheme = "wss", Host = "localhost" }.Uri;
        var network = new SignalNetworkOptions
        {
            TimeProvider = clock,
            Tls = tls.Trust,
            UseIpv6 = false,
            UseDnsOverHttps = false,
            WebSocketIdle = new(TimeSpan.FromSeconds(123), Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan),
        };
        await using var socket = await SignalWebSocket.ConnectAsync(uri, new SignalSockets(network, [IPAddress.Loopback]),
            network, new Dictionary<string, string>(), tls.Token, useHttp2: true);
        Assert.IsNotNull(socket.SharedHttp2Transport);
        using var request = new HttpRequestMessage(HttpMethod.Get, new UriBuilder(uri) { Scheme = "https", Path = "/ready" }.Uri)
        {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
        using var response = await socket.SharedHttp2Transport.SendAsync(request, tls.Token);
        Assert.AreEqual("ready", await response.Content.ReadAsStringAsync(tls.Token));
        var next = socket.ReceiveAsync(tls.Token).AsTask();
        clock.Advance(TimeSpan.FromSeconds(123));
        var frame = await next;
        Assert.AreEqual(WebSocketMessageType.Binary, frame.Type);
        CollectionAssert.AreEqual(new byte[] { 42 }, frame.Payload.ToArray());
        Assert.AreEqual(WebSocketMessageType.Close, (await socket.ReceiveAsync(tls.Token)).Type);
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
        var completed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int readyRequests = 0;
        await using var app = await SignalHttpTests.StartServerAsync(tls, async context =>
        {
            if (context.Request.Path == "/ready")
            {
                Interlocked.Increment(ref readyRequests);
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
            var second = await peer.ReceiveAsync(buffer.AsMemory(), tls.Token);
            Assert.AreEqual(WebSocketMessageType.Binary, second.MessageType);
            Assert.AreEqual(1, second.Count);
            Assert.AreEqual(42, buffer[0]);
            var empty = await peer.ReceiveAsync(buffer.AsMemory(), tls.Token);
            Assert.AreEqual(WebSocketMessageType.Binary, empty.MessageType);
            Assert.AreEqual(0, empty.Count);
            var close = await peer.ReceiveAsync(new ArraySegment<byte>(buffer), tls.Token);
            Assert.AreEqual(WebSocketMessageType.Close, close.MessageType);
            Assert.AreEqual(WebSocketCloseStatus.NormalClosure, close.CloseStatus);
            await peer.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "", tls.Token);
            completed.SetResult();
        }, webSockets: true);
        Uri uri = new UriBuilder(app.Urls.Single()) { Scheme = "wss", Host = "localhost" }.Uri;
        var network = Network(tls);
        await using var socket = await SignalWebSocket.ConnectAsync(uri, new SignalSockets(network, [IPAddress.Loopback]), network,
            new Dictionary<string, string>(), tls.Token, useHttp2: true);
        HttpMessageInvoker? transport = socket.SharedHttp2Transport;
        Assert.IsNotNull(transport);
        Task? shutdown = socket.Http2Shutdown;
        Assert.IsNotNull(shutdown);
        using (var request = ReadyRequest())
        using (HttpResponseMessage response = await transport.SendAsync(request, tls.Token))
            Assert.AreEqual("ready", await response.Content.ReadAsStringAsync(tls.Token));

        Assert.IsFalse(shutdown.IsCompleted);
        await socket.SendAsync(ReadOnlyMemory<byte>.Empty, tls.Token);
        await shutdown.WaitAsync(tls.Token);
        using (var request = ReadyRequest())
        {
            var error = await Assert.ThrowsExactlyAsync<HttpRequestException>(() => transport.SendAsync(request, tls.Token));
            StringAssert.Contains(error.ToString(), "HTTP/2 peer closed the connection to new streams");
        }
        Assert.AreEqual(1, Volatile.Read(ref readyRequests));

        await socket.SendAsync(new byte[] { 42 }, tls.Token);
        await socket.SendAsync(ReadOnlyMemory<byte>.Empty, tls.Token);
        await socket.CloseOutputAsync(tls.Token);
        Assert.AreEqual(WebSocketMessageType.Close, (await socket.ReceiveAsync(tls.Token)).Type);
        await completed.Task.WaitAsync(tls.Token);
        using (var request = ReadyRequest())
            await Assert.ThrowsExactlyAsync<HttpRequestException>(() => transport.SendAsync(request, tls.Token));

        HttpRequestMessage ReadyRequest() => new(HttpMethod.Get, new UriBuilder(uri) { Scheme = "https", Path = "/ready" }.Uri)
        {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
    }

    /// <summary>Closes chat as soon as its HTTP/2 transport receives GOAWAY, even while the WebSocket is open.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task OriginalChatClosesOnHttp2GoAway(bool unrelatedTraffic)
    {
        using var tls = new LocalSignalWebSocket();
        var clientDone = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var app = await SignalHttpTests.StartServerAsync(tls, async context =>
        {
            Assert.IsTrue(context.WebSockets.IsWebSocketRequest);
            using WebSocket peer = await context.WebSockets.AcceptWebSocketAsync();
            var request = WebSocketMessage.Parser.ParseFrom(await LocalSignalWebSocket.ReceiveAsync(peer, tls.Token)).Request;
            Assert.AreEqual("/request", request.Path);
            if (unrelatedTraffic)
            {
                await peer.SendAsync(ReadOnlyMemory<byte>.Empty, WebSocketMessageType.Binary, true, tls.Token);
                var serverRequest = new WebSocketMessage
                {
                    Type = WebSocketMessage.Types.Type.Request,
                    Request = new WebSocketRequestMessage { Id = 555, Verb = "GET", Path = "/other" },
                };
                await peer.SendAsync(serverRequest.ToByteArray().AsMemory(), WebSocketMessageType.Binary, true, tls.Token);
                var ack = WebSocketMessage.Parser.ParseFrom(await LocalSignalWebSocket.ReceiveAsync(peer, tls.Token)).Response;
                Assert.AreEqual(555UL, ack.Id);
                Assert.AreEqual(200u, ack.Status);
            }
            var lifetime = context.Features.Get<IConnectionLifetimeNotificationFeature>();
            Assert.IsNotNull(lifetime);
            Assert.AreEqual(WebSocketState.Open, peer.State);
            lifetime.RequestClose();
            await clientDone.Task.WaitAsync(tls.Token);
        }, webSockets: true);
        Uri uri = new UriBuilder(app.Urls.Single()) { Scheme = "wss", Host = "localhost" }.Uri;
        await using var chat = await ChatConnection.ConnectCoreAsync(uri, new ChatConnectionOptions(), Network(tls), [IPAddress.Loopback],
            useHttp2: true, tls.Token);
        try
        {
            await using var events = chat.ReadEventsAsync(tls.Token).GetAsyncEnumerator();
            Assert.IsTrue(await events.MoveNextAsync());
            Assert.IsInstanceOfType<ChatAlerts>(events.Current);
            var pending = chat.SendAsync(HttpMethod.Get, "/request", cancellationToken: tls.Token);
            if (unrelatedTraffic)
            {
                Assert.IsTrue(await events.MoveNextAsync());
                var inbound = Assert.IsInstanceOfType<ChatServerRequest>(events.Current);
                await inbound.RespondAsync(200, tls.Token);
            }
            var failure = await Assert.ThrowsExactlyAsync<ChatDisconnectedException>(() => pending);
            Assert.AreEqual(ChatFailureKind.Closed, failure.Kind);
            Assert.AreEqual("The HTTP/2 connection carrying chat is shutting down.", failure.InnerException?.Message);
            Assert.AreSame(failure, await chat.Completion.WaitAsync(tls.Token));
            Assert.AreSame(failure, await Assert.ThrowsExactlyAsync<ChatDisconnectedException>(() => events.MoveNextAsync().AsTask()));
            Assert.IsFalse(chat.IsConnected);
        }
        finally
        {
            clientDone.TrySetResult();
        }
    }

    private static SignalNetworkOptions Network(LocalSignalWebSocket tls) =>
        new() { Tls = tls.Trust, UseIpv6 = false, UseDnsOverHttps = false };
}
