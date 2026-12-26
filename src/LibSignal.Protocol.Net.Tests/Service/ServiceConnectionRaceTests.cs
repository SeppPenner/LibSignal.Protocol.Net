// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/test/java/org/whispersystems/signalservice/internal/websocket/
// LibSignalChatConnectionTest.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Net;
using LibSignal.Protocol.Net.Tests.Net;
using LibSignal.Service.WebSocket;
using Microsoft.Extensions.Time.Testing;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SignalWebSocket = LibSignal.Service.WebSocket.SignalWebSocket;
using State = LibSignal.Service.WebSocket.WebSocketConnectionState;

namespace LibSignal.Protocol.Net.Tests.Service;

public sealed partial class ServiceWebSocketLifecycleTests
{
    /// <summary>Applies an explicit request deadline without disconnecting the shared transport.</summary>
    [TestMethod]
    public async Task RequestWithExplicitDeadline()
    {
        using var fake = new LocalSignalWebSocket();
        var clock = new FakeTimeProvider();
        var seen = NewGate();
        Task server = fake.RunAsync(async (ssl, request, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
            var message = await ServiceTransportTests.ReadRequestAsync(peer, token);
            Assert.AreEqual("/pending", message.Path);
            seen.SetResult();
            await ObserveCloseAsync(peer, token);
        });
        var network = new SignalNetworkOptions
        {
            TimeProvider = clock, Tls = fake.Trust, UseDnsOverHttps = false, UseIpv6 = false,
        };
        await using var socket = new SignalWebSocket(token =>
            ChatConnection.ConnectAsync(fake.Uri, new ChatConnectionOptions(), network, token), false);
        Task<ChatResponse> call = socket.RequestWithTimeoutAsync(HttpMethod.Get, "/pending", TimeSpan.FromSeconds(10),
            cancellationToken: fake.Token);
        await seen.Task.WaitAsync(fake.Token);
        clock.Advance(TimeSpan.FromMilliseconds(9999));
        Assert.IsFalse(call.IsCompleted);
        clock.Advance(TimeSpan.FromMilliseconds(1));
        await Assert.ThrowsExactlyAsync<TimeoutException>(() => call.WaitAsync(fake.Token));
        Assert.AreEqual(State.Connected, socket.State);
        await socket.DisconnectAsync(fake.Token);
        await server;
    }

    /// <summary>Uses the shared in-progress connection and cancels an individual callback without closing it.</summary>
    [TestMethod]
    public async Task RunWithExistingConnection()
    {
        using var fake = new LocalSignalWebSocket();
        using var stop = new CancellationTokenSource();
        var handshake = NewGate();
        int connections = 0;
        Task server = fake.RunAsync(async (ssl, request, token) =>
        {
            await handshake.Task.WaitAsync(token);
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
            await ObserveCloseAsync(peer, token);
        });
        await using var socket = new SignalWebSocket(token =>
        {
            Interlocked.Increment(ref connections);
            return Connect(fake, token);
        }, false);
        await Assert.ThrowsExactlyAsync<IOException>(() => socket.RunWithChatConnectionAsync(connection => connection));
        Assert.AreEqual(0, connections);
        Task opening = socket.ConnectAsync(fake.Token);
        Task<ChatConnection> waiting = socket.RunWithChatConnectionAsync(connection => connection, fake.Token);
        Task<bool> canceled = socket.RunWithChatConnectionAsync<bool>(_ =>
            throw new AssertFailedException("A canceled waiter invoked its callback."), stop.Token);
        Assert.IsFalse(waiting.IsCompleted);
        stop.Cancel();
        await Assert.ThrowsAsync<OperationCanceledException>(() => canceled);

        handshake.SetResult();
        await opening;
        ChatConnection first = await waiting;
        Assert.AreSame(first, await socket.RunWithChatConnectionAsync(connection => connection, fake.Token));
        Assert.AreEqual(1, connections);
        await socket.DisconnectAsync(fake.Token);
        await server;
        await Assert.ThrowsExactlyAsync<IOException>(() => socket.RunWithChatConnectionAsync(connection => connection));
        Assert.AreEqual(1, connections);
    }

    /// <summary>Queues a send after the transport handshake completes and before the service publishes Connected.</summary>
    [TestMethod]
    public async Task OriginalSendBeforeStateUpdate()
    {
        using var fake = new LocalSignalWebSocket();
        using var releaseAdapter = new ManualResetEventSlim();
        var reachedAdapter = NewGate();
        var startHandshake = NewGate();
        int connections = 0;
        Task server = fake.RunAsync(async (ssl, request, token) =>
        {
            await startHandshake.Task.WaitAsync(token);
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "x-signal-alert: test\r\n", token);
            var message = await ServiceTransportTests.ReadRequestAsync(peer, token);
            Assert.AreEqual("GET", message.Verb);
            Assert.AreEqual("/test", message.Path);
            await ServiceTransportTests.ReplyAsync(peer, message, 200, null, token);
            await ObserveCloseAsync(peer, token);
        });
        var health = new BlockingAlertsMonitor(() =>
        {
            reachedAdapter.SetResult();
            releaseAdapter.Wait(fake.Token);
        });
        Task<ChatConnection>? connecting = null;
        await using var socket = new SignalWebSocket(token =>
        {
            Interlocked.Increment(ref connections);
            return connecting = Connect(fake, token);
        }, false, health);
        Task opening = socket.ConnectAsync(fake.Token);
        Task<ChatResponse> request;
        try
        {
            startHandshake.SetResult();
            await reachedAdapter.Task.WaitAsync(fake.Token);
            Assert.IsNotNull(connecting);
            Assert.IsTrue(connecting.IsCompletedSuccessfully);
            Assert.AreEqual(State.Connecting, socket.State);
            request = socket.RequestAsync(HttpMethod.Get, "/test", cancellationToken: fake.Token);
            Assert.IsFalse(request.IsCompleted);
            Assert.AreEqual(1, connections);
        }
        finally
        {
            releaseAdapter.Set();
        }
        await opening;
        Assert.AreEqual(State.Connected, socket.State);
        Assert.AreEqual(200, (await request).StatusCode);
        await socket.DisconnectAsync(fake.Token);
        await server;
    }

    private sealed class BlockingAlertsMonitor(Action block) : IHealthMonitor
    {
        public void OnKeepAliveResponse(long sentTimestamp, bool identified) { }
        public void OnMessageError(int status, bool identified) { }
        public void OnReceivedAlerts(IReadOnlyList<string> alerts, bool identified)
        {
            CollectionAssert.AreEqual(new[] { "test" }, System.Linq.Enumerable.ToArray(alerts));
            Assert.IsFalse(identified);
            block();
        }

        public void OnServerTimestamp(ulong timestamp, bool identified) { }
    }
}
