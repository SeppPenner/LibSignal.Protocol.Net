// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/test/java/org/whispersystems/signalservice/internal/websocket/
// LibSignalChatConnectionTest.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Net;
using LibSignal.Protocol.Net.Tests.Net;
using LibSignal.Service.WebSocket;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SignalWebSocket = LibSignal.Service.WebSocket.SignalWebSocket;
using State = LibSignal.Service.WebSocket.WebSocketConnectionState;

namespace LibSignal.Protocol.Net.Tests.Service;

public sealed partial class ServiceWebSocketLifecycleTests
{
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
