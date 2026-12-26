// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/test/java/org/whispersystems/signalservice/internal/websocket/
// LibSignalChatConnectionTest.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Net.WebSockets;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Net;
using LibSignal.Net.Proto.Chat;
using LibSignal.Protocol.Net.Tests.Net;
using LibSignal.Service.WebSocket;
using Microsoft.Extensions.Time.Testing;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SignalWebSocket = LibSignal.Service.WebSocket.SignalWebSocket;
using State = LibSignal.Service.WebSocket.WebSocketConnectionState;

namespace LibSignal.Protocol.Net.Tests.Service;

public sealed partial class ServiceWebSocketLifecycleTests
{
    /// <summary>Forwards the original timestamp and exact health callbacks for success and both error statuses.</summary>
    [TestMethod]
    [DataRow(200U)]
    [DataRow(400U)]
    [DataRow(500U)]
    [DataRow(0U)]
    public async Task OriginalKeepAlive(uint status)
    {
        using var fake = new LocalSignalWebSocket();
        var clock = new FakeTimeProvider(DateTimeOffset.FromUnixTimeMilliseconds(1_234_567_890));
        var seen = NewGate();
        Task server = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "x-signal-timestamp: 1234567890\r\n", token);
            var request = await ServiceTransportTests.ReadRequestAsync(peer, token);
            Assert.AreEqual("GET", request.Verb);
            Assert.AreEqual("/v1/keepalive", request.Path);
            seen.TrySetResult();
            if (status != 0)
                await ServiceTransportTests.ReplyAsync(peer, request, status, null, token);
            await ObserveCloseAsync(peer, token);
        });
        var health = new AdapterHealthMonitor();
        await using var socket = new SignalWebSocket(token => ChatConnection.ConnectAsync(fake.Uri, new ChatConnectionOptions(),
            new SignalNetworkOptions
            {
                Tls = fake.Trust, UseDnsOverHttps = false, UseIpv6 = false, TimeProvider = clock,
                RequestTimeout = TimeSpan.FromSeconds(1),
            }, token), false, healthMonitor: health, timeProvider: clock);
        await socket.ConnectAsync(fake.Token);
        await health.TimestampSeen.Task.WaitAsync(fake.Token);
        CollectionAssert.AreEqual(new[] { (1_234_567_890UL, false) }, health.Timestamps);
        await using var observer = socket.WatchStateAsync(fake.Token).GetAsyncEnumerator();
        await ExpectAsync(observer, State.Connected);
        Task ping = socket.SendKeepAliveAsync(fake.Token);
        await seen.Task.WaitAsync(fake.Token);
        if (status == 0)
        {
            clock.Advance(TimeSpan.FromSeconds(1));
            await Assert.ThrowsExactlyAsync<TimeoutException>(() => ping);
            await ExpectAsync(observer, State.Disconnecting);
            await ExpectAsync(observer, State.Disconnected);
            Assert.IsEmpty(health.Replies);
            Assert.IsEmpty(health.Errors);
        }
        else
        {
            await ping;
            CollectionAssert.AreEqual(status == 200 ? new[] { (1_234_567_890L, false) } : [], health.Replies);
            CollectionAssert.AreEqual(status == 200 ? [] : new[] { ((int)status, false) }, health.Errors);
            Assert.AreEqual(State.Connected, socket.State);
            await socket.DisconnectAsync(fake.Token);
        }
        await server;
    }

    /// <summary>Reports a direct route only while connected and no health callbacks on peer interruption.</summary>
    [TestMethod]
    public async Task OriginalDirectInterruption()
    {
        using var fake = new LocalSignalWebSocket();
        var close = NewGate();
        Task server = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            await close.Task.WaitAsync(token);
            await peer.CloseOutputAsync(WebSocketCloseStatus.InternalServerError, "simulated interrupt", token);
        });
        var health = new AdapterHealthMonitor();
        await using var socket = new SignalWebSocket(token => Connect(fake, token), false, health);
        Assert.IsFalse(socket.IsConnectedDirectly);
        await socket.ConnectAsync(fake.Token);
        Assert.IsTrue(socket.IsConnectedDirectly);
        await using var observer = socket.WatchStateAsync(fake.Token).GetAsyncEnumerator();
        await ExpectAsync(observer, State.Connected);
        close.SetResult();
        await ExpectAsync(observer, State.Disconnected);
        Assert.IsFalse(socket.IsConnectedDirectly);
        Assert.IsEmpty(health.Replies);
        Assert.IsEmpty(health.Errors);
        var error = await Assert.ThrowsExactlyAsync<ChatDisconnectedException>(() =>
            socket.ReadMessageBatchAsync(1, TimeSpan.FromSeconds(1), (_, _) => Task.CompletedTask, fake.Token));
        Assert.AreEqual(ChatFailureKind.Closed, error.Kind);
        await server;
    }

    /// <summary>Unblocks an active delivery read when the caller disconnects a healthy connection.</summary>
    [TestMethod]
    public async Task OriginalReadDuringDisconnect()
    {
        using var fake = new LocalSignalWebSocket();
        Task server = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            await ObserveCloseAsync(peer, token);
        });
        await using var socket = new SignalWebSocket(token => Connect(fake, token), false);
        await socket.ConnectAsync(fake.Token);
        var read = socket.ReadMessageBatchAsync(1, TimeSpan.FromSeconds(1), (_, _) =>
            throw new AssertFailedException("Expected disconnect before a delivery."), fake.Token);
        Assert.IsFalse(read.IsCompleted);
        await socket.DisconnectAsync(fake.Token);
        await Assert.ThrowsExactlyAsync<IOException>(() => read);
        await server;
    }

    /// <summary>Delivers the original three envelopes and queue-empty event in order and acknowledges each message.</summary>
    [TestMethod]
    public async Task OriginalIncomingRequests()
    {
        using var fake = new LocalSignalWebSocket();
        var begin = NewGate();
        var close = NewGate();
        byte[][] data = ["msgA"u8.ToArray(), "msgB"u8.ToArray(), "msgC"u8.ToArray()];
        Task server = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            await begin.Task.WaitAsync(token);
            await ServiceTransportTests.PushAsync(peer, "/api/v1/message", 1, ByteString.CopyFrom(data[0]), token);
            await ExpectAck(1);
            await ServiceTransportTests.PushAsync(peer, "/api/v1/message", 2, ByteString.CopyFrom(data[1]), token);
            await ServiceTransportTests.PushAsync(peer, "/api/v1/queue/empty", 3, ByteString.Empty, token);
            await ServiceTransportTests.PushAsync(peer, "/api/v1/message", 4, ByteString.CopyFrom(data[2]), token);
            await ExpectAck(2);
            await ExpectAck(4);
            await close.Task.WaitAsync(token);
            await ObserveCloseAsync(peer, token);

            async Task ExpectAck(ulong id)
            {
                var response = WebSocketMessage.Parser.ParseFrom(await LocalSignalWebSocket.ReceiveAsync(peer, token)).Response;
                Assert.AreEqual(id, response.Id);
                Assert.AreEqual(200U, response.Status);
                Assert.AreEqual("OK", response.Message);
            }
        });
        await using var socket = new SignalWebSocket(token => Connect(fake, token), true);
        await socket.ConnectAsync(fake.Token);
        using var stopReading = CancellationTokenSource.CreateLinkedTokenSource(fake.Token);
        await using var reads = socket.ReadDeliveriesAsync(stopReading.Token).GetAsyncEnumerator();
        Task<bool> waiting = reads.MoveNextAsync().AsTask();
        Assert.IsFalse(waiting.IsCompleted);
        begin.SetResult();
        Assert.IsTrue(await waiting);
        await Acknowledge(0);
        Assert.IsTrue(await reads.MoveNextAsync());
        await Acknowledge(1);
        Assert.IsTrue(await reads.MoveNextAsync());
        Assert.IsInstanceOfType<ChatQueueEmpty>(reads.Current);
        Assert.IsTrue(await reads.MoveNextAsync());
        await Acknowledge(2);
        Task<bool> empty = reads.MoveNextAsync().AsTask();
        Assert.IsFalse(empty.IsCompleted);
        await stopReading.CancelAsync();
        await Assert.ThrowsAsync<OperationCanceledException>(() => empty);
        close.SetResult();
        await socket.DisconnectAsync(fake.Token);
        await server;

        async Task Acknowledge(int index)
        {
            var message = (ChatIncomingMessage)reads.Current;
            Assert.IsTrue(data[index].AsSpan().SequenceEqual(message.Envelope.Span));
            await message.AcknowledgeAsync(200, fake.Token);
        }
    }

    /// <summary>Queues 100,000 requests before upgrade and receives exactly one reply per request.</summary>
    [TestMethod]
    public async Task OriginalLargeQueue()
    {
        const int requestCount = 100_000;
        using var fake = new LocalSignalWebSocket(TimeSpan.FromMinutes(2));
        var upgrade = NewGate();
        var finished = NewGate();
        Task server = fake.RunAsync(async (ssl, request, token) =>
        {
            await upgrade.Task.WaitAsync(token);
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
            var seen = new HashSet<string>(StringComparer.Ordinal);
            for (int i = 0; i < requestCount; i++)
            {
                var pending = await ServiceTransportTests.ReadRequestAsync(peer, token);
                Assert.AreEqual("GET", pending.Verb);
                Assert.IsTrue(seen.Add(pending.Path), pending.Path);
                var response = new WebSocketMessage
                {
                    Type = WebSocketMessage.Types.Type.Response,
                    Response = new WebSocketResponseMessage { Id = pending.Id, Status = 200, Message = "", Body = ByteString.Empty },
                };
                await peer.SendAsync(response.ToByteArray().AsMemory(), WebSocketMessageType.Binary, true, token);
            }
            Assert.IsTrue(Enumerable.Range(0, requestCount).All(i => seen.Contains($"/test-path-{i}")));
            finished.SetResult();
            await ObserveCloseAsync(peer, token);
        });
        int connections = 0;
        await using var socket = new SignalWebSocket(token =>
        {
            Interlocked.Increment(ref connections);
            return Connect(fake, token);
        }, false);
        Task opening = socket.ConnectAsync(fake.Token);
        Task<ChatResponse>[] queued = Enumerable.Range(0, requestCount)
            .Select(i => socket.RequestAsync(HttpMethod.Get, $"/test-path-{i}", cancellationToken: fake.Token)).ToArray();
        Assert.IsTrue(queued.All(task => !task.IsCompleted));
        upgrade.SetResult();
        await opening;
        ChatResponse[] replies = await Task.WhenAll(queued);
        Assert.HasCount(requestCount, replies);
        Assert.IsTrue(replies.All(reply => reply.StatusCode == 200 && reply.Message == "" && reply.Headers.Count == 0 &&
            reply.Body is { Length: 0 }));
        await finished.Task.WaitAsync(fake.Token);
        Assert.AreEqual(1, connections);
        await socket.DisconnectAsync(fake.Token);
        await server;
    }

    private sealed class AdapterHealthMonitor : IHealthMonitor
    {
        internal List<(long Timestamp, bool Identified)> Replies { get; } = [];
        internal List<(int Status, bool Identified)> Errors { get; } = [];
        internal List<(ulong Timestamp, bool Identified)> Timestamps { get; } = [];
        internal TaskCompletionSource TimestampSeen { get; } = NewGate();

        public void OnKeepAliveResponse(long sentTimestamp, bool identified) => Replies.Add((sentTimestamp, identified));
        public void OnMessageError(int status, bool identified) => Errors.Add((status, identified));
        public void OnReceivedAlerts(IReadOnlyList<string> alerts, bool identified) { }
        public void OnServerTimestamp(ulong timestamp, bool identified)
        {
            Timestamps.Add((timestamp, identified));
            TimestampSeen.TrySetResult();
        }
    }
}
