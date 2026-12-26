// SPDX-License-Identifier: AGPL-3.0-only
// Exercises ports of lib/libsignal-service/src/test/java/org/whispersystems/signalservice/api/websocket/SignalWebSocketTest.kt
// and internal/websocket/LibSignalChatConnectionTest.kt (Signal-Android v8.40.2).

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
using LibSignal.Service.Messages;
using LibSignal.Service.WebSocket;
using Microsoft.Extensions.Time.Testing;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SignalWebSocket = LibSignal.Service.WebSocket.SignalWebSocket;
using State = LibSignal.Service.WebSocket.WebSocketConnectionState;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Exercises service WebSocket listeners and lifecycle races.</summary>
[TestClass]
public sealed partial class ServiceWebSocketLifecycleTests
{
    /// <summary>Checks state ordering through a connection and a simultaneous burst of waiting requests.</summary>
    [TestMethod]
    [DataRow(1)]
    [DataRow(40)]
    public async Task StateOrderAndQueuedRequests(int count)
    {
        using var fake = new LocalSignalWebSocket();
        var handshake = NewGate();
        int connections = 0;
        Task server = fake.RunAsync(async (ssl, request, token) =>
        {
            await handshake.Task.WaitAsync(token);
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
            var received = new List<WebSocketRequestMessage>();
            for (int i = 0; i < count; i++)
                received.Add(await ServiceTransportTests.ReadRequestAsync(peer, token));
            foreach (var message in received.AsEnumerable().Reverse())
                await ServiceTransportTests.ReplyAsync(peer, message, 200, message.Path, token);

            await ObserveCloseAsync(peer, token);
        });

        await using var socket = new SignalWebSocket(token =>
        {
            Interlocked.Increment(ref connections);
            return Connect(fake, token);
        }, false);
        await using var listener = socket.WatchStateAsync(fake.Token).GetAsyncEnumerator();
        await ExpectAsync(listener, State.Disconnected);
        Task first = socket.ConnectAsync(fake.Token);
        await ExpectAsync(listener, State.Connecting);
        Task<ChatResponse>[] queued = Enumerable.Range(0, count)
            .Select(i => socket.RequestAsync(HttpMethod.Get, $"/request/{i}", cancellationToken: fake.Token)).ToArray();
        using var stop = new CancellationTokenSource();
        Task canceled = socket.RequestAsync(HttpMethod.Get, "/canceled", cancellationToken: stop.Token);
        stop.Cancel();
        await Assert.ThrowsAsync<OperationCanceledException>(() => canceled);

        handshake.SetResult();
        await first;
        await ExpectAsync(listener, State.Connected);
        await using var late = socket.WatchStateAsync(fake.Token).GetAsyncEnumerator();
        await ExpectAsync(late, State.Connected);
        ChatResponse[] replies = await Task.WhenAll(queued);
        CollectionAssert.AreEqual(Enumerable.Range(0, count).Select(i => $"/request/{i}").ToArray(),
            replies.Select(reply => System.Text.Encoding.UTF8.GetString(reply.Body!.Value.Span)).ToArray());
        Assert.AreEqual(1, connections);

        await socket.DisconnectAsync(fake.Token);
        await ExpectAsync(listener, State.Disconnecting);
        await ExpectAsync(listener, State.Disconnected);
        await ExpectAsync(late, State.Disconnecting);
        await ExpectAsync(late, State.Disconnected);
        await socket.DisposeAsync();
        Assert.IsFalse(await listener.MoveNextAsync());
        Assert.IsFalse(await late.MoveNextAsync());
        await server;
    }

    /// <summary>Canceling the first caller leaves one shared connection attempt for the queued request.</summary>
    [TestMethod]
    public async Task StartingCallerCanCancelWithoutCancelingConnection()
    {
        using var remote = new LocalSignalWebSocket();
        var allowConnect = NewGate();
        int attempts = 0;
        Task server = remote.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            var request = await ServiceTransportTests.ReadRequestAsync(peer, token);
            Assert.AreEqual("/remaining", request.Path);
            await ServiceTransportTests.ReplyAsync(peer, request, 200, null, token);
            await ObserveCloseAsync(peer, token);
        });
        await using var socket = new SignalWebSocket(async token =>
        {
            Interlocked.Increment(ref attempts);
            await allowConnect.Task.WaitAsync(token);
            return await Connect(remote, token);
        }, false);
        using var cancel = new CancellationTokenSource();
        Task first = socket.ConnectAsync(cancel.Token);
        Assert.AreEqual(1, attempts);
        var remaining = socket.RequestAsync(HttpMethod.Get, "/remaining", cancellationToken: remote.Token);
        cancel.Cancel();
        await Assert.ThrowsAsync<OperationCanceledException>(() => first.WaitAsync(remote.Token));
        allowConnect.SetResult();
        Assert.AreEqual(200, (await remaining).StatusCode);
        Assert.AreEqual(1, attempts);
        await socket.DisconnectAsync(remote.Token);
        await server;
    }

    /// <summary>Checks that queued sends observe the initial connection failure and that a later call can reconnect.</summary>
    [TestMethod]
    public async Task FailedConnectionAndRetry()
    {
        using var fake = new LocalSignalWebSocket();
        var fail = NewGate();
        int attempts = 0;
        Task server = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            var request = await ServiceTransportTests.ReadRequestAsync(peer, token);
            Assert.AreEqual("/retry", request.Path);
            await ServiceTransportTests.ReplyAsync(peer, request, 200, null, token);
            await ObserveCloseAsync(peer, token);
        });
        var error = new IOException("Connection refused by fixture.");
        await using var socket = new SignalWebSocket(async token =>
        {
            if (Interlocked.Increment(ref attempts) == 1)
            {
                await fail.Task.WaitAsync(token);
                throw error;
            }

            return await Connect(fake, token);
        }, false);

        await using var listener = socket.WatchStateAsync(fake.Token).GetAsyncEnumerator();
        await ExpectAsync(listener, State.Disconnected);
        Task open = socket.ConnectAsync(fake.Token);
        await ExpectAsync(listener, State.Connecting);
        Task send = socket.RequestAsync(HttpMethod.Get, "/pending", cancellationToken: fake.Token);
        fail.SetResult();
        Assert.AreSame(error, await Assert.ThrowsExactlyAsync<IOException>(() => open));
        Assert.AreSame(error, await Assert.ThrowsExactlyAsync<IOException>(() => send));
        await ExpectAsync(listener, State.Failed);
        Assert.AreEqual(1, attempts);
        Assert.AreEqual(200, (await socket.RequestAsync(HttpMethod.Get, "/retry", cancellationToken: fake.Token)).StatusCode);
        await ExpectAsync(listener, State.Connecting);
        await ExpectAsync(listener, State.Connected);
        await socket.DisconnectAsync(fake.Token);
        await server;
    }

    /// <summary>Discards a handshake that completes after a disconnect or disposal cancels it.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task LateConnectionCompletion(bool dispose)
    {
        using var fake = new LocalSignalWebSocket();
        using var replacementServer = new LocalSignalWebSocket();
        var returnConnection = NewGate();
        var connected = NewGate();
        int attempts = 0;
        Task server = fake.RunAsync(async (ssl, request, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
            await ObserveCloseAsync(peer, token);
        });
        await using var socket = new SignalWebSocket(async token =>
        {
            if (Interlocked.Increment(ref attempts) > 1)
                return await Connect(replacementServer, token);

            ChatConnection connection = await Connect(fake, fake.Token);
            connected.SetResult();
            await returnConnection.Task.WaitAsync(fake.Token);
            return connection;
        }, false);
        await using var listener = socket.WatchStateAsync(fake.Token).GetAsyncEnumerator();
        await ExpectAsync(listener, State.Disconnected);
        Task opening = socket.ConnectAsync(fake.Token);
        await ExpectAsync(listener, State.Connecting);
        await connected.Task.WaitAsync(fake.Token);
        Task send = socket.RequestAsync(HttpMethod.Get, "/pending", cancellationToken: fake.Token);
        Task closing = dispose ? socket.DisposeAsync().AsTask() : socket.DisconnectAsync(fake.Token);
        Assert.IsFalse(closing.IsCompleted);
        Task? replacement = dispose ? null : socket.ConnectAsync(replacementServer.Token);
        Assert.AreEqual(1, attempts);
        returnConnection.SetResult();

        await Assert.ThrowsAsync<OperationCanceledException>(() => opening);
        await Assert.ThrowsAsync<OperationCanceledException>(() => send);
        await closing;
        await ExpectAsync(listener, State.Disconnected);
        await server;
        if (replacement is not null)
        {
            Task peerClosed = replacementServer.RunAsync(async (ssl, upgrade, token) =>
            {
                using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
                await ObserveCloseAsync(peer, token);
            });
            await replacement;
            await ExpectAsync(listener, State.Connecting);
            await ExpectAsync(listener, State.Connected);
            Assert.AreEqual(2, attempts);
            await socket.DisconnectAsync(replacementServer.Token);
            await peerClosed;
        }
    }

    /// <summary>Completes the established transport before invoking the next connection factory.</summary>
    [TestMethod]
    public async Task ReplacementFollowsTransportClose()
    {
        using var first = new LocalSignalWebSocket();
        using var second = new LocalSignalWebSocket();
        Task firstServer = Serve(first);
        Task secondServer = Serve(second);
        int connections = 0;
        ChatConnection? original = null;
        await using var socket = new SignalWebSocket(token =>
        {
            if (Interlocked.Increment(ref connections) == 1)
                return Connect(first, token);
            Assert.IsNotNull(original);
            Assert.IsTrue(original.Completion.IsCompleted);
            return Connect(second, token);
        }, true);
        original = await socket.GetChatConnectionAsync(first.Token);
        Assert.AreEqual(1, connections);
        Task shutdown = socket.DisconnectAsync(first.Token);
        Task replacement = socket.ConnectAsync(second.Token);
        await Task.WhenAll(shutdown, replacement);
        Assert.AreEqual(2, connections);
        await socket.DisconnectAsync(second.Token);
        await Task.WhenAll(firstServer, secondServer);

        static Task Serve(LocalSignalWebSocket server) => server.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            await ObserveCloseAsync(peer, token);
        });
    }

    /// <summary>Starts a connection when the caller registers a keep-alive lease with the default connect option.</summary>
    [TestMethod]
    public async Task KeepAliveTokenOpensConnection()
    {
        using var fake = new LocalSignalWebSocket();
        var upgradeStarted = NewGate();
        var finishUpgrade = NewGate();
        Task server = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            upgradeStarted.SetResult();
            await finishUpgrade.Task.WaitAsync(token);
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            await ObserveCloseAsync(peer, token);
        });
        int connections = 0;
        await using var socket = new SignalWebSocket(token =>
        {
            Interlocked.Increment(ref connections);
            return Connect(fake, token);
        }, true);
        Task registration = socket.RegisterKeepAliveTokenAsync("test", cancellationToken: fake.Token);
        await upgradeStarted.Task.WaitAsync(fake.Token);
        Assert.AreEqual(1, connections);
        Assert.AreEqual(State.Connecting, socket.State);
        finishUpgrade.SetResult();
        await registration;
        Assert.AreEqual(State.Connected, socket.State);
        await socket.DisconnectAsync(fake.Token);
        await server;
    }

    /// <summary>Leaves the authenticated socket open until the server reports that its delivery queue is empty.</summary>
    [TestMethod]
    public async Task IdleWaitsForEmptyQueue()
    {
        using var fake = new LocalSignalWebSocket();
        var clock = new FakeTimeProvider();
        var drain = NewGate();
        Task server = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            await drain.Task.WaitAsync(token);
            await ServiceTransportTests.PushAsync(peer, "/api/v1/queue/empty", 100, ByteString.Empty, token);
            await ObserveCloseAsync(peer, token);
        });
        await using var socket = new SignalWebSocket(token => Connect(fake, token), true, timeProvider: clock,
            idleTimeout: TimeSpan.FromMilliseconds(50));
        await socket.ConnectAsync(fake.Token);
        await using var states = socket.WatchStateAsync(fake.Token).GetAsyncEnumerator();
        await ExpectAsync(states, State.Connected);
        clock.Advance(TimeSpan.FromSeconds(10));
        Assert.AreEqual(State.Connected, socket.State);
        drain.SetResult();
        Assert.IsFalse(await socket.ReadMessageBatchAsync(30, TimeSpan.FromSeconds(1), (_, _) =>
            throw new AssertFailedException("The empty queue must not emit a message batch."), fake.Token));
        clock.Advance(TimeSpan.FromSeconds(2));
        await server;
        await ExpectAsync(states, State.Disconnecting);
        await ExpectAsync(states, State.Disconnected);
        Assert.AreEqual(State.Disconnected, socket.State);
    }

    /// <summary>Drains both buffered messages and their queue marker from the original connection after it closes.</summary>
    [TestMethod]
    public async Task DrainsClosedConnectionBatch()
    {
        using var fake = new LocalSignalWebSocket();
        Task server = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            for (ulong id = 1; id <= 2; id++)
            {
                var envelope = new LibSignal.Service.Proto.Envelope { ClientTimestamp = id };
                await ServiceTransportTests.PushAsync(peer, "/api/v1/message", id, envelope.ToByteString(), token);
            }
            await ServiceTransportTests.PushAsync(peer, "/api/v1/queue/empty", 100, ByteString.Empty, token);
            await peer.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "", token);
        });
        int connections = 0;
        await using var socket = new SignalWebSocket(token =>
        {
            Interlocked.Increment(ref connections);
            return Connect(fake, token);
        }, true);
        ChatConnection transport = await socket.GetChatConnectionAsync(fake.Token);
        Assert.IsInstanceOfType<ChatDisconnectedException>(await transport.Completion.WaitAsync(fake.Token));
        var timestamps = new List<ulong>();
        Task RecordAsync(IReadOnlyList<EnvelopeResponse> batch, CancellationToken _)
        {
            timestamps.AddRange(batch.Select(item => ((EnvelopeResponse.Parsed)item).Envelope.ClientTimestamp));
            return Task.CompletedTask;
        }
        while (await socket.ReadMessageBatchAsync(30, TimeSpan.FromSeconds(1), RecordAsync, fake.Token)) { }
        CollectionAssert.AreEqual(new ulong[] { 1, 2 }, timestamps);
        Assert.AreEqual(1, connections);
        await server;
    }

    /// <summary>Preserves the queue and in-flight callbacks past the idle deadline.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task IdleWaitsForDelivery(bool ackDuringCallback)
    {
        using var fake = new LocalSignalWebSocket();
        var clock = new FakeTimeProvider();
        var sendDelivery = NewGate();
        var processing = NewGate();
        var finish = NewGate();
        var acknowledged = NewGate();
        Task server = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            await sendDelivery.Task.WaitAsync(token);
            await ServiceTransportTests.PushAsync(peer, "/api/v1/message", 33, new LibSignal.Service.Proto.Envelope().ToByteString(), token);
            await ServiceTransportTests.PushAsync(peer, "/api/v1/queue/empty", 34, ByteString.Empty, token);
            var response = WebSocketMessage.Parser.ParseFrom(await LocalSignalWebSocket.ReceiveAsync(peer, token)).Response;
            Assert.AreEqual(33UL, response.Id);
            acknowledged.SetResult();
            await ObserveCloseAsync(peer, token);
        });

        var idle = TimeSpan.FromSeconds(5);
        await using var socket = new SignalWebSocket(token => Connect(fake, token), true, timeProvider: clock, idleTimeout: idle);
        await using var listener = socket.WatchStateAsync(fake.Token).GetAsyncEnumerator();
        await ExpectAsync(listener, State.Disconnected);
        await socket.ConnectAsync(fake.Token);
        await ExpectAsync(listener, State.Connecting);
        await ExpectAsync(listener, State.Connected);

        clock.Advance(idle);
        Assert.AreEqual(State.Connected, socket.State);
        sendDelivery.SetResult();

        ChatIncomingMessage? delivery = null;
        Task<bool> batch = socket.ReadMessageBatchAsync(1, idle, async (items, token) =>
        {
            delivery = ((EnvelopeResponse.Parsed)items.Single()).Delivery;
            if (ackDuringCallback)
                await delivery.AcknowledgeAsync(200, token);
            processing.SetResult();
            await finish.Task.WaitAsync(token);
        }, fake.Token);

        await processing.Task.WaitAsync(fake.Token);
        if (ackDuringCallback)
            await acknowledged.Task.WaitAsync(fake.Token);
        clock.Advance(TimeSpan.FromSeconds(1));
        Assert.AreEqual(State.Connected, socket.State);
        finish.SetResult();
        Assert.IsTrue(await batch);
        Assert.IsFalse(await socket.ReadMessageBatchAsync(1, idle, (_, _) =>
            throw new AssertFailedException("Expected a queue-empty event."), fake.Token));
        if (!ackDuringCallback)
        {
            clock.Advance(TimeSpan.FromSeconds(1));
            Assert.AreEqual(State.Connected, socket.State);
            await delivery!.AcknowledgeAsync(200, fake.Token);
            await acknowledged.Task.WaitAsync(fake.Token);
        }
        clock.Advance(TimeSpan.FromSeconds(1));
        await ExpectAsync(listener, State.Disconnecting);
        await ExpectAsync(listener, State.Disconnected);
        await server;
    }

    /// <summary>Keeps a pending read and its acknowledgement bound to the interrupted connection.</summary>
    [TestMethod]
    [DataRow(4409, ChatFailureKind.ConnectedElsewhere)]
    [DataRow(4401, ChatFailureKind.ConnectionInvalidated)]
    [DataRow(1000, ChatFailureKind.Closed)]
    public async Task ReadAndAcknowledgeAfterInterruption(int status, ChatFailureKind failure)
    {
        using var first = new LocalSignalWebSocket();
        using var second = new LocalSignalWebSocket();
        var close = NewGate();
        Task firstServer = first.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            await ServiceTransportTests.PushAsync(peer, "/api/v1/message", 40, new LibSignal.Service.Proto.Envelope().ToByteString(), token);
            await close.Task.WaitAsync(token);
            await peer.CloseOutputAsync((WebSocketCloseStatus)status, "", token);
        });
        Task secondServer = second.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            var request = await ServiceTransportTests.ReadRequestAsync(peer, token);
            Assert.AreEqual("/replacement", request.Path);
            await ServiceTransportTests.ReplyAsync(peer, request, 200, null, token);
            await ObserveCloseAsync(peer, token);
        });

        int connections = 0;
        await using var socket = new SignalWebSocket(token =>
            Connect(Interlocked.Increment(ref connections) == 1 ? first : second, token), true);
        await using var listener = socket.WatchStateAsync(first.Token).GetAsyncEnumerator();
        await ExpectAsync(listener, State.Disconnected);
        await socket.ConnectAsync(first.Token);
        await ExpectAsync(listener, State.Connecting);
        await ExpectAsync(listener, State.Connected);
        await using var delivery = socket.ReadDeliveriesAsync(first.Token).GetAsyncEnumerator();
        Assert.IsTrue(await delivery.MoveNextAsync());
        var message = (ChatIncomingMessage)delivery.Current;
        var pending = socket.ReadMessageBatchAsync(1, TimeSpan.FromSeconds(5), (_, _) =>
            throw new AssertFailedException("Expected a close during the read."), first.Token);
        close.SetResult();
        var error = await Assert.ThrowsExactlyAsync<ChatDisconnectedException>(() => pending);
        Assert.AreEqual(failure, error.Kind);
        await ExpectAsync(listener, State.Disconnected);
        var after = await Assert.ThrowsExactlyAsync<ChatDisconnectedException>(() =>
            socket.ReadMessageBatchAsync(1, TimeSpan.FromSeconds(1), (_, _) =>
                throw new AssertFailedException("Expected the existing interruption."), first.Token));
        Assert.AreEqual(failure, after.Kind);
        Assert.AreEqual(1, connections);
        var dead = await Assert.ThrowsExactlyAsync<IOException>(() => message.AcknowledgeAsync(200, first.Token));
        Assert.AreEqual("The delivery connection closed.", dead.Message);
        Assert.AreEqual(1, connections);

        Assert.AreEqual(200, (await socket.RequestAsync(HttpMethod.Get, "/replacement", cancellationToken: second.Token)).StatusCode);
        await ExpectAsync(listener, State.Connecting);
        await ExpectAsync(listener, State.Connected);
        var replaced = await Assert.ThrowsExactlyAsync<IOException>(() => message.AcknowledgeAsync(200, first.Token));
        Assert.AreEqual("The delivery connection closed.", replaced.Message);
        Assert.AreEqual(2, connections);
        await socket.DisconnectAsync(second.Token);
        await Task.WhenAll(firstServer, secondServer);
    }

    /// <summary>Times out a delivery read without reconnecting or closing a healthy connection.</summary>
    [TestMethod]
    public async Task ReadTimeout()
    {
        using var fake = new LocalSignalWebSocket();
        var clock = new FakeTimeProvider();
        Task server = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            await ObserveCloseAsync(peer, token);
        });
        await using var socket = new SignalWebSocket(token => Connect(fake, token), true, timeProvider: clock);
        await socket.ConnectAsync(fake.Token);
        var timeout = TimeSpan.FromMilliseconds(10);
        Task pending = socket.ReadMessageBatchAsync(1, timeout, (_, _) =>
            throw new AssertFailedException("Expected a read timeout."), fake.Token);
        clock.Advance(timeout);
        await Assert.ThrowsExactlyAsync<TimeoutException>(() => pending);
        Assert.AreEqual(State.Connected, socket.State);
        await socket.DisconnectAsync(fake.Token);
        await server;
    }

    private static TaskCompletionSource NewGate() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    private static Task<ChatConnection> Connect(LocalSignalWebSocket fake, CancellationToken token) =>
        ChatConnection.ConnectAsync(fake.Uri, new ChatConnectionOptions(), ServiceTransportTests.NetworkOptions(fake), token);

    private static async Task ExpectAsync(IAsyncEnumerator<State> listener, State expected)
    {
        Assert.IsTrue(await listener.MoveNextAsync());
        Assert.AreEqual(expected, listener.Current);
    }

    private static async Task ObserveCloseAsync(WebSocket peer, CancellationToken token)
    {
        try
        {
            var result = await peer.ReceiveAsync(new byte[64].AsMemory(), token);
            Assert.AreEqual(WebSocketMessageType.Close, result.MessageType);
        }
        catch (WebSocketException) when (!token.IsCancellationRequested)
        {
            // The chat transport can close by tearing down TLS.
        }
    }
}
