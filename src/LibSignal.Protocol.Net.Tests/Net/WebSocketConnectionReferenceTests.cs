// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/ws/connection.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Net;
using Microsoft.Extensions.Time.Testing;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Exercises the original text, binary, control and close sequences across a local TLS stream.</summary>
[TestClass]
public sealed class WebSocketConnectionReferenceTests
{
    /// <summary>Sends the original text and observes normal close and EOF on the peer.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task OriginalWebSocketOutgoingAndClose(bool send)
    {
        using var remote = new LocalSignalWebSocket();
        Task server = remote.RunAsync(async (ssl, request, token) =>
        {
            await LocalSignalWebSocket.UpgradeRawAsync(ssl, request, "", token);
            if (send)
            {
                var (op, payload) = await ReadClientFrame(ssl, token);
                Assert.AreEqual(1, op);
                CollectionAssert.AreEqual("client-sent message"u8.ToArray(), payload);
            }
            var (close, reason) = await ReadClientFrame(ssl, token);
            Assert.AreEqual(8, close);
            CollectionAssert.AreEqual(new byte[] { 3, 232 }, reason);
            Assert.AreEqual(0, await ssl.ReadAsync(new byte[1], token));
        });
        await using (var socket = await Open(remote))
        {
            if (send)
                await socket.SendAsync("client-sent message"u8.ToArray(), WebSocketMessageType.Text, remote.Token);
            await socket.CloseOutputAsync(remote.Token);
        }
        await server;
    }

    /// <summary>Receives the original text, binary, ping, pong and empty close sequence in order.</summary>
    [TestMethod]
    public async Task OriginalWebSocketIncomingMessages()
    {
        using var remote = new LocalSignalWebSocket();
        Task server = remote.RunAsync(async (ssl, request, token) =>
        {
            await LocalSignalWebSocket.UpgradeRawAsync(ssl, request, "", token);
            await SendServerFrame(ssl, 1, "first message"u8.ToArray(), token);
            await SendServerFrame(ssl, 2, "second message"u8.ToArray(), token);
            await SendServerFrame(ssl, 9, new byte[] { 1, 2, 3 }, token);
            await SendServerFrame(ssl, 10, new byte[] { 1, 2, 3 }, token);
            await SendServerFrame(ssl, 8, [], token);
            var (opcode, payload) = await ReadClientFrame(ssl, token);
            Assert.AreEqual(10, opcode);
            CollectionAssert.AreEqual(new byte[] { 1, 2, 3 }, payload);
        });
        await using var socket = await Open(remote);
        EnclaveFrame first = await socket.ReceiveAsync(remote.Token);
        Assert.AreEqual(WebSocketMessageType.Text, first.Type);
        CollectionAssert.AreEqual("first message"u8.ToArray(), first.Payload.ToArray());
        EnclaveFrame second = await socket.ReceiveAsync(remote.Token);
        Assert.AreEqual(WebSocketMessageType.Binary, second.Type);
        CollectionAssert.AreEqual("second message"u8.ToArray(), second.Payload.ToArray());
        EnclaveFrame close = await socket.ReceiveAsync(remote.Token);
        Assert.AreEqual(WebSocketMessageType.Close, close.Type);
        Assert.AreEqual((ushort)1000, close.CloseCode);
        Assert.IsTrue(string.IsNullOrEmpty(close.CloseReason));
        await server;
    }

    /// <summary>Preserves the original Going Away code and reason from the peer's close frame.</summary>
    [TestMethod]
    public async Task OriginalWebSocketAbnormalClose()
    {
        using var remote = new LocalSignalWebSocket();
        Task server = remote.RunAsync(async (ssl, request, token) =>
        {
            using var socket = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
            await socket.CloseOutputAsync(WebSocketCloseStatus.EndpointUnavailable, "and don't come back", token);
        });
        await using var client = await Open(remote);
        var close = await client.ReceiveAsync(remote.Token);
        Assert.AreEqual(WebSocketMessageType.Close, close.Type);
        Assert.AreEqual((ushort)1001, close.CloseCode);
        Assert.AreEqual("and don't come back", close.CloseReason);
        await server;
    }

    /// <summary>Surfaces a peer TCP reset with no fabricated WebSocket close frame.</summary>
    [TestMethod]
    public async Task OriginalWebSocketRemoteReset()
    {
        using var remote = new LocalSignalWebSocket();
        var reset = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task server = remote.RunWithSocketAsync(async (ssl, tcp, token) =>
        {
            await LocalSignalWebSocket.UpgradeRawAsync(ssl, await LocalSignalWebSocket.ReadHeaderAsync(ssl, token), "", token);
            await reset.Task.WaitAsync(token);
            Reset(tcp);
        });
        await using var client = await Open(remote);
        var pending = client.ReceiveAsync(remote.Token).AsTask();
        reset.SetResult();
        var error = await Assert.ThrowsExactlyAsync<WebSocketException>(() => pending);
        Assert.AreEqual(WebSocketError.ConnectionClosedPrematurely, error.WebSocketErrorCode);
        await server;
    }

    /// <summary>Reports a blocked write when the peer resets after reading the first message.</summary>
    [TestMethod]
    public async Task OriginalWebSocketSendAfterReset()
    {
        using var remote = new LocalSignalWebSocket();
        var firstReceived = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var reset = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task server = remote.RunWithSocketAsync(async (ssl, tcp, token) =>
        {
            tcp.ReceiveBufferSize = 4096;
            await LocalSignalWebSocket.UpgradeRawAsync(ssl, await LocalSignalWebSocket.ReadHeaderAsync(ssl, token), "", token);
            var (opcode, payload) = await ReadClientFrame(ssl, token);
            Assert.AreEqual(1, opcode);
            CollectionAssert.AreEqual("successfully sent"u8.ToArray(), payload);
            firstReceived.SetResult();
            await reset.Task.WaitAsync(token);
            Reset(tcp);
        });
        await using var client = await Open(remote);
        await client.SendAsync("successfully sent"u8.ToArray(), WebSocketMessageType.Text, remote.Token);
        await firstReceived.Task.WaitAsync(remote.Token);
        var blocked = new byte[16 * 1024 * 1024];
        blocked.AsSpan().Fill((byte)' ');
        "fail to sent"u8.CopyTo(blocked);
        var sending = client.SendAsync(blocked, WebSocketMessageType.Text, remote.Token).AsTask();
        Assert.IsFalse(sending.IsCompleted);
        reset.SetResult();
        await Assert.ThrowsExactlyAsync<WebSocketException>(() => sending);
        await Assert.ThrowsExactlyAsync<WebSocketException>(() => client.ReceiveAsync(remote.Token).AsTask());
        await server;
    }

    /// <summary>Observes distinct idle ping payloads after successive idle intervals on the real WebSocket.</summary>
    [TestMethod]
    public async Task OriginalWebSocketLocalIdlePing()
    {
        using var remote = new LocalSignalWebSocket();
        var clock = new FakeTimeProvider(DateTimeOffset.UnixEpoch);
        var firstPing = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var secondPing = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task server = remote.RunAsync(async (ssl, request, token) =>
        {
            await LocalSignalWebSocket.UpgradeRawAsync(ssl, request, "", token);
            var (first, payload) = await ReadClientFrame(ssl, token);
            Assert.AreEqual(9, first);
            CollectionAssert.AreEqual(new byte[] { 1 }, payload);
            firstPing.TrySetResult();
            var (second, nextPayload) = await ReadClientFrame(ssl, token);
            Assert.AreEqual(9, second);
            CollectionAssert.AreNotEqual(payload, nextPayload);
            CollectionAssert.AreEqual(new byte[] { 2 }, nextPayload);
            secondPing.TrySetResult();
            await SendServerFrame(ssl, 8, [], token);
        });
        var idle = new SignalWebSocketIdleOptions(TimeSpan.FromSeconds(123), Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
        await using var client = await Open(remote, clock: clock, idle: idle);
        Task<EnclaveFrame> read = client.ReceiveAsync(remote.Token).AsTask();
        clock.Advance(TimeSpan.FromMilliseconds(122999));
        Assert.IsFalse(firstPing.Task.IsCompleted);
        clock.Advance(TimeSpan.FromMilliseconds(1));
        await firstPing.Task.WaitAsync(remote.Token);
        Assert.AreEqual(DateTimeOffset.UnixEpoch.AddSeconds(123), clock.GetUtcNow());

        clock.Advance(TimeSpan.FromMilliseconds(122999));
        Assert.IsFalse(secondPing.Task.IsCompleted);
        clock.Advance(TimeSpan.FromMilliseconds(1));
        await secondPing.Task.WaitAsync(remote.Token);
        Assert.AreEqual(DateTimeOffset.UnixEpoch.AddSeconds(246), clock.GetUtcNow());
        Assert.AreEqual(WebSocketMessageType.Close, (await read).Type);
        await server;
    }

    /// <summary>Checks exact remote idle deadlines, advancing them only when the server sends a message.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task OriginalWebSocketIdleDeadlines(bool traffic)
    {
        using var remote = new LocalSignalWebSocket();
        var clock = new FakeTimeProvider(DateTimeOffset.UnixEpoch);
        var sendInbound = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var outgoing = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var ping = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var finish = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task server = remote.RunAsync(async (ssl, request, token) =>
        {
            await LocalSignalWebSocket.UpgradeRawAsync(ssl, request, "", token);
            if (traffic)
            {
                await sendInbound.Task.WaitAsync(token);
                await SendServerFrame(ssl, 1, "from server"u8.ToArray(), token);
                var (sent, text) = await ReadClientFrame(ssl, token);
                Assert.AreEqual(1, sent);
                CollectionAssert.AreEqual("from the client"u8.ToArray(), text);
                outgoing.TrySetResult();
            }
            var (opcode, payload) = await ReadClientFrame(ssl, token);
            Assert.AreEqual(9, opcode);
            CollectionAssert.AreEqual(new byte[] { 1 }, payload);
            ping.TrySetResult();
            await finish.Task.WaitAsync(token);
        });
        var pingAt = TimeSpan.FromSeconds(traffic ? 20 : 12);
        var disconnectAt = TimeSpan.FromSeconds(traffic ? 30 : 20);
        await using var client = await Open(remote, clock: clock,
            idle: new SignalWebSocketIdleOptions(Timeout.InfiniteTimeSpan, pingAt, disconnectAt));
        try
        {
            Task<EnclaveFrame> pending = client.ReceiveAsync(remote.Token).AsTask();
            if (traffic)
            {
                clock.Advance(TimeSpan.FromSeconds(10));
                sendInbound.TrySetResult();
                var incoming = await pending;
                Assert.AreEqual(WebSocketMessageType.Text, incoming.Type);
                CollectionAssert.AreEqual("from server"u8.ToArray(), incoming.Payload.ToArray());
            }
            DateTimeOffset heardAt = clock.GetUtcNow();
            if (traffic)
            {
                pending = client.ReceiveAsync(remote.Token).AsTask();
                clock.Advance(TimeSpan.FromSeconds(10));
                await client.SendAsync("from the client"u8.ToArray(), WebSocketMessageType.Text, remote.Token);
                await outgoing.Task.WaitAsync(remote.Token);
            }
            clock.Advance(heardAt + pingAt - clock.GetUtcNow() - TimeSpan.FromMilliseconds(1));
            Assert.IsFalse(ping.Task.IsCompleted);
            clock.Advance(TimeSpan.FromMilliseconds(1));
            await ping.Task.WaitAsync(remote.Token);
            Assert.AreEqual(pingAt, clock.GetUtcNow() - heardAt);
            clock.Advance(disconnectAt - pingAt - TimeSpan.FromMilliseconds(1));
            Assert.IsFalse(pending.IsCompleted);
            clock.Advance(TimeSpan.FromMilliseconds(1));
            var failure = await Assert.ThrowsExactlyAsync<TimeoutException>(() => pending);
            Assert.AreEqual("The WebSocket peer exceeded the remote idle timeout.", failure.Message);
            Assert.AreEqual(disconnectAt, clock.GetUtcNow() - heardAt);
            Assert.IsFalse(remote.Token.IsCancellationRequested);
        }
        finally
        {
            finish.TrySetResult();
        }
        await server;
    }

    /// <summary>Verifies a silent peer receives an idle ping and the managed receive fails when it gives no reply.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task OriginalWebSocketRemoteIdleTimeout(bool traffic)
    {
        using var remote = new LocalSignalWebSocket();
        var receivedPing = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var finish = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task server = remote.RunAsync(async (ssl, request, token) =>
        {
            await LocalSignalWebSocket.UpgradeRawAsync(ssl, request, "", token);
            if (traffic)
            {
                await SendServerFrame(ssl, 1, "from server"u8.ToArray(), token);
                var (sent, text) = await ReadClientFrame(ssl, token);
                Assert.AreEqual(1, sent);
                CollectionAssert.AreEqual("from the client"u8.ToArray(), text);
            }
            var (opcode, _) = await ReadClientFrame(ssl, token);
            Assert.AreEqual(9, opcode);
            receivedPing.SetResult();
            await finish.Task.WaitAsync(token);
        });
        TimeSpan interval = TimeSpan.FromMilliseconds(traffic ? 200 : 120);
        TimeSpan timeout = TimeSpan.FromMilliseconds(traffic ? 100 : 80);
        await using var client = await Open(remote, interval, timeout);
        if (traffic)
        {
            var incoming = await client.ReceiveAsync(remote.Token);
            Assert.AreEqual(WebSocketMessageType.Text, incoming.Type);
            CollectionAssert.AreEqual("from server"u8.ToArray(), incoming.Payload.ToArray());
            await client.SendAsync("from the client"u8.ToArray(), WebSocketMessageType.Text, remote.Token);
        }
        try
        {
            var pending = client.ReceiveAsync(remote.Token).AsTask();
            await receivedPing.Task.WaitAsync(remote.Token);
            var failure = await Assert.ThrowsExactlyAsync<TimeoutException>(() => pending);
            Assert.AreEqual("The WebSocket peer did not respond to a keepalive ping.", failure.Message);
            Assert.IsFalse(remote.Token.IsCancellationRequested);
        }
        finally
        {
            finish.TrySetResult();
        }
        await server;
    }

    private static Task<SignalWebSocket> Open(LocalSignalWebSocket remote, TimeSpan? interval = null, TimeSpan? timeout = null,
        TimeProvider? clock = null, SignalWebSocketIdleOptions? idle = null)
    {
        var options = new SignalNetworkOptions
        {
            Tls = remote.Trust, UseIpv6 = false, UseDnsOverHttps = false,
            KeepAliveInterval = interval ?? Timeout.InfiniteTimeSpan, KeepAliveTimeout = timeout ?? Timeout.InfiniteTimeSpan,
            TimeProvider = clock ?? TimeProvider.System, WebSocketIdle = idle,
        };
        return SignalWebSocket.ConnectAsync(remote.Uri, new SignalSockets(options, []), options,
            new Dictionary<string, string>(), remote.Token);
    }

    private static async Task<(int Opcode, byte[] Payload)> ReadClientFrame(Stream stream, CancellationToken token)
    {
        var header = new byte[2];
        await stream.ReadExactlyAsync(header, token);
        Assert.AreEqual(0x80, header[0] & 0x80);
        Assert.AreEqual(0x80, header[1] & 0x80);
        int opcode = header[0] & 0x0f;
        int length = header[1] & 0x7f;
        if (length == 126)
        {
            await stream.ReadExactlyAsync(header, token);
            length = BinaryPrimitives.ReadUInt16BigEndian(header);
        }
        var mask = new byte[4];
        var payload = new byte[length];
        await stream.ReadExactlyAsync(mask, token);
        await stream.ReadExactlyAsync(payload, token);
        for (int i = 0; i < payload.Length; i++)
            payload[i] ^= mask[i & 3];
        return (opcode, payload);
    }

    private static ValueTask SendServerFrame(Stream stream, int opcode, byte[] payload, CancellationToken token)
    {
        byte[] frame = [(byte)(0x80 | opcode), (byte)payload.Length, .. payload];
        return stream.WriteAsync(frame, token);
    }

    private static void Reset(Socket socket)
    {
        socket.LingerState = new LingerOption(true, 0);
        socket.Dispose();
    }
}
