// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/src/chat/ws.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Net;
using LibSignal.Net.Proto.Chat;
using Microsoft.Extensions.Time.Testing;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Exercises the connection's handling of interface checks and transport write failures.</summary>
[TestClass]
public sealed class ChatInterfaceReferenceTests
{
    private static readonly TimeSpan InterfaceInterval = TimeSpan.FromSeconds(5);
    private static readonly IPAddress ChangedInterface = IPAddress.Parse("192.168.0.1");

    /// <summary>Checks changed and stable interfaces, the first two deadlines and the maximum configured timeout.</summary>
    [TestMethod]
    [DataRow("changed", false)]
    [DataRow("changed", true)]
    [DataRow("stable", false)]
    [DataRow("stable", true)]
    [DataRow("changes between checks", false)]
    [DataRow("changes between checks", true)]
    [DataRow("maximum timeout", false)]
    [DataRow("maximum timeout", true)]
    [DataRow("network event", false)]
    [DataRow("network event", true)]
    public async Task OriginalChatInterfaceTimeouts(string scenario, bool unrelatedTraffic)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var transport = new ChatTransport();
        var clock = new InterfaceClock();
        var observed = Channel.CreateUnbounded<TimeSpan>();
        TimeSpan start = clock.Elapsed;
        var options = new SignalNetworkOptions
        {
            TimeProvider = clock,
            RequestTimeout = Timeout.InfiniteTimeSpan,
            PreferredChatInterface = target =>
            {
                Assert.AreEqual(IPAddress.Loopback, target);
                TimeSpan elapsed = clock.Elapsed - start;
                observed.Writer.TryWrite(elapsed);
                return scenario == "stable" ||
                    scenario == "changes between checks" && elapsed < TimeSpan.FromMilliseconds(7500)
                    ? IPAddress.Loopback : ChangedInterface;
            },
        };
        var config = new Dictionary<string, string>();
        if (scenario == "maximum timeout")
            config.Add("chatRequestConnectionCheckTimeoutMillis", ulong.MaxValue.ToString(CultureInfo.InvariantCulture));
        await using var chat = Open(transport, options, config);
        await using var events = chat.ReadEventsAsync(deadline.Token).GetAsyncEnumerator();
        Assert.IsTrue(await events.MoveNextAsync());
        Assert.IsInstanceOfType<ChatAlerts>(events.Current);
        Assert.IsTrue(chat.IsConnected);

        Task<ChatResponse> pending = chat.SendAsync(HttpMethod.Get, "/request", cancellationToken: deadline.Token);
        var outgoing = await transport.TakeOutgoingAsync(deadline.Token);
        Assert.AreEqual("/request", outgoing.Request.Path);
        Assert.IsFalse(pending.IsCompleted);

        if (scenario == "network event")
        {
            await chat.NotifyNetworkChangedAsync(deadline.Token);
            Assert.IsFalse(transport.HasOutgoing);
        }
        if (scenario == "maximum timeout")
        {
            if (unrelatedTraffic)
                await SendUnrelatedTrafficAsync(transport, events, deadline.Token);
            clock.Advance(TimeSpan.FromSeconds(50));
            Assert.IsFalse(observed.Reader.TryRead(out _));
            Assert.IsTrue(chat.IsConnected);
            Assert.IsFalse(pending.IsCompleted);
            await CompleteRequestAsync(transport, outgoing.Request, pending);
            return;
        }

        int checks = scenario switch { "stable" => 10, "changes between checks" => 2, _ => 1 };
        for (int i = 1; i <= checks; i++)
        {
            await clock.WaitForInterfaceTimerAsync(deadline.Token);
            clock.Advance(TimeSpan.FromMilliseconds(4999));
            if (unrelatedTraffic)
                await SendUnrelatedTrafficAsync(transport, events, deadline.Token);
            Assert.IsFalse(observed.Reader.TryRead(out _));
            Assert.IsTrue(chat.IsConnected);
            clock.Advance(TimeSpan.FromMilliseconds(1));
            Assert.AreEqual(TimeSpan.FromSeconds(i * 5), await observed.Reader.ReadAsync(deadline.Token));
        }
        if (scenario == "stable")
        {
            Assert.IsTrue(chat.IsConnected);
            Assert.IsFalse(pending.IsCompleted);
            await CompleteRequestAsync(transport, outgoing.Request, pending);
        }
        else
        {
            var failure = await Assert.ThrowsExactlyAsync<ChatDisconnectedException>(() => pending);
            Assert.AreEqual(ChatFailureKind.Closed, failure.Kind);
            Assert.AreEqual("The chat server did not respond after the preferred network interface changed.", failure.InnerException?.Message);
            Assert.AreSame(failure, await chat.Completion.WaitAsync(deadline.Token));
            Assert.AreSame(failure, await Assert.ThrowsExactlyAsync<ChatDisconnectedException>(() => events.MoveNextAsync().AsTask()));
            Assert.IsFalse(chat.IsConnected);
        }
        Assert.IsFalse(transport.HasOutgoing);
        Assert.IsFalse(observed.Reader.TryRead(out _));
    }

    /// <summary>Tracks the first request without promoting requests that were already outstanding.</summary>
    [TestMethod]
    [DataRow(true, false)]
    [DataRow(true, true)]
    [DataRow(false, false)]
    [DataRow(false, true)]
    public async Task OriginalChatMonitorsOnlyFirstRequest(bool respondToFirst, bool unrelatedTraffic)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var transport = new ChatTransport();
        var clock = new InterfaceClock();
        int checks = 0;
        var options = new SignalNetworkOptions
        {
            TimeProvider = clock, RequestTimeout = Timeout.InfiniteTimeSpan,
            PreferredChatInterface = _ => { Interlocked.Increment(ref checks); return ChangedInterface; },
        };
        await using var chat = Open(transport, options, new Dictionary<string, string>());
        await using var events = chat.ReadEventsAsync(deadline.Token).GetAsyncEnumerator();
        Assert.IsTrue(await events.MoveNextAsync());

        Task<ChatResponse> first = chat.SendAsync(HttpMethod.Get, "/a", cancellationToken: deadline.Token);
        var a = (await transport.TakeOutgoingAsync(deadline.Token)).Request;
        Task<ChatResponse> second = chat.SendAsync(HttpMethod.Get, "/b", cancellationToken: deadline.Token);
        var b = (await transport.TakeOutgoingAsync(deadline.Token)).Request;
        Assert.AreEqual("/a", a.Path);
        Assert.AreEqual("/b", b.Path);
        Assert.IsFalse(first.IsCompleted);
        Assert.IsFalse(second.IsCompleted);
        await clock.WaitForInterfaceTimerAsync(deadline.Token);

        await CompleteRequestAsync(transport, respondToFirst ? a : b, respondToFirst ? first : second);
        if (unrelatedTraffic)
            await SendUnrelatedTrafficAsync(transport, events, deadline.Token);
        if (respondToFirst)
        {
            clock.Advance(TimeSpan.FromSeconds(50));
            Assert.AreEqual(0, Volatile.Read(ref checks));
            Assert.IsTrue(chat.IsConnected);
            Assert.IsFalse(second.IsCompleted);
            await CompleteRequestAsync(transport, b, second);
        }
        else
        {
            clock.Advance(InterfaceInterval);
            var failure = await Assert.ThrowsExactlyAsync<ChatDisconnectedException>(() => first);
            Assert.AreEqual(ChatFailureKind.Closed, failure.Kind);
            Assert.AreSame(failure, await chat.Completion.WaitAsync(deadline.Token));
            Assert.AreEqual(1, Volatile.Read(ref checks));
            Assert.IsFalse(chat.IsConnected);
        }
        Assert.IsFalse(transport.HasOutgoing);
    }

    /// <summary>Closes the connection if a request or a response to a server request fails to write.</summary>
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task OriginalChatSendFailureDisconnects(bool requestFails)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var reset = new SocketException((int)SocketError.ConnectionReset);
        var failure = new IOException("it broke!", reset);
        var transport = new ChatTransport { WriteFailure = failure };
        await using var chat = Open(transport, new SignalNetworkOptions(), new Dictionary<string, string>());
        await using var events = chat.ReadEventsAsync(deadline.Token).GetAsyncEnumerator();
        Assert.IsTrue(await events.MoveNextAsync());
        Assert.IsTrue(chat.IsConnected);
        Task sending;
        if (requestFails)
        {
            sending = chat.SendAsync(HttpMethod.Get, "/", cancellationToken: deadline.Token);
        }
        else
        {
            transport.Inject(new WebSocketMessage
            {
                Type = WebSocketMessage.Types.Type.Request, Request = new WebSocketRequestMessage { Id = 123 },
            });
            Assert.IsTrue(await events.MoveNextAsync());
            var request = Assert.IsInstanceOfType<ChatServerRequest>(events.Current);
            Assert.AreEqual(123UL, request.RequestId);
            Assert.AreEqual("", request.Method);
            Assert.AreEqual("", request.Path);
            sending = request.RespondAsync(100, deadline.Token);
        }
        var packet = await transport.TakeOutgoingAsync(deadline.Token);
        if (requestFails)
            Assert.AreEqual("/", packet.Request.Path);
        else
        {
            Assert.AreEqual(123UL, packet.Response.Id);
            Assert.AreEqual(100u, packet.Response.Status);
        }
        var reported = await Assert.ThrowsExactlyAsync<IOException>(() => sending);
        Assert.AreSame(failure, reported);
        Assert.AreEqual(SocketError.ConnectionReset, ((SocketException)reported.InnerException!).SocketErrorCode);
        Assert.AreEqual("it broke!", reported.Message);
        var closed = Assert.IsInstanceOfType<ChatDisconnectedException>(await chat.Completion.WaitAsync(deadline.Token));
        Assert.AreEqual(ChatFailureKind.Closed, closed.Kind);
        Assert.AreSame(failure, closed.InnerException);
        Assert.IsFalse(chat.IsConnected);
        Assert.IsFalse(transport.HasOutgoing);
    }

    private static ChatConnection Open(ChatTransport transport, SignalNetworkOptions options, IReadOnlyDictionary<string, string> config) =>
        new(transport, _ => throw new AssertFailedException("Unexpected reconnect."), options, null, config);

    private static async Task CompleteRequestAsync(ChatTransport transport, WebSocketRequestMessage request, Task<ChatResponse> pending)
    {
        transport.Inject(new WebSocketMessage
        {
            Type = WebSocketMessage.Types.Type.Response,
            Response = new WebSocketResponseMessage { Id = request.Id, Status = 200, Headers = { "resp-header: value" } },
        });
        var reply = await pending;
        Assert.AreEqual(200, reply.StatusCode);
        CollectionAssert.AreEqual(new[] { "resp-header: value" }, new List<string>(reply.Headers));
        Assert.IsNull(reply.Body);
    }

    private static async Task SendUnrelatedTrafficAsync(ChatTransport transport, IAsyncEnumerator<ChatEvent> events, CancellationToken token)
    {
        transport.Inject(new EnclaveFrame(WebSocketMessageType.Binary));
        transport.Inject(new WebSocketMessage
        {
            Type = WebSocketMessage.Types.Type.Request,
            Request = new WebSocketRequestMessage { Id = 555, Verb = "GET", Path = "/other" },
        });
        Assert.IsTrue(await events.MoveNextAsync());
        var request = Assert.IsInstanceOfType<ChatServerRequest>(events.Current);
        Assert.AreEqual(555UL, request.RequestId);
        await request.RespondAsync(200, token);
        var reply = (await transport.TakeOutgoingAsync(token)).Response;
        Assert.AreEqual(555UL, reply.Id);
        Assert.AreEqual(200u, reply.Status);
    }

    private sealed class InterfaceClock : TimeProvider
    {
        private readonly FakeTimeProvider clock = new(DateTimeOffset.UnixEpoch);
        private readonly Channel<bool> interfaceTimers = Channel.CreateUnbounded<bool>();

        internal TimeSpan Elapsed => clock.GetUtcNow() - DateTimeOffset.UnixEpoch;
        internal void Advance(TimeSpan by) => clock.Advance(by);
        internal ValueTask<bool> WaitForInterfaceTimerAsync(CancellationToken token) => interfaceTimers.Reader.ReadAsync(token);

        /// <inheritdoc/>
        public override DateTimeOffset GetUtcNow() => clock.GetUtcNow();

        /// <inheritdoc/>
        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            ITimer timer = clock.CreateTimer(callback, state, dueTime, period);
            if (dueTime == InterfaceInterval)
                interfaceTimers.Writer.TryWrite(true);
            return timer;
        }
    }

    internal sealed class ChatTransport : IChatTransport
    {
        private readonly Channel<EnclaveFrame> incoming = Channel.CreateUnbounded<EnclaveFrame>();
        private readonly Channel<WebSocketMessage> outgoing = Channel.CreateUnbounded<WebSocketMessage>();
        internal IOException? WriteFailure { get; init; }
        internal bool HasOutgoing => outgoing.Reader.TryPeek(out _);
        internal ValueTask<WebSocketMessage> TakeOutgoingAsync(CancellationToken token) => outgoing.Reader.ReadAsync(token);
        internal void Inject(EnclaveFrame frame) => Assert.IsTrue(incoming.Writer.TryWrite(frame));
        internal void Inject(WebSocketMessage message) => Inject(new EnclaveFrame(WebSocketMessageType.Binary, message.ToByteArray()));

        IReadOnlyDictionary<string, IEnumerable<string>> IChatTransport.Headers { get; } = new Dictionary<string, IEnumerable<string>>();
        (IPAddress Target, IPAddress Local)? IChatTransport.NetworkAddresses => (IPAddress.Loopback, IPAddress.Loopback);
        Task? IChatTransport.Http2Shutdown => null;
        bool IChatTransport.IsDirect => true;

        ValueTask IEnclaveTransport.SendAsync(ReadOnlyMemory<byte> packet, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            Assert.IsTrue(outgoing.Writer.TryWrite(WebSocketMessage.Parser.ParseFrom(packet.Span)));
            return WriteFailure is { } failure ? ValueTask.FromException(failure) : ValueTask.CompletedTask;
        }

        ValueTask<EnclaveFrame> IEnclaveTransport.ReceiveAsync(CancellationToken token) => incoming.Reader.ReadAsync(token);
        Task IChatTransport.CloseOutputAsync(CancellationToken token) => Task.CompletedTask;
        ValueTask IAsyncDisposable.DisposeAsync() => ValueTask.CompletedTask;
    }
}
