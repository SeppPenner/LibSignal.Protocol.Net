// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/registration/service.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Net;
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

public sealed partial class RegistrationServiceTests
{
    /// <summary>Closes an established registration connection after the original 90 idle seconds.</summary>
    [TestMethod]
    public async Task OriginalRegistrationInactivity()
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var beforeSend = CancellationTokenSource.CreateLinkedTokenSource(limit.Token);
        var clock = new FakeTimeProvider();
        var endpoint = new RegistrationTransport();
        await using var registration = new RegistrationService(_ =>
        {
            beforeSend.Cancel();
            return Task.FromResult(endpoint.Connect(clock));
        }, clock);
        await Assert.ThrowsExactlyAsync<OperationCanceledException>(() =>
            registration.ResumeSessionAsync(new RegistrationSessionId("unused"), beforeSend.Token));
        Assert.IsFalse(endpoint.HasRequest);
        clock.Advance(TimeSpan.FromSeconds(89));
        Assert.IsFalse(endpoint.Closed.IsCompleted);
        clock.Advance(TimeSpan.FromSeconds(1));
        await endpoint.Closed.WaitAsync(limit.Token);
        Assert.IsFalse(endpoint.HasRequest);
    }

    /// <summary>Retries on an ordinary disconnect before sending or while awaiting the reply.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task OriginalRegistrationDisconnect(bool afterSend)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var clock = new FakeTimeProvider();
        var first = new RegistrationTransport();
        var second = new RegistrationTransport();
        int connections = 0;
        await using var registration = new RegistrationService(async token =>
        {
            if (++connections > 1)
                return second.Connect(clock);
            ChatConnection original = first.Connect(clock);
            if (!afterSend)
            {
                first.Disconnect();
                var error = Assert.IsInstanceOfType<ChatDisconnectedException>(await original.Completion.WaitAsync(token));
                Assert.AreEqual(ChatFailureKind.Closed, error.Kind);
            }
            return original;
        }, clock);
        Task<RegistrationSession> result = registration.ResumeSessionAsync(new RegistrationSessionId("abcabc"), limit.Token);
        if (afterSend)
        {
            var request = await first.TakeRequestAsync(limit.Token);
            Assert.AreEqual("/v1/verification/session/abcabc", request.Path);
            first.Disconnect();
        }
        var retry = await second.TakeRequestAsync(limit.Token);
        Assert.AreEqual("/v1/verification/session/abcabc", retry.Path);
        Assert.AreEqual(0UL, retry.Id);
        Assert.AreEqual(2, connections);
        Assert.IsFalse(first.HasRequest);
        second.Reply(retry, """{"id":"abcabc"}""");
        Assert.AreEqual("abcabc", (await result).Id.Value);
    }

    /// <summary>Resends an in-flight REST request when the WebSocket loses TCP without a close frame.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task RegistrationRetriesAbruptDisconnect(bool reset)
    {
        using var first = new LocalSignalWebSocket();
        using var second = new LocalSignalWebSocket();
        var lost = first.RunWithSocketAsync(async (ssl, tcp, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl,
                await LocalSignalWebSocket.ReadHeaderAsync(ssl, token), "", token);
            var request = WebSocketMessage.Parser.ParseFrom(await LocalSignalWebSocket.ReceiveAsync(peer, token)).Request;
            Assert.AreEqual("/v1/verification/session/abcabc", request.Path);
            if (reset)
                tcp.LingerState = new LingerOption(true, 0);
            else
                tcp.Shutdown(SocketShutdown.Send);
            tcp.Close();
        });
        var reply = second.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            var request = WebSocketMessage.Parser.ParseFrom(await LocalSignalWebSocket.ReceiveAsync(peer, token)).Request;
            Assert.AreEqual("/v1/verification/session/abcabc", request.Path);
            var packet = new WebSocketMessage
            {
                Type = WebSocketMessage.Types.Type.Response,
                Response = new WebSocketResponseMessage { Id = request.Id, Status = 200,
                    Headers = { "content-type: application/json" }, Body = ByteString.CopyFromUtf8("""{"id":"abcabc"}""") },
            };
            await peer.SendAsync(packet.ToByteArray().AsMemory(), WebSocketMessageType.Binary, true, token);
        });
        int connections = 0;
        ChatConnection? original = null;
        await using var registration = new RegistrationService(async token =>
        {
            var fixture = ++connections == 1 ? first : second;
            var chat = await ChatConnection.ConnectAsync(fixture.Uri, new ChatConnectionOptions(),
                new SignalNetworkOptions { Tls = fixture.Trust }, token);
            original ??= chat;
            return chat;
        }, TimeProvider.System);
        Assert.AreEqual("abcabc", (await registration.ResumeSessionAsync(new RegistrationSessionId("abcabc"), first.Token)).Id.Value);
        Assert.AreEqual(2, connections);
        var closed = Assert.IsInstanceOfType<ChatDisconnectedException>(await original!.Completion);
        Assert.AreEqual(ChatFailureKind.Closed, closed.Kind);
        Assert.IsNull(closed.CloseCode);
        Assert.IsNotNull(closed.InnerException);
        await Task.WhenAll(lost, reply);
    }

    /// <summary>Retries two transient connect timeouts and returns the successful third connection's response.</summary>
    [TestMethod]
    public async Task OriginalRegistrationConnectRetry()
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var clock = new FakeTimeProvider();
        var endpoint = new RegistrationTransport();
        int attempts = 0;
        await using var registration = new RegistrationService(_ => ++attempts == 3
            ? Task.FromResult(endpoint.Connect(clock))
            : Task.FromException<ChatConnection>(new TimeoutException()), clock);
        Task<RegistrationSession> result = registration.ResumeSessionAsync(new RegistrationSessionId("abcabc"), limit.Token);
        Assert.AreEqual(2, attempts);
        clock.Advance(TimeSpan.FromSeconds(1));
        Assert.IsFalse(endpoint.HasRequest);
        clock.Advance(TimeSpan.FromSeconds(1));
        var request = await endpoint.TakeRequestAsync(limit.Token);
        Assert.AreEqual(3, attempts);
        endpoint.Reply(request, """{"id":"abcabc","allowedToRequestCode":true}""");
        Assert.IsTrue((await result).AllowedToRequestCode);
    }

    /// <summary>Starts the original 30 second request deadline after connection establishment.</summary>
    [TestMethod]
    public async Task OriginalRegistrationResponseTimeout()
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var clock = new FakeTimeProvider();
        var endpoint = new RegistrationTransport();
        var ready = new TaskCompletionSource<ChatConnection>(TaskCreationOptions.RunContinuationsAsynchronously);
        int connections = 0;
        await using var registration = new RegistrationService(token =>
        {
            connections++;
            return ready.Task.WaitAsync(token);
        }, clock);
        Task<RegistrationSession> result = registration.ResumeSessionAsync(new RegistrationSessionId("abcabc"), limit.Token);
        clock.Advance(TimeSpan.FromSeconds(40));
        Assert.IsFalse(result.IsCompleted);
        ready.SetResult(endpoint.Connect(clock));
        var request = await endpoint.TakeRequestAsync(limit.Token);
        Assert.AreEqual("GET", request.Verb);
        clock.Advance(TimeSpan.FromSeconds(29));
        Assert.IsFalse(result.IsCompleted);
        clock.Advance(TimeSpan.FromSeconds(1));
        await Assert.ThrowsExactlyAsync<TimeoutException>(() => result);
        Assert.AreEqual(1, connections);
    }

    /// <summary>Drops a canceled queued request before sending and closes the idle connection.</summary>
    [TestMethod]
    public async Task OriginalRegistrationCancelBeforeSend()
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(limit.Token);
        var clock = new FakeTimeProvider();
        var endpoint = new RegistrationTransport();
        await using var registration = new RegistrationService(_ => Task.FromResult(endpoint.Connect(clock)), clock);
        Task<RegistrationSession> first = registration.ResumeSessionAsync(new RegistrationSessionId("1"), limit.Token);
        var request = await endpoint.TakeRequestAsync(limit.Token);
        Assert.AreEqual("/v1/verification/session/1", request.Path);
        Task<RegistrationSession> queued = registration.ResumeSessionAsync(new RegistrationSessionId("2"), cancel.Token);
        Assert.IsFalse(queued.IsCompleted);
        Assert.IsFalse(endpoint.HasRequest);
        cancel.Cancel();
        await Assert.ThrowsAsync<OperationCanceledException>(() => queued);
        endpoint.Reply(request, """{"id":"1"}""");
        Assert.AreEqual("1", (await first).Id.Value);
        clock.Advance(TimeSpan.FromSeconds(90));
        await endpoint.Closed.WaitAsync(limit.Token);
        Assert.IsFalse(endpoint.HasRequest);
    }

    private sealed class RegistrationTransport : IChatTransport
    {
        private readonly Channel<EnclaveFrame> incoming = Channel.CreateUnbounded<EnclaveFrame>();
        private readonly Channel<WebSocketRequestMessage> outgoing = Channel.CreateUnbounded<WebSocketRequestMessage>();
        private readonly TaskCompletionSource closed = new(TaskCreationOptions.RunContinuationsAsynchronously);

        internal Task Closed => closed.Task;
        internal bool HasRequest => outgoing.Reader.TryPeek(out _);
        internal ValueTask<WebSocketRequestMessage> TakeRequestAsync(CancellationToken token) => outgoing.Reader.ReadAsync(token);
        internal ChatConnection Connect(TimeProvider clock) => new(this,
            _ => throw new AssertFailedException("Unexpected transport reconnect."),
            new SignalNetworkOptions { TimeProvider = clock, RequestTimeout = Timeout.InfiniteTimeSpan },
            null, new Dictionary<string, string>());

        internal void Disconnect() => Assert.IsTrue(incoming.Writer.TryWrite(new EnclaveFrame(WebSocketMessageType.Close)));

        internal void Reply(WebSocketRequestMessage request, string body, uint status = 200, string? retry = null)
        {
            var response = new WebSocketResponseMessage
            {
                Id = request.Id, Status = status, Body = ByteString.CopyFromUtf8(body),
                Headers = { "content-type: application/json" },
            };
            if (retry is not null)
                response.Headers.Add(retry);
            var message = new WebSocketMessage { Type = WebSocketMessage.Types.Type.Response, Response = response };
            Assert.IsTrue(incoming.Writer.TryWrite(new EnclaveFrame(WebSocketMessageType.Binary, message.ToByteArray())));
        }

        IReadOnlyDictionary<string, IEnumerable<string>> IChatTransport.Headers { get; } = new Dictionary<string, IEnumerable<string>>();
        (IPAddress Target, IPAddress Local)? IChatTransport.NetworkAddresses => null;
        Task? IChatTransport.Http2Shutdown => null;
        bool IChatTransport.IsDirect => true;
        Task IChatTransport.CloseOutputAsync(CancellationToken token) => Task.CompletedTask;

        ValueTask IEnclaveTransport.SendAsync(ReadOnlyMemory<byte> packet, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            Assert.IsTrue(outgoing.Writer.TryWrite(WebSocketMessage.Parser.ParseFrom(packet.Span).Request));
            return ValueTask.CompletedTask;
        }

        ValueTask<EnclaveFrame> IEnclaveTransport.ReceiveAsync(CancellationToken token) => incoming.Reader.ReadAsync(token);

        ValueTask IAsyncDisposable.DisposeAsync()
        {
            closed.TrySetResult();
            return ValueTask.CompletedTask;
        }
    }
}
