// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/src/chat/ws.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Net.WebSockets;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Net;
using LibSignal.Net.Proto.Chat;
using Microsoft.Extensions.Time.Testing;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Net;

public sealed partial class LiveSignalTests
{
    /// <summary>Delays the event reader across the channel capacity and then drains every ordered delivery.</summary>
    [TestMethod]
    public async Task ChatBackpressureKeepsConnectionOpen()
    {
        const int count = 1100;
        using var remote = new LocalSignalWebSocket();
        var sent = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var server = remote.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            for (ulong id = 0; id < count; id++)
            {
                var packet = new WebSocketMessage { Type = WebSocketMessage.Types.Type.Request,
                    Request = new WebSocketRequestMessage { Id = id, Verb = "PUT", Path = "/api/v1/message" } };
                await peer.SendAsync(packet.ToByteArray().AsMemory(), WebSocketMessageType.Binary, true, token);
            }
            sent.TrySetResult();
            var probe = (await ReadMessageAsync(peer, token)).Request;
            Assert.AreEqual("/test", probe.Path);
            await ReplyAsync(peer, probe, "{}", token);
        });
        await using var chat = await OpenLegacyMessageClientAsync(remote, true);
        if (await Task.WhenAny(sent.Task, server).WaitAsync(remote.Token) == server)
            await server;
        await using var events = chat.ReadEventsAsync(remote.Token).GetAsyncEnumerator();
        Assert.IsTrue(await events.MoveNextAsync());
        Assert.IsInstanceOfType<ChatAlerts>(events.Current);
        for (ulong id = 0; id < count; id++)
        {
            Assert.IsTrue(await events.MoveNextAsync());
            Assert.AreEqual(id, Assert.IsInstanceOfType<ChatIncomingMessage>(events.Current).RequestId);
        }
        Assert.IsTrue(chat.IsConnected);
        Assert.AreEqual(200, (await chat.SendAsync(HttpMethod.Get, "/test", cancellationToken: remote.Token)).StatusCode);
        await server;
    }

    /// <summary>Exchanges the three exact upstream requests and correlates both ordered and reordered replies.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task OriginalChatRequestReplies(bool reverse)
    {
        string[] paths = ["/first", "/second", "/third"];
        using var fake = new LocalSignalWebSocket();
        Task server = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            for (int i = 0; i < paths.Length; i++)
            {
                var request = new WebSocketRequestMessage { Id = (ulong)(42 + i), Verb = "GET", Path = paths[i],
                    Headers = { "req-header: value" } };
                Assert.AreEqual(new WebSocketMessage { Type = WebSocketMessage.Types.Type.Request, Request = request },
                    await ReadMessageAsync(peer, token));
            }
            IEnumerable<int> replies = Enumerable.Range(42, paths.Length);
            foreach (int id in reverse ? replies.Reverse() : replies)
                await ReplyAsync(peer, new WebSocketRequestMessage { Id = (ulong)id }, null, token, header: "resp-header: value");
        });
        await using var chat = await OpenRawChat(fake);
        SetNextRequestId(chat, 42);
        Task<ChatResponse>[] sends = paths.Select(path => chat.SendAsync(HttpMethod.Get, path,
            headers: new Dictionary<string, string> { ["req-header"] = "value" }, cancellationToken: fake.Token)).ToArray();
        foreach (var reply in await Task.WhenAll(sends))
        {
            Assert.AreEqual(200, reply.StatusCode);
            Assert.IsNull(reply.Message);
            Assert.IsNull(reply.Body);
            CollectionAssert.AreEqual(new[] { "resp-header: value" }, reply.Headers.ToArray());
        }
        await server;
    }

    /// <summary>Delivers the original arbitrary server requests and echoes their IDs and canonical reasons.</summary>
    [TestMethod]
    public async Task OriginalIncomingChatRequests()
    {
        string[] paths = ["/first", "/second", "/third"];
        string[] reasons = ["OK", "Created", "Accepted"];
        using var fake = new LocalSignalWebSocket();
        Task server = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            for (int i = 0; i < paths.Length; i++)
                await SendMessageAsync(peer, OriginalServerRequest((ulong)(88 + i), paths[i], "req-header: value"), token);
            for (int i = 0; i < paths.Length; i++)
            {
                var expected = new WebSocketMessage
                {
                    Type = WebSocketMessage.Types.Type.Response,
                    Response = new WebSocketResponseMessage { Id = (ulong)(88 + i), Status = (uint)(200 + i), Message = reasons[i] },
                };
                Assert.AreEqual(expected, await ReadMessageAsync(peer, token));
            }
        });
        await using var chat = await OpenRawChat(fake);
        await using var events = chat.ReadEventsAsync(fake.Token).GetAsyncEnumerator();
        Assert.IsTrue(await events.MoveNextAsync());
        Assert.IsInstanceOfType<ChatAlerts>(events.Current);
        for (int i = 0; i < paths.Length; i++)
        {
            Assert.IsTrue(await events.MoveNextAsync());
            var incoming = (ChatServerRequest)events.Current;
            Assert.AreEqual((ulong)(88 + i), incoming.RequestId);
            Assert.AreEqual(paths[i], incoming.Path);
            Assert.AreEqual("GET", incoming.Method);
            CollectionAssert.AreEqual(new[] { "req-header: value" }, incoming.Headers.ToArray());
            Assert.IsNull(incoming.Body);
            await incoming.RespondAsync(200 + i, fake.Token);
        }
        await server;
    }

    /// <summary>Continues to the original valid GET request after every malformed message.</summary>
    [TestMethod]
    [DataRow("empty")]
    [DataRow("unmatched response")]
    [DataRow("invalid request")]
    [DataRow("text")]
    [DataRow("malformed protobuf")]
    public async Task OriginalInvalidChatFrames(string scenario)
    {
        using var fake = new LocalSignalWebSocket();
        Task server = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            WebSocketMessage? invalid = scenario switch
            {
                "empty" => new(),
                "unmatched response" => new()
                { Type = WebSocketMessage.Types.Type.Response, Response = new WebSocketResponseMessage { Id = 123 } },
                "invalid request" => new()
                { Type = WebSocketMessage.Types.Type.Request, Response = new WebSocketResponseMessage() },
                _ => null,
            };
            if (invalid is not null)
                await SendMessageAsync(peer, invalid, token);
            else
                await peer.SendAsync((scenario == "text" ? "unexpected"u8 : "not a proto"u8).ToArray().AsMemory(),
                    scenario == "text" ? WebSocketMessageType.Text : WebSocketMessageType.Binary, true, token);
            await SendMessageAsync(peer, OriginalServerRequest(555, "/"), token);
            Assert.AreEqual(555UL, (await ReadMessageAsync(peer, token)).Response.Id);
        });
        await using var chat = await OpenRawChat(fake);
        await using var events = chat.ReadEventsAsync(fake.Token).GetAsyncEnumerator();
        Assert.IsTrue(await events.MoveNextAsync());
        Assert.IsInstanceOfType<ChatAlerts>(events.Current);
        Assert.IsTrue(await events.MoveNextAsync());
        var incoming = (ChatServerRequest)events.Current;
        Assert.AreEqual("GET", incoming.Method);
        Assert.AreEqual("/", incoming.Path);
        Assert.AreEqual(555UL, incoming.RequestId);
        Assert.IsEmpty(incoming.Headers);
        Assert.IsNull(incoming.Body);
        Assert.IsTrue(chat.IsConnected);
        await incoming.RespondAsync(200, fake.Token);
        await server;
    }

    /// <summary>Delivers an available response immediately before recording the peer's close.</summary>
    [TestMethod]
    public async Task OriginalReplyBeforeClose()
    {
        using var fake = new LocalSignalWebSocket();
        Task server = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            var request = (await ReadMessageAsync(peer, token)).Request;
            Assert.AreEqual("/request", request.Path);
            await ReplyAsync(peer, request, null, token, header: "resp-header: value");
            await peer.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "", token);
        });
        await using var chat = await OpenRawChat(fake);
        var reply = await chat.SendAsync(HttpMethod.Get, "/request", cancellationToken: fake.Token);
        Assert.AreEqual(200, reply.StatusCode);
        CollectionAssert.AreEqual(new[] { "resp-header: value" }, reply.Headers.ToArray());
        Assert.IsInstanceOfType<ChatDisconnectedException>(await chat.Completion.WaitAsync(fake.Token));
        Assert.IsFalse(chat.IsConnected);
        await server;
    }

    /// <summary>Preserves the original peer close categories for pending and later requests.</summary>
    [TestMethod]
    [DataRow(4401, ChatFailureKind.ConnectionInvalidated)]
    [DataRow(4409, ChatFailureKind.ConnectedElsewhere)]
    [DataRow(1000, ChatFailureKind.Closed)]
    [DataRow(4499, ChatFailureKind.Closed)]
    public async Task OriginalChatCloseCodes(int code, ChatFailureKind expected)
    {
        using var fake = new LocalSignalWebSocket();
        Task server = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            Assert.AreEqual("/request", (await ReadMessageAsync(peer, token)).Request.Path);
            await peer.CloseOutputAsync((WebSocketCloseStatus)code, $"close code: {code}", token);
        });
        await using var chat = await OpenRawChat(fake);
        Assert.IsTrue(chat.IsConnected);
        var first = await Assert.ThrowsExactlyAsync<ChatDisconnectedException>(() =>
            chat.SendAsync(HttpMethod.Get, "/request", cancellationToken: fake.Token));
        Assert.AreEqual((ushort)code, first.CloseCode);
        Assert.AreEqual(expected, first.Kind);
        Assert.AreSame(first, await chat.Completion.WaitAsync(fake.Token));
        Assert.IsFalse(chat.IsConnected);
        Assert.AreSame(first, await Assert.ThrowsExactlyAsync<ChatDisconnectedException>(() =>
            chat.SendAsync(HttpMethod.Get, "/later", cancellationToken: fake.Token)));
        await server;
    }

    /// <summary>Echoes ulong.MaxValue and zero for consecutive requests across the request counter wrap.</summary>
    [TestMethod]
    public async Task OriginalChatIdWrap()
    {
        using var fake = new LocalSignalWebSocket();
        Task server = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            var first = (await ReadMessageAsync(peer, token)).Request;
            var second = (await ReadMessageAsync(peer, token)).Request;
            Assert.AreEqual("/a", first.Path);
            Assert.AreEqual(ulong.MaxValue, first.Id);
            Assert.AreEqual("/b", second.Path);
            Assert.IsTrue(second.HasId);
            Assert.AreEqual(0UL, second.Id);
            await ReplyAsync(peer, second, "second", token);
            await ReplyAsync(peer, first, "first", token);
        });
        await using var chat = await OpenRawChat(fake);
        SetNextRequestId(chat, ulong.MaxValue);
        Task<ChatResponse> a = chat.SendAsync(HttpMethod.Get, "/a", cancellationToken: fake.Token);
        Task<ChatResponse> b = chat.SendAsync(HttpMethod.Get, "/b", cancellationToken: fake.Token);
        Assert.IsTrue((await a).Body!.Value.Span.SequenceEqual("first"u8));
        Assert.IsTrue((await b).Body!.Value.Span.SequenceEqual("second"u8));
        await server;
    }

    /// <summary>Preserves the explicit inactivity probe policy when the caller reports a network change.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task OriginalNetworkChangeProbe(bool alreadyPending)
    {
        using var fake = new LocalSignalWebSocket();
        var clock = new FakeTimeProvider();
        var seen = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var respond = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task server = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            var first = (await ReadMessageAsync(peer, token)).Request;
            Assert.AreEqual(alreadyPending ? "/request" : "/v1/keepalive", first.Path);
            if (alreadyPending)
            {
                seen.TrySetResult();
                await respond.Task.WaitAsync(token);
            }
            await ReplyAsync(peer, first, null, token);
            var next = (await ReadMessageAsync(peer, token)).Request;
            Assert.AreEqual("/after", next.Path);
            await ReplyAsync(peer, next, null, token);
        });
        await using var chat = await OpenRawChat(fake, clock);
        clock.Advance(TimeSpan.FromSeconds(1));
        Task<ChatResponse>? pending = null;
        if (alreadyPending)
        {
            pending = chat.SendAsync(HttpMethod.Get, "/request", cancellationToken: fake.Token);
            await seen.Task.WaitAsync(fake.Token);
        }
        await chat.NotifyNetworkChangedAsync(fake.Token);
        if (pending is not null)
        {
            Assert.IsFalse(pending.IsCompleted);
            respond.TrySetResult();
            Assert.AreEqual(200, (await pending).StatusCode);
        }
        Assert.AreEqual(200, (await chat.SendAsync(HttpMethod.Get, "/after", cancellationToken: fake.Token)).StatusCode);
        await server;
    }

    private static Task<ChatConnection> OpenRawChat(LocalSignalWebSocket fake, TimeProvider? clock = null) =>
        ChatConnection.ConnectAsync(fake.Uri, new ChatConnectionOptions(), new SignalNetworkOptions
        { Tls = fake.Trust, UseDnsOverHttps = false, UseIpv6 = false, TimeProvider = clock ?? TimeProvider.System }, fake.Token);

    private static WebSocketMessage OriginalServerRequest(ulong id, string path, params string[] headers) => new()
    {
        Type = WebSocketMessage.Types.Type.Request,
        Request = new WebSocketRequestMessage { Id = id, Verb = "GET", Path = path, Headers = { headers } },
    };

    private static void SetNextRequestId(ChatConnection chat, ulong id) =>
        typeof(ChatConnection).GetField("nextId", BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(chat, unchecked((long)(id - 1)));
}
