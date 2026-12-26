// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/src/chat/ws.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Net.WebSockets;
using System.Threading.Tasks;
using LibSignal.Net;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Net;

public sealed partial class LiveSignalTests
{
    /// <summary>Sends a normal close frame and allows the caller to close the same chat twice.</summary>
    [TestMethod]
    public async Task OriginalChatLocalClose()
    {
        using var fake = new LocalSignalWebSocket();
        Task server = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            WebSocketReceiveResult close = await peer.ReceiveAsync(new ArraySegment<byte>(new byte[16]), token);
            Assert.AreEqual(WebSocketMessageType.Close, close.MessageType);
            Assert.AreEqual(WebSocketCloseStatus.NormalClosure, close.CloseStatus);
        });
        await using var chat = await OpenRawChat(fake);
        Assert.IsTrue(chat.IsConnected);
        await chat.DisposeAsync();
        await chat.DisposeAsync();
        Assert.IsFalse(chat.IsConnected);
        Assert.IsNull(await chat.Completion);
        Assert.AreEqual("The chat connection is closed.", (await Assert.ThrowsExactlyAsync<IOException>(() =>
            chat.SendAsync(HttpMethod.Get, "/", cancellationToken: fake.Token))).Message);
        await server;
    }

    /// <summary>Completes the listener with the remote failure and marks the connection closed.</summary>
    [TestMethod]
    public async Task OriginalChatListenerClose()
    {
        using var fake = new LocalSignalWebSocket();
        var close = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task server = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            await close.Task.WaitAsync(token);
            await peer.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "", token);
        });
        await using var chat = await OpenRawChat(fake);
        await using var events = chat.ReadEventsAsync(fake.Token).GetAsyncEnumerator();
        Assert.IsTrue(await events.MoveNextAsync());
        Assert.IsInstanceOfType<ChatAlerts>(events.Current);
        Task<bool> next = events.MoveNextAsync().AsTask();
        close.SetResult();
        var failure = await Assert.ThrowsExactlyAsync<ChatDisconnectedException>(() => next);
        Assert.AreEqual((ushort)1000, failure.CloseCode);
        Assert.AreSame(failure, await chat.Completion);
        Assert.IsFalse(chat.IsConnected);
        await server;
    }

    /// <summary>Fails a pending request when the caller closes the transport before a response.</summary>
    [TestMethod]
    public async Task OriginalLocalCloseWithRequest()
    {
        using var fake = new LocalSignalWebSocket();
        var read = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task server = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            Assert.AreEqual("/request", (await ReadMessageAsync(peer, token)).Request.Path);
            read.SetResult();
            var close = await peer.ReceiveAsync(new byte[64].AsMemory(), token);
            Assert.AreEqual(WebSocketMessageType.Close, close.MessageType);
        });
        await using var chat = await OpenRawChat(fake);
        Task<ChatResponse> pending = chat.SendAsync(HttpMethod.Get, "/request", cancellationToken: fake.Token);
        await read.Task.WaitAsync(fake.Token);
        Assert.IsFalse(pending.IsCompleted);
        await chat.DisposeAsync();
        var error = await Assert.ThrowsExactlyAsync<IOException>(() => pending);
        Assert.AreEqual("The chat connection is closed.", error.Message);
        Assert.IsNull(await chat.Completion);
        await server;
    }

    /// <summary>Forwards the original alert and timestamp header combinations in notification order.</summary>
    [TestMethod]
    [DataRow(false, false)]
    [DataRow(true, false)]
    [DataRow(false, true)]
    [DataRow(true, true)]
    public async Task OriginalChatUpgradeNotifications(bool hasAlerts, bool hasTime)
    {
        const ulong time = 1_784_592_000_000;
        using var fake = new LocalSignalWebSocket();
        Task server = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            string headers = hasAlerts ? "unrelated: other\r\nx-signal-alert: first\r\nyet-another: something\r\n" +
                "x-signal-alert: second,third, fourth\r\nlast-one: x\r\n" : "";
            if (hasTime)
                headers += $"x-signal-timestamp: {time}\r\n";
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, headers, token);
            var close = await peer.ReceiveAsync(new byte[64].AsMemory(), token);
            Assert.AreEqual(WebSocketMessageType.Close, close.MessageType);
        });
        await using var chat = await OpenRawChat(fake);
        await using var events = chat.ReadEventsAsync(fake.Token).GetAsyncEnumerator();
        if (hasTime)
        {
            Assert.IsTrue(await events.MoveNextAsync());
            Assert.AreEqual(time, ((ChatServerTimestamp)events.Current).Timestamp);
        }
        Assert.IsTrue(await events.MoveNextAsync());
        CollectionAssert.AreEqual(hasAlerts ? new[] { "first", "second", "third", "fourth" } : [],
            ((ChatAlerts)events.Current).Alerts.ToArray());
        Task<bool> noAdditionalNotifications = events.MoveNextAsync().AsTask();
        Assert.IsFalse(noAdditionalNotifications.IsCompleted);
        await chat.DisposeAsync();
        Assert.IsFalse(await noAdditionalNotifications);
        await server;
    }
}
