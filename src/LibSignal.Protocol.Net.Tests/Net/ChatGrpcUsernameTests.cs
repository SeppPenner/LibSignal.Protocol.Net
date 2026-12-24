// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/ws/usernames.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Net.WebSockets;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Net;
using LibSignal.Net.Grpc.Account;
using LibSignal.Net.Proto.Chat;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Net;

public sealed partial class SignalGrpcServiceTests
{
    /// <summary>Honors the username hash transport selection and returns null for either transport's missing result.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task UsernameHashTransportSelection(bool useWebSocket)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        byte[] hash = [0, 0xff, 0xff, 0xff, .. new byte[28]];
        using var reply = new Reply("/org.signal.chat.account.AccountsAnonymous/LookupUsernameHash",
            new LookupUsernameHashRequest { UsernameHash = ByteString.CopyFrom(hash) },
            new LookupUsernameHashResponse { NotFound = new() }, expectAuthorization: false);
        var webSocketRequest = new TaskCompletionSource<WebSocketRequestMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var server = await LoopbackGrpcService.StartAsync(async context =>
        {
            using WebSocket peer = await context.WebSockets.AcceptWebSocketAsync();
            using var untilClose = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token, context.RequestAborted);
            if (useWebSocket)
            {
                var request = WebSocketMessage.Parser.ParseFrom(await LocalSignalWebSocket.ReceiveAsync(peer, untilClose.Token)).Request;
                var message = new WebSocketMessage
                {
                    Type = WebSocketMessage.Types.Type.Response,
                    Response = new WebSocketResponseMessage { Status = 404, Id = request.Id },
                };
                await peer.SendAsync(message.ToByteArray().AsMemory(), WebSocketMessageType.Binary, true, untilClose.Token);
                webSocketRequest.SetResult(request);
            }
            try
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, untilClose.Token);
            }
            catch (OperationCanceledException) when (untilClose.IsCancellationRequested)
            {
            }
        }, reply);
        var settings = new Dictionary<string, string>();
        if (useWebSocket)
            settings.Add("grpc.AccountsAnonymousLookupUsernameHash", "ws");
        await using var client = await server.ConnectChatAsync(new ChatConnectionOptions { RemoteConfiguration = settings }, timeout.Token);
        Assert.IsNull(await client.LookupUsernameHashAsync(hash, timeout.Token));
        Assert.AreEqual(useWebSocket ? 0 : 1, reply.Calls);
        if (useWebSocket)
        {
            WebSocketRequestMessage request = await webSocketRequest.Task.WaitAsync(timeout.Token);
            Assert.AreEqual("GET", request.Verb);
            Assert.AreEqual("/v1/accounts/username_hash/AP___w" + new string('A', 37), request.Path);
        }
    }
}
