// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/src/chat/ws.rs, rust/net/chat/src/ws/messages.rs and rust/net/tests/{cdsi_connect,svr2_connect}.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.WebSockets;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Attest;
using LibSignal.Attest.Noise;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Net.Proto.Chat;
using LibSignal.ZkGroup;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Cdsi = LibSignal.Net.Proto.Cdsi;
using Svr2 = LibSignal.Net.Proto.Svr2;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Exercises the real TLS and WebSocket entry points against local fakes.</summary>
[TestClass]
public sealed class LiveSignalTests
{
    /// <summary>Checks authenticated upgrade, concurrent responses, delivery, acknowledgement, alerts and queue empty.</summary>
    [TestMethod]
    public async Task ChatRequestAndPush()
    {
        using var fake = new LocalSignalWebSocket();
        Task server = fake.RunAsync(async (ssl, request, token) =>
        {
            StringAssert.StartsWith(request, "GET /v1/websocket/ HTTP/1.1\r\n");
            StringAssert.Contains(request.ToLowerInvariant(), "x-signal-receive-stories: true");
            StringAssert.Contains(request, "Basic YWJjLjE6cGFzcw==");
            StringAssert.Contains(request, "LibSignal.Protocol.Net libsignal/0.110.0");
            using WebSocket socket = await LocalSignalWebSocket.UpgradeAsync(ssl, request,
                "x-signal-alert: one, two\r\nx-signal-timestamp: 123\r\n", token);
            var first = await ReadMessageAsync(socket, token);
            var second = await ReadMessageAsync(socket, token);
            Assert.AreNotEqual(first.Request.Id, second.Request.Id);
            await ReplyAsync(socket, second.Request, second.Request.Path, token);
            await ReplyAsync(socket, first.Request, first.Request.Path, token);
            await PushAsync(socket, "/api/v1/message", 15, token);
            await PushAsync(socket, "/api/v1/queue/empty", 16, token);
            var acknowledgement = await ReadMessageAsync(socket, token);
            Assert.AreEqual(15UL, acknowledgement.Response.Id);
            Assert.AreEqual(200U, acknowledgement.Response.Status);
            Assert.AreEqual("OK", acknowledgement.Response.Message);
        });

        await using var client = await ChatConnection.ConnectAsync(fake.Uri, new ChatConnectionOptions
        {
            Credentials = new SignalCredentials("abc.1", "pass"),
            ReceiveStories = true,
        }, new SignalNetworkOptions { Tls = fake.Trust, UseDnsOverHttps = false }, fake.Token);

        Task<ChatResponse> firstResponse = client.SendAsync(HttpMethod.Get, "/first", cancellationToken: fake.Token);
        Task<ChatResponse> secondResponse = client.SendAsync(HttpMethod.Get, "/second", cancellationToken: fake.Token);
        CollectionAssert.AreEqual("/first"u8.ToArray(), (await firstResponse).Body!.Value.ToArray());
        CollectionAssert.AreEqual("/second"u8.ToArray(), (await secondResponse).Body!.Value.ToArray());
        await using var events = client.ReadEventsAsync(fake.Token).GetAsyncEnumerator();
        Assert.AreEqual(new ChatServerTimestamp(123), await NextEventAsync(events));
        var alerts = (ChatAlerts)await NextEventAsync(events);
        CollectionAssert.AreEqual(new[] { "one", "two" }, new List<string>(alerts.Alerts));
        var delivery = (ChatIncomingMessage)await NextEventAsync(events);
        Assert.AreEqual(456UL, delivery.Timestamp);
        CollectionAssert.AreEqual("envelope"u8.ToArray(), delivery.Envelope.ToArray());
        await delivery.AcknowledgeAsync(200, fake.Token);
        Assert.IsInstanceOfType<ChatQueueEmpty>(await NextEventAsync(events));
        await server;
    }

    /// <summary>Checks the single-recipient JSON and multi-recipient binary payloads over the wire.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task SendSealedMessages(bool groupSend)
    {
        using var fake = new LocalSignalWebSocket();
        var destination = new Pni(new Guid("00000000-0000-0000-0000-000000000033")).ToServiceId();
        var groupToken = new GroupSendFullToken([1, 2, 3], 1700006400);
        var multiAuthorization = groupSend ? SealedSendAuthorization.WithGroupToken(groupToken) : SealedSendAuthorization.Story;
        Task server = fake.RunAsync(async (ssl, request, token) =>
        {
            Assert.IsFalse(request.Contains("authorization:", StringComparison.OrdinalIgnoreCase));
            using WebSocket socket = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
            var individual = (await ReadMessageAsync(socket, token)).Request;
            Assert.AreEqual($"/v1/messages/{destination}", individual.Path);
            CollectionAssert.Contains(individual.Headers, "unidentified-access-key: AAAAAAAAAAAAAAAAAAAAAA==");
            using JsonDocument body = JsonDocument.Parse(individual.Body.Memory);
            JsonElement message = body.RootElement.GetProperty("messages")[0];
            Assert.AreEqual(6, message.GetProperty("type").GetInt32());
            Assert.AreEqual(2, message.GetProperty("destinationDeviceId").GetInt32());
            Assert.AreEqual(23, message.GetProperty("destinationRegistrationId").GetInt32());
            Assert.AreEqual("/v4=", message.GetProperty("content").GetString());
            await ReplyAsync(socket, individual, "{}", token);

            var multi = (await ReadMessageAsync(socket, token)).Request;
            Assert.AreEqual("/v1/messages/multi_recipient?ts=1700000000000&online=false&urgent=true" +
                (groupSend ? "" : "&story=true"), multi.Path);
            CollectionAssert.Contains(multi.Headers, "content-type: application/vnd.signal-messenger.mrm");
            if (groupSend)
                CollectionAssert.Contains(multi.Headers, "group-send-token: " + Convert.ToBase64String(groupToken.Serialize()));
            CollectionAssert.AreEqual(new byte[] { 7, 8, 9 }, multi.Body.ToByteArray());
            await ReplyAsync(socket, multi, "{\"uuids404\":[\"00000000-0000-0000-0000-000000000044\"]}", token);
        });
        await using var client = await ChatConnection.ConnectAsync(fake.Uri, new ChatConnectionOptions(),
            new SignalNetworkOptions { Tls = fake.Trust }, fake.Token);
        await client.SendSealedMessageAsync(destination, 1700000000000,
            [new ChatDeviceMessage(ChatEnvelopeType.UnidentifiedSender, new DeviceId(2), 23, new byte[] { 254, 254 })],
            SealedSendAuthorization.Unrestricted, cancellationToken: fake.Token);

        var missing = await client.SendMultiRecipientMessageAsync(new byte[] { 7, 8, 9 }, 1700000000000,
            multiAuthorization, cancellationToken: fake.Token);
        Assert.HasCount(1, missing);
        Assert.AreEqual(ServiceId.Parse("00000000-0000-0000-0000-000000000044"), missing[0]);
        await server;
    }

    /// <summary>Preserves HTTP upgrade rejection status and Retry-After headers.</summary>
    [TestMethod]
    public async Task UpgradeRejected()
    {
        using var fake = new LocalSignalWebSocket();
        Task server = fake.RunAsync(async (ssl, _, token) =>
            await ssl.WriteAsync("HTTP/1.1 429 Too Many Requests\r\nRetry-After: 42\r\nContent-Length: 0\r\n\r\n"u8.ToArray(), token));
        var error = await Assert.ThrowsExactlyAsync<SignalUpgradeException>(() => ChatConnection.ConnectAsync(fake.Uri,
            new ChatConnectionOptions(), new SignalNetworkOptions { Tls = fake.Trust }, fake.Token));
        Assert.AreEqual(HttpStatusCode.TooManyRequests, error.StatusCode);
        CollectionAssert.AreEqual(new[] { "42" }, new List<string>(error.Headers["Retry-After"]));
        Assert.AreEqual(42UL, error.RetryAfterSeconds);
        await server;
    }

    /// <summary>Rejects an upgrade when the server's self-signed certificate is outside the configured trust policy.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task RejectUntrustedCertificate(bool wrongName)
    {
        using var fake = new LocalSignalWebSocket();
        using var other = new LocalSignalWebSocket();
        Task server = fake.RunAsync((_, _, _) => Task.FromException(new InvalidOperationException("Unexpected HTTP request.")));
        Uri uri = wrongName ? new UriBuilder(fake.Uri) { Host = "127.0.0.1" }.Uri : fake.Uri;
        Task<ChatConnection> Connect() => ChatConnection.ConnectAsync(uri, new ChatConnectionOptions(),
            new SignalNetworkOptions { Tls = wrongName ? fake.Trust : other.Trust }, fake.Token);
        if (wrongName)
            await Assert.ThrowsExactlyAsync<WebSocketException>(Connect);
        else
            await Assert.ThrowsExactlyAsync<SignalUntrustedCertificateException>(Connect);
        try
        {
            await server;
            Assert.Fail("Unexpected HTTP request.");
        }
        catch (Exception error) when (error is IOException or System.Security.Authentication.AuthenticationException)
        {
            // The local peer closed the TLS handshake after rejecting the certificate.
        }
    }

    /// <summary>Stops when the peer ignores pings, then reconnects with fresh request state.</summary>
    [TestMethod]
    public async Task KeepAliveAndReconnect()
    {
        using var fake = new LocalSignalWebSocket();
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task server = fake.RunAsync(async (ssl, request, token) =>
        {
            using var socket = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
            await release.Task.WaitAsync(token);
        });
        await using var client = await ChatConnection.ConnectAsync(fake.Uri, new ChatConnectionOptions(),
            new SignalNetworkOptions
            {
                Tls = fake.Trust,
                KeepAliveInterval = TimeSpan.FromMilliseconds(100),
                KeepAliveTimeout = TimeSpan.FromMilliseconds(250),
            }, fake.Token);
        try
        {
            Assert.IsNotNull(await client.Completion.WaitAsync(fake.Token));
            Assert.IsFalse(client.IsConnected);
        }
        finally
        {
            release.TrySetResult();
        }
        await server;

        Task nextServer = fake.RunAsync(async (ssl, request, token) =>
        {
            using var socket = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
            var next = (await ReadMessageAsync(socket, token)).Request;
            Assert.AreEqual(0UL, next.Id);
            await ReplyAsync(socket, next, "{}", token);
        });
        await using var reconnected = await client.ReconnectAsync(fake.Token);
        var response = await reconnected.SendAsync(HttpMethod.Get, "/v1/keepalive", cancellationToken: fake.Token);
        Assert.AreEqual(200, response.StatusCode);
        await nextServer;
    }

    /// <summary>Completes the hybrid Noise handshake over a live upgraded TLS socket and exchanges encrypted application data.</summary>
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task EnclaveHandshakeOverWebSocket(bool cdsi)
    {
        using var fake = new LocalSignalWebSocket();
        PrivateKey key = PrivateKey.Generate();
        string path = cdsi ? "/v1/001122/discovery" : "/v1/001122";
        Task server = fake.RunAsync(async (ssl, request, token) =>
        {
            StringAssert.StartsWith(request, $"GET {path} HTTP/1.1");
            StringAssert.Contains(request, "Basic dWlkOnBhc3M=");
            using var socket = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
            using var noise = new NoiseHandshake(NoisePattern.NkHfs, false, key.Serialize());
            await socket.SendAsync(key.GetPublicKey().GetPublicKeyBytes().AsMemory(), WebSocketMessageType.Binary, true, token);
            Assert.HasCount(0, noise.Read(await LocalSignalWebSocket.ReceiveAsync(socket, token)));
            await socket.SendAsync(noise.Write([]).AsMemory(), WebSocketMessageType.Binary, true, token);
            using var connection = noise.Complete();
            byte[] incoming = connection.Receive(await LocalSignalWebSocket.ReceiveAsync(socket, token));
            if (cdsi)
            {
                var lookup = Cdsi.ClientRequest.Parser.ParseFrom(incoming);
                Assert.HasCount(8, lookup.NewE164S);
                await ReplyAsync(new Cdsi.ClientResponse { Token = ByteString.CopyFromUtf8("lookup token") });
                Assert.IsTrue(Cdsi.ClientRequest.Parser.ParseFrom(
                    connection.Receive(await LocalSignalWebSocket.ReceiveAsync(socket, token))).TokenAck);
                await ReplyAsync(new Cdsi.ClientResponse { DebugPermitsUsed = 1 });
                await socket.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "", token);
            }
            else
            {
                var restore = Svr2.Request.Parser.ParseFrom(incoming).Restore;
                Assert.HasCount(32, restore.Pin);
                await ReplyAsync(new Svr2.Response { Restore = new Svr2.RestoreResponse
                {
                    Status = Svr2.RestoreResponse.Types.Status.Ok, Tries = 4, Data = ByteString.CopyFrom(new byte[32]),
                } });
            }

            Task ReplyAsync(IMessage packet) =>
                socket.SendAsync(connection.Send(packet.ToByteArray()).AsMemory(), WebSocketMessageType.Binary, true, token).AsTask();
        });

        await using var client = await SignalNetwork.ConnectEnclaveAsync(new Uri(fake.Uri, path), [],
            new EnclaveAuth("uid", "pass"), new SignalNetworkOptions { Tls = fake.Trust },
            evidence => new EnclaveHandshake(new EnclaveClaims(evidence.ToArray(), null, null), NoisePattern.NkHfs), fake.Token);
        if (cdsi)
        {
            await using var lookup = new CdsiClient(client);
            byte[] token = await lookup.SendRequestAsync(new CdsiLookupRequest([E164.Parse("+18005550101")], [], []), fake.Token);
            CollectionAssert.AreEqual("lookup token"u8.ToArray(), token);
            Assert.AreEqual(1, (await lookup.CollectAsync(fake.Token)).DebugPermitsUsed);
        }
        else
        {
            await using var svr = new Svr2Client(client);
            Svr2RestoreResult restore = await Svr2Operations.RestoreAsync(svr, new byte[32], fake.Token);
            Assert.AreEqual(4U, restore.TriesRemaining);
            CollectionAssert.AreEqual(new byte[32], restore.Data.ToArray());
        }
        await server;
    }

    /// <summary>Fails only the matching request when a response carries invalid headers.</summary>
    [TestMethod]
    public async Task InvalidResponseIsIsolated()
    {
        using var fake = new LocalSignalWebSocket();
        Task server = fake.RunAsync(async (ssl, request, token) =>
        {
            using var socket = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
            var bad = (await ReadMessageAsync(socket, token)).Request;
            await socket.SendAsync("unsolicited text"u8.ToArray().AsMemory(), WebSocketMessageType.Text, true, token);
            await SendMessageAsync(socket, new WebSocketMessage
            {
                Type = WebSocketMessage.Types.Type.Response,
                Response = new WebSocketResponseMessage { Id = bad.Id, Status = 200, Headers = { "missing-colon" } },
            }, token);
            var next = (await ReadMessageAsync(socket, token)).Request;
            await ReplyAsync(socket, next, "{}", token);
        });
        await using var client = await ChatConnection.ConnectAsync(fake.Uri, new ChatConnectionOptions(),
            new SignalNetworkOptions { Tls = fake.Trust }, fake.Token);
        await Assert.ThrowsExactlyAsync<InvalidDataException>(() =>
            client.SendAsync(HttpMethod.Get, "/bad", cancellationToken: fake.Token));
        await client.NotifyNetworkChangedAsync(fake.Token);
        await server;
    }

    /// <summary>Rejects a closed socket or unexpected text before authenticating enclave evidence.</summary>
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task RejectNonBinaryEnclaveEvidence(bool close)
    {
        using var fake = new LocalSignalWebSocket();
        Task server = fake.RunAsync(async (ssl, request, token) =>
        {
            using var socket = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
            if (close)
                await socket.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "", token);
            else
                await socket.SendAsync("invalid"u8.ToArray().AsMemory(), WebSocketMessageType.Text, true, token);
        });
        await Assert.ThrowsExactlyAsync<IOException>(() => SignalNetwork.ConnectEnclaveAsync(fake.Uri, [],
            new EnclaveAuth("uid", "pass"), new SignalNetworkOptions { Tls = fake.Trust },
            _ => throw new AssertFailedException("Non-binary evidence reached the attestation verifier."), fake.Token));
        await server;
    }

    private static async Task<ChatEvent> NextEventAsync(IAsyncEnumerator<ChatEvent> events)
    {
        Assert.IsTrue(await events.MoveNextAsync());
        return events.Current;
    }

    private static async Task<WebSocketMessage> ReadMessageAsync(WebSocket socket, CancellationToken token) =>
        WebSocketMessage.Parser.ParseFrom(await LocalSignalWebSocket.ReceiveAsync(socket, token));

    private static Task ReplyAsync(WebSocket socket, WebSocketRequestMessage request, string body, CancellationToken token) =>
        SendMessageAsync(socket, new WebSocketMessage
        {
            Type = WebSocketMessage.Types.Type.Response,
            Response = new WebSocketResponseMessage
            {
                Id = request.Id, Status = 200, Body = ByteString.CopyFromUtf8(body),
                Headers = { "content-type: application/json" },
            },
        }, token);

    private static Task PushAsync(WebSocket socket, string path, ulong id, CancellationToken token) =>
        SendMessageAsync(socket, new WebSocketMessage
        {
            Type = WebSocketMessage.Types.Type.Request,
            Request = new WebSocketRequestMessage
            {
                Id = id, Path = path, Verb = "PUT", Body = ByteString.CopyFromUtf8("envelope"),
                Headers = { "x-signal-timestamp:456" },
            },
        }, token);

    private static Task SendMessageAsync(WebSocket socket, WebSocketMessage message, CancellationToken token) =>
        socket.SendAsync(message.ToByteArray().AsMemory(), WebSocketMessageType.Binary, true, token).AsTask();
}
