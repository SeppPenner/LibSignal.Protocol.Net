// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/src/chat/ws.rs, rust/net/chat/src/ws/messages.rs and rust/net/tests/{cdsi_connect,svr2_connect}.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.WebSockets;
using System.Security.Cryptography;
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
using Microsoft.Extensions.Time.Testing;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Cdsi = LibSignal.Net.Proto.Cdsi;
using Svr2 = LibSignal.Net.Proto.Svr2;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Exercises the real TLS and WebSocket entry points against local fakes.</summary>
[TestClass]
public sealed partial class LiveSignalTests
{
    /// <summary>Validates each upstream unsealed envelope type combination before sending.</summary>
    [TestMethod]
    [DataRow(new ChatEnvelopeType[] { }, false)]
    [DataRow(new[] { ChatEnvelopeType.DoubleRatchet }, true)]
    [DataRow(new[] { ChatEnvelopeType.PreKey }, true)]
    [DataRow(new[] { ChatEnvelopeType.PlaintextContent }, true)]
    [DataRow(new[] { (ChatEnvelopeType)LibSignal.Protocol.CiphertextMessageType.SenderKey }, false)]
    [DataRow(new[] { ChatEnvelopeType.DoubleRatchet, ChatEnvelopeType.DoubleRatchet, ChatEnvelopeType.PreKey, ChatEnvelopeType.DoubleRatchet }, true)]
    [DataRow(new[] { ChatEnvelopeType.PreKey, ChatEnvelopeType.DoubleRatchet, ChatEnvelopeType.DoubleRatchet }, true)]
    [DataRow(new[] { ChatEnvelopeType.PlaintextContent, ChatEnvelopeType.PlaintextContent, ChatEnvelopeType.PlaintextContent }, true)]
    [DataRow(new[] { ChatEnvelopeType.PlaintextContent, ChatEnvelopeType.DoubleRatchet }, false)]
    [DataRow(new[] { ChatEnvelopeType.PreKey, ChatEnvelopeType.PlaintextContent }, false)]
    public async Task UnsealedEnvelopeTypes(ChatEnvelopeType[] types, bool valid)
    {
        using var fake = new LocalSignalWebSocket();
        var destination = new Aci(new Guid("00000000-0000-0000-0000-000000000033")).ToServiceId();
        Task server = fake.RunAsync(async (ssl, request, token) =>
        {
            using WebSocket peer = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
            if (valid)
            {
                var sent = (await ReadMessageAsync(peer, token)).Request;
                Assert.AreEqual($"/v1/messages/{destination}", sent.Path);
                using var body = JsonDocument.Parse(sent.Body.Memory);
                CollectionAssert.AreEqual(types.Select(type => (int)type).ToArray(),
                    body.RootElement.GetProperty("messages").EnumerateArray().Select(entry => entry.GetProperty("type").GetInt32()).ToArray());
                await ReplyAsync(peer, sent, "{}", token);
            }
            var marker = (await ReadMessageAsync(peer, token)).Request;
            Assert.AreEqual("/finished", marker.Path);
            await ReplyAsync(peer, marker, "{}", token);
        });
        await using var client = await ChatConnection.ConnectAsync(fake.Uri,
            new ChatConnectionOptions { Credentials = new SignalCredentials("abc.1", "pass") },
            new SignalNetworkOptions { Tls = fake.Trust, UseDnsOverHttps = false }, fake.Token);
        ChatDeviceMessage[] messages = types.Select(type => new ChatDeviceMessage(type, new DeviceId(1), 1, new byte[] { 1 })).ToArray();
        if (valid)
            await client.SendMessageAsync(destination, 1234, messages, cancellationToken: fake.Token);
        else
        {
            var error = await Assert.ThrowsExactlyAsync<ArgumentException>(() =>
                client.SendMessageAsync(destination, 1234, messages, cancellationToken: fake.Token));
            Assert.AreEqual("messages", error.ParamName);
        }
        Assert.AreEqual(200, (await client.SendAsync(HttpMethod.Get, "/finished", cancellationToken: fake.Token)).StatusCode);
        await server;
    }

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

    /// <summary>Checks WebSocket chat send status and JSON conversion through the public message APIs.</summary>
    [TestMethod]
    [DataRow("unsealed", 200u, "{}", "success")]
    [DataRow("unsealed", 200u, "{\"needsSync\":true}", "success")]
    [DataRow("unsealed", 200u, null, "invalid")]
    [DataRow("unsealed", 404u, null, "service")]
    [DataRow("unsealed", 409u, "{\"missingDevices\":[2,3],\"extraDevices\":[4,5]}", "mismatch")]
    [DataRow("unsealed", 410u, "{\"staleDevices\":[4,5]}", "mismatch")]
    [DataRow("unsealed", 410u, "{\"staleDevices\":[200]}", "invalid")]
    [DataRow("unsealed", 410u, "{\"staleDevices\":[\"4\"]}", "invalid")]
    [DataRow("unsealed", 428u, null, "unexpected")]
    [DataRow("unsealed", 428u, "{}", "unexpected")]
    [DataRow("unsealed", 428u, "{\"token\":\"zzz\",\"options\":[\"captcha\"]}", "challenge")]
    [DataRow("sealed", 200u, "{}", "success")]
    [DataRow("sealed", 401u, null, "service")]
    [DataRow("sealed", 404u, null, "service")]
    [DataRow("story", 200u, "{}", "success")]
    [DataRow("sync", 200u, "{\"needsSync\":true}", "success")]
    [DataRow("sync", 404u, null, "unexpected")]
    [DataRow("sync", 500u, null, "server")]
    [DataRow("sync", 409u, "{}", "invalid")]
    public async Task WebSocketSingleSendResponse(string send, uint status, string? body, string expected)
    {
        using var fake = new LocalSignalWebSocket();
        var target = new Pni(new Guid("00000000-0000-0000-0000-000000000033")).ToServiceId();
        bool sealedSend = send is "sealed" or "story";
        Task server = fake.RunAsync(async (ssl, request, token) =>
        {
            using WebSocket socket = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
            var message = (await ReadMessageAsync(socket, token)).Request;
            Assert.AreEqual("PUT", message.Verb);
            Assert.AreEqual($"/v1/messages/{(send == "sync" ? target.Uuid.ToString() : target.ToString())}" +
                (send == "story" ? "?story=true" : ""), message.Path);
            if (send == "sealed")
                CollectionAssert.Contains(message.Headers, "unidentified-access-key: AAAAAAAAAAAAAAAAAAAAAA==");
            await ReplyAsync(socket, message, body, token, status, status == 428 ? "retry-after: 42" : null);
        });
        await using var client = await ChatConnection.ConnectAsync(fake.Uri, new ChatConnectionOptions
        {
            Credentials = sealedSend ? null : new SignalCredentials("abc.1", "pass"),
        }, new SignalNetworkOptions { Tls = fake.Trust, UseDnsOverHttps = false, UseIpv6 = false }, fake.Token);
        ChatDeviceMessage[] messages = [new(sealedSend ? ChatEnvelopeType.UnidentifiedSender : ChatEnvelopeType.DoubleRatchet,
            new DeviceId(2), 23u, new byte[] { 254, 254 })];
        Task Send() => send switch
        {
            "sync" => client.SendSyncMessageAsync(new Aci(target.Uuid), 123, messages, cancellationToken: fake.Token),
            "sealed" => client.SendSealedMessageAsync(target, 123, messages, SealedSendAuthorization.Unrestricted, cancellationToken: fake.Token),
            "story" => client.SendSealedMessageAsync(target, 123, messages, SealedSendAuthorization.Story, cancellationToken: fake.Token),
            _ => client.SendMessageAsync(target, 123, messages, cancellationToken: fake.Token),
        };
        switch (expected)
        {
            case "success": await Send(); break;
            case "invalid": await Assert.ThrowsExactlyAsync<InvalidDataException>(Send); break;
            case "mismatch":
                var error = await Assert.ThrowsExactlyAsync<ChatDeviceMismatchException>(Send);
                Assert.HasCount(1, error.Accounts);
                Assert.AreEqual(target, error.Accounts[0].Account);
                Assert.HasCount(2, status == 410 ? error.Accounts[0].Stale : error.Accounts[0].Missing);
                break;
            case "challenge":
                var challenge = (await Assert.ThrowsExactlyAsync<ChatChallengeException>(Send)).Challenge;
                Assert.AreEqual("zzz", challenge.Token);
                Assert.AreEqual(42UL, challenge.RetryAfterSeconds);
                break;
            default:
                var failure = await Assert.ThrowsExactlyAsync<ChatResponseException>(Send);
                Assert.AreEqual((int)status, failure.Response.StatusCode);
                Assert.AreEqual(expected == "service" ? ChatFailureKind.ServiceSpecific : expected == "server" ? ChatFailureKind.ServerSideError :
                    ChatFailureKind.Unexpected, failure.Kind);
                break;
        }
        await server;
    }

    /// <summary>Parses multi-recipient story replies and validates every recipient in a WebSocket mismatch.</summary>
    [TestMethod]
    [DataRow(200u, "{}", "empty")]
    [DataRow(200u, "{\"uuids404\":[]}", "empty")]
    [DataRow(200u, "{\"uuids404\":[\"00000000-0000-0000-0000-000000000044\"]}", "unregistered")]
    [DataRow(200u, "{", "invalid")]
    [DataRow(200u, "{\"uuids404\":[\"garbage\"]}", "invalid")]
    [DataRow(401u, null, "status")]
    [DataRow(500u, null, "status")]
    [DataRow(409u, null, "invalid")]
    [DataRow(409u, "[]", "invalid")]
    [DataRow(409u, "[{\"uuid\":\"00000000-0000-0000-0000-000000000044\",\"devices\":{\"missingDevices\":[2]}}]", "mismatch")]
    [DataRow(409u, "[{\"uuid\":\"00000000-0000-0000-0000-000000000044\",\"devices\":{\"missingDevices\":[5000]}}]", "invalid")]
    [DataRow(409u, "[{\"uuid\":\"garbage\",\"devices\":{\"missingDevices\":[2]}}]", "invalid")]
    [DataRow(409u, "[{\"devices\":{\"missingDevices\":[2]}}]", "invalid")]
    public async Task WebSocketMultiRecipientResponse(uint status, string? body, string expected)
    {
        using var fake = new LocalSignalWebSocket();
        Task server = fake.RunAsync(async (ssl, request, token) =>
        {
            using WebSocket socket = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
            var message = (await ReadMessageAsync(socket, token)).Request;
            Assert.AreEqual("/v1/messages/multi_recipient?ts=123&online=false&urgent=true&story=true", message.Path);
            CollectionAssert.AreEqual(new byte[] { 7, 8, 9 }, message.Body.ToByteArray());
            await ReplyAsync(socket, message, body, token, status);
        });
        await using var client = await ChatConnection.ConnectAsync(fake.Uri, new ChatConnectionOptions(),
            new SignalNetworkOptions { Tls = fake.Trust, UseDnsOverHttps = false, UseIpv6 = false }, fake.Token);
        Task<IReadOnlyList<ServiceId>> Send() => client.SendMultiRecipientMessageAsync(new byte[] { 7, 8, 9 }, 123,
            SealedSendAuthorization.Story, cancellationToken: fake.Token);
        switch (expected)
        {
            case "empty": Assert.HasCount(0, await Send()); break;
            case "unregistered": Assert.HasCount(1, await Send()); break;
            case "mismatch": Assert.HasCount(1, (await Assert.ThrowsExactlyAsync<ChatDeviceMismatchException>(Send)).Accounts); break;
            case "status": Assert.AreEqual((int)status, (await Assert.ThrowsExactlyAsync<ChatResponseException>(Send)).Response.StatusCode); break;
            default: await Assert.ThrowsExactlyAsync<InvalidDataException>(Send); break;
        }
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
        {
            var error = await Assert.ThrowsExactlyAsync<SignalUntrustedCertificateException>(Connect);
            CollectionAssert.AreEqual(new[] { Convert.ToHexStringLower(SHA256.HashData(fake.Certificate.RawData)) },
                error.CertificateSha256Fingerprints.ToArray());
        }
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
        var clock = new FakeTimeProvider();
        await using var client = await OpenRawChat(fake, clock);
        await Assert.ThrowsExactlyAsync<InvalidDataException>(() =>
            client.SendAsync(HttpMethod.Get, "/bad", cancellationToken: fake.Token));
        clock.Advance(TimeSpan.FromSeconds(1));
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

    private static Task ReplyAsync(WebSocket socket, WebSocketRequestMessage request, string? body, CancellationToken token,
        uint status = 200, string? header = null)
    {
        var response = new WebSocketResponseMessage { Id = request.Id, Status = status };
        if (body is not null)
        {
            response.Body = ByteString.CopyFromUtf8(body);
            response.Headers.Add("content-type: application/json");
        }
        if (header is not null)
            response.Headers.Add(header);
        return SendMessageAsync(socket, new WebSocketMessage { Type = WebSocketMessage.Types.Type.Response, Response = response }, token);
    }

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
