// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/api/keytrans.rs and rust/net/chat/src/ws/keytrans.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using System.Net.WebSockets;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.KeyTrans;
using LibSignal.KeyTrans.Proto;
using LibSignal.Net;
using LibSignal.Net.Proto.Chat;
using LibSignal.Protocol.Net.Tests.KeyTrans;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Exercises the WebSocket key transparency API against a replayed signed response.</summary>
[TestClass]
public sealed class ChatKeyTransparencyTests
{
    /// <summary>Checks request fields and optional mappings against a recorded response on loopback chat.</summary>
    [TestMethod]
    [DataRow(false, false, false)]
    [DataRow(false, true, false)]
    [DataRow(false, false, true)]
    [DataRow(false, true, true)]
    [DataRow(true, true, false)]
    [DataRow(true, false, true)]
    [DataRow(true, true, true)]
    public async Task RecordedChatSearch(bool unrequested, bool omitPhone, bool omitUsername)
    {
        var (response, stored, distinguished) = KeyTransparencyTests.Fixture();
        var account = KeyTransparencyAccount.FromStored(stored);
        var aci = new Aci(new Guid("90c979fd-eab4-4a08-b6da-69dedeab9b29"));
        var publicKey = PublicKey.Deserialize(Convert.FromHexString("05cdcbb178067f0ddfd258bb21d006e0aa9c7ab132d9fb5e8b027de07d947f9d0c"));
        var phone = new KeyTransparencyPhone(E164.Parse("+18005550100"),
            Convert.FromHexString("108d84b71be307bdf101e380a1d7f2a2"));
        byte[] username = Convert.FromHexString("dc711808c2cf66d5e6a33ce41f27d69d942d2e1ff4db22d39b42d2eff8d09746");
        if (!unrequested)
        {
            if (omitPhone) response.E164 = null;
            if (omitUsername) response.UsernameHash = null;
        }
        KeyTransparencyPhone? requestedPhone = unrequested && omitPhone ? null : phone;
        ReadOnlyMemory<byte>? requestedUsername = unrequested && omitUsername ? null : (ReadOnlyMemory<byte>?)username.AsMemory();
        using var fake = new LocalSignalWebSocket();
        Task server = fake.RunAsync(async (ssl, request, token) =>
        {
            using WebSocket socket = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
            var incoming = WebSocketMessage.Parser.ParseFrom(await LocalSignalWebSocket.ReceiveAsync(socket, token)).Request;
            Assert.AreEqual("POST", incoming.Verb);
            Assert.AreEqual("/v1/key-transparency/search", incoming.Path);
            using JsonDocument document = JsonDocument.Parse(incoming.Body.Memory);
            JsonElement body = document.RootElement;
            Assert.AreEqual(aci.ToString(), body.GetProperty("aci").GetString());
            Assert.AreEqual("Bc3LsXgGfw3f0li7IdAG4KqcerEy2fteiwJ94H2Uf50M", body.GetProperty("aciIdentityKey").GetString());
            Assert.AreEqual(account.TreeHead.Size, body.GetProperty("lastTreeHeadSize").GetUInt64());
            Assert.AreEqual(distinguished.Size, body.GetProperty("distinguishedTreeHeadSize").GetUInt64());
            Assert.AreEqual(requestedPhone is not null, body.TryGetProperty("e164", out var number));
            Assert.AreEqual(requestedPhone is not null, body.TryGetProperty("unidentifiedAccessKey", out var accessKey));
            Assert.AreEqual(requestedUsername.HasValue, body.TryGetProperty("usernameHash", out var usernameHash));
            if (requestedPhone is not null)
            {
                Assert.AreEqual("+18005550100", number.GetString());
                Assert.AreEqual("EI2EtxvjB73xAeOAodfyog==", accessKey.GetString());
            }
            if (requestedUsername.HasValue)
                Assert.AreEqual("3HEYCMLPZtXmozzkHyfWnZQtLh_02yLTm0LS7_jQl0Y", usernameHash.GetString());
            var reply = new WebSocketMessage
            {
                Type = WebSocketMessage.Types.Type.Response,
                Response = new WebSocketResponseMessage
                {
                    Id = incoming.Id,
                    Status = 200,
                    Headers = { "content-type: application/json" },
                    Body = ByteString.CopyFrom(JsonSerializer.SerializeToUtf8Bytes(new
                    {
                        serializedResponse = Convert.ToBase64String(response.ToByteArray()).TrimEnd('='),
                    })),
                },
            };
            await socket.SendAsync(reply.ToByteArray().AsMemory(), WebSocketMessageType.Binary, true, token);
        });
        await using var connection = await ChatConnection.ConnectAsync(fake.Uri, new ChatConnectionOptions(),
            new SignalNetworkOptions { Tls = fake.Trust }, fake.Token);
        var kt = new ChatKeyTransparency(connection, SignalEnvironment.Staging.KeyTransparency, new RecordedTime());
        if (unrequested)
        {
            var error = await Assert.ThrowsExactlyAsync<KeyTransparencyException>(() => kt.SearchAsync(aci, publicKey, distinguished,
                requestedPhone, requestedUsername, account, fake.Token));
            Assert.AreEqual("A search response includes a mapping that was not requested.", error.Message);
        }
        else
        {
            var result = await kt.SearchAsync(aci, publicKey, distinguished, requestedPhone, requestedUsername, account, fake.Token);
            Assert.AreEqual(omitPhone, result.MissingPhone);
            Assert.AreEqual(omitUsername, result.MissingUsernameHash);
            Assert.AreEqual(!omitPhone, result.Account.Phone is not null);
            Assert.AreEqual(!omitUsername, result.Account.UsernameHash is not null);
        }
        await server;
    }

    /// <summary>Rejects a credentialed chat before sending a key transparency request.</summary>
    [TestMethod]
    public async Task RejectsAuthenticatedChat()
    {
        using var remote = new LocalSignalWebSocket();
        Task server = remote.RunAsync(async (ssl, request, token) =>
        {
            StringAssert.Contains(request, "Basic ZGV2aWNlOnNlY3JldA==");
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
            var received = await peer.ReceiveAsync(new byte[64].AsMemory(), token);
            Assert.AreEqual(WebSocketMessageType.Close, received.MessageType);
            await peer.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, null, token);
        });
        await using (var chat = await ChatConnection.ConnectAsync(remote.Uri,
            new ChatConnectionOptions { Credentials = new SignalCredentials("device", "secret") },
            new SignalNetworkOptions { Tls = remote.Trust }, remote.Token))
        {
            Assert.AreEqual("chat", Assert.ThrowsExactly<ArgumentException>(() =>
                new ChatKeyTransparency(chat, SignalEnvironment.Staging.KeyTransparency)).ParamName);
        }
        await server;
    }

    /// <summary>Requires an object containing a canonical unpadded Base64 string on anonymous WebSocket.</summary>
    [TestMethod]
    [DataRow("""{"serializedResponse":"eAE"}""", true)]
    [DataRow("""{"serializedResponse":"eAE="}""", false)]
    [DataRow("""{"serializedResponse":"eAF"}""", false)]
    [DataRow("""{"serializedResponse":"e AE"}""", false)]
    [DataRow("""{"serializedResponse":7}""", false)]
    [DataRow("""["eAE"]""", false)]
    public async Task WebSocketResponseEnvelope(string body, bool valid)
    {
        using var remote = new LocalSignalWebSocket();
        Task server = ReplyAsync(remote, "/v1/key-transparency/distinguished?", 200, body);
        await using var chat = await ChatConnection.ConnectAsync(remote.Uri, new ChatConnectionOptions(),
            new SignalNetworkOptions { Tls = remote.Trust }, remote.Token);
        var client = new ChatKeyTransparency(chat, SignalEnvironment.Staging.KeyTransparency);
        var response = client.FetchDistinguishedAsync(null, remote.Token);
        if (valid)
            CollectionAssert.AreEqual(new byte[] { 0x78, 0x01 }, (await response).ToByteArray());
        else
            await Assert.ThrowsExactlyAsync<InvalidDataException>(() => response);
        await server;
    }

    /// <summary>Classifies WebSocket search and monitor HTTP 403 replies as unexpected request failures.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task WebSocketPermissionDenied(bool monitor)
    {
        var (_, stored, distinguished) = KeyTransparencyTests.Fixture();
        var aci = new Aci(new Guid("90c979fd-eab4-4a08-b6da-69dedeab9b29"));
        using var remote = new LocalSignalWebSocket();
        Task server = ReplyAsync(remote, monitor ? "/v1/key-transparency/monitor" : "/v1/key-transparency/search", 403, null);
        await using var chat = await ChatConnection.ConnectAsync(remote.Uri, new ChatConnectionOptions(),
            new SignalNetworkOptions { Tls = remote.Trust }, remote.Token);
        var client = new ChatKeyTransparency(chat, SignalEnvironment.Staging.KeyTransparency);
        var error = await Assert.ThrowsExactlyAsync<ChatResponseException>(() => monitor
            ? client.MonitorAsync(aci, KeyTransparencyAccount.FromStored(stored) with { Phone = null, UsernameHash = null },
                distinguished, cancellationToken: remote.Token)
            : (Task)client.SearchAsync(aci, PrivateKey.Generate().GetPublicKey(), distinguished, cancellationToken: remote.Token));
        Assert.AreEqual(ChatFailureKind.Unexpected, error.Kind);
        Assert.AreEqual(403, error.Response.StatusCode);
        await server;
    }

    private static Task ReplyAsync(LocalSignalWebSocket remote, string path, uint status, string? body) =>
        remote.RunAsync(async (ssl, request, token) =>
        {
            Assert.DoesNotContain("authorization:", request.ToLowerInvariant());
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
            var incoming = WebSocketMessage.Parser.ParseFrom(await LocalSignalWebSocket.ReceiveAsync(peer, token)).Request;
            Assert.AreEqual(path, incoming.Path);
            var reply = new WebSocketMessage
            {
                Type = WebSocketMessage.Types.Type.Response,
                Response = new WebSocketResponseMessage { Id = incoming.Id, Status = status },
            };
            if (body is not null)
            {
                reply.Response.Headers.Add("content-type: application/json");
                reply.Response.Body = ByteString.CopyFromUtf8(body);
            }
            await peer.SendAsync(reply.ToByteArray().AsMemory(), WebSocketMessageType.Binary, true, token);
        });

    /// <summary>Persists removal of one optional identifier without changing the other monitoring state.</summary>
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public void ResetsOnlySelectedIdentifier(bool resetPhone)
    {
        var (_, stored, _) = KeyTransparencyTests.Fixture();
        stored.E164.Pos = 1;
        stored.UsernameHash.Pos = 2;
        var original = KeyTransparencyAccount.FromStored(stored);
        var reset = resetPhone ? original with { Phone = null } : original with { UsernameHash = null };
        var observedAt = new RecordedTime().GetUtcNow();
        var updated = StoredAccountData.Parser.ParseFrom(reset.ToStored(observedAt).ToByteArray());
        var expected = stored.Clone();
        expected.LastTreeHead.StoredAtMs = 1775843959000UL;
        if (resetPhone)
            expected.E164 = null;
        else
            expected.UsernameHash = null;
        Assert.AreEqual(expected, updated);
        Assert.IsNotNull(KeyTransparencyAccount.FromStored(updated).Aci);
    }

    private sealed class RecordedTime : TimeProvider
    {
        /// <inheritdoc/>
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.FromUnixTimeSeconds(1775843959);
    }
}
