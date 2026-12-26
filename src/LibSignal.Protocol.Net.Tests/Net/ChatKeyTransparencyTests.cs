// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/api/keytrans.rs and rust/net/chat/src/ws/keytrans.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Net.WebSockets;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.KeyTrans;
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
            Assert.AreEqual(account.TreeHead.Size, body.GetProperty("lastTreeHeadSize").GetUInt64());
            Assert.AreEqual(distinguished.Size, body.GetProperty("distinguishedTreeHeadSize").GetUInt64());
            Assert.AreEqual(requestedPhone is not null, body.TryGetProperty("e164", out _));
            Assert.AreEqual(requestedUsername.HasValue, body.TryGetProperty("usernameHash", out _));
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
        var updated = reset.ToStored(new RecordedTime().GetUtcNow());

        Assert.AreSame(original.Aci, reset.Aci);
        Assert.AreSame(original.TreeHead, reset.TreeHead);
        Assert.IsNotNull(original.Phone);
        Assert.IsNotNull(original.UsernameHash);
        if (resetPhone)
        {
            Assert.IsNull(updated.E164);
            Assert.AreEqual(2UL, updated.UsernameHash.Pos);
        }
        else
        {
            Assert.AreEqual(1UL, updated.E164.Pos);
            Assert.IsNull(updated.UsernameHash);
        }
    }

    private sealed class RecordedTime : TimeProvider
    {
        /// <inheritdoc/>
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.FromUnixTimeSeconds(1775843959);
    }
}
