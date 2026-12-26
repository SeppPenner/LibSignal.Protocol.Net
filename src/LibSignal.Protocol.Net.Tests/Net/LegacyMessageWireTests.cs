// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/ws/messages.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.WebSockets;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.ZkGroup;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using ChallengeType = LibSignal.Net.Grpc.Messages.ChallengeRequired.Types.ChallengeType;

namespace LibSignal.Protocol.Net.Tests.Net;

public sealed partial class LiveSignalTests
{
    /// <summary>Keeps typed operations on the correct connection without dispatching a request in the wrong mode.</summary>
    [TestMethod]
    [DataRow("sealed", true)]
    [DataRow("multi", true)]
    [DataRow("account", true)]
    [DataRow("username hash", true)]
    [DataRow("username link", true)]
    [DataRow("backup", true)]
    [DataRow("message", false)]
    [DataRow("sync", false)]
    [DataRow("attachment", false)]
    public async Task ChatOperationsRejectWrongAuthentication(string operation, bool authenticated)
    {
        using var remote = new LocalSignalWebSocket();
        var server = remote.RunAsync(async (ssl, upgrade, token) =>
        {
            Assert.AreEqual(authenticated, upgrade.Contains("\r\nauthorization:", StringComparison.OrdinalIgnoreCase));
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            byte[] data = new byte[4096];
            var received = await peer.ReceiveAsync(data.AsMemory(), token);
            if (received.MessageType == WebSocketMessageType.Binary)
            {
                var request = LibSignal.Net.Proto.Chat.WebSocketMessage.Parser.ParseFrom(data.AsSpan(0, received.Count)).Request;
                await ReplyAsync(peer, request, "{}", token);
            }
            Assert.AreEqual(WebSocketMessageType.Close, received.MessageType);
        });
        await using (var chat = await OpenLegacyMessageClientAsync(remote, authenticated))
        {
            var aci = Aci.Parse(WireAci)!.Value;
            var id = ServiceId.Parse(WireAci)!.Value;
            var device = new DeviceId(1);
            await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => operation switch
            {
                "sealed" => chat.SendSealedMessageAsync(id, WireTimestamp, [new(ChatEnvelopeType.UnidentifiedSender, device, 11, new byte[1])],
                    SealedSendAuthorization.Story, cancellationToken: remote.Token),
                "multi" => chat.SendMultiRecipientMessageAsync(new byte[1], WireTimestamp, SealedSendAuthorization.Story, cancellationToken: remote.Token),
                "account" => chat.AccountExistsAsync(id, remote.Token),
                "username hash" => chat.LookupUsernameHashAsync(new byte[32], remote.Token),
                "username link" => chat.LookupUsernameLinkAsync(Guid.Empty, new byte[32], remote.Token),
                "backup" => chat.GetBackupUploadFormAsync(new LibSignal.Net.Grpc.Backups.SignedPresentation(), 1, cancellationToken: remote.Token),
                "message" => chat.SendMessageAsync(id, WireTimestamp, [new(ChatEnvelopeType.PreKey, device, 11, new byte[1])], cancellationToken: remote.Token),
                "sync" => chat.SendSyncMessageAsync(aci, WireTimestamp, [new(ChatEnvelopeType.PreKey, device, 11, new byte[1])], cancellationToken: remote.Token),
                _ => chat.GetAttachmentUploadFormAsync(1, remote.Token),
            });
        }
        await server;
    }

    private const string WireAci = "9d0652a3-dcc3-4d11-975f-74d61598733f";
    private const string WirePni = "PNI:796abedb-ca4e-4f18-8803-1fde5b921f9f";
    private const string WireSelfAci = "659aa5f4-a28d-fcc1-1ea1-b997537a3d95";
    private const string WireGroupToken = "ABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABo5c+LAQAA";
    private const ulong WireTimestamp = 1_700_000_000_000;

    /// <summary>Checks the original single-recipient request and every WebSocket reply permutation.</summary>
    [TestMethod]
    [DataRow("sealed", 200U, "{}", "success", false)]
    [DataRow("sealed", 200U, "{\"needsSync\":true}", "success", false)]
    [DataRow("sealed", 200U, null, "invalid", false)]
    [DataRow("sealed", 401U, null, "service", false)]
    [DataRow("sealed", 404U, null, "service", false)]
    [DataRow("sealed", 500U, null, "server", false)]
    [DataRow("sealed", 409U, null, "invalid", false)]
    [DataRow("sealed", 409U, "{\"missingDevices\":[50,60]}", "missing", false)]
    [DataRow("sealed", 409U, "{\"missingDevices\":[],\"extraDevices\":[4,5]}", "extra", false)]
    [DataRow("sealed", 410U, "{\"staleDevices\":[4,5]}", "stale", false)]
    [DataRow("sealed", 410U, "[", "invalid", false)]
    [DataRow("sealed", 410U, "{\"staleDevices\":[200]}", "invalid", false)]
    [DataRow("sealed", 410U, "{\"staleDevices\":[\"4\"]}", "invalid", false)]
    [DataRow("unsealed", 200U, "{}", "success", false)]
    [DataRow("unsealed", 200U, "{\"needsSync\":true}", "success", false)]
    [DataRow("unsealed", 200U, null, "invalid", false)]
    [DataRow("unsealed", 404U, null, "service", false)]
    [DataRow("unsealed", 500U, null, "server", false)]
    [DataRow("unsealed", 409U, null, "invalid", false)]
    [DataRow("unsealed", 409U, "{\"missingDevices\":[50,60]}", "missing", false)]
    [DataRow("unsealed", 409U, "{\"missingDevices\":[],\"extraDevices\":[4,5]}", "extra", false)]
    [DataRow("unsealed", 410U, "{\"staleDevices\":[4,5]}", "stale", false)]
    [DataRow("unsealed", 410U, "[", "invalid", false)]
    [DataRow("unsealed", 410U, "{\"staleDevices\":[200]}", "invalid", false)]
    [DataRow("unsealed", 410U, "{\"staleDevices\":[\"4\"]}", "invalid", false)]
    [DataRow("unsealed", 428U, null, "unexpected", false)]
    [DataRow("unsealed", 428U, "{}", "unexpected", false)]
    [DataRow("unsealed", 428U, "{\"token\":\"zzz\",\"options\":[\"captcha\"]}", "challenge", false)]
    [DataRow("unsealed", 428U, "{\"token\":\"zzz\",\"options\":[\"captcha\"]}", "challenge", true)]
    [DataRow("sync", 200U, "{}", "success", false)]
    [DataRow("sync", 200U, "{\"needsSync\":true}", "success", false)]
    [DataRow("sync", 200U, null, "invalid", false)]
    [DataRow("sync", 404U, null, "unexpected", false)]
    [DataRow("sync", 500U, null, "server", false)]
    [DataRow("sync", 409U, null, "invalid", false)]
    [DataRow("sync", 409U, "{\"missingDevices\":[50,60]}", "missing", false)]
    [DataRow("sync", 410U, "{\"staleDevices\":[4,5]}", "stale", false)]
    [DataRow("sync", 428U, "{\"token\":\"zzz\",\"options\":[\"captcha\"]}", "challenge", false)]
    [DataRow("group", 200U, "{}", "success", false)]
    [DataRow("unrestricted", 200U, "{}", "success", false)]
    [DataRow("story", 200U, "{}", "success", false)]
    public async Task OriginalSingleMessageReplies(string form, uint status, string? replyBody, string expected, bool retry)
    {
        using var fake = new LocalSignalWebSocket();
        string destination = form switch { "sync" => WireSelfAci, "group" or "unrestricted" => WireAci, _ => WirePni };
        ServiceId target = ServiceId.Parse(destination)!.Value;
        bool sealedSender = form is not ("unsealed" or "sync");
        bool online = form is "group" or "unrestricted";
        var token = GroupSendFullToken.Deserialize(Convert.FromBase64String(WireGroupToken));
        SealedSendAuthorization authorization = form switch
        {
            "group" => SealedSendAuthorization.WithGroupToken(token),
            "story" => SealedSendAuthorization.Story,
            "unrestricted" => SealedSendAuthorization.Unrestricted,
            _ => SealedSendAuthorization.WithAccessKey(new byte[16]),
        };
        Task server = fake.RunAsync(async (ssl, upgrade, cancellationToken) =>
        {
            using WebSocket peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", cancellationToken);
            var request = (await ReadMessageAsync(peer, cancellationToken)).Request;
            Assert.AreEqual("PUT", request.Verb);
            Assert.AreEqual($"/v1/messages/{destination}" + (form == "story" ? "?story=true" : ""), request.Path);
            var headers = new List<string> { "content-type: application/json" };
            if (form == "group")
                headers.Add("group-send-token: " + WireGroupToken);
            if (form is "sealed" or "unrestricted")
                headers.Add("unidentified-access-key: AAAAAAAAAAAAAAAAAAAAAA==");
            CollectionAssert.AreEquivalent(headers, request.Headers.ToArray());
            int type = sealedSender ? 6 : 8;
            string first = sealedSender ? "//8=" : "wAECA4A=";
            string second = sealedSender ? "/v4=" : "wAQFBoA=";
            var expectedJson = JsonNode.Parse($$$"""
                {"messages":[{"type":{{{type}}},"destinationDeviceId":2,"destinationRegistrationId":22,"content":"{{{first}}}"},{"type":{{{type}}},"destinationDeviceId":3,"destinationRegistrationId":33,"content":"{{{second}}}"}],"online":{{{(online ? "true" : "false")}}},"urgent":{{{(online ? "false" : "true")}}},"timestamp":1700000000000}
                """);
            Assert.IsTrue(JsonNode.DeepEquals(expectedJson, JsonNode.Parse(request.Body.Span)));
            await ReplyAsync(peer, request, replyBody, cancellationToken, status, retry ? "retry-after: 42" : null);
        });
        await using var client = await OpenLegacyMessageClientAsync(fake, !sealedSender);
        ChatDeviceMessage[] messages =
        [
            new(sealedSender ? ChatEnvelopeType.UnidentifiedSender : ChatEnvelopeType.PlaintextContent, new DeviceId(2), 22,
                sealedSender ? new byte[] { 0xff, 0xff } : new byte[] { 0xc0, 1, 2, 3, 0x80 }),
            new(sealedSender ? ChatEnvelopeType.UnidentifiedSender : ChatEnvelopeType.PlaintextContent, new DeviceId(3), 33,
                sealedSender ? new byte[] { 0xfe, 0xfe } : new byte[] { 0xc0, 4, 5, 6, 0x80 }),
        ];
        Task SendAsync() => form switch
        {
            "sync" => client.SendSyncMessageAsync(new Aci(target.Uuid), WireTimestamp, messages, cancellationToken: fake.Token),
            "unsealed" => client.SendMessageAsync(target, WireTimestamp, messages, cancellationToken: fake.Token),
            _ => client.SendSealedMessageAsync(target, WireTimestamp, messages, authorization, online, !online, fake.Token),
        };
        switch (expected)
        {
            case "success":
                await SendAsync();
                break;
            case "invalid":
                await Assert.ThrowsExactlyAsync<InvalidDataException>(SendAsync);
                break;
            case "missing":
            case "extra":
            case "stale":
                var mismatch = await Assert.ThrowsExactlyAsync<ChatDeviceMismatchException>(SendAsync);
                AssertDevices(mismatch.Accounts.Single(), target, expected == "missing" ? [50, 60] : [],
                    expected == "extra" ? [4, 5] : [], expected == "stale" ? [4, 5] : []);
                break;
            case "challenge":
                var challenge = (await Assert.ThrowsExactlyAsync<ChatChallengeException>(SendAsync)).Challenge;
                Assert.AreEqual("zzz", challenge.Token);
                CollectionAssert.AreEqual(new[] { ChallengeType.Captcha }, challenge.ChallengeOptions.ToArray());
                Assert.AreEqual(retry, challenge.HasRetryAfterSeconds);
                if (retry)
                    Assert.AreEqual(42UL, challenge.RetryAfterSeconds);
                break;
            default:
                var error = await Assert.ThrowsExactlyAsync<ChatResponseException>(SendAsync);
                Assert.AreEqual((int)status, error.Response.StatusCode);
                Assert.AreEqual(expected == "service" ? ChatFailureKind.ServiceSpecific : expected == "server" ? ChatFailureKind.ServerSideError :
                    ChatFailureKind.Unexpected, error.Kind);
                break;
        }
        await server;
    }

    /// <summary>Checks story and group requests and the original multi-recipient response permutations.</summary>
    [TestMethod]
    [DataRow("story", 200U, "{}", "empty")]
    [DataRow("story", 200U, "{\"uuids404\":[]}", "empty")]
    [DataRow("story", 200U, "{\"uuids404\":[\"" + WireAci + "\",\"" + WirePni + "\"]}", "unregistered")]
    [DataRow("story", 200U, "{", "invalid")]
    [DataRow("story", 200U, "{\"uuids404\":[\"garbage\"]}", "invalid")]
    [DataRow("story", 401U, null, "unauthorized")]
    [DataRow("story", 500U, null, "server")]
    [DataRow("story", 409U, null, "invalid")]
    [DataRow("story", 409U, "[{\"uuid\":\"" + WireAci + "\",\"devices\":{\"missingDevices\":[50,60]}},{\"uuid\":\"" + WirePni +
        "\",\"devices\":{\"missingDevices\":[],\"extraDevices\":[4,5]}}]", "different")]
    [DataRow("story", 410U, "[{\"uuid\":\"" + WireAci + "\",\"devices\":{\"staleDevices\":[4,5]}},{\"uuid\":\"" + WirePni +
        "\",\"devices\":{\"staleDevices\":[1]}}]", "stale")]
    [DataRow("story", 410U, "[", "invalid")]
    [DataRow("story", 410U, "{\"uuid\":\"" + WireAci + "\",\"devices\":{\"staleDevices\":[4,5]}}", "invalid")]
    [DataRow("story", 410U, "[{\"uuid\":\"" + WireAci + "\",\"devices\":{}}]", "invalid")]
    [DataRow("story", 410U, "[{\"uuid\":\"garbage\",\"devices\":{{\"staleDevices\":[4,5]}}}]", "invalid")]
    [DataRow("story", 410U, "[{\"uuid\":\"" + WireAci + "\",\"devices\":{\"staleDevices\":[200]}}]", "invalid")]
    [DataRow("story", 410U, "[{\"uuid\":\"" + WireAci + "\",\"devices\":{\"staleDevices\":[\"4\"]}}]", "invalid")]
    [DataRow("group", 200U, "{}", "empty")]
    public async Task OriginalMultiRecipientReplies(string type, uint status, string? body, string expected)
    {
        using var fake = new LocalSignalWebSocket();
        byte[] ciphertext = [1, 2, 3];
        bool group = type == "group";
        var auth = group ? SealedSendAuthorization.WithGroupToken(GroupSendFullToken.Deserialize(Convert.FromBase64String(WireGroupToken))) :
            SealedSendAuthorization.Story;
        Task server = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            using WebSocket peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            var request = (await ReadMessageAsync(peer, token)).Request;
            Assert.AreEqual("PUT", request.Verb);
            Assert.AreEqual("/v1/messages/multi_recipient?ts=1700000000000" +
                (group ? "&online=true&urgent=false" : "&online=false&urgent=true&story=true"), request.Path);
            string[] headers = group ? ["content-type: application/vnd.signal-messenger.mrm", "group-send-token: " + WireGroupToken] :
                ["content-type: application/vnd.signal-messenger.mrm"];
            CollectionAssert.AreEquivalent(headers, request.Headers.ToArray());
            CollectionAssert.AreEqual(ciphertext, request.Body.ToByteArray());
            await ReplyAsync(peer, request, body, token, status);
        });
        await using var client = await OpenLegacyMessageClientAsync(fake, false);
        Task<IReadOnlyList<ServiceId>> SendAsync() => client.SendMultiRecipientMessageAsync(ciphertext, WireTimestamp, auth, group, !group, fake.Token);
        ServiceId aci = ServiceId.Parse(WireAci)!.Value;
        ServiceId pni = ServiceId.Parse(WirePni)!.Value;
        switch (expected)
        {
            case "empty":
                Assert.HasCount(0, await SendAsync());
                break;
            case "unregistered":
                CollectionAssert.AreEqual(new[] { aci, pni }, (await SendAsync()).ToArray());
                break;
            case "different":
            case "stale":
                var mismatch = await Assert.ThrowsExactlyAsync<ChatDeviceMismatchException>(SendAsync);
                Assert.HasCount(2, mismatch.Accounts);
                AssertDevices(mismatch.Accounts[0], aci, expected == "different" ? [50, 60] : [], [], expected == "stale" ? [4, 5] : []);
                AssertDevices(mismatch.Accounts[1], pni, [], expected == "different" ? [4, 5] : [], expected == "stale" ? [1] : []);
                break;
            case "invalid":
                await Assert.ThrowsExactlyAsync<InvalidDataException>(SendAsync);
                break;
            default:
                var error = await Assert.ThrowsExactlyAsync<ChatResponseException>(SendAsync);
                Assert.AreEqual((int)status, error.Response.StatusCode);
                Assert.AreEqual(expected == "unauthorized" ? ChatFailureKind.ServiceSpecific : ChatFailureKind.ServerSideError, error.Kind);
                break;
        }
        await server;
    }

    /// <summary>Checks the original attachment upload request, response metadata and size and server errors.</summary>
    [TestMethod]
    [DataRow(200U, "https")]
    [DataRow(200U, "http")]
    [DataRow(200U, "ftp")]
    [DataRow(413U, null)]
    [DataRow(500U, null)]
    public async Task OriginalAttachmentUploadReplies(uint status, string? scheme)
    {
        using var fake = new LocalSignalWebSocket();
        Task server = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            using WebSocket peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            var request = (await ReadMessageAsync(peer, token)).Request;
            Assert.AreEqual("GET", request.Verb);
            Assert.AreEqual("/v4/attachments/form/upload?uploadLength=12345", request.Path);
            Assert.IsEmpty(request.Headers);
            Assert.IsFalse(request.HasBody);
            string? reply = scheme is null ? null : $$$"""
                {"cdn":123,"key":"abcde","headers":{"one":"val1","two":"val2"},"signedUploadLocation":"{{{scheme}}}://example.org/upload"}
                """;
            await ReplyAsync(peer, request, reply, token, status);
        });
        await using var client = await OpenLegacyMessageClientAsync(fake, true);
        Task<ChatUploadForm> Fetch() => client.GetAttachmentUploadFormAsync(12345, fake.Token);
        if (scheme is "https" or "http")
        {
            var result = await Fetch();
            Assert.AreEqual(123U, result.Cdn);
            Assert.AreEqual("abcde", result.Key);
            Assert.HasCount(2, result.Headers);
            Assert.AreEqual("val1", result.Headers["one"]);
            Assert.AreEqual("val2", result.Headers["two"]);
            Assert.AreEqual(new Uri($"{scheme}://example.org/upload"), result.UploadLocation);
        }
        else if (scheme == "ftp")
            Assert.AreEqual("Expected an HTTP, HTTPS, or relative upload location.",
                (await Assert.ThrowsExactlyAsync<InvalidDataException>(Fetch)).Message);
        else
        {
            var error = await Assert.ThrowsExactlyAsync<ChatResponseException>(Fetch);
            Assert.AreEqual((int)status, error.Response.StatusCode);
            Assert.AreEqual(status == 413 ? ChatFailureKind.ServiceSpecific : ChatFailureKind.ServerSideError, error.Kind);
        }
        await server;
    }

    private static Task<ChatConnection> OpenLegacyMessageClientAsync(LocalSignalWebSocket fake, bool authenticated) =>
        ChatConnection.ConnectAsync(fake.Uri, new ChatConnectionOptions
        {
            Credentials = authenticated ? new SignalCredentials("abc.1", "pass") : null,
        }, new SignalNetworkOptions { Tls = fake.Trust, UseDnsOverHttps = false, UseIpv6 = false }, fake.Token);

    private static void AssertDevices(ChatDeviceMismatch actual, ServiceId account, int[] missing, int[] extra, int[] stale)
    {
        Assert.AreEqual(account, actual.Account);
        CollectionAssert.AreEqual(missing, actual.Missing.Select(id => (int)id.Value).ToArray());
        CollectionAssert.AreEqual(extra, actual.Extra.Select(id => (int)id.Value).ToArray());
        CollectionAssert.AreEqual(stale, actual.Stale.Select(id => (int)id.Value).ToArray());
    }
}
