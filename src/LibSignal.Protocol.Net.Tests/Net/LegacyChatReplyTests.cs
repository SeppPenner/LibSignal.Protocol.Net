// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/ws/{backups,profiles,usernames}.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Usernames;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Backup = LibSignal.Net.Grpc.Backups;

namespace LibSignal.Protocol.Net.Tests.Net;

public sealed partial class LiveSignalTests
{
    private const string AccountId = "9d0652a3-dcc3-4d11-975f-74d61598733f";
    private const string EncryptedUsername = "kj5ah-VbEgjpfJsNt-Wto2H626DRmJSVpYPy0yPOXA8kiSFkBCD8ysFlJ-Z3MhiAnt_R3Nm7ZY0W5fiRDLVbhaE2z-KO2xdf5NcVbkewCzhvveecS3hHskDp1aSfbvwTZNNGPmAuKWvJ1MPdHzsF0w";
    private const string EncryptedNonUsername = "Fn4icLoXVbZHMEK44DovO2cLlVZpRY4mzd95TTU3OxSBBJqh3CKeHt3HMBS7B9jkmcPU-hpqzUwflBHlfZwyDQ2bg5FBl_IJN1RL7nQCeEsFQm1yYJNthNOP4JfeW7dlaiC_M9JFeysrn08S_QxniQ";

    /// <summary>Checks legacy upload form paths, padded presentation headers and reply classification.</summary>
    [TestMethod]
    [DataRow(false, 200u, true)]
    [DataRow(false, 401u, true)]
    [DataRow(false, 403u, true)]
    [DataRow(false, 413u, true)]
    [DataRow(false, 500u, true)]
    [DataRow(true, 200u, true)]
    [DataRow(true, 401u, true)]
    [DataRow(true, 403u, true)]
    [DataRow(true, 413u, true)]
    [DataRow(true, 500u, true)]
    [DataRow(false, 200u, false)]
    [DataRow(true, 200u, false)]
    public async Task LegacyBackupUploadForm(bool media, uint status, bool original)
    {
        string location = original ? "http://example.org/upload" : "https://example.org/upload";
        string formBody = $$"""
            {"cdn":123,"key":"abcde","headers":{"one":"val1","two":"val2"},"signedUploadLocation":"{{location}}"}
            """;
        var authentication = original ? SignalGrpcServiceTests.BackupPresentationForWebSocket() : new Backup.SignedPresentation
        {
            Presentation = ByteString.CopyFrom([0xfb, 0xff]),
            PresentationSignature = ByteString.CopyFrom([0xff]),
        };
        string[] expectedHeaders = original
            ? [$"x-signal-zk-auth: {authentication.Presentation.ToBase64()}",
                $"x-signal-zk-auth-signature: {authentication.PresentationSignature.ToBase64()}"]
            : ["x-signal-zk-auth: +/8=", "x-signal-zk-auth-signature: /w=="];
        using var fake = new LocalSignalWebSocket();
        Task server = fake.RunAsync(async (ssl, request, token) =>
        {
            Assert.IsFalse(request.Contains("authorization:", StringComparison.OrdinalIgnoreCase));
            using WebSocket socket = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
            var message = (await ReadMessageAsync(socket, token)).Request;
            Assert.AreEqual("GET", message.Verb);
            Assert.AreEqual(media ? "/v1/archives/media/upload/form?uploadLength=12345" :
                "/v1/archives/upload/form?uploadLength=12345", message.Path);
            CollectionAssert.AreEquivalent(expectedHeaders, message.Headers);
            Assert.IsFalse(message.HasBody);
            await ReplyAsync(socket, message, status == 200 ? formBody : null, token, status);
        });
        await using var client = await ConnectLegacyChatAsync(fake);
        if (status == 200)
        {
            ChatUploadForm form = await client.GetBackupUploadFormAsync(authentication, 12345, media, fake.Token);
            Assert.AreEqual(123u, form.Cdn);
            Assert.AreEqual("abcde", form.Key);
            Assert.AreEqual(new Uri(location), form.UploadLocation);
            Assert.HasCount(2, form.Headers);
            Assert.AreEqual("val1", form.Headers["one"]);
            Assert.AreEqual("val2", form.Headers["two"]);
        }
        else
        {
            var error = await Assert.ThrowsExactlyAsync<ChatResponseException>(() =>
                client.GetBackupUploadFormAsync(authentication, 12345, media, fake.Token));
            Assert.AreEqual((int)status, error.Response.StatusCode);
            Assert.AreEqual(status == 500 ? ChatFailureKind.ServerSideError : ChatFailureKind.ServiceSpecific, error.Kind);
        }
        await server;
    }

    /// <summary>Checks both identifier kinds against the anonymous account-existence responses.</summary>
    [TestMethod]
    [DataRow(AccountId, true)]
    [DataRow(AccountId, false)]
    [DataRow("PNI:796abedb-ca4e-4f18-8803-1fde5b921f9f", true)]
    [DataRow("PNI:796abedb-ca4e-4f18-8803-1fde5b921f9f", false)]
    public async Task LegacyAccountExistence(string id, bool found)
    {
        using var fake = new LocalSignalWebSocket();
        Task server = AnonymousReply(fake, "HEAD", "/v1/accounts/account/" + id, found ? 200u : 404u, null);
        await using var client = await ConnectLegacyChatAsync(fake);
        Assert.AreEqual(found, await client.AccountExistsAsync(ServiceId.Parse(id)!.Value, fake.Token));
        await server;
    }

    /// <summary>Checks URL-safe hash encoding and anonymous hash lookup replies.</summary>
    [TestMethod]
    [DataRow(200u, "{\"uuid\":\"" + AccountId + "\"}")]
    [DataRow(200u, "{\"uuid\":\"garbage\"}")]
    [DataRow(404u, null)]
    [DataRow(500u, null)]
    public async Task LegacyUsernameHash(uint status, string? body)
    {
        byte[] hash = [0, 0xff, 0xff, 0xff, .. new byte[28]];
        using var fake = new LocalSignalWebSocket();
        Task server = AnonymousReply(fake, "GET", "/v1/accounts/username_hash/AP___w" + new string('A', 37), status, body);
        await using var client = await ConnectLegacyChatAsync(fake);
        if (status == 200 && body!.Contains("garbage", StringComparison.Ordinal))
            await Assert.ThrowsExactlyAsync<InvalidDataException>(() => client.LookupUsernameHashAsync(hash, fake.Token));
        else if (status == 500)
            Assert.AreEqual(ChatFailureKind.ServerSideError,
                (await Assert.ThrowsExactlyAsync<ChatResponseException>(() => client.LookupUsernameHashAsync(hash, fake.Token))).Kind);
        else
            Assert.AreEqual(status == 200 ? Aci.Parse(AccountId) : null, await client.LookupUsernameHashAsync(hash, fake.Token));
        await server;
    }

    /// <summary>Checks anonymous username link lookup and authentication of the recorded link values.</summary>
    [TestMethod]
    [DataRow(200u, EncryptedUsername, "valid")]
    [DataRow(200u, EncryptedUsername, "bad entropy")]
    [DataRow(200u, EncryptedNonUsername, "invalid plaintext")]
    [DataRow(200u, "!garbage!", "invalid base64")]
    [DataRow(404u, null, "missing")]
    [DataRow(500u, null, "server error")]
    public async Task LegacyUsernameLink(uint status, string? encoded, string outcome)
    {
        byte[] entropy = outcome switch
        {
            "bad entropy" => new byte[32],
            "invalid plaintext" => Convert.FromHexString("ecb41bf9bdf73bd7d0b5dd2d3f17f323cdc57dbabad0ae1549a83a75d894247c"),
            _ => Convert.FromHexString("4302c613c092a51c5394becffeb6f697300a605348e93f03c3db95e0b03d28f1"),
        };
        using var fake = new LocalSignalWebSocket();
        Task server = AnonymousReply(fake, "GET", "/v1/accounts/username_link/00000000-0000-0000-0000-000000000000",
            status, encoded is null ? null : "{\"usernameLinkEncryptedValue\":\"" + encoded + "\"}");
        await using var client = await ConnectLegacyChatAsync(fake);
        switch (outcome)
        {
            case "bad entropy":
                var error = await Assert.ThrowsExactlyAsync<CryptographicException>(() =>
                    client.LookupUsernameLinkAsync(Guid.Empty, entropy, fake.Token));
                Assert.AreEqual("Invalid username link authentication tag.", error.Message);
                break;
            case "invalid plaintext":
                var invalid = await Assert.ThrowsExactlyAsync<UsernameFormatException>(() =>
                    client.LookupUsernameLinkAsync(Guid.Empty, entropy, fake.Token));
                Assert.AreEqual(UsernameError.MissingSeparator, invalid.Error);
                break;
            case "invalid base64":
                await Assert.ThrowsExactlyAsync<FormatException>(() => client.LookupUsernameLinkAsync(Guid.Empty, entropy, fake.Token));
                break;
            case "server error":
                Assert.AreEqual(ChatFailureKind.ServerSideError,
                    (await Assert.ThrowsExactlyAsync<ChatResponseException>(() =>
                        client.LookupUsernameLinkAsync(Guid.Empty, entropy, fake.Token))).Kind);
                break;
            default:
                Assert.AreEqual(status == 200 ? "moxie.01" : null,
                    (await client.LookupUsernameLinkAsync(Guid.Empty, entropy, fake.Token))?.ToString());
                break;
        }
        await server;
    }

    private static Task<ChatConnection> ConnectLegacyChatAsync(LocalSignalWebSocket fake) =>
        ChatConnection.ConnectAsync(fake.Uri, new ChatConnectionOptions(),
            new SignalNetworkOptions { Tls = fake.Trust, UseDnsOverHttps = false }, fake.Token);

    private static Task AnonymousReply(LocalSignalWebSocket fake, string verb, string path, uint status, string? body) =>
        fake.RunAsync(async (ssl, request, token) =>
        {
            Assert.IsFalse(request.Contains("authorization:", StringComparison.OrdinalIgnoreCase));
            using WebSocket socket = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
            var message = (await ReadMessageAsync(socket, token)).Request;
            Assert.AreEqual(verb, message.Verb);
            Assert.AreEqual(path, message.Path);
            Assert.HasCount(0, message.Headers);
            Assert.IsFalse(message.HasBody);
            await ReplyAsync(socket, message, body, token, status);
        });
}
