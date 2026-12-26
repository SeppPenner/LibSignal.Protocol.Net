// SPDX-License-Identifier: AGPL-3.0-only
// Exercises ports of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/account/AccountApi.kt,
// keys/KeysApi.kt, message/MessageApi.kt, storage/StorageServiceApi.kt, provisioning/ProvisioningSocket.kt,
// services/ProfileService.java, groupsv2/GroupsV2Api.java, registration/RegistrationApi.kt and
// lib/network/src/main/java/org/signal/network/api/LinkDeviceApi.kt, ArchiveApiV2.kt and CdnApi.kt
// (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.AccountKeys;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Net.Proto.Chat;
using LibSignal.Protocol;
using LibSignal.Protocol.Net.Tests.Net;
using LibSignal.Service;
using LibSignal.Service.Account;
using LibSignal.Service.Archive;
using LibSignal.Service.Cds;
using LibSignal.Service.Crypto;
using LibSignal.Service.GroupsV2;
using LibSignal.Service.Keys;
using LibSignal.Service.Link;
using LibSignal.Service.Message;
using LibSignal.Service.Messages;
using LibSignal.Service.Payments;
using LibSignal.Service.Profiles;
using LibSignal.Service.Proto.Groups;
using LibSignal.Service.Proto.Provisioning;
using LibSignal.Service.Proto.Registration;
using LibSignal.Service.Proto.Storage;
using LibSignal.Service.Provisioning;
using LibSignal.Service.Registration;
using LibSignal.Service.Storage;
using LibSignal.Service.Svr;
using LibSignal.ZkCredential;
using LibSignal.ZkGroup;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Svr2 = LibSignal.Net.Proto.Svr2;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Validates service request construction against local TLS WebSocket and HTTPS servers.</summary>
[TestClass]
public sealed class ServiceApiTests
{
    /// <summary>Accepts a zero-byte HKDF result with omitted or explicit salt.</summary>
    [TestMethod]
    public void EmptyHkdfOutput()
    {
        Assert.HasCount(0, ServiceCrypto.Hkdf([1, 2, 3], [4, 5], 0));
        Assert.HasCount(0, ServiceCrypto.Hkdf([1, 2, 3], [4, 5], 0, [6, 7]));
    }

    private static readonly Guid AccountId = Guid.Parse("12345678-1234-1234-1234-123456789012");

    /// <summary>Checks request paths and response conversion across the chat-backed service APIs.</summary>
    [TestMethod]
    public async Task ChatEndpoints()
    {
        using var fake = new LocalSignalWebSocket();
        Task server = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            await RequestAsync(peer, "GET", "/v1/accounts/whoami", 200, "{\"uuid\":\"" + AccountId + "\"}", token);
            var keys = await RequestAsync(peer, "PUT", "/v2/keys?identity=pni", 204, null, token);
            CollectionAssert.Contains(keys.Headers, "content-type: application/json");
            using (var body = JsonDocument.Parse(keys.Body.Memory))
            {
                Assert.HasCount(0, body.RootElement.GetProperty("pqPreKeys").EnumerateArray().ToArray());
                Assert.IsFalse(body.RootElement.TryGetProperty("preKeys", out _));
            }
            await RequestAsync(peer, "GET", "/v2/keys?identity=aci", 200, """{"count":21,"pqCount":10}""", token);
            var message = await RequestAsync(peer, "PUT", $"/v1/messages/{AccountId}?story=false", 200,
                """{"needsSync":true}""", token);
            using (var body = JsonDocument.Parse(message.Body.Memory))
            {
                Assert.AreEqual("AQID", body.RootElement.GetProperty("messages")[0].GetProperty("content").GetString());
                Assert.AreEqual(2, body.RootElement.GetProperty("messages")[0].GetProperty("destinationDeviceId").GetInt32());
            }
            await RequestAsync(peer, "GET", "/v1/devices/provisioning/code", 200,
                """{"verificationCode":"link-code","tokenIdentifier":"token"}""", token);
            var profile = await RequestAsync(peer, "GET", $"/v1/profile/{AccountId}", 200,
                """{"avatar":"profile/avatar","unrestrictedUnidentifiedAccess":true}""", token);
            CollectionAssert.Contains(profile.Headers, "Accept-Language: en-US");
            await RequestAsync(peer, "GET", "/v1/storage/auth", 200, """{"username":"store","password":"key"}""", token);
            await RequestAsync(peer, "GET", "/v1/archives/auth?redemptionStartSeconds=0&redemptionEndSeconds=604800",
                200, """{"credentials":{"messages":[{"credential":"AQ","redemptionTime":0}],"media":[]}}""", token);
            await RequestAsync(peer, "GET", "/v2/svr/auth", 200, """{"username":"svr","password":"key"}""", token);
            await RequestAsync(peer, "GET", "/v3/backup/auth", 200, """{"username":"svr3","password":"key","shareSet":"Ag"}""", token);
            await RequestAsync(peer, "GET", "/v2/directory/auth", 200, """{"username":"cdsi","password":"key"}""", token);
            await RequestAsync(peer, "GET", "/v1/certificate/delivery?includeE164=false", 200, """{"certificate":"AQ"}""", token);
            await RequestAsync(peer, "GET", "/v1/payments/conversions", 200,
                """{"currencies":[{"base":"EUR","conversions":{"USD":1.1}}],"timestamp":10}""", token);
            var permit = await RequestAsync(peer, "POST", "/v1/donation/permit", 200, """{"permitResponse":"AgM="}""", token);
            Assert.AreEqual("""{"permitRequest":"AQ=="}""", permit.Body.ToStringUtf8());
            await RequestAsync(peer, "GET", "/v4/attachments/form/upload?uploadLength=123", 200,
                """{"cdn":3,"key":"upload-key","headers":{"Authorization":"upload"},"signedUploadLocation":"https://unused.invalid/path"}""",
                token);
        });
        using HttpClient http = CreateHttpClient(fake);
        using var grpc = new SignalGrpcClient(HttpsAuthority(fake), http, new Dictionary<string, string>(),
            ServiceTransportTests.NetworkOptions(fake), ownsTransport: false);
        var push = new PushServiceSocket(http, http, new Dictionary<uint, HttpClient> { [3] = http });
        await using var authenticated = ServiceTransportTests.OpenChat(fake, true);
        await using var anonymous = ServiceTransportTests.OpenChat(fake, false);
        var account = new AccountApi(authenticated, grpc);
        Assert.AreEqual(AccountId, (await account.WhoAmIAsync(fake.Token)).Aci);
        var keys = new KeysApi(authenticated, anonymous);
        await keys.SetPreKeysAsync(new PreKeyUpload(ServiceIdKind.Pni, OneTimeKyberPreKeys: []), fake.Token);
        Assert.AreEqual(new PreKeyCounts(21, 10), await keys.GetPreKeyCountsAsync(ServiceIdKind.Aci, fake.Token));
        var target = new Aci(AccountId).ToServiceId();
        var messages = new MessageApi(authenticated, anonymous);
        var result = await messages.SendMessageAsync(target, 42,
            [new ChatDeviceMessage(ChatEnvelopeType.DoubleRatchet, new DeviceId(2), 5, new byte[] { 1, 2, 3 })],
            story: false, cancellationToken: fake.Token);
        Assert.AreEqual(new SendMessageResponse(true, false), result);
        var link = new LinkDeviceApi(authenticated, grpc);
        Assert.AreEqual("link-code", (await link.GetVerificationCodeAsync(fake.Token)).VerificationCode);
        var profiles = new ProfileService(authenticated, anonymous, ServerSecretParams.Generate().GetPublicParams());
        var profile = await profiles.GetProfileAsync(target, acceptedLanguages: "en-US", cancellationToken: fake.Token);
        Assert.AreEqual("profile/avatar", profile.Profile.Avatar);
        Assert.IsTrue(profile.Profile.UnrestrictedUnidentifiedAccess);
        Assert.AreEqual("Basic c3RvcmU6a2V5", await new StorageServiceApi(authenticated, push).GetAuthAsync(fake.Token));
        var archives = new ArchiveApi(authenticated, grpc, push);
        var credentials = await archives.GetCredentialsAsync(DateTimeOffset.UnixEpoch, fake.Token);
        CollectionAssert.AreEqual(new byte[] { 1 }, credentials.Messages.Single().Credential.ToArray());
        var svr = new SecureValueRecoveryV2(authenticated, 1, (_, _) => throw new AssertFailedException("Unexpected enclave request."));
        Assert.AreEqual("svr", (await svr.GetAuthorizationAsync(fake.Token)).Username);
        var svr3 = await new SecureValueRecoveryV3(authenticated).GetAuthorizationAsync(fake.Token);
        Assert.AreEqual("svr3", svr3.Authorization.Username);
        CollectionAssert.AreEqual(new byte[] { 2 }, svr3.ShareSet!.Value.ToArray());
        Assert.AreEqual("cdsi", (await CdsiV2Service.GetAuthorizationAsync(authenticated, fake.Token)).Username);
        CollectionAssert.AreEqual(new byte[] { 1 }, await new CertificateApi(authenticated).GetSenderCertificateAsync(false, fake.Token));
        var conversions = await new PaymentsApi(authenticated).GetConversionsAsync(fake.Token);
        Assert.AreEqual(1.1, conversions.Currencies!.Single().Conversions["USD"]);
        CollectionAssert.AreEqual(new byte[] { 2, 3 },
            await new DonationsApi(authenticated).CreatePermitsAsync(new byte[] { 1 }, fake.Token));
        var form = await new AttachmentUploader(authenticated, new CdnUploads(push)).GetUploadFormAsync(123, fake.Token);
        Assert.AreEqual(3U, form.Cdn);
        Assert.AreEqual("upload", form.Headers["Authorization"]);
        await server;
    }

    /// <summary>Checks unidentified access, authenticated retry, and status preservation on sends.</summary>
    [TestMethod]
    public async Task AnonymousMessageFallback()
    {
        using var anonymousServer = new LocalSignalWebSocket();
        using var authenticatedServer = new LocalSignalWebSocket();
        Task first = anonymousServer.RunAsync(async (ssl, upgrade, token) =>
        {
            Assert.DoesNotContain("authorization:", upgrade.ToLowerInvariant());
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            var request = await RequestAsync(peer, "PUT", $"/v1/messages/{AccountId}?story=false", 401, null, token);
            CollectionAssert.Contains(request.Headers, "unidentified-access-key: AAAAAAAAAAAAAAAAAAAAAA==");
            using var body = JsonDocument.Parse(request.Body.Memory);
            Assert.AreEqual(6, body.RootElement.GetProperty("messages")[0].GetProperty("type").GetInt32());
        });
        Task second = authenticatedServer.RunAsync(async (ssl, upgrade, token) =>
        {
            StringAssert.Contains(upgrade, "Basic ZGV2aWNlOnNlY3JldA==");
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            var request = await RequestAsync(peer, "PUT", $"/v1/messages/{AccountId}?story=false", 409,
                """{"missingDevices":[3],"extraDevices":[9]}""", token);
            Assert.IsFalse(request.Headers.Any(header => header.StartsWith("unidentified-access-key", StringComparison.Ordinal)));
            using var body = JsonDocument.Parse(request.Body.Memory);
            Assert.AreEqual(1, body.RootElement.GetProperty("messages")[0].GetProperty("type").GetInt32());
        });

        await using var authenticated = ServiceTransportTests.OpenChat(authenticatedServer, true);
        await using var anonymous = ServiceTransportTests.OpenChat(anonymousServer, false);
        var api = new MessageApi(authenticated, anonymous);
        var error = await Assert.ThrowsExactlyAsync<MessageStatusException>(() => api.SendMessageAsync(
            new Aci(AccountId).ToServiceId(), 42,
            [new ChatDeviceMessage(ChatEnvelopeType.UnidentifiedSender, new DeviceId(2), 11, new byte[] { 1 })],
            false, SealedSendAuthorization.Unrestricted,
            [new ChatDeviceMessage(ChatEnvelopeType.DoubleRatchet, new DeviceId(2), 11, new byte[] { 2 })],
            cancellationToken: authenticatedServer.Token));
        Assert.AreEqual(409, error.StatusCode);
        CollectionAssert.AreEqual(new[] { 3 }, error.MismatchedDevices!.MissingDevices!.ToArray());
        await Task.WhenAll(first, second);
    }

    /// <summary>Uploads the signed last-resort KEM prekey and reads a bundle using the same wire fields.</summary>
    [TestMethod]
    public async Task PreKeyWireBundle()
    {
        using var fake = new LocalSignalWebSocket();
        var identity = IdentityKeyPair.Generate();
        KeyPair ec = KeyPair.Generate();
        var signed = new SignedPreKeyRecord(10, new Timestamp(0), ec, identity.PrivateKey.CalculateSignature(ec.PublicKey.Serialize()));
        var kyber = KyberPreKeyRecord.Generate(KemKeyType.Kyber1024, 17, identity.PrivateKey);
        string encodedKey = Convert.ToBase64String(kyber.PublicKey.Serialize()).TrimEnd('=');
        string encodedSignature = Convert.ToBase64String(kyber.Signature.Span).TrimEnd('=');
        Task server = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            var upload = await RequestAsync(peer, "PUT", "/v2/keys?identity=aci", 204, null, token);
            using var payload = JsonDocument.Parse(upload.Body.Memory);
            JsonElement lastResort = payload.RootElement.GetProperty("pqLastResortPreKey");
            Assert.AreEqual(17, lastResort.GetProperty("keyId").GetInt32());
            Assert.AreEqual(encodedKey, lastResort.GetProperty("publicKey").GetString());
            Assert.AreEqual(encodedSignature, lastResort.GetProperty("signature").GetString());
            Assert.IsFalse(payload.RootElement.TryGetProperty("pqPreKeys", out _));
            Assert.AreEqual(10, payload.RootElement.GetProperty("signedPreKey").GetProperty("keyId").GetInt32());

            var body = new
            {
                identityKey = Convert.ToBase64String(identity.IdentityKey.Serialize()).TrimEnd('='),
                devices = new[]
                {
                    new
                    {
                        deviceId = 2,
                        registrationId = 5,
                        signedPreKey = new
                        {
                            keyId = 10,
                            publicKey = Convert.ToBase64String(ec.PublicKey.Serialize()).TrimEnd('='),
                            signature = Convert.ToBase64String(signed.Signature.Span).TrimEnd('=')
                        },
                        pqPreKey = new { keyId = 17, publicKey = encodedKey, signature = encodedSignature }
                    }
                }
            };
            await RequestAsync(peer, "GET", $"/v2/keys/{AccountId}/2", 200, JsonSerializer.Serialize(body), token);
        });
        await using var authenticated = ServiceTransportTests.OpenChat(fake, true);
        await using var unauthenticated = ServiceTransportTests.OpenChat(fake, false);
        var keys = new KeysApi(authenticated, unauthenticated);
        await keys.SetPreKeysAsync(new PreKeyUpload(ServiceIdKind.Aci, signed, LastResortKyberPreKey: kyber), fake.Token);
        PreKeyBundle bundle = await keys.GetPreKeyAsync(new Aci(AccountId).ToServiceId(), new DeviceId(2), fake.Token);
        Assert.AreEqual(17U, bundle.KyberPreKeyId);
        Assert.AreEqual(5U, bundle.RegistrationId);
        Assert.AreEqual(identity.IdentityKey, bundle.IdentityKey);
        CollectionAssert.AreEqual(kyber.PublicKey.Serialize(), bundle.KyberPreKey.Serialize());
        await server;
    }

    /// <summary>Checks storage, group pagination and Android registration against local HTTPS.</summary>
    [TestMethod]
    public async Task RestEndpoints()
    {
        using var server = new LocalSignalWebSocket();
        using var client = CreateHttpClient(server);
        var credentials = new CredentialsProvider(null, null, E164.Parse("+12025550123"), new DeviceId(1), "secret");
        var push = new PushServiceSocket(client, client, new Dictionary<uint, HttpClient>(), credentials.GetRestCredentials,
            signalAgent: "test-agent");
        await using var chat = ServiceTransportTests.OpenChat(server, true);
        var registration = new RegistrationApi(push);
        Task exchange = RunHttpAsync(server, (head, bytes) =>
        {
            StringAssert.StartsWith(head, "POST /v1/verification/session HTTP/1.1");
            StringAssert.Contains(head, "Basic KzEyMDI1NTUwMTIzOnNlY3JldA==");
            StringAssert.Contains(head.ToLowerInvariant(), "x-signal-agent: test-agent");
            using var json = JsonDocument.Parse(bytes);
            Assert.AreEqual("fcm", json.RootElement.GetProperty("pushTokenType").GetString());
            return (200, "Retry-After: 6\r\n", """{"id":"id-A","allowedToRequestCode":true,"nextSms":20}"""u8.ToArray());
        });
        var session = await registration.CreateSessionAsync(E164.Parse("+12025550123"), "push", cancellationToken: server.Token);
        Assert.AreEqual("id-A", session.Metadata.Id);
        Assert.AreEqual(6L, session.RetryAfterSeconds);
        await exchange;

        var storage = new StorageServiceApi(chat, push);
        exchange = RunHttpAsync(server, (head, bytes) =>
        {
            StringAssert.StartsWith(head, "PUT /v1/storage/read HTTP/1.1");
            StringAssert.Contains(head, "Basic c3RvcmU6a2V5");
            StringAssert.Contains(head.ToLowerInvariant(), "content-type: application/x-protobuf");
            Assert.AreEqual(ByteString.CopyFromUtf8("key"), ReadOperation.Parser.ParseFrom(bytes).ReadKey.Single());
            return (200, "", new StorageItems { Items = { new StorageItem { Key = ByteString.CopyFromUtf8("key") } } }.ToByteArray());
        });
        var items = await storage.ReadItemsAsync("Basic c3RvcmU6a2V5",
            new ReadOperation { ReadKey = { ByteString.CopyFromUtf8("key") } }, server.Token);
        Assert.HasCount(1, items.Items);
        await exchange;

        var serverKey = ServerSecretParams.Generate(new byte[32]);
        var group = GroupSecretParams.Generate(new byte[32]);
        var aci = new Aci(AccountId);
        var pni = new Pni(Guid.Parse("22345678-1234-1234-1234-123456789012"));
        var received = AuthCredentialWithPniResponse.Issue(serverKey, aci, pni, 0, new byte[32])
            .Receive(serverKey.GetPublicParams(), aci, pni, 0);
        var authorization = new GroupsV2AuthorizationString(group, received.Present(serverKey.GetPublicParams(), group, new byte[32]));
        var api = new GroupsV2Api(chat, push);
        exchange = RunHttpAsync(server, (head, _) =>
        {
            StringAssert.StartsWith(head, "GET /v2/groups/logs/23?maxSupportedChangeEpoch=5&includeFirstState=true&includeLastState=false");
            StringAssert.Contains(head, "Authorization: " + authorization.Value);
            StringAssert.Contains(head, "Cached-Send-Endorsements: 180");
            return (206, "Content-Range: versions 23-45/67\r\n", new GroupChanges().ToByteArray());
        });
        var page = await api.GetHistoryAsync(23, 5, true, 180, authorization, server.Token);
        Assert.AreEqual(46, page.NextRevision);
        await exchange;

        exchange = RunHttpAsync(server, (head, bytes) =>
        {
            StringAssert.StartsWith(head, "PATCH /v2/groups/?inviteLinkPassword=AQI HTTP/1.1");
            Assert.AreEqual(26U, GroupChange.Types.Actions.Parser.ParseFrom(bytes).Version);
            return (400, "X-Signal-Timestamp: 1\r\n", """{"message":"stale revision"}"""u8.ToArray());
        });
        var rejected = await Assert.ThrowsExactlyAsync<GroupStatusException>(() =>
            api.PatchGroupAsync(new GroupChange.Types.Actions { Version = 26 }, authorization, new byte[] { 1, 2 }, server.Token));
        Assert.AreEqual(400, rejected.StatusCode);
        Assert.AreEqual(GroupFailure.PatchRejected, rejected.Failure);
        Assert.AreEqual("stale revision", rejected.ServerDetail);
        await exchange;
    }

    /// <summary>Keeps the retry delay and verification session on service-side rate limits and conflicts.</summary>
    [TestMethod]
    [DataRow(409, false, (int)RegistrationFailure.ChallengeRequired)]
    [DataRow(409, true, (int)RegistrationFailure.MustRequestNewCode)]
    [DataRow(429, false, (int)RegistrationFailure.RateLimited)]
    [DataRow(440, false, (int)RegistrationFailure.DeliveryFailed)]
    public async Task RegistrationErrorResponse(int status, bool submit, int failure)
    {
        using var server = new LocalSignalWebSocket();
        using var client = CreateHttpClient(server);
        var registration = new RegistrationApi(new PushServiceSocket(client, client, new Dictionary<uint, HttpClient>()));
        Task exchange = RunHttpAsync(server, (head, bytes) =>
        {
            StringAssert.StartsWith(head, $"{(submit ? "PUT" : "POST")} /v1/verification/session/id/code HTTP/1.1");
            using var json = JsonDocument.Parse(bytes);
            if (submit)
                Assert.AreEqual("123456", json.RootElement.GetProperty("code").GetString());
            else
            {
                Assert.AreEqual("sms", json.RootElement.GetProperty("transport").GetString());
                Assert.AreEqual("android-2021-03", json.RootElement.GetProperty("client").GetString());
                StringAssert.Contains(head.ToLowerInvariant(), "accept-language: en-us");
            }
            return status == 440 ? (440, "", """{"permanentFailure":true,"reason":"unreachable"}"""u8.ToArray())
                : (status, "Retry-After: 13\r\n", """{"id":"id","verified":false,"requestedInformation":["captcha"]}"""u8.ToArray());
        });
        var error = await Assert.ThrowsExactlyAsync<RegistrationStatusException>(() => submit
            ? registration.VerifyCodeAsync("id", "123456", server.Token)
            : registration.RequestCodeAsync("id", VerificationTransport.Sms, true, "en-US", server.Token));
        Assert.AreEqual(status, error.StatusCode);
        Assert.AreEqual((RegistrationFailure)failure, error.Failure);
        if (status == 440)
            Assert.AreEqual(new VerificationCodeDeliveryFailure("unreachable", true), error.DeliveryFailure);
        else
        {
            Assert.AreEqual("id", error.Session?.Metadata.Id);
            Assert.AreEqual(13L, error.Session?.RetryAfterSeconds);
        }
        await exchange;
    }

    /// <summary>Uploads the signed form fields and ciphertext as multipart data on CDN 0.</summary>
    [TestMethod]
    public async Task Cdn0Avatar()
    {
        using var server = new LocalSignalWebSocket();
        using var client = CreateHttpClient(server);
        var api = new CdnUploads(new PushServiceSocket(client, client, new Dictionary<uint, HttpClient> { [0] = client }));
        var form = new AvatarUploadAttributes
        {
            Key = "avatar/object",
            Acl = "private",
            Credential = "credential",
            Algorithm = "AWS4-HMAC-SHA256",
            Date = "20261224T000000Z",
            Policy = "policy",
            Signature = "signature"
        };
        Task exchange = RunHttpAsync(server, (head, bytes) =>
        {
            StringAssert.StartsWith(head, "POST / HTTP/1.1");
            StringAssert.Contains(head.ToLowerInvariant(), "content-type: multipart/form-data; boundary=");
            string multipart = Encoding.ASCII.GetString(bytes);
            StringAssert.Contains(multipart, "name=x-amz-signature");
            StringAssert.Contains(multipart, "avatar/object");
            StringAssert.Contains(multipart, "opaque-avatar-ciphertext");
            return (204, "", []);
        });
        Assert.AreEqual(form.Key, await api.UploadAvatarAsync(form, "opaque-avatar-ciphertext"u8.ToArray(),
            cancellationToken: server.Token));
        await exchange;
    }

    /// <summary>Signs the anonymous archive request and parses an archive media page.</summary>
    [TestMethod]
    public async Task ArchiveMediaPresentation()
    {
        const ulong redemption = 1771545600;
        using var fake = new LocalSignalWebSocket();
        using var http = CreateHttpClient(fake);
        using var grpc = new SignalGrpcClient(HttpsAuthority(fake), http, new Dictionary<string, string>(),
            ServiceTransportTests.NetworkOptions(fake), ownsTransport: false);
        await using var authenticated = ServiceTransportTests.OpenChat(fake, true);
        await using var anonymous = ServiceTransportTests.OpenChat(fake, false);
        var archive = new ArchiveApi(authenticated, grpc, new PushServiceSocket(http, http, new Dictionary<uint, HttpClient>()));
        var account = new Aci(AccountId);
        var backupKey = new BackupKey(new byte[32]);
        var parameters = GenericServerSecretParams.Generate(new byte[32], CredentialMode.Legacy);
        var credential = BackupAuthCredentialRequestContext.Create(backupKey, account).Request
            .Issue(parameters, redemption, BackupLevel.Paid, BackupCredentialType.Media, new byte[32]);
        var access = new ArchiveServiceAccess(new ArchiveServiceCredential(credential.Serialize(), redemption), backupKey,
            BackupCredentialType.Media);
        BackupAuthentication authorization = access.Authenticate(account, parameters.GetPublicParams());
        Task server = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            Assert.DoesNotContain("authorization:", upgrade.ToLowerInvariant());
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            var request = await RequestAsync(peer, "GET", "/v1/archives/media?limit=3&cursor=next%2Fpage", 200,
                """{"storedMediaObjects":[{"cdn":3,"mediaId":"media","objectLength":123}],"cursor":"more"}""", token);
            const string proofName = "X-Signal-ZK-Auth: ";
            const string signatureName = "X-Signal-ZK-Auth-Signature: ";
            byte[] proof = Convert.FromBase64String(request.Headers.Single(header => header.StartsWith(proofName, StringComparison.Ordinal))
                [proofName.Length..]);
            byte[] signature = Convert.FromBase64String(request.Headers.Single(header => header.StartsWith(signatureName, StringComparison.Ordinal))
                [signatureName.Length..]);
            Assert.IsTrue(backupKey.DeriveEcKey(account).GetPublicKey().VerifySignature(proof, signature));
            Assert.IsTrue(BackupAuthCredentialPresentation.Deserialize(proof).Verify(parameters, redemption));
        });
        var media = await archive.ListMediaPageAsync(anonymous, authorization, 3, "next/page", fake.Token);
        Assert.AreEqual("more", media.Cursor);
        Assert.AreEqual(new ArchiveMediaObject(3, "media", 123), media.StoredMediaObjects!.Single());
        await server;
    }

    /// <summary>Backs up and exposes a PIN-protected key, then restores it through the SVR2 service.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task Svr2PinBackup(bool resumeExposure)
    {
        using var fake = new LocalSignalWebSocket();
        await using var authenticated = ServiceTransportTests.OpenChat(fake, true);
        var enclave = new Svr2Fake(resumeExposure);
        var service = new SecureValueRecoveryV2(authenticated, 42, (credentials, _) =>
        {
            Assert.AreEqual("svr", credentials.Username);
            Assert.AreEqual("access-token", credentials.Password);
            return Task.FromResult<ISvr2Protocol>(enclave);
        });
        Task server = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            StringAssert.Contains(upgrade, "Basic ZGV2aWNlOnNlY3JldA==");
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            for (int i = 0; i < (resumeExposure ? 3 : 2); i++)
                await RequestAsync(peer, "GET", "/v2/svr/auth", 200, """{"username":"svr","password":"access-token"}""", token);
        });
        var key = new SvrKey(Enumerable.Repeat((byte)23, 32).ToArray());
        Svr2BackupSession backup = await service.SetPinAsync("  1234  ", key, cancellationToken: fake.Token);
        Assert.AreEqual(!resumeExposure, backup.IsComplete);
        var saved = Svr2BackupSession.Deserialize(backup.Serialize());
        await service.ResumeAsync(saved, fake.Token);
        Assert.IsTrue(saved.IsComplete);
        var restored = await service.RestoreAsync("1234", new EnclaveAuth("svr", "access-token"), fake.Token);
        Assert.AreEqual(9U, restored.TriesRemaining);
        CollectionAssert.AreEqual(key.Serialize(), restored.Key.Serialize());
        await service.DeleteAsync(fake.Token);
        Assert.AreEqual(resumeExposure ? 5 : 4, enclave.Requests);
        Assert.AreEqual(1, enclave.Deletions);
        await server;
    }

    /// <summary>Exposes a matching Android session without uploading again, and replaces incomplete or changed sessions.</summary>
    [TestMethod]
    [DataRow(true, false, false)]
    [DataRow(false, false, false)]
    [DataRow(true, true, false)]
    [DataRow(true, false, true)]
    public async Task AndroidSvr2PinChange(bool uploaded, bool changePin, bool changeKey)
    {
        using var remote = new LocalSignalWebSocket();
        await using var authenticated = ServiceTransportTests.OpenChat(remote, true);
        const string pin = "  1234  ";
        var key = new SvrKey(Enumerable.Repeat((byte)23, 32).ToArray());
        var storedKey = changeKey ? new SvrKey(new byte[32]) : key;
        var hash = PinHash.Create("1234"u8, PinHash.MakeSalt("svr", 42));
        bool matches = uploaded && !changePin && !changeKey;
        var enclave = new Svr2Fake(false, matches ? hash.EncodeMasterKey(key) : null);
        var service = new SecureValueRecoveryV2(authenticated, 42, (credentials, _) =>
        {
            Assert.AreEqual("svr", credentials.Username);
            Assert.AreEqual("access-token", credentials.Password);
            return Task.FromResult<ISvr2Protocol>(enclave);
        });
        Task server = remote.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            await RequestAsync(peer, "GET", "/v2/svr/auth", 200, """{"username":"svr","password":"access-token"}""", token);
        });
        string stored = $$"""
            {"user_pin":"{{(changePin ? "5678" : pin)}}","master_key":"{{Convert.ToBase64String(storedKey.Serialize())}}","setup_complete":{{(uploaded ? "true" : "false")}}}
            """;
        var session = await service.ResumeLegacyPinChangeAsync(pin, key, stored, remote.Token);
        Assert.IsTrue(session.IsComplete);
        Assert.AreEqual(matches ? 1 : 2, enclave.Requests);
        await server;
    }

    /// <summary>Retains the saved SVR3 share set only when the PIN and key match.</summary>
    [TestMethod]
    [DataRow(false, false)]
    [DataRow(true, false)]
    [DataRow(false, true)]
    public void AndroidSvr3PinChange(bool changePin, bool changeKey)
    {
        var key = new SvrKey(new byte[32]);
        var savedKey = changeKey ? new SvrKey(Enumerable.Repeat((byte)23, 32).ToArray()) : key;
        string encoded = Convert.ToBase64String(key.Serialize());
        string stored = $$"""{"userPin":"{{(changePin ? "3456" : "1234")}}","masterKey":"{{Convert.ToBase64String(savedKey.Serialize())}}","shareSet":"AQI"}""";
        var session = Svr3PinChangeSession.Resume("1234", key, stored);
        using var state = System.Text.Json.JsonDocument.Parse(session.Serialize());
        Assert.AreEqual("1234", state.RootElement.GetProperty("userPin").GetString());
        Assert.AreEqual(encoded, state.RootElement.GetProperty("masterKey").GetString());
        Assert.AreEqual(changePin || changeKey ? null : "AQI", state.RootElement.GetProperty("shareSet").GetString());
        Assert.ThrowsExactly<NotSupportedException>(session.Execute);
    }

    /// <summary>Checks signed CDN requests, a partial download, and both resumable upload dialects.</summary>
    [TestMethod]
    [DataRow(2)]
    [DataRow(3)]
    public async Task ResumableCdn(int number)
    {
        using var server = new LocalSignalWebSocket();
        using var client = CreateHttpClient(server);
        uint cdn = (uint)number;
        var push = new PushServiceSocket(client, client, new Dictionary<uint, HttpClient> { [cdn] = client });
        var upload = new CdnUploads(push);
        var form = new ChatUploadForm(cdn, "object", new Dictionary<string, string>
        {
            ["Host"] = "unused.invalid",
            ["X-Signed-Header"] = "signed"
        }, new Uri("https://unused.invalid/signed?z=1"));

        Task exchange = RunHttpAsync(server, (head, bytes) =>
        {
            StringAssert.StartsWith(head, "POST /signed?z=1 HTTP/1.1");
            StringAssert.Contains(head, "X-Signed-Header: signed");
            Assert.DoesNotContain("unused.invalid", head);
            Assert.IsEmpty(bytes);
            if (cdn == 3)
                StringAssert.Contains(head, "Tus-Resumable: 1.0.0");
            return (201, "Location: https://unused.invalid/resume\r\n", []);
        });
        Uri location = await upload.CreateAsync(form, "checksum", server.Token);
        await exchange;

        exchange = RunHttpAsync(server, (head, _) =>
        {
            StringAssert.StartsWith(head, cdn == 2 ? "PUT /resume" : "HEAD /resume");
            if (cdn == 2)
                StringAssert.Contains(head.ToLowerInvariant(), "content-range: bytes */4");
            else
                StringAssert.Contains(head, "Tus-Resumable: 1.0.0");
            return cdn == 2 ? (308, "Range: bytes=0-1\r\n", []) : (200, "Upload-Offset: 2\r\n", []);
        });
        Assert.AreEqual(2L, await upload.GetOffsetAsync(cdn, location, 4, cancellationToken: server.Token));
        await exchange;

        exchange = RunHttpAsync(server, (head, bytes) =>
        {
            StringAssert.StartsWith(head, cdn == 2 ? "PUT /resume" : "PATCH /resume");
            StringAssert.Contains(head.ToLowerInvariant(), cdn == 2 ? "content-range: bytes 2-3/4" : "upload-offset: 2");
            StringAssert.Contains(head.ToLowerInvariant(), cdn == 2 ? "application/octet-stream" : "application/offset+octet-stream");
            CollectionAssert.AreEqual(new byte[] { 3, 4 }, bytes);
            return (200, cdn == 3 ? "Upload-Offset: 4\r\n" : "", []);
        });
        using var suffix = new MemoryStream([3, 4]);
        Assert.AreEqual(4L, await upload.WriteAsync(cdn, location, suffix, 2, 2, 4, cancellationToken: server.Token));
        Assert.IsTrue(suffix.CanRead);
        await exchange;

        exchange = RunHttpAsync(server, (head, _) =>
        {
            StringAssert.StartsWith(head, "GET /attachments/object");
            StringAssert.Contains(head.ToLowerInvariant(), "range: bytes=2-");
            return (206, "Content-Range: bytes 2-3/4\r\n", [3, 4]);
        });
        using var download = new MemoryStream();
        download.Write([1, 2]);
        await push.DownloadAsync(cdn, "attachments/object", download, 4, 2, cancellationToken: server.Token);
        CollectionAssert.AreEqual(new byte[] { 1, 2, 3, 4 }, download.ToArray());
        await exchange;
    }

    /// <summary>Checks that encrypting again for a resumed upload produces the original bytes and full digest.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task AttachmentUploadAndResume(bool incremental)
    {
        using var chatServer = new LocalSignalWebSocket();
        using var cdnServer = new LocalSignalWebSocket();
        using HttpClient cdn = CreateHttpClient(cdnServer);
        await using var chat = ServiceTransportTests.OpenChat(chatServer, true);
        var push = new PushServiceSocket(cdn, cdn, new Dictionary<uint, HttpClient> { [3] = cdn });
        var uploader = new AttachmentUploader(chat, new CdnUploads(push));
        var content = new byte[512];
        new Random(41).NextBytes(content);
        byte[] key = new byte[64];
        Task ws = chatServer.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            var request = await ServiceTransportTests.ReadRequestAsync(peer, token);
            Assert.AreEqual("GET", request.Verb);
            StringAssert.StartsWith(request.Path, "/v4/attachments/form/upload?uploadLength=");
            await ServiceTransportTests.ReplyAsync(peer, request, 200,
                """{"cdn":3,"key":"object","headers":{},"signedUploadLocation":"https://unused.invalid/signed"}""", token);
        });
        byte[]? sent = null;
        Task upload = RunHttpAsync(cdnServer, (head, bytes) =>
        {
            StringAssert.StartsWith(head, "POST /signed HTTP/1.1");
            StringAssert.Contains(head.ToLowerInvariant(), "content-type: application/offset+octet-stream");
            StringAssert.Contains(head, "Upload-Length: " + bytes.Length);
            StringAssert.Contains(head, "x-signal-checksum-sha256: " + Convert.ToBase64String(SHA256.HashData(bytes)));
            sent = bytes;
            return (201, $"Upload-Offset: {bytes.Length}\r\n", []);
        });

        ResumableUploadSpec? saved = null;
        using var attachment = new SignalServiceAttachmentStream(new MemoryStream(content), content.Length, "application/octet-stream");
        var result = await uploader.UploadAsync(attachment, key, incremental, cdnServer.Token,
            (spec, _) => { saved = spec; return Task.CompletedTask; });
        await Task.WhenAll(ws, upload);
        Assert.IsNotNull(sent);
        byte[] expected = sent;
        Assert.IsNotNull(saved);
        Assert.AreEqual("https://unused.invalid/signed/object", saved.ResumeLocation);
        CollectionAssert.AreEqual(SHA256.HashData(sent), result.Digest.Digest.ToArray());
        Assert.AreEqual(content.Length, result.PlaintextSize);

        Task resumedServer = RunHttpAsync(cdnServer, (head, _) =>
        {
            StringAssert.StartsWith(head, "HEAD /signed/object HTTP/1.1");
            return (200, "Upload-Offset: 13\r\n", []);
        });
        Task patchServer = CheckRemainingAsync();
        using var again = new SignalServiceAttachmentStream(new MemoryStream(content), content.Length, "application/octet-stream");
        var resumed = await uploader.ResumeAsync(saved, again, incremental, cdnServer.Token);
        await patchServer;
        CollectionAssert.AreEqual(result.Digest.Digest.ToArray(), resumed.Digest.Digest.ToArray());
        CollectionAssert.AreEqual(result.Digest.IncrementalDigest?.ToArray(), resumed.Digest.IncrementalDigest?.ToArray());
        Assert.AreEqual(result.Digest.IncrementalMacChunkSize, resumed.Digest.IncrementalMacChunkSize);

        async Task CheckRemainingAsync()
        {
            await resumedServer;
            await RunHttpAsync(cdnServer, (head, bytes) =>
            {
                StringAssert.StartsWith(head, "PATCH /signed/object HTTP/1.1");
                StringAssert.Contains(head, "Upload-Offset: 13");
                CollectionAssert.AreEqual(expected[13..], bytes);
                return (204, $"Upload-Offset: {expected.Length}\r\n", []);
            });
        }
    }

    /// <summary>Receives a provisional address, acknowledges both frames, and decrypts the linking payload.</summary>
    [TestMethod]
    [DataRow("linkdevice", false, "nopni,nopni2")]
    [DataRow("linkdevice", true, "backup5,nopni,nopni2")]
    [DataRow("rereg", false, "nopni")]
    public async Task ProvisioningRoundTrip(string host, bool linkAndSync, string capabilities)
    {
        using var fake = new LocalSignalWebSocket();
        var encrypted = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        Task server = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            StringAssert.StartsWith(upgrade, "GET /v1/websocket/provisioning/ HTTP/1.1");
            Assert.DoesNotContain("authorization:", upgrade.ToLowerInvariant());
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            await ServiceTransportTests.PushAsync(peer, "/v1/address", 20,
                new ProvisioningAddress { Address = "opaque + id" }.ToByteString(), token);
            var ack = WebSocketMessage.Parser.ParseFrom(await LocalSignalWebSocket.ReceiveAsync(peer, token));
            Assert.AreEqual(20UL, ack.Response.Id);
            await ServiceTransportTests.PushAsync(peer, "/v1/message", 21,
                ByteString.CopyFrom(await encrypted.Task.WaitAsync(token)), token);
            ack = WebSocketMessage.Parser.ParseFrom(await LocalSignalWebSocket.ReceiveAsync(peer, token));
            Assert.AreEqual(21UL, ack.Response.Id);
            Assert.AreEqual(200U, ack.Response.Status);
        });
        await using var socket = await ProvisioningSocket.ConnectAsync(HttpsAuthority(fake),
            ServiceTransportTests.NetworkOptions(fake), fake.Token);
        Uri qr = host == "rereg" ? await socket.GetReregistrationUriAsync(fake.Token) :
            await socket.GetLinkUriAsync(linkAndSync, fake.Token);
        Assert.AreEqual(host, qr.Host);
        StringAssert.Contains(qr.Query, "uuid=opaque%20%2B%20id");
        StringAssert.Contains(qr.Query, "capabilities=" + capabilities);
        string publicKey = Uri.UnescapeDataString(qr.Query.Split('&')[1]["pub_key=".Length..]);
        if (host == "rereg")
        {
            var message = new RegistrationProvisionMessage { Aci = ByteString.CopyFrom(AccountId.ToByteArray(bigEndian: true)) };
            encrypted.SetResult(PrimaryProvisioningCipher.Encrypt(Convert.FromBase64String(publicKey), message));
            Assert.AreEqual(message, await socket.ReceiveRegistrationMessageAsync(fake.Token));
        }
        else
        {
            var message = new ProvisionMessage { ProvisioningCode = "link-code" };
            encrypted.SetResult(PrimaryProvisioningCipher.Encrypt(Convert.FromBase64String(publicKey), message));
            Assert.AreEqual(message, await socket.ReceiveLinkMessageAsync(fake.Token));
        }
        await server;
    }

    private static async Task<WebSocketRequestMessage> RequestAsync(WebSocket socket, string method, string path, uint status,
        string? json, CancellationToken token)
    {
        var request = await ServiceTransportTests.ReadRequestAsync(socket, token);
        Assert.AreEqual(method, request.Verb);
        Assert.AreEqual(path, request.Path);
        await ServiceTransportTests.ReplyAsync(socket, request, status, json, token);
        return request;
    }

    private static Uri HttpsAuthority(LocalSignalWebSocket server) =>
        new UriBuilder(server.Uri) { Scheme = "https", Path = "/" }.Uri;

    internal static HttpClient CreateHttpClient(LocalSignalWebSocket server) =>
        new SignalNetwork(SignalEnvironment.Production, ServiceTransportTests.NetworkOptions(server))
            .CreateHttpClient(new SignalServiceEndpoint(HttpsAuthority(server)));

    internal static Task RunHttpAsync(LocalSignalWebSocket server, Func<string, byte[], (int Status, string Headers, byte[] Body)> handle) =>
        server.RunAsync(async (stream, head, token) =>
        {
            string? length = head.Split("\r\n").FirstOrDefault(line => line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase));
            byte[] body = length is null ? [] : new byte[int.Parse(length.AsSpan(15), CultureInfo.InvariantCulture)];
            await stream.ReadExactlyAsync(body, token);
            var result = handle(head, body);
            byte[] response = Encoding.ASCII.GetBytes(
                $"HTTP/1.1 {result.Status} Test\r\nConnection: close\r\nContent-Length: {result.Body.Length}\r\n{result.Headers}\r\n");
            await stream.WriteAsync(response, token);
            await stream.WriteAsync(result.Body, token);
        });

    private sealed class Svr2Fake(bool failFirstExposure, byte[]? uploaded = null) : ISvr2Protocol
    {
        private ByteString? encrypted = uploaded is null ? null : ByteString.CopyFrom(uploaded);
        private ByteString? accessKey;
        internal int Requests { get; private set; }
        internal int Deletions { get; private set; }

        public Task<Svr2.Response> ExchangeAsync(Svr2.Request request, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Requests++;
            if (request.Backup is { } backup)
            {
                Assert.AreEqual(10U, backup.MaxTries);
                encrypted = backup.Data;
                accessKey = backup.Pin;
                return Task.FromResult(new Svr2.Response { Backup = new Svr2.BackupResponse { Status = Svr2.BackupResponse.Types.Status.Ok } });
            }
            if (request.Expose is { } expose)
            {
                Assert.AreEqual(encrypted, expose.Data);
                if (failFirstExposure && Requests == 2)
                    throw new IOException("Fixture interrupted backup exposure.");
                return Task.FromResult(new Svr2.Response { Expose = new Svr2.ExposeResponse { Status = Svr2.ExposeResponse.Types.Status.Ok } });
            }
            if (request.Delete is not null)
            {
                Deletions++;
                return Task.FromResult(new Svr2.Response { Delete = new Svr2.DeleteResponse() });
            }
            Assert.AreEqual(accessKey, request.Restore.Pin);
            return Task.FromResult(new Svr2.Response
            {
                Restore = new Svr2.RestoreResponse { Status = Svr2.RestoreResponse.Types.Status.Ok, Tries = 9, Data = encrypted }
            });
        }
    }
}
