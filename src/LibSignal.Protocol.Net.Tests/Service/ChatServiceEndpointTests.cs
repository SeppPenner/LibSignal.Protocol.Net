// SPDX-License-Identifier: AGPL-3.0-only
// Exercises ports of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/account/AccountApi.kt,
// keys/KeysApi.kt, services/ProfileService.java, and lib/network/src/main/java/org/signal/network/api/
// LinkDeviceApi.kt, PaymentsApi.kt and CertificateApi.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Protocol;
using LibSignal.Protocol.Net.Tests.Net;
using LibSignal.Service;
using LibSignal.Service.Account;
using LibSignal.Service.Crypto;
using LibSignal.Service.Keys;
using LibSignal.Service.Link;
using LibSignal.Service.Payments;
using LibSignal.Service.Profiles;
using LibSignal.Service.Proto.Groups;
using LibSignal.Service.Proto.Provisioning;
using LibSignal.Usernames;
using LibSignal.ZkGroup;
using Microsoft.Extensions.Time.Testing;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Checks the account, linking, profile, prekey, certificate and payments service requests.</summary>
[TestClass]
public sealed class ChatServiceEndpointTests
{
    private const string AccountId = "12345678-1234-1234-1234-123456789012";
    private const string LinkId = "22345678-1234-1234-1234-123456789012";
    private static readonly Aci Aci = new(Guid.Parse(AccountId));
    private static readonly ServiceId Destination = Aci.ToServiceId();
    private static readonly ProfileKey ProfileKey = new(new byte[32]);
    private static readonly Lazy<KeyFixture> FixtureKeys = new(CreateKeys);
    private static readonly uint[] LegacyStatusCodes = [401, 403, 404, 409, 410, 411, 413, 417, 423, 428, 429, 499, 508];

    internal static readonly HashSet<string> GrpcMethods =
    [
        nameof(AccountApi.SetFcmTokenAsync), nameof(AccountApi.ClearFcmTokenAsync), nameof(AccountApi.SetPhoneNumberDiscoverabilityAsync),
        nameof(AccountApi.EnableRegistrationLockAsync), nameof(AccountApi.DisableRegistrationLockAsync),
        nameof(AccountApi.SetRegistrationRecoveryPasswordAsync), nameof(AccountApi.ReserveUsernameAsync),
        nameof(AccountApi.DeleteUsernameAsync), nameof(AccountApi.SetUsernameLinkAsync), nameof(AccountApi.DeleteUsernameLinkAsync),
        nameof(LinkDeviceApi.GetDevicesAsync), nameof(LinkDeviceApi.RemoveDeviceAsync), nameof(LinkDeviceApi.SetDeviceNameAsync),
        nameof(LinkDeviceApi.ProvisionPostQuantumAsync)
    ];

    /// <summary>Enumerates the account, linking, profile, prekey and payment methods on the chat transport.</summary>
    public static IEnumerable<object[]> Endpoints =>
        new[] { typeof(AccountApi), typeof(LinkDeviceApi), typeof(ProfileService), typeof(KeysApi), typeof(PaymentsApi), typeof(CertificateApi) }
        .SelectMany(type => type.GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.DeclaredOnly))
        .Where(method => !GrpcMethods.Contains(method.Name))
        .Select(method => new object[] { method.DeclaringType!.Name, method.Name,
            method.GetParameters()[0].ParameterType == typeof(JsonElement) });

    /// <summary>Checks one service method against its service request and result fixture.</summary>
    [TestMethod]
    [DynamicData(nameof(Endpoints))]
    public async Task Endpoint(string type, string endpoint, bool raw)
    {
        using var fake = new LocalSignalWebSocket();
        using var unused = new LocalSignalWebSocket();
        bool useAnonymous = endpoint is nameof(KeysApi.GetPreKeysAsync) or nameof(ProfileService.CheckIdentitiesAsync)
            or nameof(ProfileService.AccountExistsAsync);
        await using var authenticated = ServiceTransportTests.OpenChat(useAnonymous ? unused : fake, true);
        await using var anonymous = ServiceTransportTests.OpenChat(useAnonymous ? fake : unused, false);
        using HttpClient http = ServiceApiTests.CreateHttpClient(fake);
        using var grpc = new SignalGrpcClient(http.BaseAddress!, http, new Dictionary<string, string>(),
            ServiceTransportTests.NetworkOptions(fake), ownsTransport: false);
        var account = new AccountApi(authenticated, grpc);
        var link = new LinkDeviceApi(authenticated, grpc);
        var keys = new KeysApi(authenticated, anonymous);
        var payment = new PaymentsApi(authenticated);
        var certificate = new CertificateApi(authenticated);
        var profiles = new ProfileService(authenticated, anonymous, ServerSecretParams.Generate().GetPublicParams());
        var token = fake.Token;
        if (endpoint is nameof(ProfileService.DownloadAvatarAsync) or nameof(ProfileService.UploadAvatarAsync))
        {
            await AvatarAsync(fake, http, profiles, endpoint);
            return;
        }
        if (endpoint == nameof(ProfileService.AccountExistsAsync))
        {
            Task existence = fake.RunAsync(async (ssl, upgrade, serverToken) =>
            {
                Assert.DoesNotContain("authorization:", upgrade.ToLowerInvariant());
                using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", serverToken);
                foreach (uint status in new uint[] { 200, 404, 429 })
                {
                    var message = await ServiceTransportTests.ReadRequestAsync(peer, serverToken);
                    Assert.AreEqual("HEAD", message.Verb);
                    Assert.AreEqual($"/v1/accounts/account/{AccountId}", message.Path);
                    Assert.IsFalse(message.HasBody);
                    await ServiceTransportTests.ReplyAsync(peer, message, status, null, serverToken, "Retry-After: 6");
                }
            });
            Assert.IsTrue(await profiles.AccountExistsAsync(Destination, token));
            Assert.IsFalse(await profiles.AccountExistsAsync(Destination, token));
            var failure = await Assert.ThrowsExactlyAsync<ChatResponseException>(() => profiles.AccountExistsAsync(Destination, token));
            Assert.AreEqual(429, failure.Response.StatusCode);
            Assert.AreEqual(6UL, failure.RetryAfterSeconds);
            await existence;
            return;
        }

        var preKeys = FixtureKeys.Value;
        var secondary = SecondaryProvisioningCipher.Generate();
        var provision = new ProvisionMessage { ProvisioningCode = "link-code" };
        var user = Username.Parse("test.123");
        const string Number = "+12025550123";
        var details = new AccountAttributes(9, 10, true, true, null, false);
        using var rawNumber = JsonDocument.Parse("""{"number":"+12025550123","sessionId":"session"}""");
        Scenario scenario = (type, endpoint, raw) switch
        {
            (nameof(AccountApi), nameof(AccountApi.WhoAmIAsync), _) => new("GET", "/v1/accounts/whoami",
                null, 200, $$"""{"uuid":"{{AccountId}}","number":"+12025550123","entitlements":{"backup":{"backupLevel":201} } }""",
                async () =>
                {
                    var identity = await account.WhoAmIAsync(token);
                    Assert.AreEqual(Aci.Uuid, identity.Aci);
                    Assert.AreEqual(201L, identity.ServiceEntitlements!.Backup!.BackupLevel);
                }),
            (nameof(AccountApi), nameof(AccountApi.SetAccountAttributesAsync), _) => new("PUT", "/v1/accounts/attributes",
                """{"registrationId":9,"pniRegistrationId":10,"fetchesMessages":true,"discoverableByPhoneNumber":true,"unrestrictedUnidentifiedAccess":false,"voice":true,"video":true}""", 204, null,
                async () => await account.SetAccountAttributesAsync(details, token)),
            (nameof(AccountApi), nameof(AccountApi.SetCapabilitiesAsync), _) => new("PUT", "/v1/devices/capabilities",
                """{"storage":true}""", 204, null,
                async () => await account.SetCapabilitiesAsync(new Dictionary<string, bool> { ["storage"] = true }, token)),
            (nameof(AccountApi), nameof(AccountApi.DeleteAccountAsync), _) => new("DELETE", "/v1/accounts/me",
                null, 204, null,
                async () => await account.DeleteAccountAsync(token)),
            (nameof(AccountApi), nameof(AccountApi.GetDataReportAsync), _) => new("GET", "/v2/accounts/data_report",
                null, 200, "report",
                async () => Assert.AreEqual("report", await account.GetDataReportAsync(token))),
            (nameof(AccountApi), nameof(AccountApi.ChangeNumberAsync), true) => new("PUT", "/v2/accounts/number",
                rawNumber.RootElement.GetRawText(), 200, $$"""{"uuid":"{{AccountId}}","number":"{{Number}}"}""",
                async () => Assert.AreEqual(Number, (await account.ChangeNumberAsync(rawNumber.RootElement, token)).Number),
                Errors: [403, 409, 410, 422, 423, 429]),
            (nameof(AccountApi), nameof(AccountApi.ChangeNumberAsync), false) => new("PUT", "/v2/accounts/number",
                null, 200, $$"""{"uuid":"{{AccountId}}","number":"{{Number}}"}""",
                async () => Assert.AreEqual(Number, (await account.ChangeNumberAsync(new ChangePhoneNumberRequest(E164.Parse(Number), preKeys.Identity, [],
                        new Dictionary<string, SignedPreKeyRecord>(), new Dictionary<string, KyberPreKeyRecord>(),
                        new Dictionary<string, uint>(), "session"), token)).Number), Errors: [403, 409, 410, 422, 423, 429],
                Validate: json =>
                {
                    Assert.AreEqual(Number, json["number"]!.GetValue<string>());
                    Assert.AreEqual("session", json["sessionId"]!.GetValue<string>());
                    Assert.AreEqual(preKeys.IdentityBytes, json["pniIdentityKey"]!.GetValue<string>());
                    Assert.HasCount(0, json["deviceMessages"]!.AsArray());
                }),
            (nameof(AccountApi), nameof(AccountApi.ConfirmUsernameAsync), _) => new("PUT", "/v1/accounts/username_hash/confirm",
                null, 200, $$"""{"usernameLinkHandle":"{{LinkId}}"}""",
                async () => Assert.AreEqual(Guid.Parse(LinkId), await account.ConfirmUsernameAsync(user, new byte[] { 1, 2 }, token)),
                Errors: [409, 410, 422, 429], Validate: json =>
                {
                    Assert.AreEqual(PushServiceSocket.Base64Url(user.Hash()), json["usernameHash"]!.GetValue<string>());
                    Assert.AreEqual("AQI", json["encryptedUsername"]!.GetValue<string>());
                    Assert.IsTrue(json["zkProof"]!.GetValue<string>().Length > 0);
                }),
            (nameof(LinkDeviceApi), nameof(LinkDeviceApi.GetVerificationCodeAsync), _) => new("GET", "/v1/devices/provisioning/code",
                null, 200, """{"verificationCode":"link-code","tokenIdentifier":"token"}""",
                async () => Assert.AreEqual("link-code", (await link.GetVerificationCodeAsync(token)).VerificationCode), Errors: [411, 429]),
            (nameof(LinkDeviceApi), nameof(LinkDeviceApi.ProvisionAsync), _) => new("PUT", "/v1/provisioning/address%2Fvalue",
                null, 204, null,
                async () => await link.ProvisionAsync("address/value", secondary.GetPublicKey(), provision, token), Errors: [403, 409, 411, 422, 429], Validate: json => Assert.AreEqual(provision,
                        secondary.DecryptProvisionEnvelope(Convert.FromBase64String(json["body"]!.GetValue<string>())))),
            (nameof(LinkDeviceApi), nameof(LinkDeviceApi.WaitForLinkedDeviceAsync), _) => new("GET", "/v1/devices/wait_for_linked_device/token%2B1?timeout=45",
                null, 200, """{"id":2,"registrationId":42,"createdAtCiphertext":"encoded"}""",
                async () => Assert.AreEqual(42, (await link.WaitForLinkedDeviceAsync("token+1", 45, token)).RegistrationId), Errors: [204, 400, 429]),
            (nameof(LinkDeviceApi), nameof(LinkDeviceApi.WaitForPrimaryDeviceAsync), _) => new("GET", "/v1/devices/transfer_archive?timeout=45",
                null, 200, """{"cdn":3,"key":"archive"}""",
                async () => Assert.AreEqual("archive", (await link.WaitForPrimaryDeviceAsync(45, token)).Key), Errors: [204, 400, 429]),
            (nameof(LinkDeviceApi), nameof(LinkDeviceApi.SetTransferArchiveAsync), _) => new("PUT", "/v1/devices/transfer_archive",
                """{"destinationDeviceId":2,"destinationDeviceRegistrationId":42,"transferArchive":{"cdn":3,"key":"archive"}}""", 204, null,
                async () => await link.SetTransferArchiveAsync(new DeviceId(2), 42, 3, "archive", token), Errors: [422, 429]),
            (nameof(LinkDeviceApi), nameof(LinkDeviceApi.SetTransferArchiveErrorAsync), _) => new("PUT", "/v1/devices/transfer_archive",
                """{"destinationDeviceId":2,"destinationDeviceRegistrationId":42,"transferArchive":{"error":"RELINK_REQUESTED"}}""", 204, null,
                async () => await link.SetTransferArchiveErrorAsync(new DeviceId(2), 42, true, token), Errors: [422, 429]),
            (nameof(KeysApi), nameof(KeysApi.SetPreKeysAsync), _) => new("PUT", "/v2/keys?identity=pni",
                """{"pqPreKeys":[]}""", 204, null,
                async () => await keys.SetPreKeysAsync(new PreKeyUpload(ServiceIdKind.Pni, OneTimeKyberPreKeys: []), token)),
            (nameof(KeysApi), nameof(KeysApi.GetPreKeyCountsAsync), _) => new("GET", "/v2/keys?identity=aci",
                null, 200, """{"count":21,"pqCount":10}""",
                async () => Assert.AreEqual(new PreKeyCounts(21, 10), await keys.GetPreKeyCountsAsync(ServiceIdKind.Aci, token))),
            (nameof(KeysApi), nameof(KeysApi.GetPreKeysAsync), _) => new("GET", $"/v2/keys/{AccountId}/*",
                null, 200, preKeys.Response,
                async () => Assert.AreEqual(new DeviceId(2), (await keys.GetPreKeysAsync(Destination,
                    new DeviceId(1), SealedSendAuthorization.Unrestricted, token)).Single().DeviceId), Header: "unidentified-access-key: AAAAAAAAAAAAAAAAAAAAAA==", Errors: [400, 401, 404, 429, 508]),
            (nameof(KeysApi), nameof(KeysApi.GetPreKeyAsync), _) => new("GET", $"/v2/keys/{AccountId}/2",
                null, 200, preKeys.Response,
                async () => Assert.AreEqual(5U, (await keys.GetPreKeyAsync(Destination, new DeviceId(2), token)).RegistrationId), Errors: [400, 401, 404, 429, 508]),
            (nameof(KeysApi), nameof(KeysApi.CheckRepeatedUseKeysConsistencyAsync), _) => new("POST", "/v2/keys/check",
                $$"""{"identityType":"PNI","digest":"{{preKeys.ConsistencyDigest}}"}""", 200, null,
                () => keys.CheckRepeatedUseKeysConsistencyAsync(ServiceIdKind.Pni, preKeys.Identity, preKeys.Signed, preKeys.Kem, token),
                Errors: [400, 401, 409]),
            (nameof(PaymentsApi), nameof(PaymentsApi.GetAuthorizationAsync), _) => new("GET", "/v1/payments/auth",
                null, 200, """{"username":"payment","password":"token"}""",
                async () => Assert.AreEqual("payment", (await payment.GetAuthorizationAsync(token)).Username)),
            (nameof(PaymentsApi), nameof(PaymentsApi.GetConversionsAsync), _) => new("GET", "/v1/payments/conversions",
                null, 200, """{"currencies":[{"base":"EUR","conversions":{"USD":1.1}}],"timestamp":10}""",
                async () => Assert.AreEqual(1.1, (await payment.GetConversionsAsync(token)).Currencies!.Single().Conversions["USD"])),
            (nameof(CertificateApi), nameof(CertificateApi.GetSenderCertificateAsync), _) => new("GET", "/v1/certificate/delivery?includeE164=false",
                null, 200, """{"certificate":"AQ"}""",
                async () => CollectionAssert.AreEqual(new byte[] { 1 }, await certificate.GetSenderCertificateAsync(false, token))),
            (nameof(ProfileService), nameof(ProfileService.GetProfileAsync), _) => new("GET", $"/v1/profile/{AccountId}",
                null, 200, """{"avatar":"profile/avatar","unrestrictedUnidentifiedAccess":true}""",
                async () => Assert.AreEqual("profile/avatar", (await profiles.GetProfileAsync(Destination, acceptedLanguages: "en-US",
                    cancellationToken: token)).Profile.Avatar), Header: "Accept-Language: en-US", Errors: LegacyStatusCodes),
            (nameof(ProfileService), nameof(ProfileService.CheckIdentitiesAsync), _) => new("POST", "/v1/profile/identity_check/batch",
                $$"""{"elements":[{"uuid":"{{AccountId}}","fingerprint":"{{preKeys.Fingerprint}}"}]}""", 200, $$"""{"elements":[{"uuid":"{{AccountId}}","identityKey":"{{preKeys.IdentityBytes}}"}]}""",
                async () => Assert.AreEqual(preKeys.Identity, (await profiles.CheckIdentitiesAsync(
                    new Dictionary<ServiceId, IdentityKey> { [Destination] = preKeys.Identity }, token))[Destination]), Errors: LegacyStatusCodes),
            (nameof(ProfileService), nameof(ProfileService.SetProfileAsync), _) => new("PUT", "/v1/profile",
                null, 200, """{"key":"avatar","credential":"credential","acl":"private","algorithm":"algorithm","date":"date","policy":"policy","signature":"signature"}""",
                async () => Assert.AreEqual("avatar", (await profiles.SetProfileAsync(Aci, ProfileKey,
                    new ProfileFields("test", null, null, null, true, ["badge"]), true, false, token))!.Key), Errors: [401, 403, 413, 429], Validate: json => {
                        Assert.AreEqual(ProfileKey.GetVersion(Aci).ToString(), json["version"]!.GetValue<string>());
                        Assert.IsTrue(json["avatar"]!.GetValue<bool>());
                        Assert.IsFalse(json["sameAvatar"]!.GetValue<bool>());
                        Assert.AreEqual("badge", json["badgeIds"]![0]!.GetValue<string>());
                    }),
            _ => throw new AssertFailedException($"Missing chat fixture for {type}.{endpoint}.")
        };

        uint[] errors = scenario.Errors ?? [429];
        Task server = fake.RunAsync(async (ssl, upgrade, serverToken) =>
        {
            if (useAnonymous)
                Assert.DoesNotContain("authorization:", upgrade.ToLowerInvariant());
            else
                StringAssert.Contains(upgrade, "Basic ZGV2aWNlOnNlY3JldA==");
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", serverToken);
            foreach (uint status in new[] { scenario.Success }.Concat(errors))
            {
                var message = await ServiceTransportTests.ReadRequestAsync(peer, serverToken);
                Assert.AreEqual(scenario.Method, message.Verb);
                Assert.AreEqual(scenario.Path, message.Path);
                if (scenario.Header is not null)
                    CollectionAssert.Contains(message.Headers, scenario.Header);
                bool hasBody = scenario.Body is not null || scenario.Validate is not null;
                Assert.AreEqual(hasBody, message.HasBody);
                if (hasBody)
                {
                    CollectionAssert.Contains(message.Headers, "content-type: application/json");
                    var json = JsonNode.Parse(message.Body.Span)!;
                    if (scenario.Body is not null)
                        Assert.IsTrue(JsonNode.DeepEquals(JsonNode.Parse(scenario.Body), json));
                    scenario.Validate?.Invoke(json);
                }
                string? failureBody = endpoint is nameof(AccountApi.ChangeNumberAsync) or nameof(ProfileService.GetProfileAsync)
                    or nameof(ProfileService.CheckIdentitiesAsync) ? status switch
                {
                    409 => """{"missingDevices":[3],"extraDevices":[8]}""",
                    410 => """{"staleDevices":[2]}""",
                    411 => """{"current":5,"max":5}""",
                    423 => """{"length":4,"timeRemaining":3000}""",
                    428 => """{"token":"challenge","options":["captcha"]}""",
                    _ => null
                } : null;
                await ServiceTransportTests.ReplyAsync(peer, message, status, status == scenario.Success ? scenario.Response : failureBody,
                    serverToken, "Retry-After: 6");
            }
        });

        await scenario.Invoke();
        foreach (uint status in errors)
        {
            var rejected = await Assert.ThrowsAsync<ServiceStatusException>(scenario.Invoke);
            Assert.AreEqual((int)status, rejected.StatusCode);
            Assert.AreEqual(6L, rejected.RetryAfterSeconds);
            if (endpoint == nameof(ProfileService.SetProfileAsync))
                Assert.AreEqual(status switch
                {
                    401 => ProfileUpdateFailure.Unauthorized,
                    403 => ProfileUpdateFailure.PaymentsRegion,
                    _ => ProfileUpdateFailure.RateLimited
                }, ((ProfileStatusException)rejected).Failure);
            else if (endpoint is nameof(KeysApi.GetPreKeysAsync) or nameof(KeysApi.GetPreKeyAsync))
                Assert.AreEqual(status switch
                {
                    404 => PreKeyFailure.NotFound,
                    429 => PreKeyFailure.RateLimited,
                    508 => PreKeyFailure.ServerRejected,
                    _ => PreKeyFailure.Unauthorized
                }, ((PreKeyStatusException)rejected).Failure);
            else if (endpoint == nameof(AccountApi.ChangeNumberAsync))
            {
                var failure = (AccountStatusException)rejected;
                Assert.AreEqual(status switch
                {
                    403 => AccountMutationFailure.RecoveryRejected,
                    409 => AccountMutationFailure.MismatchedDevices,
                    410 => AccountMutationFailure.StaleDevices,
                    422 => AccountMutationFailure.InvalidRequest,
                    423 => AccountMutationFailure.RegistrationLocked,
                    _ => AccountMutationFailure.RateLimited
                }, failure.Failure);
                if (status == 409)
                    Assert.AreEqual(3, failure.MismatchedDevices!.MissingDevices!.Single());
                if (status == 410)
                    Assert.AreEqual(2, failure.StaleDevices!.StaleDevices!.Single());
                if (status == 423)
                    Assert.AreEqual(3000, failure.RegistrationLock!.TimeRemaining);
            }
            else if (endpoint == nameof(AccountApi.ConfirmUsernameAsync))
                Assert.AreEqual(status switch
                {
                    409 => AccountMutationFailure.UsernameNotReserved,
                    410 => AccountMutationFailure.UsernameUnavailable,
                    422 => AccountMutationFailure.InvalidRequest,
                    _ => AccountMutationFailure.RateLimited
                }, ((AccountStatusException)rejected).Failure);
            else if (endpoint is nameof(ProfileService.GetProfileAsync) or nameof(ProfileService.CheckIdentitiesAsync))
                Assert.AreEqual(status switch
                {
                    401 or 403 => LegacyServiceFailure.Unauthorized,
                    404 => LegacyServiceFailure.NotFound,
                    409 => LegacyServiceFailure.MismatchedDevices,
                    410 => LegacyServiceFailure.StaleDevices,
                    411 => LegacyServiceFailure.DeviceLimitExceeded,
                    413 or 429 => LegacyServiceFailure.RateLimited,
                    417 => LegacyServiceFailure.ExpectationFailed,
                    423 => LegacyServiceFailure.RegistrationLocked,
                    428 => LegacyServiceFailure.ProofRequired,
                    499 => LegacyServiceFailure.ClientExpired,
                    508 => LegacyServiceFailure.ServerRejected,
                    _ => throw new AssertFailedException("No fixture for the legacy profile failure.")
                }, ((LegacyServiceStatusException)rejected).Failure);
            else if (endpoint == nameof(KeysApi.CheckRepeatedUseKeysConsistencyAsync) && status == 409)
                Assert.IsInstanceOfType<RepeatedUseKeysMismatchException>(rejected);
        }
        await server;
    }

    /// <summary>Fetches a versioned profile with optional credential issuance and anonymous authorization.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task VersionedProfile(bool credential)
    {
        using var fake = new LocalSignalWebSocket();
        using var unused = new LocalSignalWebSocket();
        await using var authenticated = ServiceTransportTests.OpenChat(unused, true);
        await using var anonymous = ServiceTransportTests.OpenChat(fake, false);
        var issuer = ServerSecretParams.Generate(new byte[32]);
        var clock = new FakeTimeProvider(DateTimeOffset.UnixEpoch);
        var api = new ProfileService(authenticated, anonymous, issuer.GetPublicParams(), clock);
        string versionPath = $"/v1/profile/{AccountId}/{ProfileKey.GetVersion(Aci)}";
        const ulong expiration = 2 * 86400;
        Task server = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            Assert.DoesNotContain("authorization:", upgrade.ToLowerInvariant());
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            var message = await ServiceTransportTests.ReadRequestAsync(peer, token);
            Assert.AreEqual("GET", message.Verb);
            Assert.IsFalse(message.HasBody);
            CollectionAssert.Contains(message.Headers, "unidentified-access-key: AAAAAAAAAAAAAAAAAAAAAA==");
            string response = """{"avatar":"profile/avatar"}""";
            if (credential)
            {
                const string query = "?credentialType=expiringProfileKey";
                StringAssert.StartsWith(message.Path, versionPath + "/");
                StringAssert.EndsWith(message.Path, query);
                string payload = message.Path[(versionPath.Length + 1)..^query.Length];
                var request = ProfileKeyCredentialRequest.Deserialize(Convert.FromHexString(payload));
                var issued = request.Issue(issuer, Aci, ProfileKey.GetCommitment(Aci), expiration, new byte[32]);
                response = $$"""{"avatar":"profile/avatar","credential":"{{Convert.ToBase64String(issued.Serialize())}}"}""";
            }
            else
                Assert.AreEqual(versionPath, message.Path);
            await ServiceTransportTests.ReplyAsync(peer, message, 200, response, token);
        });

        var profile = await api.GetProfileAsync(Destination, ProfileKey, credential, SealedSendAuthorization.Unrestricted,
            cancellationToken: fake.Token);
        Assert.AreEqual("profile/avatar", profile.Profile.Avatar);
        Assert.AreEqual(credential, profile.CredentialRequested);
        Assert.AreEqual(credential ? expiration : (ulong?)null, profile.Credential?.ExpirationTime);
        await server;
    }

    /// <summary>Separates an absent or undecodable credential from a valid response with a failed proof.</summary>
    [TestMethod]
    [DataRow("missing")]
    [DataRow("malformed bytes")]
    [DataRow("invalid base64")]
    [DataRow("wrong issuer")]
    [DataRow("unversioned")]
    public async Task LegacyProfileCredentialDisposition(string scenario)
    {
        using var remote = new LocalSignalWebSocket();
        using var unused = new LocalSignalWebSocket();
        await using var authenticated = ServiceTransportTests.OpenChat(remote, true);
        await using var anonymous = ServiceTransportTests.OpenChat(unused, false);
        var issuer = ServerSecretParams.Generate(new byte[32]);
        var api = new ProfileService(authenticated, anonymous, issuer.GetPublicParams(),
            new FakeTimeProvider(DateTimeOffset.UnixEpoch));
        Task server = remote.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            var request = await ServiceTransportTests.ReadRequestAsync(peer, token);
            const string query = "?credentialType=expiringProfileKey";
            string path = $"/v1/profile/{AccountId}";
            var body = new JsonObject { ["avatar"] = "profile/avatar" };
            if (scenario == "unversioned")
                Assert.AreEqual(path, request.Path);
            else
            {
                path += $"/{ProfileKey.GetVersion(Aci)}/";
                StringAssert.StartsWith(request.Path, path);
                StringAssert.EndsWith(request.Path, query);
                string payload = request.Path[path.Length..^query.Length];
                var credentialRequest = ProfileKeyCredentialRequest.Deserialize(Convert.FromHexString(payload));
                if (scenario == "malformed bytes")
                    body["credential"] = "AQI=";
                else if (scenario == "invalid base64")
                    body["credential"] = "**";
                else if (scenario == "wrong issuer")
                {
                    var untrusted = ServerSecretParams.Generate(Enumerable.Repeat((byte)1, 32).ToArray());
                    var issued = credentialRequest.Issue(untrusted, Aci, ProfileKey.GetCommitment(Aci), 2 * 86400, new byte[32]);
                    body["credential"] = Convert.ToBase64String(issued.Serialize());
                }
            }
            await ServiceTransportTests.ReplyAsync(peer, request, 200, body.ToJsonString(), token);
        });

        var profile = api.GetProfileAsync(Destination, scenario == "unversioned" ? null : ProfileKey,
            requestCredential: true, cancellationToken: remote.Token);
        if (scenario is "invalid base64" or "wrong issuer")
        {
            var error = await Assert.ThrowsExactlyAsync<MalformedServiceResponseException>(() => profile);
            Assert.AreEqual(scenario == "invalid base64" ? "The profile credential is not valid base64." :
                "The profile credential could not be verified.", error.Message);
        }
        else
        {
            var result = await profile;
            Assert.IsTrue(result.CredentialRequested);
            Assert.IsNull(result.Credential);
            Assert.AreEqual("profile/avatar", result.Profile.Avatar);
        }
        await server;
    }

    /// <summary>Requests a sender certificate using the path that includes the account's phone number.</summary>
    [TestMethod]
    public async Task CertificateWithPhoneNumber()
    {
        using var fake = new LocalSignalWebSocket();
        await using var chat = ServiceTransportTests.OpenChat(fake, true);
        Task server = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            StringAssert.Contains(upgrade, "Basic ZGV2aWNlOnNlY3JldA==");
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            var request = await ServiceTransportTests.ReadRequestAsync(peer, token);
            Assert.AreEqual("GET", request.Verb);
            Assert.AreEqual("/v1/certificate/delivery", request.Path);
            Assert.IsFalse(request.HasBody);
            await ServiceTransportTests.ReplyAsync(peer, request, 200, """{"certificate":"AQI="}""", token);
        });
        CollectionAssert.AreEqual(new byte[] { 1, 2 }, await new CertificateApi(chat).GetSenderCertificateAsync(true, fake.Token));
        await server;
    }

    private static async Task AvatarAsync(LocalSignalWebSocket fake, HttpClient http, ProfileService profiles, string endpoint)
    {
        var push = new PushServiceSocket(http, http, new Dictionary<uint, HttpClient> { [0] = http });
        bool upload = endpoint == nameof(ProfileService.UploadAvatarAsync);
        byte[] image = "fake avatar data"u8.ToArray();
        using var ciphertext = new MemoryStream();
        using (var cipher = new ProfileCipherOutputStream(ciphertext, ProfileKey, leaveOpen: true))
            cipher.Write(image);

        var form = new AvatarUploadAttributes
        {
            Key = "avatar", Acl = "private", Algorithm = "algorithm", Credential = "credential",
            Date = "date", Policy = "policy", Signature = "signature"
        };
        Task server = ServiceApiTests.RunHttpAsync(fake, (head, bytes) =>
        {
            Assert.DoesNotContain("authorization:", head.ToLowerInvariant());
            if (!upload)
            {
                StringAssert.StartsWith(head, "GET /profile/avatar HTTP/1.1");
                return (200, "", ciphertext.ToArray());
            }
            StringAssert.StartsWith(head, "POST / HTTP/1.1");
            StringAssert.Contains(head.ToLowerInvariant(), "content-type: multipart/form-data;");
            string multipart = Encoding.Latin1.GetString(bytes);
            Assert.DoesNotContain("fake avatar data", multipart);
            StringAssert.Contains(multipart, "name=x-amz-signature");
            int start = multipart.IndexOf("\r\n\r\n", multipart.IndexOf("name=file", StringComparison.Ordinal), StringComparison.Ordinal) + 4;
            int end = multipart.IndexOf("\r\n--", start, StringComparison.Ordinal);
            using var encrypted = new MemoryStream(bytes[start..end]);
            using var clear = new ProfileCipherInputStream(encrypted, ProfileKey);
            using var output = new MemoryStream();
            clear.CopyTo(output);
            CollectionAssert.AreEqual(image, output.ToArray());
            return (204, "", []);
        });

        if (upload)
        {
            using var input = new MemoryStream(image);
            Assert.AreEqual("avatar", await profiles.UploadAvatarAsync(new CdnUploads(push), form, ProfileKey, input, "image/png", fake.Token));
        }
        else
        {
            using var reply = await profiles.DownloadAvatarAsync(push, "profile/avatar", ProfileKey, 1000, fake.Token);
            using var output = new MemoryStream();
            await reply.CopyToAsync(output, fake.Token);
            CollectionAssert.AreEqual(image, output.ToArray());
        }
        await server;
    }

    private static KeyFixture CreateKeys()
    {
        static string Encode(byte[] data) => Convert.ToBase64String(data).TrimEnd('=');
        var identity = IdentityKeyPair.Generate();
        var signed = new SignedPreKeyRecord(10, new Timestamp(0), KeyPair.Generate(), [1]);
        var kem = KyberPreKeyRecord.Generate(KemKeyType.Kyber1024, 17, identity.PrivateKey);
        string identityBytes = Encode(identity.IdentityKey.Serialize());
        string response = JsonSerializer.Serialize(new
        {
            identityKey = identityBytes,
            devices = new[] { new
            {
                deviceId = 2,
                registrationId = 5,
                signedPreKey = new { keyId = 10, publicKey = Encode(signed.PublicKey.Serialize()), signature = "AQ" },
                pqPreKey = new { keyId = 17, publicKey = Encode(kem.PublicKey.Serialize()), signature = "Ag" }
            } }
        });
        byte[] consistencyInput =
        [
            .. identity.IdentityKey.Serialize(), 0, 0, 0, 0, 0, 0, 0, 10, .. signed.PublicKey.Serialize(),
            0, 0, 0, 0, 0, 0, 0, 17, .. kem.PublicKey.Serialize()
        ];
        return new(identity.IdentityKey, identityBytes,
            Convert.ToBase64String(SHA256.HashData(identity.IdentityKey.Serialize()).AsSpan(0, 4)), response, signed, kem,
            Encode(SHA256.HashData(consistencyInput)));
    }

    private sealed record Scenario(string Method, string Path, string? Body, uint Success, string? Response,
        Func<Task> Invoke, string? Header = null, uint[]? Errors = null, Action<JsonNode>? Validate = null);

    private sealed record KeyFixture(IdentityKey Identity, string IdentityBytes, string Fingerprint, string Response,
        SignedPreKeyRecord Signed, KyberPreKeyRecord Kem, string ConsistencyDigest);
}
