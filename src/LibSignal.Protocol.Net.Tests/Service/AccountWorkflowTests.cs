// SPDX-License-Identifier: AGPL-3.0-only
// Follows core/util-jvm/src/test/java/org/signal/core/util/crypto/DeviceNameCipherTest.kt and
// app/src/test/java/org/thoughtcrime/securesms/jobs/PreKeysSyncJobTest.kt and profiles/manage/UsernameRepositoryTest.kt
// (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.AccountKeys;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Protocol.Net.Tests.Net;
using LibSignal.Service;
using LibSignal.Service.Account;
using LibSignal.Service.Crypto;
using LibSignal.Service.Keys;
using LibSignal.Service.Link;
using LibSignal.Service.Registration;
using LibSignal.ZkGroup;
using Microsoft.Extensions.Time.Testing;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Exercises the account registration, provisioning and key maintenance workflows locally.</summary>
[TestClass]
public sealed class AccountWorkflowTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1_750_000_000);
    private static readonly Aci Aci = new(Guid.Parse("12345678-1234-1234-1234-123456789012"));
    private static readonly Pni Pni = new(Guid.Parse("87654321-4321-4321-4321-210987654321"));
    private static readonly E164 Number = E164.Parse("+12025550123");

    /// <summary>Authenticates a UTF-8 device name and rejects mismatched keys and malformed ciphertexts.</summary>
    [TestMethod]
    public void DeviceName()
    {
        var identity = IdentityKeyPair.Generate();
        byte[] name = "Mein Gerät"u8.ToArray();
        byte[] encrypted = DeviceNameCipher.Encrypt(name, identity.PublicKey);
        CollectionAssert.AreEqual(name, DeviceNameCipher.Decrypt(encrypted, identity.PrivateKey));
        Assert.IsNull(DeviceNameCipher.Decrypt(encrypted, PrivateKey.Generate()));
        var wire = LibSignal.Service.Proto.DeviceName.Parser.ParseFrom(encrypted);
        Assert.AreEqual(16, wire.SyntheticIv.Length);
        CollectionAssert.AreNotEqual(name, wire.Ciphertext.ToByteArray());
        var changed = wire.Ciphertext.ToByteArray();
        changed[0] ^= 1;
        wire.Ciphertext = ByteString.CopyFrom(changed);
        Assert.IsNull(DeviceNameCipher.Decrypt(wire.ToByteArray(), identity.PrivateKey));
        Assert.IsNull(DeviceNameCipher.Decrypt([0xff], identity.PrivateKey));
    }

    /// <summary>Decodes creation metadata sealed by official libsignal and authenticates the device and registration IDs.</summary>
    [TestMethod]
    public void LinkedDeviceMetadata()
    {
        var identity = PrivateKey.Deserialize(Enumerable.Repeat((byte)7, 32).ToArray());
        var ciphertext = ByteString.CopyFrom(Convert.FromHexString(
            "01edb7771c935e0a29b9d0ff73bad304f138f4e84757bb0cb98442f2cdd344602499c489c1936e247d0145d810efb2c40c69679b4c76187c70"));
        var name = ByteString.CopyFrom(DeviceNameCipher.Encrypt("desktop"u8, identity.GetPublicKey()));
        var device = new LinkedDevice(new DeviceId(2), name, Timestamp.FromDateTimeOffset(Now), 42, ciphertext);
        var decoded = LinkedDeviceDetails.Decode(device, identity);
        Assert.AreEqual("desktop", decoded.Name);
        Assert.AreEqual(Now.ToUnixTimeMilliseconds(), decoded.CreatedAtMilliseconds);
        Assert.IsNull(LinkedDeviceDetails.Decode(device with { RegistrationId = 43 }, identity).CreatedAtMilliseconds);
        Assert.IsNull(LinkedDeviceDetails.Decode(device with { Id = new DeviceId(3) }, identity).CreatedAtMilliseconds);
        Assert.IsNull(LinkedDeviceDetails.Decode(device, PrivateKey.Generate()).CreatedAtMilliseconds);
        var legacy = new WaitForLinkedDeviceResponse(2, name.ToBase64(), Now.ToUnixTimeMilliseconds(), 42, ciphertext.ToBase64());
        Assert.AreEqual(decoded, LinkedDeviceDetails.Decode(legacy, identity));
    }

    /// <summary>Decodes a shareable username link using the specified entropy and network-order handle.</summary>
    [TestMethod]
    public void UsernameLinkUrl()
    {
        var handle = Guid.Parse("429c14e5-5a47-4433-9fa5-fd93f1ba4411");
        var entropy = ByteString.CopyFrom(Enumerable.Repeat((byte)252, 32).ToArray());
        var link = new UsernameLinkComponents(handle, entropy);
        string url = link.ToUrl();
        Assert.AreEqual(link, UsernameLinkComponents.Parse(url));
        Assert.AreEqual(link, UsernameLinkComponents.Parse("Add me: " + url));
        Assert.AreEqual(link, UsernameLinkComponents.Parse(url + " thanks"));
        Assert.AreEqual(link, UsernameLinkComponents.Parse(url + "?x=1"));
        Assert.AreEqual(link, UsernameLinkComponents.Parse(url.Replace("https://", "http://")));
        Assert.AreEqual(link, UsernameLinkComponents.Parse(url.Replace("signal.me", "signal-me")));
        Assert.AreEqual(link, UsernameLinkComponents.Parse(url[8..].Replace("/#eu/", "#eu/")));
        Assert.IsNull(UsernameLinkComponents.Parse(url.Replace("signal.me", "signal.me.invalid")));
        Assert.IsNull(UsernameLinkComponents.Parse(url[..^1]));
        Assert.IsNull(UsernameLinkComponents.Parse(url[..^1] + "!"));
        Assert.IsNull(UsernameLinkComponents.Parse("https://signal.me/#eu/A"));
        Assert.AreEqual(handle, new Guid(Convert.FromBase64String(url[22..].Replace('-', '+').Replace('_', '/')).AsSpan(32),
            bigEndian: true));
    }

    /// <summary>Checks username consistency only after a linked device has received its first storage sync.</summary>
    [TestMethod]
    [DataRow(false, 0L, true)]
    [DataRow(true, 0L, false)]
    [DataRow(true, 1000L, true)]
    public void UsernameConsistencyEligibility(bool linked, long lastSync, bool eligible) =>
        Assert.AreEqual(eligible, SignalServiceAccountManager.CanCheckUsernameConsistency(linked, lastSync));

    /// <summary>Requires three consecutive mismatches and resets the counter after successful validation.</summary>
    [TestMethod]
    [DataRow(UsernameConsistencyStatus.LinkMismatch)]
    [DataRow(UsernameConsistencyStatus.UsernameAndLinkMismatch)]
    public void ConfirmsPersistentUsernameMismatch(UsernameConsistencyStatus mismatch)
    {
        var state = new UsernameConsistency();
        state = state.Observe(mismatch).Observe(mismatch);
        Assert.AreEqual(UsernameConsistencyStatus.InSync, state.Status);
        Assert.AreEqual(2, state.ConsecutiveMismatches);
        Assert.AreEqual(new UsernameConsistency(), state.Observe(UsernameConsistencyStatus.InSync));
        Assert.AreEqual(new UsernameConsistency(mismatch, 0), state.Observe(mismatch));
    }

    /// <summary>Claims a secondary device from an authenticated legacy envelope and installs its local stores.</summary>
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task ProvisionAndClaimSecondary(bool withPhone)
    {
        var identity = IdentityKeyPair.Generate();
        var phone = withPhone ? IdentityKeyPair.Generate() : null;
        var alice = new ProvisioningAccount(Aci, identity, new ProfileKey(new byte[32]), withPhone ? Pni : null,
            phone, withPhone ? Number : null, false, AccountEntropyPool.Generate(), new BackupKey(new byte[32]),
            AuthCredentialSalt: withPhone ? null : ByteString.CopyFrom(new byte[16]));
        var secondary = SecondaryProvisioningCipher.Generate();
        byte[] encrypted = PrimaryProvisioningCipher.Encrypt(secondary.GetPublicKey(), alice.ToMessage("verification"));
        var prepared = PreparedDeviceLink.FromMessage(secondary.DecryptProvisionEnvelope(encrypted), new FakeTimeProvider(Now));
        Assert.AreEqual(Aci, prepared.Account.Aci);
        Assert.AreEqual(alice.Pni, prepared.Account.Pni);
        Assert.AreEqual(identity.IdentityKey, prepared.Aci.Identity.IdentityKey);
        Assert.AreEqual(phone?.IdentityKey, prepared.Pni?.Identity.IdentityKey);
        Assert.AreEqual(alice.Entropy!.ToString(), prepared.Account.Entropy!.ToString());

        using var fake = new LocalSignalWebSocket();
        using HttpClient client = ServiceApiTests.CreateHttpClient(fake);
        var api = LocalRegistration(client);
        var response = ServiceApiTests.RunHttpAsync(fake, (header, body) =>
        {
            StringAssert.StartsWith(header, "PUT /v1/devices/link HTTP/1.1");
            StringAssert.Contains(header, "Authorization: " + SignalCredentials.BasicAuthorization(Aci.ToString(), prepared.Password));
            var json = JsonNode.Parse(body)!;
            Assert.AreEqual("verification", json["verificationCode"]!.GetValue<string>());
            var attributes = json["accountAttributes"]!;
            var encryptedName = Convert.FromBase64String(attributes["name"]!.GetValue<string>());
            Assert.AreEqual("desktop", Encoding.UTF8.GetString(DeviceNameCipher.Decrypt(encryptedName, identity.PrivateKey)!));
            Assert.AreEqual(withPhone, json.AsObject().ContainsKey("pniSignedPreKey"));
            Assert.AreEqual(withPhone, attributes.AsObject().ContainsKey("pniRegistrationId"));
            return (200, "", """{"deviceId":4}"""u8.ToArray());
        });
        Assert.AreEqual(new DeviceId(4), await prepared.RegisterAsync(api, "desktop", true, cancellationToken: fake.Token));
        await response;

        var metadata = new InMemoryPreKeyRefreshStateStore();
        var stores = await prepared.CreateStoresAsync(metadata);
        Assert.IsTrue(stores.IsMultiDevice);
        var saved = await metadata.LoadAsync(Aci.ToServiceId());
        Assert.AreEqual(prepared.Aci.SignedPreKey.Id, saved!.ActiveSignedEc);
        Assert.AreEqual(prepared.Aci.LastResortPreKey.PublicKey,
            (await stores.AciStore.GetKyberPreKeyAsync(saved.ActiveLastResort!.Value)).PublicKey);
        if (withPhone)
            Assert.AreEqual(phone!.IdentityKey, (await stores.Get(Pni.ToServiceId()).GetIdentityKeyPairAsync()).IdentityKey);
        else
            Assert.IsNull(stores.PniStore);
    }

    /// <summary>Completes a local registration session through captcha, code request, verification and key installation.</summary>
    [TestMethod]
    public async Task RegistersVerifiedPhoneSession()
    {
        using var fake = new LocalSignalWebSocket();
        using HttpClient client = ServiceApiTests.CreateHttpClient(fake);
        var api = LocalRegistration(client);
        const string sessionPath = "/v1/verification/session";
        const string json = """{"id":"sample","allowedToRequestCode":true,"verified":false}""";
        const string verified = """{"id":"sample","allowedToRequestCode":true,"verified":true}""";
        var create = Reply("POST " + sessionPath, "number", Number.ToString(), json);
        var session = await ServiceRegistrationSession.StartAsync(api, Number, cancellationToken: fake.Token);
        await create;
        var prepared = PreparedPhoneRegistration.Generate(new FakeTimeProvider(Now));
        var attributes = new RegistrationAccountAttributesV2(0, true, false, DiscoverableByPhoneNumber: true);
        await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => session.RegisterAsync(prepared, attributes));

        var challenge = Reply("PATCH " + sessionPath + "/sample", "captcha", "challenge-proof", json);
        await session.SubmitChallengeAsync(captcha: "challenge-proof", cancellationToken: fake.Token);
        await challenge;
        var code = Reply("POST " + sessionPath + "/sample/code", "transport", "sms", json);
        await session.RequestCodeAsync(VerificationTransport.Sms, cancellationToken: fake.Token);
        await code;
        var verify = Reply("PUT " + sessionPath + "/sample/code", "code", "123456", verified);
        await session.VerifyCodeAsync("123456", fake.Token);
        await verify;

        var register = ServiceApiTests.RunHttpAsync(fake, (head, body) =>
        {
            StringAssert.StartsWith(head, "POST /v1/registration HTTP/1.1");
            StringAssert.Contains(head, "Authorization: " + SignalCredentials.BasicAuthorization(Number.ToString(), prepared.Password));
            var wire = JsonNode.Parse(body)!;
            Assert.AreEqual("sample", wire["sessionId"]!.GetValue<string>());
            Assert.AreEqual(prepared.Aci.RegistrationId, wire["accountAttributes"]!["registrationId"]!.GetValue<uint>());
            Assert.AreEqual(prepared.Pni.RegistrationId, wire["accountAttributes"]!["pniRegistrationId"]!.GetValue<uint>());
            Assert.AreEqual(prepared.Aci.SignedPreKey.Id, wire["aciSignedPreKey"]!["keyId"]!.GetValue<uint>());
            return (200, "", Encoding.UTF8.GetBytes($$"""{"uuid":"{{Aci}}","pni":"{{Pni.Uuid:D}}","number":"{{Number}}"}"""));
        });
        var result = await session.RegisterAsync(prepared, attributes, cancellationToken: fake.Token);
        await register;
        var stores = await prepared.CreateStoresAsync(result);
        Assert.AreEqual(Aci, stores.Aci);
        Assert.AreEqual(Pni, stores.Pni);
        Assert.AreEqual(prepared.Pni.RegistrationId, await stores.PniStore!.GetLocalRegistrationIdAsync());

        Task Reply(string request, string field, string expected, string response) => ServiceApiTests.RunHttpAsync(fake, (head, body) =>
        {
            StringAssert.StartsWith(head, request + " HTTP/1.1");
            Assert.DoesNotContain("authorization:", head.ToLowerInvariant());
            Assert.AreEqual(expected, JsonNode.Parse(body)![field]!.GetValue<string>());
            return (200, "", Encoding.UTF8.GetBytes(response));
        });
    }

    /// <summary>Starts a fresh session only after the saved verification session expires.</summary>
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task RestartsExpiredRegistrationSession(bool expired)
    {
        using var fake = new LocalSignalWebSocket();
        using var http = ServiceApiTests.CreateHttpClient(fake);
        var api = LocalRegistration(http);
        var reply = ServiceApiTests.RunHttpAsync(fake, (head, _) =>
        {
            StringAssert.StartsWith(head, "GET /v1/verification/session/saved HTTP/1.1");
            return expired ? (404, "", Array.Empty<byte>()) :
                (200, "", """{"id":"saved","allowedToRequestCode":true,"verified":false}"""u8.ToArray());
        });
        var task = ServiceRegistrationSession.StartOrResumeAsync(api, Number, "saved", Number,
            pushToken: "push", mcc: "310", mnc: "260", cancellationToken: fake.Token);
        await reply;
        if (expired)
        {
            await ServiceApiTests.RunHttpAsync(fake, (head, body) =>
            {
                StringAssert.StartsWith(head, "POST /v1/verification/session HTTP/1.1");
                var json = JsonNode.Parse(body)!;
                Assert.AreEqual("push", json["pushToken"]!.GetValue<string>());
                Assert.AreEqual("310", json["mcc"]!.GetValue<string>());
                Assert.AreEqual("260", json["mnc"]!.GetValue<string>());
                return (200, "", """{"id":"new","allowedToRequestCode":true,"verified":false}"""u8.ToArray());
            });
        }
        Assert.AreEqual(expired ? "new" : "saved", (await task).State.Metadata.Id);
    }

    /// <summary>Submits registration recovery and a restored registration lock with the prepared device keys.</summary>
    [TestMethod]
    public async Task RegistersWithRecoveryPassword()
    {
        using var fake = new LocalSignalWebSocket();
        using var http = ServiceApiTests.CreateHttpClient(fake);
        var prepared = PreparedPhoneRegistration.Generate();
        var key = new SvrKey(new byte[32]);
        var exchange = ServiceApiTests.RunHttpAsync(fake, (head, body) =>
        {
            StringAssert.StartsWith(head, "POST /v1/registration HTTP/1.1");
            var json = JsonNode.Parse(body)!;
            Assert.AreEqual("recovery", json["recoveryPassword"]!.GetValue<string>());
            Assert.IsNull(json["sessionId"]);
            Assert.AreEqual(Convert.ToHexStringLower(key.DeriveRegistrationLock()),
                json["accountAttributes"]!["registrationLock"]!.GetValue<string>());
            Assert.AreEqual(prepared.Aci.RegistrationId, json["accountAttributes"]!["registrationId"]!.GetValue<uint>());
            return (200, "", Encoding.UTF8.GetBytes($$"""{"uuid":"{{Aci}}","pni":"{{Pni.Uuid:D}}","number":"{{Number}}"}"""));
        });
        var result = await prepared.RegisterWithRecoveryAsync(LocalRegistration(http), Number, "recovery",
            new RegistrationAccountAttributesV2(0, true, false, DiscoverableByPhoneNumber: true), key,
            cancellationToken: fake.Token);
        await exchange;
        Assert.AreEqual(Aci.Uuid, result.Aci);
    }

    /// <summary>Rotates repeated-use keys after two days and replenishes a low one-time count independently.</summary>
    [TestMethod]
    public async Task PreKeyRefreshPolicy()
    {
        var clock = new FakeTimeProvider(Now);
        var identity = PreparedDeviceIdentity.Generate(timeProvider: clock);
        var account = new InMemorySignalServiceAccountDataStore(identity.Identity, identity.RegistrationId);
        await identity.InstallAsync(account);
        var stores = new InMemorySignalServiceDataStore(Aci, account);
        var metadata = new InMemoryPreKeyRefreshStateStore();
        await metadata.SaveAsync(Aci.ToServiceId(), identity.CreateRegisteredPreKeyState());
        var transport = new PreKeyTransport { Counts = new PreKeyCounts(10, 9) };
        var refresh = new PreKeyRefreshService(transport, metadata, clock);
        await refresh.RefreshAsync(stores);
        var refill = transport.Uploads.Single();
        Assert.IsNull(refill.SignedPreKey);
        Assert.IsNull(refill.LastResortKyberPreKey);
        Assert.IsNull(refill.OneTimeEcPreKeys);
        Assert.HasCount(100, refill.OneTimeKyberPreKeys!);
        Assert.IsFalse(await refresh.IsRotationRequiredBeforeSendingAsync(Aci.ToServiceId()));
        clock.Advance(TimeSpan.FromDays(2));
        transport.Counts = new PreKeyCounts(10, 10);
        await refresh.RefreshAsync(stores);
        Assert.HasCount(3, transport.Uploads);
        Assert.IsNotNull(transport.Uploads[1].SignedPreKey);
        var lastResort = transport.Uploads[2].LastResortKyberPreKey;
        Assert.IsNotNull(lastResort);
        Assert.AreEqual(clock.GetUtcNow(), lastResort.Timestamp.ToDateTimeOffset());
        clock.Advance(TimeSpan.FromDays(14));
        Assert.IsTrue(await refresh.IsRotationRequiredBeforeSendingAsync(Aci.ToServiceId()));
    }

    /// <summary>Reserves unique IDs before uploading and retains the private keys after an ambiguous failure.</summary>
    [TestMethod]
    public async Task FailedUploadDoesNotReuseIds()
    {
        var identity = IdentityKeyPair.Generate();
        var account = new InMemorySignalServiceAccountDataStore(identity, 23);
        var stores = new InMemorySignalServiceDataStore(Aci, account);
        var metadata = new InMemoryPreKeyRefreshStateStore();
        var transport = new PreKeyTransport { RejectUpload = value => value.SignedPreKey is not null };
        var refresh = new PreKeyRefreshService(transport, metadata, new FakeTimeProvider(Now));
        await Assert.ThrowsExactlyAsync<IOException>(() => refresh.RefreshAsync(stores));
        var rejected = transport.Uploads.Last();
        Assert.IsNotNull(await account.GetSignedPreKeyAsync(rejected.SignedPreKey!.Id));
        Assert.IsNull((await metadata.LoadAsync(Aci.ToServiceId()))!.ActiveSignedEc);
        transport.Uploads.Clear();
        transport.RejectUpload = null;
        await refresh.RefreshAsync(stores);
        var accepted = transport.Uploads.Single(value => value.SignedPreKey is not null);
        Assert.AreNotEqual(rejected.SignedPreKey.Id, accepted.SignedPreKey!.Id);
        Assert.HasCount(2, await account.LoadLastResortKyberPreKeysAsync());
        Assert.AreEqual(accepted.SignedPreKey.Id, (await metadata.LoadAsync(Aci.ToServiceId()))!.ActiveSignedEc);
    }

    /// <summary>Rotates both repeated-use keys after an unmapped consistency status.</summary>
    [TestMethod]
    [DataRow(422, true)]
    [DataRow(429, true)]
    [DataRow(503, false)]
    public async Task ForcedRefreshRotatesAfterUnmappedConsistencyStatus(int status, bool inconsistent)
    {
        var clock = new FakeTimeProvider(Now);
        var identity = PreparedDeviceIdentity.Generate(timeProvider: clock);
        var account = new InMemorySignalServiceAccountDataStore(identity.Identity, identity.RegistrationId);
        await identity.InstallAsync(account);
        var metadata = new InMemoryPreKeyRefreshStateStore();
        var original = identity.CreateRegisteredPreKeyState();
        await metadata.SaveAsync(Aci.ToServiceId(), original);
        var transport = new PreKeyTransport { Counts = new(100, 100), UnknownStatus = status };
        var service = new PreKeyRefreshService(transport, metadata, clock);
        var stores = new InMemorySignalServiceDataStore(Aci, account);
        if (inconsistent)
        {
            await service.RefreshAsync(stores, force: true);
            CollectionAssert.AreEqual(new[] { "ec", "kem", "signed", "last" }, transport.Uploads.Select(UploadKind).ToArray());
        }
        else
        {
            var failure = await Assert.ThrowsExactlyAsync<ServiceStatusException>(() => service.RefreshAsync(stores, force: true));
            Assert.AreEqual(status, failure.StatusCode);
            Assert.IsEmpty(transport.Uploads);
        }
        var refreshed = (await metadata.LoadAsync(Aci.ToServiceId()))!;
        Assert.AreEqual(inconsistent, original.ActiveSignedEc != refreshed.ActiveSignedEc);
        Assert.AreEqual(inconsistent, original.ActiveLastResort != refreshed.ActiveLastResort);
    }

    /// <summary>Exercises the upstream force flag, recent refresh gate, consistency mismatch and partial upload cases.</summary>
    [TestMethod]
    [DataRow("force-pni", false, true)]
    [DataRow("signed-failure", false, true)]
    [DataRow("count-failure", false, true)]
    [DataRow("kem-failure", false, true)]
    [DataRow("last-resort-failure", false, true)]
    [DataRow("aci-mismatch", true, false)]
    [DataRow("no-force", false, false)]
    [DataRow("pni-override", true, true)]
    [DataRow("consistent-recent", true, false)]
    public async Task ForcedPreKeyRefresh(string scenario, bool force, bool forcePni)
    {
        var clock = new FakeTimeProvider(Now);
        var aci = PreparedDeviceIdentity.Generate(timeProvider: clock);
        var pni = PreparedDeviceIdentity.Generate(timeProvider: clock);
        var aciStore = new InMemorySignalServiceAccountDataStore(aci.Identity, aci.RegistrationId);
        var pniStore = new InMemorySignalServiceAccountDataStore(pni.Identity, pni.RegistrationId);
        await aci.InstallAsync(aciStore);
        await pni.InstallAsync(pniStore);
        var stores = new InMemorySignalServiceDataStore(Aci, aciStore, Pni, pniStore);
        var metadata = new InMemoryPreKeyRefreshStateStore();
        var aciId = Aci.ToServiceId();
        var pniId = Pni.ToServiceId();
        var aciState = aci.CreateRegisteredPreKeyState() with { LastForcedRotation = Now.AddMinutes(-1) };
        var pniState = pni.CreateRegisteredPreKeyState();
        await metadata.SaveAsync(aciId, aciState);
        await metadata.SaveAsync(pniId, pniState);
        var transport = new PreKeyTransport
        {
            Counts = new PreKeyCounts(100, 100),
            CountsFailure = scenario == "count-failure" ? ServiceIdKind.Pni : null,
            Mismatch = scenario == "aci-mismatch" ? ServiceIdKind.Aci : null,
            RejectUpload = scenario switch
            {
                "kem-failure" => value => value.OneTimeKyberPreKeys is not null,
                "signed-failure" => value => value.SignedPreKey is not null,
                "last-resort-failure" => value => value.LastResortKyberPreKey is not null,
                _ => null
            }
        };
        var refresh = new PreKeyRefreshService(transport, metadata, clock);
        bool fails = scenario.EndsWith("-failure", StringComparison.Ordinal);
        if (fails)
            await Assert.ThrowsExactlyAsync<IOException>(() => refresh.RefreshAsync(stores, force, forcePni));
        else
            await refresh.RefreshAsync(stores, force, forcePni);

        var finalAci = (await metadata.LoadAsync(aciId))!;
        var finalPni = (await metadata.LoadAsync(pniId))!;
        Assert.AreEqual(fails && forcePni, finalAci.PendingPniRotation);
        Assert.AreEqual(fails ? (DateTimeOffset?)null : Now, finalAci.LastFullRefresh);
        Assert.AreEqual(!fails && (forcePni || scenario == "aci-mismatch") ? Now : aciState.LastForcedRotation,
            finalAci.LastForcedRotation);
        Assert.AreEqual(scenario != "aci-mismatch", finalAci.ActiveSignedEc == aciState.ActiveSignedEc);
        Assert.AreEqual(scenario is not ("force-pni" or "aci-mismatch" or "pni-override" or "last-resort-failure"),
            finalPni.ActiveSignedEc == pniState.ActiveSignedEc);
        Assert.AreEqual(scenario is not ("force-pni" or "aci-mismatch" or "pni-override"),
            finalPni.ActiveLastResort == pniState.ActiveLastResort);

        var uploaded = transport.Uploads.Select(value => $"{value.Identity}:{UploadKind(value)}").ToArray();
        string[] fullPni = ["Pni:ec", "Pni:kem", "Pni:signed", "Pni:last"];
        string[] expected = scenario switch
        {
            "force-pni" or "pni-override" or "last-resort-failure" => fullPni,
            "signed-failure" => fullPni[..3],
            "kem-failure" => fullPni[..2],
            "aci-mismatch" => ["Aci:ec", "Aci:kem", "Aci:signed", "Aci:last", .. fullPni],
            _ => []
        };
        CollectionAssert.AreEqual(expected, uploaded);
        ServiceIdKind[] checks = scenario switch
        {
            "aci-mismatch" => [ServiceIdKind.Aci],
            "pni-override" or "consistent-recent" => [ServiceIdKind.Aci, ServiceIdKind.Pni],
            _ => []
        };
        CollectionAssert.AreEqual(checks, transport.ConsistencyChecks.ToArray());
        if (scenario == "count-failure")
        {
            Assert.AreEqual(aciState with { PendingPniRotation = true }, finalAci);
            Assert.AreEqual(pniState, finalPni);
        }
        if (scenario == "last-resort-failure")
        {
            transport.RejectUpload = null;
            transport.Uploads.Clear();
            await refresh.RefreshAsync(stores);
            CollectionAssert.AreEqual(fullPni, transport.Uploads.Select(value => $"{value.Identity}:{UploadKind(value)}").ToArray());
            Assert.IsFalse((await metadata.LoadAsync(aciId))!.PendingPniRotation);
        }
    }

    private static string UploadKind(PreKeyUpload value) => value switch
    {
        { OneTimeEcPreKeys: not null } => "ec",
        { OneTimeKyberPreKeys: not null } => "kem",
        { SignedPreKey: not null } => "signed",
        { LastResortKyberPreKey: not null } => "last",
        _ => throw new AssertFailedException("Expected a prekey set.")
    };

    private static RegistrationApiV2 LocalRegistration(HttpClient client) => new(
        new PushServiceSocket(client, client, new Dictionary<uint, HttpClient>()), new FakeTimeProvider(Now));

    private sealed class PreKeyTransport : IServicePreKeyUpload
    {
        internal List<PreKeyUpload> Uploads { get; } = [];
        internal PreKeyCounts Counts { get; set; } = new(0, 0);
        internal Func<PreKeyUpload, bool>? RejectUpload { get; set; }
        internal ServiceIdKind? CountsFailure { get; init; }
        internal ServiceIdKind? Mismatch { get; init; }
        internal int? UnknownStatus { get; init; }
        internal List<ServiceIdKind> ConsistencyChecks { get; } = [];

        public Task SetPreKeysAsync(PreKeyUpload upload, CancellationToken cancellationToken = default)
        {
            Uploads.Add(upload);
            return RejectUpload?.Invoke(upload) == true ? Task.FromException(new IOException("Simulated upload failure.")) : Task.CompletedTask;
        }

        public Task<PreKeyCounts> GetPreKeyCountsAsync(ServiceIdKind identity, CancellationToken cancellationToken = default) =>
            identity == CountsFailure ? Task.FromException<PreKeyCounts>(new IOException("Simulated count failure.")) : Task.FromResult(Counts);

        public Task CheckRepeatedUseKeysConsistencyAsync(ServiceIdKind identityType, IdentityKey identity, SignedPreKeyRecord signedPreKey,
            KyberPreKeyRecord lastResortPreKey, CancellationToken cancellationToken = default)
        {
            ConsistencyChecks.Add(identityType);
            if (UnknownStatus is { } status)
                return Task.FromException(new ServiceStatusException(new ChatResponse(status, null, [], null)));
            return identityType == Mismatch
                ? Task.FromException(new RepeatedUseKeysMismatchException(new ChatResponse(409, null, [], null)))
                : Task.CompletedTask;
        }
    }
}
