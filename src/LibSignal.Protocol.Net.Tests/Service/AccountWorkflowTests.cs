// SPDX-License-Identifier: AGPL-3.0-only
// Follows core/util-jvm/src/test/java/org/signal/core/util/crypto/DeviceNameCipherTest.kt and
// app/src/test/java/org/thoughtcrime/securesms/jobs/PreKeysSyncJobTest.kt (Signal-Android v8.40.2).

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
        var rotation = transport.Uploads.Last();
        Assert.IsNotNull(rotation.SignedPreKey);
        Assert.IsNotNull(rotation.LastResortKyberPreKey);
        Assert.IsNull(rotation.OneTimeEcPreKeys);
        Assert.IsNull(rotation.OneTimeKyberPreKeys);
        Assert.AreEqual(clock.GetUtcNow(), rotation.LastResortKyberPreKey.Timestamp.ToDateTimeOffset());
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
        var transport = new PreKeyTransport { RejectUpload = true };
        var refresh = new PreKeyRefreshService(transport, metadata, new FakeTimeProvider(Now));
        await Assert.ThrowsExactlyAsync<IOException>(() => refresh.RefreshAsync(stores));
        var rejected = transport.Uploads.Single();
        Assert.IsNotNull(await account.GetSignedPreKeyAsync(rejected.SignedPreKey!.Id));
        Assert.IsNull((await metadata.LoadAsync(Aci.ToServiceId()))!.ActiveSignedEc);
        transport.RejectUpload = false;
        await refresh.RefreshAsync(stores);
        var accepted = transport.Uploads.Last();
        Assert.AreNotEqual(rejected.SignedPreKey.Id, accepted.SignedPreKey!.Id);
        Assert.AreNotEqual(rejected.LastResortKyberPreKey!.Id, accepted.LastResortKyberPreKey!.Id);
        Assert.AreEqual(accepted.SignedPreKey.Id, (await metadata.LoadAsync(Aci.ToServiceId()))!.ActiveSignedEc);
    }

    private static RegistrationApiV2 LocalRegistration(HttpClient client) => new(
        new PushServiceSocket(client, client, new Dictionary<uint, HttpClient>()), new FakeTimeProvider(Now));

    private sealed class PreKeyTransport : IServicePreKeyUpload
    {
        internal List<PreKeyUpload> Uploads { get; } = [];
        internal PreKeyCounts Counts { get; set; } = new(0, 0);
        internal bool RejectUpload { get; set; }

        public Task SetPreKeysAsync(PreKeyUpload upload, CancellationToken cancellationToken = default)
        {
            Uploads.Add(upload);
            return RejectUpload ? Task.FromException(new IOException("Simulated upload failure.")) : Task.CompletedTask;
        }

        public Task<PreKeyCounts> GetPreKeyCountsAsync(ServiceIdKind identity, CancellationToken cancellationToken = default) =>
            Task.FromResult(Counts);

        public Task CheckRepeatedUseKeysConsistencyAsync(ServiceIdKind identityType, IdentityKey identity, SignedPreKeyRecord signedPreKey,
            KyberPreKeyRecord lastResortPreKey, CancellationToken cancellationToken = default) => Task.CompletedTask;
    }
}
