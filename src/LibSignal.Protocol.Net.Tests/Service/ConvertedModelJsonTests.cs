// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/test/java/org/whispersystems/signalservice/api/json/ConvertedModelJsonTest.kt
// (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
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
using LibSignal.Service.Keys;
using LibSignal.Service.Payments;
using LibSignal.Service.Profiles;
using LibSignal.Service.Registration;
using LibSignal.ZkGroup;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Checks the pinned Android JSON field names, value encodings and optional metadata.</summary>
[TestClass]
public sealed class ConvertedModelJsonTests
{
    private const string AccountId = "3f0d3b5e-0b2c-4e1e-9c1b-2a9a8f3f3d10";

    /// <summary>Serializes all four prekey sets and decodes each key in the server's bundle.</summary>
    [TestMethod]
    public async Task LegacyPreKeyJson()
    {
        var ec = KeyPair.Generate();
        var kem = KemKeyPair.Generate(KemKeyType.Kyber1024);
        var identity = new IdentityKey(ec.PublicKey);
        byte[] signature = [1, 2, 3, 4, 5];
        string ecPublic = Encode(ec.PublicKey.Serialize());
        string kemPublic = Encode(kem.PublicKey.Serialize());
        string identityEncoded = Encode(identity.Serialize());
        const string signatureEncoded = "AQIDBAU";
        const string keysPath = "/v2/keys/" + AccountId + "/*";

        using var fake = new LocalSignalWebSocket();
        await using var authenticated = ServiceTransportTests.OpenChat(fake, true);
        var api = new KeysApi(authenticated, authenticated);
        Task server = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            var write = await ServiceTransportTests.ReadRequestAsync(peer, token);
            Assert.AreEqual("PUT", write.Verb);
            Assert.AreEqual("/v2/keys?identity=aci", write.Path);
            AssertJson($$"""
                {"signedPreKey":{"keyId":2,"publicKey":"{{ecPublic}}","signature":"{{signatureEncoded}}"},"preKeys":[{"keyId":1,"publicKey":"{{ecPublic}}"}],"pqLastResortPreKey":{"keyId":3,"publicKey":"{{kemPublic}}","signature":"{{signatureEncoded}}"},"pqPreKeys":[{"keyId":4,"publicKey":"{{kemPublic}}","signature":"{{signatureEncoded}}"}]}
                """, write.Body.ToStringUtf8());
            await ServiceTransportTests.ReplyAsync(peer, write, 204, null, token);
            var read = await ServiceTransportTests.ReadRequestAsync(peer, token);
            Assert.AreEqual("GET", read.Verb);
            Assert.AreEqual(keysPath, read.Path);
            await ServiceTransportTests.ReplyAsync(peer, read, 200, $$$"""
                {"identityKey":"{{{identityEncoded}}}","devices":[{"deviceId":1,"registrationId":1234,"signedPreKey":{"keyId":2,"publicKey":"{{{ecPublic}}}","signature":"{{{signatureEncoded}}}"},"preKey":{"keyId":1,"publicKey":"{{{ecPublic}}}"},"pqPreKey":{"keyId":3,"publicKey":"{{{kemPublic}}}","signature":"{{{signatureEncoded}}}"}}]}
                """, token);
        });
        await api.SetPreKeysAsync(new PreKeyUpload(ServiceIdKind.Aci,
            new SignedPreKeyRecord(2, new Timestamp(0), ec, signature), [new PreKeyRecord(1, ec)],
            new KyberPreKeyRecord(3, new Timestamp(0), kem, signature), [new KyberPreKeyRecord(4, new Timestamp(0), kem, signature)]),
            fake.Token);
        var bundles = await api.GetPreKeysAsync(ServiceId.Parse(AccountId)!.Value, new DeviceId(1), cancellationToken: fake.Token);
        var result = bundles.Single();
        Assert.AreEqual(identity, result.IdentityKey);
        Assert.AreEqual(new DeviceId(1), result.DeviceId);
        Assert.AreEqual(1234u, result.RegistrationId);
        Assert.AreEqual(ec.PublicKey, result.PreKey!.Value.Key);
        CollectionAssert.AreEqual(signature, result.SignedPreKeySignature.ToArray());
        CollectionAssert.AreEqual(kem.PublicKey.Serialize(), result.KyberPreKey.Serialize());
        await server;
    }

    /// <summary>Pins the populated number-change JSON and unpadded public key and signature fields.</summary>
    [TestMethod]
    public void NumberChangeJson()
    {
        var ec = KeyPair.Generate();
        var kem = KemKeyPair.Generate(KemKeyType.Kyber1024);
        var identity = new IdentityKey(ec.PublicKey);
        byte[] signature = [1, 2, 3, 4, 5];
        var request = new ChangePhoneNumberRequest(E164.Parse("+15551234567"), identity,
            [new ChatDeviceMessage(ChatEnvelopeType.DoubleRatchet, new DeviceId(2), 3, "content"u8.ToArray())],
            new Dictionary<string, SignedPreKeyRecord> { ["1"] = new(1, new Timestamp(0), ec, signature) },
            new Dictionary<string, KyberPreKeyRecord> { ["1"] = new(2, new Timestamp(0), kem, signature) },
            new Dictionary<string, uint> { ["1"] = 1234 }, "session", "recovery", "reglock");
        AssertJson($$$"""
            {"sessionId":"session","recoveryPassword":"recovery","number":"+15551234567","reglock":"reglock","pniIdentityKey":"{{{Encode(identity.Serialize())}}}","deviceMessages":[{"type":1,"destinationDeviceId":2,"destinationRegistrationId":3,"content":"Y29udGVudA=="}],"devicePniSignedPrekeys":{"1":{"keyId":1,"publicKey":"{{{Encode(ec.PublicKey.Serialize())}}}","signature":"AQIDBAU"}},"devicePniPqLastResortPrekeys":{"1":{"keyId":2,"publicKey":"{{{Encode(kem.PublicKey.Serialize())}}}","signature":"AQIDBAU"}},"pniRegistrationIds":{"1":1234}}
            """, JsonSerializer.Serialize(request.ToWire(), ServiceResponseMapper.JsonOptions));
    }

    /// <summary>Preserves the profile identifier, encrypted payment bytes, capabilities and badge metadata.</summary>
    [TestMethod]
    public void ProfileJson()
    {
        var profile = ServiceResponseMapper.ReadJson<SignalServiceProfile>(Encoding.UTF8.GetBytes($$"""
            {"identityKey":"identity","name":"name","about":"about","aboutEmoji":"emoji","paymentAddress":"AQIDBA==","avatar":"avatar","unidentifiedAccess":"access","unrestrictedUnidentifiedAccess":true,"capabilities":{"storage":true,"ssre2":false,"usernameChangeSyncMessage":true,"optionalPhoneNumber":false,"replyPrivately":true,"adminRemoveAndDelete":true},"uuid":"{{AccountId}}","badges":[{"id":"BOOST","category":"donor","name":"Boost","description":"A boost","sprites6":["a","b"],"expiration":1675609546,"visible":true,"duration":100}],"phoneNumberSharing":"sharing"}
            """));
        Assert.AreEqual(AccountId, profile.ServiceId);
        CollectionAssert.AreEqual(new byte[] { 1, 2, 3, 4 }, ServiceResponseMapper.DecodeBase64(profile.PaymentAddress));
        Assert.IsTrue(profile.UnrestrictedUnidentifiedAccess);
        Assert.IsFalse(profile.Capabilities!["ssre2"]);
        Assert.IsTrue(profile.Capabilities["usernameChangeSyncMessage"]);
        Assert.IsTrue(profile.Capabilities["replyPrivately"]);
        Assert.IsTrue(profile.Capabilities["adminRemoveAndDelete"]);
        JsonElement badge = profile.Badges!.Single();
        Assert.IsTrue(badge.GetProperty("visible").GetBoolean());
        CollectionAssert.AreEqual(new[] { "a", "b" }, badge.GetProperty("sprites6").EnumerateArray().Select(value => value.GetString()).ToArray());
    }

    /// <summary>Decodes the pinned nested pricing and donation intent response models.</summary>
    [TestMethod]
    public void SubscriptionConfigurationAndIntentJson()
    {
        var config = ServiceResponseMapper.ReadJson<SubscriptionsConfiguration>("""
            {"currencies":{"USD":{"minimum":100,"oneTime":{"1":[500,1000]},"subscription":{"500":500},"backupSubscription":{"201":199},"supportedPaymentMethods":["CARD","PAYPAL"]}},"levels":{"500":{"badge":{"id":"BOOST"}}},"sepaMaximumEuros":10000,"backup":{"levels":{"201":{"storageAllowanceBytes":100,"playProductId":"product","mediaTtlDays":60}},"freeTierMediaDays":30}}
            """u8.ToArray());
        var currency = config.Currencies["USD"];
        CollectionAssert.AreEquivalent(new[] { "CARD", "PAYPAL" }, currency.SupportedPaymentMethods.ToArray());
        Assert.AreEqual("BOOST", config.Levels[500].Badge!.Id);
        Assert.AreEqual(30, config.Backup.FreeTierMediaDays);
        Assert.AreEqual("product", config.Backup.Levels[201].PlayProductId);
        var intent = ServiceResponseMapper.ReadJson<DonationIntentResult>("""{"id":"pi_1234","client_secret":"secret"}"""u8.ToArray());
        Assert.AreEqual(new DonationIntentResult("pi_1234", "secret"), intent);
    }

    /// <summary>Preserves optional legacy backup credentials and the original lock response.</summary>
    [TestMethod]
    public void RegistrationLockAndAuthorizationJson()
    {
        var reply = new ChatResponse(423, null, [], """
            {"length":6,"timeRemaining":1234,"backupCredentials":{"username":"user1","password":"pass1"},"svr2Credentials":{"username":"user2","password":"pass2"}}
            """u8.ToArray());
        var failure = (RegistrationStatusException)RegistrationStatusException.ForAccount(reply, DateTimeOffset.UnixEpoch);
        var registration = failure.RegistrationLock!;
        Assert.AreEqual(6, registration.Length);
        Assert.AreEqual(1234L, registration.TimeRemaining);
        Assert.AreEqual("user1", registration.Svr1Credentials!.Username);
        Assert.AreEqual("user2", registration.Svr2Credentials!.Username);
        Assert.IsNull(registration.Svr3Credentials);

        var credentials = ServiceResponseMapper.ReadJson<EnclaveAuth>("""{"username":"user","password":"pass"}"""u8.ToArray());
        Assert.AreEqual("Basic dXNlcjpwYXNz", credentials.GetAuthorizationHeader());
        AssertJson("""{"username":"user","password":"pass"}""", JsonSerializer.Serialize(credentials, ServiceResponseMapper.JsonOptions));
    }

    /// <summary>Binds the single-property Stripe and receipt objects and rejects an invalid credential.</summary>
    [TestMethod]
    public async Task SingleFieldPaymentsJson()
    {
        var stripe = ServiceResponseMapper.ReadJson<StripeClientSecret>("""{"clientSecret":"pi_1234_secret_5678"}"""u8.ToArray());
        Assert.AreEqual("pi_1234_secret_5678", stripe.ClientSecret);
        Assert.AreEqual("pi_1234", stripe.Id);

        using var fake = new LocalSignalWebSocket();
        await using var anonymous = ServiceTransportTests.OpenChat(fake, false);
        var api = new DonationsApi(anonymous, anonymous);
        Task server = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            var request = await ServiceTransportTests.ReadRequestAsync(peer, token);
            await ServiceTransportTests.ReplyAsync(peer, request, 200, """{"receiptCredentialResponse":"AQIDBA=="}""", token);
        });
        var receipt = ReceiptCredentialRequestContext.Create(new byte[16], new byte[32]);
        var error = await Assert.ThrowsExactlyAsync<MalformedServiceResponseException>(() =>
            api.SubmitReceiptCredentialsAsync(new SubscriberId(new byte[32]), receipt.Request, fake.Token));
        StringAssert.Contains(error.Message, "invalid receipt credential");
        await server;
    }

    private static string Encode(byte[] value) => Convert.ToBase64String(value).TrimEnd('=');

    private static void AssertJson(string expected, string actual) =>
        Assert.IsTrue(JsonNode.DeepEquals(JsonNode.Parse(expected), JsonNode.Parse(actual)));
}
