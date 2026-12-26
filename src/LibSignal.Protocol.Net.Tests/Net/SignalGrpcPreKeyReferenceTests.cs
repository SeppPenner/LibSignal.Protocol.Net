// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc/keys.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Protocol;
using LibSignal.ZkGroup;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Common = LibSignal.Net.Grpc.Common;
using Keys = LibSignal.Net.Grpc.Keys;

namespace LibSignal.Protocol.Net.Tests.Net;

public sealed partial class SignalGrpcServiceTests
{
    private static readonly Guid PreKeyReferenceAci = Guid.Parse("9d0652a3-dcc3-4d11-975f-74d61598733f");
    private static readonly byte[] PreKeyGroupToken = Convert.FromBase64String("ABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABo5c+LAQAA");

    /// <summary>Retains the zero and all four distinct ACI and PNI prekey counts.</summary>
    [TestMethod]
    [DataRow(0u, 0u, 0u, 0u)]
    [DataRow(42u, 17u, 33u, 8u)]
    public async Task OriginalPreKeyCounts(uint aciEc, uint aciKem, uint pniEc, uint pniKem)
    {
        var response = new Keys.GetPreKeyCountResponse
        {
            AciEcPreKeyCount = aciEc, AciKemPreKeyCount = aciKem, PniEcPreKeyCount = pniEc, PniKemPreKeyCount = pniKem,
        };
        using var fake = new Reply("/org.signal.chat.keys.Keys/GetPreKeyCount", new Keys.GetPreKeyCountRequest(), response, expectAuthorization: true);
        using var client = fake.CreateClient(authenticated: true);
        Assert.AreEqual(response, await client.GetPreKeyCountAsync());
        Assert.AreEqual(1, fake.Calls);
    }

    /// <summary>Serializes one ACI or three ordered PNI prekeys in both original key families.</summary>
    [TestMethod]
    [DataRow(false, false)]
    [DataRow(false, true)]
    [DataRow(true, false)]
    [DataRow(true, true)]
    public async Task OriginalOneTimePreKeyUpload(bool kem, bool pni)
    {
        (int Id, byte Key, byte Signature)[] inputs = pni ? [(100, 0x20, 0x50), (101, 0x21, 0x51), (102, 0x22, 0x52)] : [(42, 0x10, 0x55)];
        var identity = pni ? ServiceIdKind.Pni : ServiceIdKind.Aci;
        var wireIdentity = pni ? Common.IdentityType.Pni : Common.IdentityType.Aci;
        var response = new Keys.SetPreKeyResponse();
        if (kem)
        {
            var request = new Keys.SetOneTimeKemSignedPreKeysRequest { IdentityType = wireIdentity };
            request.PreKeys.AddRange(inputs.Select(input => MakeKemKey(input.Id, input.Key, input.Signature)));
            using var fake = new Reply("/org.signal.chat.keys.Keys/SetOneTimeKemSignedPreKeys", request, response, expectAuthorization: true);
            using var client = fake.CreateClient(authenticated: true);
            await client.SetOneTimeKemPreKeysAsync(identity, inputs.Select(input =>
                KyberPreKeyRecord.Deserialize(SignedPreKeyEncoding.Create((uint)input.Id, new Timestamp(0),
                    PreKeyKemBytes(input.Key).ToByteArray(), [], PreKeyRepeated(input.Signature, 64).Span).ToByteArray())));
            Assert.AreEqual(1, fake.Calls);
        }
        else
        {
            var request = new Keys.SetOneTimeEcPreKeysRequest { IdentityType = wireIdentity };
            request.PreKeys.AddRange(inputs.Select(input => new Common.EcPreKey { KeyId = input.Id, PublicKey = PreKeyEcBytes(input.Key) }));
            using var fake = new Reply("/org.signal.chat.keys.Keys/SetOneTimeEcPreKeys", request, response, expectAuthorization: true);
            using var client = fake.CreateClient(authenticated: true);
            await client.SetOneTimeEcPreKeysAsync(identity, inputs.Select(input =>
                ((uint)input.Id, PublicKey.Deserialize(PreKeyEcBytes(input.Key).Span))));
            Assert.AreEqual(1, fake.Calls);
        }
    }

    /// <summary>Uploads the original PNI signed EC key and last-resort KEM key with their full signature.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task OriginalSignedPreKeyUpload(bool kem)
    {
        const uint id = 42;
        var signature = PreKeyRepeated(0x55, 64);
        var publicKey = kem ? PreKeyKemBytes(0x10) : PreKeyEcBytes(0x10);
        byte[] stored = SignedPreKeyEncoding.Create(id, new Timestamp(0), publicKey.ToByteArray(), [], signature.Span).ToByteArray();
        using var fake = kem
            ? new Reply("/org.signal.chat.keys.Keys/SetKemLastResortPreKey", new Keys.SetKemLastResortPreKeyRequest
            {
                IdentityType = Common.IdentityType.Pni, SignedPreKey = MakeKemKey((int)id, 0x10, 0x55),
            }, new Keys.SetPreKeyResponse(), expectAuthorization: true)
            : new Reply("/org.signal.chat.keys.Keys/SetEcSignedPreKey", new Keys.SetEcSignedPreKeyRequest
            {
                IdentityType = Common.IdentityType.Pni,
                SignedPreKey = new Common.EcSignedPreKey { KeyId = (int)id, PublicKey = publicKey, Signature = signature },
            }, new Keys.SetPreKeyResponse(), expectAuthorization: true);
        using var client = fake.CreateClient(authenticated: true);
        if (kem)
            await client.SetLastResortKemPreKeyAsync(ServiceIdKind.Pni, KyberPreKeyRecord.Deserialize(stored));
        else
            await client.SetSignedEcPreKeyAsync(ServiceIdKind.Pni, SignedPreKeyRecord.Deserialize(stored));
        Assert.AreEqual(1, fake.Calls);
    }

    /// <summary>Enumerates both transports for every shared prekey response plus the anonymous-only cases.</summary>
    public static IEnumerable<object[]> OriginalPreKeyFetchCases()
    {
        string[] cases =
        [
            "specific", "all", "without one-time", "fingerprint", "unrestricted flag", "not found", "missing",
            "identity", "fingerprint length", "invalid device", "no signed", "empty signed signature", "no KEM",
            "empty KEM signature", "negative ID", "signed key", "one-time key", "KEM key",
        ];
        foreach (bool anonymous in new[] { false, true })
        foreach (string scenario in cases)
            yield return [anonymous, scenario];
        yield return [true, "unrestricted access"];
        yield return [true, "group token"];
        yield return [true, "unauthorized"];
        yield return [true, "gRPC error"];
    }

    /// <summary>Checks every original prekey response field and preserves authorization and transport errors.</summary>
    [TestMethod]
    [DynamicData(nameof(OriginalPreKeyFetchCases))]
    public async Task OriginalFetchPreKeys(bool anonymous, string scenario)
    {
        var request = new Keys.GetPreKeysRequest
        {
            TargetIdentifier = new Common.ServiceIdentifier
                { IdentityType = Common.IdentityType.Aci, Uuid = ByteString.CopyFrom(PreKeyReferenceAci.ToByteArray(bigEndian: true)) },
        };
        DeviceId? device = scenario is "specific" or "without one-time" or "fingerprint" or "unrestricted flag" or "fingerprint length"
            ? new DeviceId(2) : null;
        if (device.HasValue)
            request.DeviceId = 2;
        var wrapped = new Keys.GetPreKeysAnonymousRequest { Request = request };
        var accessKey = PreKeyRepeated(0x11, 16);
        SealedSendAuthorization authorization;
        if (scenario == "unrestricted access")
        {
            authorization = SealedSendAuthorization.Unrestricted;
            wrapped.UnrestrictedAccess = new();
        }
        else if (scenario == "group token")
        {
            authorization = SealedSendAuthorization.WithGroupToken(GroupSendFullToken.Deserialize(PreKeyGroupToken));
            wrapped.GroupSendToken = ByteString.CopyFrom(PreKeyGroupToken);
        }
        else
        {
            authorization = SealedSendAuthorization.WithAccessKey(accessKey.Span);
            wrapped.UnidentifiedAccessKey = accessKey;
        }

        var (bundle, error) = ReferencePreKeyBundleCase(scenario);
        var response = new Keys.GetPreKeysResponse { PreKeys = bundle };
        var anonymousResponse = new Keys.GetPreKeysAnonymousResponse { PreKeys = bundle };
        bool missingAccount = scenario is "not found" or "unrestricted access" or "group token";
        if (missingAccount)
        {
            response.TargetNotFound = new();
            anonymousResponse.TargetNotFound = new();
        }
        if (scenario == "unauthorized")
            anonymousResponse.FailedUnidentifiedAuthorization = new() { Description = "bad access key" };
        using var fake = anonymous
            ? new Reply("/org.signal.chat.keys.KeysAnonymous/GetPreKeys", wrapped, anonymousResponse,
                expectAuthorization: false, grpcStatus: scenario == "gRPC error" ? 13 : 0)
            : new Reply("/org.signal.chat.keys.Keys/GetPreKeys", request, response, expectAuthorization: true);
        using var client = fake.CreateClient(authenticated: true);
        ServiceId target = new Aci(PreKeyReferenceAci).ToServiceId();
        Task<AccountPreKeys> Fetch() => anonymous ? client.FetchAnonymousPreKeysAsync(target, authorization, device) :
            client.FetchPreKeysAsync(target, device);
        if (missingAccount || scenario == "unauthorized")
            Assert.AreEqual(missingAccount ? PreKeyFetchError.NotFound : PreKeyFetchError.Unauthorized,
                (await Assert.ThrowsExactlyAsync<SignalServiceException<PreKeyFetchError>>(Fetch)).Error);
        else if (scenario == "gRPC error")
        {
            var transport = await Assert.ThrowsExactlyAsync<SignalGrpcException>(Fetch);
            Assert.AreEqual(13, transport.StatusCode);
            Assert.AreEqual(ChatFailureKind.Transport, transport.Kind);
        }
        else if (error is not null)
        {
            var invalid = await Assert.ThrowsExactlyAsync<InvalidDataException>(Fetch);
            Assert.AreEqual(scenario == "missing" && anonymous ? "Missing anonymous prekey response." : error, invalid.Message);
        }
        else
        {
            var actual = await Fetch();
            Assert.IsNotNull(bundle);
            CollectionAssert.AreEqual(bundle.IdentityKey.ToByteArray(), actual.IdentityKey.Serialize());
            Assert.AreEqual(bundle.UnidentifiedAccessKeyFingerprint.IsEmpty ? null : bundle.UnidentifiedAccessKeyFingerprint,
                actual.UnidentifiedAccessKeyFingerprint);
            Assert.AreEqual(bundle.UnrestrictedUnidentifiedAccess, actual.UnrestrictedUnidentifiedAccess);
            CollectionAssert.AreEqual(bundle.DevicePreKeys.Keys.Order().ToArray(),
                actual.Bundles.Select(key => (uint)key.DeviceId.Value).ToArray());
            foreach (var parsed in actual.Bundles)
                AssertReferencePreKeyBundle(bundle.DevicePreKeys[(uint)parsed.DeviceId.Value], parsed);
        }
        Assert.AreEqual(1, fake.Calls);
    }

    private static (Keys.AccountPreKeyBundles?, string?) ReferencePreKeyBundleCase(string scenario)
    {
        if (scenario is "not found" or "missing" or "gRPC error" or "unrestricted access" or "group token" or "unauthorized")
            return (null, scenario == "missing" ? "Missing prekey response." : null);

        var response = new Keys.AccountPreKeyBundles();
        if (scenario == "identity")
        {
            response.IdentityKey = ByteString.CopyFrom([0, 1, 2]);
            return (response, "Invalid public key in identityKey.");
        }
        if (scenario == "all")
        {
            response.IdentityKey = PreKeyEcBytes(0xa1);
            response.DevicePreKeys.Add(3, MakePreKeyBundle(5678, 13, 0x21, (11, 0x43), 15, 0x54));
            response.DevicePreKeys.Add(2, MakePreKeyBundle(1234, 7, 0xb2, (5, 0xd4), 9, 0xe5));
            return (response, null);
        }
        var (identity, signed, oneTime, kem, error) = scenario switch
        {
            "specific" => (0xaa, 0xbb, 0xdd, 0xee, (string?)null),
            "without one-time" => (0x12, 0x34, -1, 0x78, null),
            "fingerprint" => (0x18, 0x19, -1, 0x1a, null),
            "unrestricted flag" => (0x1c, 0x1d, -1, 0x1e, null),
            "fingerprint length" => (0x08, 0x09, -1, 0x0a, "Invalid unidentified access key fingerprint."),
            "invalid device" => (0x10, 0x11, 0x13, 0x14, "Invalid device ID."),
            "no signed" => (0x20, 0x21, 0x22, 0x23, "Missing ecSignedPreKey."),
            "empty signed signature" => (0x28, 0x29, 0x2a, 0x2b, "Empty ecSignedPreKey signature."),
            "no KEM" => (0x30, 0x31, 0x33, 0x34, "Missing kemPreKey."),
            "empty KEM signature" => (0x38, 0x39, 0x3a, 0x3b, "Empty kemPreKey signature."),
            "negative ID" => (0x40, 0x41, 0x42, 0x43, "Invalid prekey ID."),
            "signed key" => (0x50, 0x51, 0x52, 0x53, "Invalid public key in ecSignedPreKey."),
            "one-time key" => (0x60, 0x61, -1, 0x63, "Invalid public key in ecOneTimePreKey."),
            "KEM key" => (0x70, 0x71, 0x72, 0x73, "Invalid public key in kemPreKey."),
            _ => throw new ArgumentOutOfRangeException(nameof(scenario)),
        };
        response.IdentityKey = PreKeyEcBytes((byte)identity);
        var bundle = MakePreKeyBundle(1234, scenario == "negative ID" ? -7 : 7, (byte)signed,
            oneTime < 0 ? null : (5, (byte)oneTime), 9, (byte)kem);
        response.DevicePreKeys.Add(scenario == "invalid device" ? 0u : 2u, bundle);
        switch (scenario)
        {
            case "fingerprint": response.UnidentifiedAccessKeyFingerprint = PreKeyRepeated(0x1b, 32); break;
            case "unrestricted flag": response.UnrestrictedUnidentifiedAccess = true; break;
            case "fingerprint length": response.UnidentifiedAccessKeyFingerprint = PreKeyRepeated(0x0b, 31); break;
            case "no signed": bundle.EcSignedPreKey = null; break;
            case "empty signed signature": bundle.EcSignedPreKey.Signature = ByteString.Empty; break;
            case "no KEM": bundle.KemPreKey = null; break;
            case "empty KEM signature": bundle.KemPreKey.Signature = ByteString.Empty; break;
            case "signed key": bundle.EcSignedPreKey.PublicKey = ByteString.CopyFrom([0]); break;
            case "one-time key": bundle.EcOneTimePreKey = new() { KeyId = 5, PublicKey = ByteString.CopyFrom([0]) }; break;
            case "KEM key": bundle.KemPreKey.PublicKey = ByteString.CopyFrom([0x08]); break;
        }
        return (response, error);
    }

    private static void AssertReferencePreKeyBundle(Keys.DevicePreKeyBundle wire, PreKeyBundle actual)
    {
        Assert.AreEqual(wire.RegistrationId, actual.RegistrationId);
        Assert.AreEqual((uint)wire.EcSignedPreKey.KeyId, actual.SignedPreKeyId);
        Assert.AreEqual((uint)wire.KemPreKey.KeyId, actual.KyberPreKeyId);
        CollectionAssert.AreEqual(wire.EcSignedPreKey.PublicKey.ToByteArray(), actual.SignedPreKey.Serialize());
        CollectionAssert.AreEqual(wire.EcSignedPreKey.Signature.ToByteArray(), actual.SignedPreKeySignature.ToArray());
        CollectionAssert.AreEqual(wire.KemPreKey.PublicKey.ToByteArray(), actual.KyberPreKey.Serialize());
        CollectionAssert.AreEqual(wire.KemPreKey.Signature.ToByteArray(), actual.KyberPreKeySignature.ToArray());
        if (wire.EcOneTimePreKey is { } oneTime)
        {
            Assert.IsNotNull(actual.PreKey);
            Assert.AreEqual((uint)oneTime.KeyId, actual.PreKey.Value.Id);
            CollectionAssert.AreEqual(oneTime.PublicKey.ToByteArray(), actual.PreKey.Value.Key.Serialize());
        }
        else
            Assert.IsNull(actual.PreKey);
    }

    private static Keys.DevicePreKeyBundle MakePreKeyBundle(uint registration, int signedId, byte signed,
        (int Id, byte Key)? oneTime, int kemId, byte kem) => new()
    {
        RegistrationId = registration,
        EcSignedPreKey = new Common.EcSignedPreKey
            { KeyId = signedId, PublicKey = PreKeyEcBytes(signed), Signature = PreKeyRepeated(signed, 64) },
        EcOneTimePreKey = oneTime is { } optional ? new Common.EcPreKey { KeyId = optional.Id, PublicKey = PreKeyEcBytes(optional.Key) } : null,
        KemPreKey = MakeKemKey(kemId, kem, kem),
    };

    private static Common.KemSignedPreKey MakeKemKey(int id, byte key, byte signature) =>
        new() { KeyId = id, PublicKey = PreKeyKemBytes(key), Signature = PreKeyRepeated(signature, 64) };

    private static ByteString PreKeyRepeated(byte fill, int count) => ByteString.CopyFrom(Enumerable.Repeat(fill, count).ToArray());
    private static ByteString PreKeyEcBytes(byte fill) => ByteString.CopyFrom([0x05, .. PreKeyRepeated(fill, 32).Span]);
    private static ByteString PreKeyKemBytes(byte fill) => ByteString.CopyFrom([0x08, .. PreKeyRepeated(fill, 1568).Span]);
}
