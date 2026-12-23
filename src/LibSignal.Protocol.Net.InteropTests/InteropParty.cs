// SPDX-License-Identifier: AGPL-3.0-only

#nullable enable

using System;
using System.Text.Json;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.Protocol;

namespace LibSignal.Protocol.Net.InteropTests;

// System.Text.Json represents byte arrays as base64 strings on the wire.
internal sealed record InteropPreKeyBundle(
    byte[] IdentityKey, uint RegistrationId, uint DeviceId,
    uint? PreKeyId, byte[]? PreKey,
    uint SignedPreKeyId, byte[] SignedPreKey, byte[] SignedPreKeySignature,
    uint KyberPreKeyId, byte[] KyberPreKey, byte[] KyberPreKeySignature);

internal sealed record InteropCiphertext(uint Type, byte[] Ciphertext)
{
    internal static InteropCiphertext FromMessage(CiphertextMessage message) =>
        new((uint)message.MessageType, message.Serialize());

    internal CiphertextMessage Parse() => CiphertextMessage.Deserialize((CiphertextMessageType)Type, Ciphertext);
}

internal sealed class OfficialParty
{
    private OfficialParty(ProtocolAddress address, byte[] identityKey)
    {
        Address = address;
        IdentityKey = identityKey;
    }

    internal ProtocolAddress Address { get; }
    internal string Name => Address.Name;
    internal byte[] IdentityKey { get; }

    internal static object EncodeAddress(ProtocolAddress address) => new { address.Name, DeviceId = address.DeviceId.Value };

    internal static async Task<OfficialParty> createAsync()
    {
        var address = new ProtocolAddress(Guid.NewGuid().ToString(), new DeviceId(1));
        JsonElement result = await Oracle.Instance.callAsync("createParty",
            new { address.Name, registrationId = 1001, deviceId = address.DeviceId.Value });
        return new OfficialParty(address, result.GetProperty("identityKey").GetBytesFromBase64());
    }

    internal Task<InteropPreKeyBundle> createPreKeyBundleAsync(uint preKeyId = 11, uint signedPreKeyId = 21,
        uint kyberPreKeyId = 31) =>
        Oracle.Instance.callAsync<InteropPreKeyBundle>("createPreKeyBundle", new { Name, preKeyId, signedPreKeyId, kyberPreKeyId });

    internal Task processPreKeyBundleAsync(ProtocolAddress remoteAddress, InteropPreKeyBundle bundle) =>
        Oracle.Instance.callAsync("processPreKeyBundle", new { Name, remoteAddress = EncodeAddress(remoteAddress), bundle });

    internal Task<InteropCiphertext> encryptAsync(ProtocolAddress remoteAddress, byte[] plaintext) =>
        Oracle.Instance.callAsync<InteropCiphertext>("encrypt", new { Name, remoteAddress = EncodeAddress(remoteAddress), plaintext });

    internal async Task<byte[]> decryptAsync(ProtocolAddress remoteAddress, InteropCiphertext message)
    {
        JsonElement result = await Oracle.Instance.callAsync("decrypt",
            new { Name, remoteAddress = EncodeAddress(remoteAddress), message.Type, message.Ciphertext });
        return result.GetProperty("plaintext").GetBytesFromBase64();
    }
}

internal sealed class NetParty
{
    private const uint RegistrationId = 2002;

    internal NetParty() => Store = new InMemoryProtocolStore(Identity, RegistrationId);

    internal IdentityKeyPair Identity { get; } = IdentityKeyPair.Generate();
    internal ProtocolAddress Address { get; } = new(Guid.NewGuid().ToString(), new DeviceId(2));
    internal InMemoryProtocolStore Store { get; }

    internal async Task<InteropPreKeyBundle> createPreKeyBundleAsync(uint preKeyId = 11, uint signedPreKeyId = 21,
        uint kyberPreKeyId = 31)
    {
        var preKey = new PreKeyRecord(preKeyId, KeyPair.Generate());
        var signedKey = KeyPair.Generate();
        var signed = new SignedPreKeyRecord(signedPreKeyId, Timestamp.FromDateTimeOffset(DateTimeOffset.UtcNow),
            signedKey, Identity.PrivateKey.CalculateSignature(signedKey.PublicKey.Serialize()));
        var kyber = KyberPreKeyRecord.Generate(KemKeyType.Kyber1024, kyberPreKeyId, Identity.PrivateKey);
        await Store.SavePreKeyAsync(preKeyId, preKey);
        await Store.SaveSignedPreKeyAsync(signedPreKeyId, signed);
        await Store.SaveKyberPreKeyAsync(kyberPreKeyId, kyber);
        return new InteropPreKeyBundle(Identity.IdentityKey.Serialize(), RegistrationId, Address.DeviceId.Value,
            preKeyId, preKey.PublicKey.Serialize(), signedPreKeyId, signed.PublicKey.Serialize(),
            signed.Signature.ToArray(), kyberPreKeyId, kyber.PublicKey.Serialize(), kyber.Signature.ToArray());
    }

    internal Task processPreKeyBundleAsync(ProtocolAddress remoteAddress, InteropPreKeyBundle bundle)
    {
        (uint, PublicKey)? preKey = bundle.PreKeyId is uint id && bundle.PreKey is { } bytes
            ? (id, PublicKey.Deserialize(bytes)) : null;
        var nativeBundle = new PreKeyBundle(bundle.RegistrationId, new DeviceId((int)bundle.DeviceId), preKey,
            bundle.SignedPreKeyId, PublicKey.Deserialize(bundle.SignedPreKey), bundle.SignedPreKeySignature,
            bundle.KyberPreKeyId, KemPublicKey.Deserialize(bundle.KyberPreKey), bundle.KyberPreKeySignature,
            IdentityKey.Deserialize(bundle.IdentityKey));
        return SessionCipher.InitiateSessionAsync(remoteAddress, Address, Store, nativeBundle, DateTimeOffset.UtcNow);
    }

    internal async Task<InteropCiphertext> encryptAsync(ProtocolAddress remoteAddress, byte[] plaintext) =>
        InteropCiphertext.FromMessage(await SessionCipher.EncryptAsync(plaintext, remoteAddress, Address,
            Store, DateTimeOffset.UtcNow));

    internal Task<byte[]> decryptAsync(ProtocolAddress remoteAddress, InteropCiphertext message) =>
        SessionCipher.DecryptAsync(message.Parse(), remoteAddress, Address, Store);
}
