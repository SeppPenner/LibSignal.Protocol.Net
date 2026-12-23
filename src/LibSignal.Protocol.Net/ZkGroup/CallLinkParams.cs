// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/zkgroup/src/api/call_links/params.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using LibSignal.Core;
using LibSignal.Serialization;
using LibSignal.ZkCredential;

namespace LibSignal.ZkGroup;

/// <summary>Secret parameters for encrypting the account IDs associated with a call link.</summary>
public sealed class CallLinkSecretParams
{
    private CallLinkSecretParams(AttributeKeyPair key) => Key = key;

    internal AttributeKeyPair Key { get; }

    /// <summary>The maximum number of root key bytes used for call link parameter derivation.</summary>
    public const int RootKeyMaxBytes = 16;

    /// <summary>Derives secret parameters from the first sixteen bytes of a call link root key.</summary>
    public static CallLinkSecretParams DeriveFromRootKey(ReadOnlySpan<byte> rootKey)
    {
        using var sho = ZkGroupSho.Create("Signal_ZKGroup_20230419_CallLinkSecretParams_DeriveFromRootKey"u8,
            rootKey[..Math.Min(rootKey.Length, RootKeyMaxBytes)]);
        return new(AttributeKeyPair.Derive(Uid.Domain, sho));
    }

    /// <summary>Returns the public call link parameters.</summary>
    public CallLinkPublicParams GetPublicParams() => new(Key.PublicKey);

    /// <summary>Encrypts an account identifier to this call link.</summary>
    public UuidCiphertext EncryptUserId(Aci aci) => new(Key.Encrypt(Uid.FromServiceId(aci.ToServiceId()).Points));

    /// <summary>Decrypts and authenticates an account identifier for this call link.</summary>
    public Aci DecryptUserId(UuidCiphertext ciphertext) =>
        Uid.Decrypt(Key, ciphertext.Points).AsAci() ?? throw new CryptographicException("Expected an ACI in the call link ciphertext.");

    /// <summary>Serializes the secret parameters in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        Key.Write(writer);
    });

    /// <summary>Deserializes secret call link parameters.</summary>
    public static CallLinkSecretParams Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var result = new CallLinkSecretParams(AttributeKeyPair.Read(ref reader, Uid.Domain));
        reader.Finish();
        return result;
    }
}

/// <summary>Public parameters used by the calling server to verify call link credentials.</summary>
public sealed class CallLinkPublicParams
{
    internal CallLinkPublicParams(AttributePublicKey key) => Key = key;

    internal AttributePublicKey Key { get; }

    /// <summary>Serializes the public parameters in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        writer.Write(Key.Point);
    });

    /// <summary>Deserializes public call link parameters.</summary>
    public static CallLinkPublicParams Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var result = new CallLinkPublicParams(new(Uid.Domain, reader.Point()));
        reader.Finish();
        return result;
    }
}

internal static class CallLinkCredentialVersion
{
    internal static byte Read(ref BincodeReader reader)
    {
        byte version = reader.Byte();
        _ = GenericServerPublicParams.ModeFromVersion(version);
        return version;
    }

    internal static GenericServerSecretParams Select(byte version, GenericServerSecretParams legacy, GenericServerSecretParams standard)
    {
        if (legacy.Version != 0 || standard.Version != 1)
            throw new ArgumentException("Expected legacy and standard server parameters in that order.");
        return version == 0 ? legacy : standard;
    }
}
