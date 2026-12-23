// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/zkgroup/src/api/zk_credential_key.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using LibSignal.Crypto.Ristretto;
using LibSignal.Serialization;
using LibSignal.ZkCredential;

namespace LibSignal.ZkGroup;

/// <summary>An account's long-term Ristretto key pair for binding zero-knowledge credentials.</summary>
public sealed class ZkCredentialKeyPair
{
    internal static readonly AttributeDomain Domain = AttributeDomain.Derive("Signal_ZkCredentialKey_20260602");
    private readonly AttributeKeyPair key;

    private ZkCredentialKeyPair(AttributeKeyPair key) => this.key = key;

    internal Scalar First => key.First;
    internal Scalar Second => key.Second;

    /// <summary>Generates an account credential key with the system CSPRNG.</summary>
    public static ZkCredentialKeyPair Generate() => Generate(RandomNumberGenerator.GetBytes(32));

    /// <summary>Generates an account credential key from 32 bytes of randomness.</summary>
    public static ZkCredentialKeyPair Generate(ReadOnlySpan<byte> randomness)
    {
        using var sho = ShoExtensions.Seeded("20260520_Signal_ZkCredentialKeyPair_Generate"u8, randomness);
        return new(AttributeKeyPair.Derive(Domain, sho));
    }

    /// <summary>Returns the public key for the account.</summary>
    public ZkCredentialPublicKey GetPublicKey() => new(key.PublicKey.Point);

    /// <summary>Serializes the key pair for local storage or encrypted device synchronization.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        key.Write(writer);
    });

    /// <summary>Deserializes an account credential key pair.</summary>
    public static ZkCredentialKeyPair Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var result = new ZkCredentialKeyPair(AttributeKeyPair.Read(ref reader, Domain));
        reader.Finish();
        return result;
    }
}

/// <summary>The long-term public key an account registers with the credential issuer.</summary>
public sealed class ZkCredentialPublicKey
{
    internal ZkCredentialPublicKey(RistrettoPoint point) => Point = point;

    internal RistrettoPoint Point { get; }

    /// <summary>Serializes the public key with its reserved version byte.</summary>
    public byte[] Serialize() => [0, .. Point.Encode()];

    /// <summary>Deserializes an account credential public key.</summary>
    public static ZkCredentialPublicKey Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var result = new ZkCredentialPublicKey(reader.Point());
        reader.Finish();
        return result;
    }
}
