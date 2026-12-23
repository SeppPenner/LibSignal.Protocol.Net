// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/zkgroup/src/api/profiles/profile_key.rs, rust/zkgroup/src/api/profiles/profile_key_version.rs, rust/zkgroup/src/api/profiles/profile_key_commitment.rs and rust/zkgroup/src/crypto/profile_key_commitment.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using LibSignal.Core;
using LibSignal.Crypto.Ristretto;
using LibSignal.Serialization;
using LibSignal.ZkCredential;

namespace LibSignal.ZkGroup;

/// <summary>A 32-byte key used to encrypt a Signal profile.</summary>
public sealed class ProfileKey
{
    private readonly byte[] key;

    /// <summary>Wraps a raw 32-byte profile key.</summary>
    public ProfileKey(ReadOnlySpan<byte> key)
    {
        if (key.Length != 32)
            throw new ArgumentException("Expected 32 bytes of profile key material.", nameof(key));
        this.key = key.ToArray();
    }

    /// <summary>Generates a profile key with the system CSPRNG.</summary>
    public static ProfileKey Generate() => Generate(RandomNumberGenerator.GetBytes(32));

    /// <summary>Generates a profile key from 32 bytes of randomness.</summary>
    public static ProfileKey Generate(ReadOnlySpan<byte> randomness)
    {
        using var sho = ShoExtensions.Seeded("Signal_ZKGroup_20200424_Random_ProfileKey_Generate"u8, randomness);
        return new(sho.SqueezeAndRatchet(32));
    }

    /// <summary>Returns a copy of the raw profile key.</summary>
    public byte[] Serialize() => (byte[])key.Clone();

    /// <summary>Derives the unidentified access key for this profile key.</summary>
    public byte[] DeriveAccessKey()
    {
        using var aes = Aes.Create();
        aes.Key = key;
        var block = new byte[16];
        block[^1] = 2;
        return aes.EncryptEcb(block, PaddingMode.None);
    }

    /// <summary>Derives the profile key version for this key and account identifier.</summary>
    public ProfileKeyVersion GetVersion(Aci aci)
    {
        using var sho = ZkGroupSho.Create("Signal_ZKGroup_20200424_ProfileKeyAndUid_ProfileKey_GetProfileKeyVersion"u8,
            [.. key, .. aci.ToBinary()]);
        return new(sho.SqueezeAndRatchet(32));
    }

    /// <summary>Commits to this profile key for the specified account identifier.</summary>
    public ProfileKeyCommitment GetCommitment(Aci aci) => CommitmentWithNonce(aci, ToPoints(aci)).Commitment;

    internal AttributePoints ToPoints(Aci aci) => ProfileKeyPoints.Encode(key, aci);

    internal (ProfileKeyCommitment Commitment, Scalar Nonce) CommitmentWithNonce(Aci aci, AttributePoints points)
    {
        using var sho = ZkGroupSho.Create("Signal_ZKGroup_20200424_ProfileKeyAndUid_ProfileKeyCommitment_Calcj3"u8,
            [.. key, .. aci.ToBinary()]);
        var nonce = sho.GetScalar();
        var (g1, g2, g3) = ProfileKeyCommitment.Generators;
        return (new(nonce * g1 + points.First, nonce * g2 + points.Second, nonce * g3), nonce);
    }
}

/// <summary>The version identifier for a profile key and account identifier.</summary>
public sealed class ProfileKeyVersion
{
    private readonly byte[] bytes;

    internal ProfileKeyVersion(byte[] bytes) => this.bytes = bytes;

    internal ReadOnlySpan<byte> Bytes => bytes;

    /// <summary>Returns the lowercase hexadecimal version identifier.</summary>
    public override string ToString() => Convert.ToHexStringLower(bytes);

    /// <summary>Returns the 64-byte hexadecimal encoding.</summary>
    public byte[] Serialize() => Encoding.ASCII.GetBytes(ToString());

    /// <summary>Parses a 64-digit hexadecimal version identifier.</summary>
    public static ProfileKeyVersion Parse(ReadOnlySpan<char> encoded)
    {
        if (encoded.Length != 64)
            throw new FormatException("Expected 64 hexadecimal digits for a profile key version.");
        return new(Convert.FromHexString(encoded));
    }
}

/// <summary>A commitment to the profile key registered for an account.</summary>
public sealed class ProfileKeyCommitment
{
    internal static readonly (RistrettoPoint G1, RistrettoPoint G2, RistrettoPoint G3) Generators = Generate();

    internal ProfileKeyCommitment(RistrettoPoint j1, RistrettoPoint j2, RistrettoPoint j3) => (J1, J2, J3) = (j1, j2, j3);

    internal RistrettoPoint J1 { get; }
    internal RistrettoPoint J2 { get; }
    internal RistrettoPoint J3 { get; }

    /// <summary>Serializes the commitment with its reserved version byte.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        Write(writer);
    });

    /// <summary>Deserializes a profile key commitment.</summary>
    public static ProfileKeyCommitment Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var value = Read(ref reader);
        reader.Finish();
        return value;
    }

    internal void Write(BinaryWriter writer)
    {
        writer.Write(J1);
        writer.Write(J2);
        writer.Write(J3);
    }

    internal static ProfileKeyCommitment Read(ref BincodeReader reader) => new(reader.Point(), reader.Point(), reader.Point());

    private static (RistrettoPoint, RistrettoPoint, RistrettoPoint) Generate()
    {
        using var sho = ZkGroupSho.Create("Signal_ZKGroup_20200424_Constant_ProfileKeyCommitment_SystemParams_Generate"u8, []);
        return (sho.GetPoint(), sho.GetPoint(), sho.GetPoint());
    }
}
