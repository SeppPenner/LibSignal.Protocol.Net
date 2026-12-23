// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/zkgroup/src/api/groups/group_params.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Security.Cryptography;
using LibSignal.Core;
using LibSignal.Crypto;
using LibSignal.Serialization;
using LibSignal.ZkCredential;

namespace LibSignal.ZkGroup;

/// <summary>A 32-byte root key shared by the members of a Signal group.</summary>
public sealed class GroupMasterKey
{
    private readonly byte[] key;

    /// <summary>Wraps a raw 32-byte group master key.</summary>
    public GroupMasterKey(ReadOnlySpan<byte> key)
    {
        if (key.Length != 32)
            throw new ArgumentException("Expected 32 bytes of group master key material.", nameof(key));
        this.key = key.ToArray();
    }

    /// <summary>Returns a copy of the raw group master key.</summary>
    public byte[] Serialize() => (byte[])key.Clone();

    internal ReadOnlySpan<byte> Bytes => key;
}

/// <summary>Secret parameters used by group members to encrypt and decrypt group attributes.</summary>
public sealed class GroupSecretParams
{
    private readonly byte[] id;
    private readonly byte[] blobKey;

    private GroupSecretParams(GroupMasterKey masterKey, byte[] id, byte[] blobKey,
        AttributeKeyPair uidKey, AttributeKeyPair profileKey)
    {
        MasterKey = masterKey;
        this.id = id;
        this.blobKey = blobKey;
        UidKey = uidKey;
        ProfileKey = profileKey;
    }

    /// <summary>The group master key used to derive these parameters.</summary>
    public GroupMasterKey MasterKey { get; }

    internal AttributeKeyPair UidKey { get; }
    internal AttributeKeyPair ProfileKey { get; }

    /// <summary>Generates secret group parameters with the system CSPRNG.</summary>
    public static GroupSecretParams Generate() => Generate(RandomNumberGenerator.GetBytes(32));

    /// <summary>Generates secret group parameters from 32 bytes of randomness.</summary>
    public static GroupSecretParams Generate(ReadOnlySpan<byte> randomness)
    {
        using var sho = ShoExtensions.Seeded("Signal_ZKGroup_20200424_Random_GroupSecretParams_Generate"u8, randomness);
        return DeriveFromMasterKey(new(sho.SqueezeAndRatchet(32)));
    }

    /// <summary>Derives all group parameters from the group's shared master key.</summary>
    public static GroupSecretParams DeriveFromMasterKey(GroupMasterKey key)
    {
        using var sho = ShoExtensions.Seeded("Signal_ZKGroup_20200424_GroupMasterKey_GroupSecretParams_DeriveFromMasterKey"u8, key.Bytes);
        return new(key, sho.SqueezeAndRatchet(32), sho.SqueezeAndRatchet(32),
            AttributeKeyPair.Derive(Uid.Domain, sho), AttributeKeyPair.Derive(ProfileKeyPoints.Domain, sho));
    }

    /// <summary>Returns the public portion of these group parameters.</summary>
    public GroupPublicParams GetPublicParams() => new(id, UidKey.PublicKey, ProfileKey.PublicKey);

    /// <summary>Returns a copy of the group identifier.</summary>
    public byte[] GetGroupIdentifier() => (byte[])id.Clone();

    /// <summary>Encrypts an ACI or PNI under this group's parameters.</summary>
    public UuidCiphertext EncryptServiceId(ServiceId id) => new(UidKey.Encrypt(Uid.FromServiceId(id).Points));

    /// <summary>Decrypts and authenticates a group service ID ciphertext.</summary>
    public ServiceId DecryptServiceId(UuidCiphertext ciphertext) => Uid.Decrypt(UidKey, ciphertext.Points);

    /// <summary>Encrypts a profile key for an account in this group.</summary>
    public ProfileKeyCiphertext EncryptProfileKey(ProfileKey key, Aci aci) => new(ProfileKey.Encrypt(key.ToPoints(aci)));

    /// <summary>Decrypts and authenticates a member's profile key with the corresponding account identifier.</summary>
    public ProfileKey DecryptProfileKey(ProfileKeyCiphertext ciphertext, Aci aci) =>
        ProfileKeyPoints.Decrypt(ProfileKey, ciphertext.Points, aci);

    /// <summary>Encrypts a group blob with the specified 32 bytes of randomness.</summary>
    public byte[] EncryptBlob(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> randomness)
    {
        using var sho = ShoExtensions.Seeded("Signal_ZKGroup_20200424_Random_GroupSecretParams_EncryptBlob"u8, randomness);
        Span<byte> nonce = stackalloc byte[12];
        sho.SqueezeAndRatchet(nonce);
        return [.. Aes256GcmSiv.Encrypt(plaintext, blobKey, nonce), .. nonce, 0];
    }

    /// <summary>Encrypts a group blob with the specified padding length and 32 bytes of randomness.</summary>
    public byte[] EncryptBlobWithPadding(ReadOnlySpan<byte> plaintext, uint paddingLength, ReadOnlySpan<byte> randomness)
    {
        var padded = new byte[checked(4 + plaintext.Length + (int)paddingLength)];
        BinaryPrimitives.WriteUInt32BigEndian(padded, paddingLength);
        plaintext.CopyTo(padded.AsSpan(4));
        try
        {
            return EncryptBlob(padded, randomness);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(padded);
        }
    }

    /// <summary>Authenticates and decrypts a group blob.</summary>
    public byte[] DecryptBlob(ReadOnlySpan<byte> ciphertext)
    {
        if (ciphertext.Length < 29)
            throw new CryptographicException("Truncated group blob.");
        return Aes256GcmSiv.Decrypt(ciphertext[..^13], blobKey, ciphertext[^13..^1]);
    }

    /// <summary>Authenticates a group blob and removes its length-prefixed padding.</summary>
    public byte[] DecryptBlobWithPadding(ReadOnlySpan<byte> ciphertext)
    {
        var plaintext = DecryptBlob(ciphertext);
        try
        {
            if (plaintext.Length < 4)
                throw new CryptographicException("Invalid group blob padding.");
            uint padding = BinaryPrimitives.ReadUInt32BigEndian(plaintext);
            if (padding > (uint)(plaintext.Length - 4))
                throw new CryptographicException("Invalid group blob padding.");
            return plaintext.AsSpan(4, plaintext.Length - 4 - (int)padding).ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    /// <summary>Serializes these secret parameters in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        writer.Write(MasterKey.Bytes);
        writer.Write(id);
        writer.Write(blobKey);
        UidKey.Write(writer);
        ProfileKey.Write(writer);
    });

    /// <summary>Deserializes secret group parameters in libsignal bincode format.</summary>
    public static GroupSecretParams Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var parameters = new GroupSecretParams(new(reader.Take(32)), reader.Take(32).ToArray(), reader.Take(32).ToArray(),
            AttributeKeyPair.Read(ref reader, Uid.Domain), AttributeKeyPair.Read(ref reader, ProfileKeyPoints.Domain));
        reader.Finish();
        return parameters;
    }
}

/// <summary>The public identifier and encryption keys of a group.</summary>
public sealed class GroupPublicParams
{
    private readonly byte[] id;

    internal GroupPublicParams(byte[] id, AttributePublicKey uidKey, AttributePublicKey profileKey) =>
        (this.id, UidKey, ProfileKey) = (id, uidKey, profileKey);

    internal AttributePublicKey UidKey { get; }
    internal AttributePublicKey ProfileKey { get; }

    /// <summary>Returns a copy of the group identifier.</summary>
    public byte[] GetGroupIdentifier() => (byte[])id.Clone();

    /// <summary>Serializes the public parameters in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        writer.Write(id);
        writer.Write(UidKey.Point);
        writer.Write(ProfileKey.Point);
    });

    /// <summary>Deserializes the public parameters in libsignal bincode format.</summary>
    public static GroupPublicParams Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var parameters = new GroupPublicParams(reader.Take(32).ToArray(),
            new(Uid.Domain, reader.Point()), new(ProfileKeyPoints.Domain, reader.Point()));
        reader.Finish();
        return parameters;
    }
}
