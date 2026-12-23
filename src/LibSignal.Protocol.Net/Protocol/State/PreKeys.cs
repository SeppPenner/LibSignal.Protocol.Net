// Copyright 2020-2023 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/state/prekey.rs, signed_prekey.rs, kyber_prekey.rs and bundle.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Protocol.Proto.Storage;

namespace LibSignal.Protocol;

/// <summary>A stored one-time Curve25519 prekey.</summary>
public sealed class PreKeyRecord
{
    private readonly PreKeyRecordStructure record;

    /// <summary>Creates a record from a prekey identifier and a Curve25519 key pair.</summary>
    public PreKeyRecord(uint id, KeyPair keyPair) : this(new PreKeyRecordStructure
    {
        Id = id,
        PublicKey = ByteString.CopyFrom(keyPair.PublicKey.Serialize()),
        PrivateKey = ByteString.CopyFrom(keyPair.PrivateKey.Serialize()),
    }) { }

    private PreKeyRecord(PreKeyRecordStructure record) => this.record = record;

    /// <summary>Gets the prekey identifier.</summary>
    public uint Id => record.Id;

    /// <summary>Gets the public prekey.</summary>
    public PublicKey PublicKey => SignalProtocolException.ReadPublicKey(record.PublicKey.Span);

    /// <summary>Gets the private prekey.</summary>
    public PrivateKey PrivateKey => SignalProtocolException.ReadPrivateKey(record.PrivateKey.Span);

    /// <summary>Gets the stored Curve25519 key pair.</summary>
    public KeyPair KeyPair => new(PublicKey, PrivateKey);

    /// <summary>Returns the stored prekey encoding.</summary>
    public byte[] Serialize() => record.ToByteArray();

    /// <summary>Reads a stored prekey.</summary>
    public static PreKeyRecord Deserialize(ReadOnlySpan<byte> bytes) =>
        new(SignalProtocolException.Parse(PreKeyRecordStructure.Parser, bytes));
}

/// <summary>A stored, identity-signed Curve25519 prekey.</summary>
public sealed class SignedPreKeyRecord
{
    private readonly SignedPreKeyRecordStructure record;

    /// <summary>Creates a signed prekey record.</summary>
    public SignedPreKeyRecord(uint id, Timestamp timestamp, KeyPair keyPair, ReadOnlySpan<byte> signature)
        : this(SignedPreKeyEncoding.Create(id, timestamp, keyPair.PublicKey.Serialize(),
            keyPair.PrivateKey.Serialize(), signature)) { }

    private SignedPreKeyRecord(SignedPreKeyRecordStructure record) => this.record = record;

    /// <summary>Gets the signed prekey identifier.</summary>
    public uint Id => record.Id;

    /// <summary>Gets the prekey creation timestamp.</summary>
    public Timestamp Timestamp => new(record.Timestamp);

    /// <summary>Gets the identity signature over the typed public key.</summary>
    public ReadOnlyMemory<byte> Signature => record.Signature.Memory;

    /// <summary>Gets the Curve25519 public key.</summary>
    public PublicKey PublicKey => SignalProtocolException.ReadPublicKey(record.PublicKey.Span);

    /// <summary>Gets the stored Curve25519 key pair.</summary>
    public KeyPair KeyPair => new(PublicKey, SignalProtocolException.ReadPrivateKey(record.PrivateKey.Span));

    /// <summary>Returns the stored prekey encoding.</summary>
    public byte[] Serialize() => record.ToByteArray();

    /// <summary>Reads a stored signed prekey.</summary>
    public static SignedPreKeyRecord Deserialize(ReadOnlySpan<byte> bytes) =>
        new(SignalProtocolException.Parse(SignedPreKeyRecordStructure.Parser, bytes));
}

/// <summary>A stored, identity-signed Kyber or ML-KEM prekey.</summary>
public sealed class KyberPreKeyRecord
{
    private readonly SignedPreKeyRecordStructure record;

    /// <summary>Creates a signed KEM prekey record.</summary>
    public KyberPreKeyRecord(uint id, Timestamp timestamp, KemKeyPair keyPair, ReadOnlySpan<byte> signature)
        : this(SignedPreKeyEncoding.Create(id, timestamp, keyPair.PublicKey.Serialize(),
            keyPair.SecretKey.Serialize(), signature)) { }

    private KyberPreKeyRecord(SignedPreKeyRecordStructure record) => this.record = record;

    /// <summary>Gets the KEM prekey identifier.</summary>
    public uint Id => record.Id;

    /// <summary>Gets the prekey creation timestamp.</summary>
    public Timestamp Timestamp => new(record.Timestamp);

    /// <summary>Gets the identity signature over the typed KEM public key.</summary>
    public ReadOnlyMemory<byte> Signature => record.Signature.Memory;

    /// <summary>Gets the KEM public key.</summary>
    public KemPublicKey PublicKey => KemPublicKey.Deserialize(record.PublicKey.Span);

    /// <summary>Gets the KEM secret key.</summary>
    public KemSecretKey SecretKey => KemSecretKey.Deserialize(record.PrivateKey.Span);

    /// <summary>Gets the stored KEM key pair.</summary>
    public KemKeyPair KeyPair => new(PublicKey, SecretKey);

    /// <summary>Returns the stored KEM prekey encoding.</summary>
    public byte[] Serialize() => record.ToByteArray();

    /// <summary>Reads a stored KEM prekey.</summary>
    public static KyberPreKeyRecord Deserialize(ReadOnlySpan<byte> bytes) =>
        new(SignalProtocolException.Parse(SignedPreKeyRecordStructure.Parser, bytes));

    /// <summary>Generates a new KEM prekey and authenticates it with the identity key.</summary>
    public static KyberPreKeyRecord Generate(KemKeyType type, uint id, PrivateKey signingKey,
        RandomNumberGenerator? random = null)
    {
        var pair = KemKeyPair.Generate(type, random);
        byte[] signature = signingKey.CalculateSignature(pair.PublicKey.Serialize(), random);
        return new(id, Timestamp.FromDateTimeOffset(DateTimeOffset.UtcNow), pair, signature);
    }
}

internal static class SignedPreKeyEncoding
{
    internal static SignedPreKeyRecordStructure Create(uint id, Timestamp timestamp, byte[] publicKey, byte[] privateKey,
        ReadOnlySpan<byte> signature) => new()
    {
        Id = id,
        Timestamp = timestamp.EpochMilliseconds,
        PublicKey = ByteString.CopyFrom(publicKey),
        PrivateKey = ByteString.CopyFrom(privateKey),
        Signature = ByteString.CopyFrom(signature),
    };
}

/// <summary>The public prekeys and identity needed to establish a session with a remote device.</summary>
public sealed class PreKeyBundle
{
    /// <summary>Creates a bundle containing a signed Curve25519 prekey and a signed KEM prekey.</summary>
    public PreKeyBundle(uint registrationId, DeviceId deviceId, (uint Id, PublicKey Key)? preKey,
        uint signedPreKeyId, PublicKey signedPreKey, ReadOnlySpan<byte> signedPreKeySignature,
        uint kyberPreKeyId, KemPublicKey kyberPreKey, ReadOnlySpan<byte> kyberPreKeySignature, IdentityKey identityKey)
    {
        if (deviceId.Value == 0)
            throw new SignalProtocolException(SignalProtocolError.InvalidArgument, "Invalid device ID.");
        RegistrationId = registrationId;
        DeviceId = deviceId;
        PreKey = preKey;
        SignedPreKeyId = signedPreKeyId;
        SignedPreKey = signedPreKey;
        SignedPreKeySignature = signedPreKeySignature.ToArray();
        KyberPreKeyId = kyberPreKeyId;
        KyberPreKey = kyberPreKey;
        KyberPreKeySignature = kyberPreKeySignature.ToArray();
        IdentityKey = identityKey;
    }

    /// <summary>Gets the remote registration identifier.</summary>
    public uint RegistrationId { get; }

    /// <summary>Gets the remote device identifier.</summary>
    public DeviceId DeviceId { get; }

    /// <summary>Gets the optional one-time Curve25519 prekey.</summary>
    public (uint Id, PublicKey Key)? PreKey { get; }

    /// <summary>Gets the signed Curve25519 prekey identifier.</summary>
    public uint SignedPreKeyId { get; }

    /// <summary>Gets the signed Curve25519 public key.</summary>
    public PublicKey SignedPreKey { get; }

    /// <summary>Gets the identity signature over the signed Curve25519 public key.</summary>
    public ReadOnlyMemory<byte> SignedPreKeySignature { get; }

    /// <summary>Gets the signed KEM prekey identifier.</summary>
    public uint KyberPreKeyId { get; }

    /// <summary>Gets the signed KEM public key.</summary>
    public KemPublicKey KyberPreKey { get; }

    /// <summary>Gets the identity signature over the signed KEM public key.</summary>
    public ReadOnlyMemory<byte> KyberPreKeySignature { get; }

    /// <summary>Gets the remote identity key.</summary>
    public IdentityKey IdentityKey { get; }
}
