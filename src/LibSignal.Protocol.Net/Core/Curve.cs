// Copyright 2020-2021 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/core/src/curve.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using LibSignal.Crypto;

namespace LibSignal.Core;

/// <summary>Identifies the algorithm used by an elliptic curve key.</summary>
public enum CurveKeyType : byte
{
    /// <summary>A Curve25519 key.</summary>
    Djb = 0x05,
}

/// <summary>Identifies a failure to decode or use a curve key.</summary>
public enum CurveError
{
    /// <summary>The type byte is missing.</summary>
    NoKeyTypeIdentifier,
    /// <summary>The type byte does not identify a supported algorithm.</summary>
    BadKeyType,
    /// <summary>The key did not have the required length.</summary>
    BadKeyLength,
    /// <summary>The resulting shared secret was all zeros.</summary>
    InvalidKeyAgreement,
}

/// <summary>A failure to decode or use a Signal curve key.</summary>
public sealed class CurveException : CryptographicException
{
    internal CurveException(CurveError error, string message) : base(message) => Error = error;

    /// <summary>Gets the underlying curve error.</summary>
    public CurveError Error { get; }
}

/// <summary>A Signal Curve25519 public key.</summary>
public sealed class PublicKey : IEquatable<PublicKey>
{
    private readonly byte[] key;

    private PublicKey(byte[] key) => this.key = key;

    /// <summary>Gets the type of this key.</summary>
    public CurveKeyType KeyType => CurveKeyType.Djb;

    /// <summary>Reads the type byte and the 32-byte public key, allowing trailing data.</summary>
    public static PublicKey Deserialize(ReadOnlySpan<byte> value)
    {
        if (value.IsEmpty)
            throw new CurveException(CurveError.NoKeyTypeIdentifier, "No key type identifier.");
        if (value[0] != (byte)CurveKeyType.Djb)
            throw new CurveException(CurveError.BadKeyType, $"Unsupported key type 0x{value[0]:X2}.");
        if (value.Length < 33)
            throw new CurveException(CurveError.BadKeyLength, $"Invalid typed public key length {value.Length}.");
        return new PublicKey(value.Slice(1, 32).ToArray());
    }

    /// <summary>Reads an untyped 32-byte Curve25519 public key.</summary>
    public static PublicKey FromDjbPublicKeyBytes(ReadOnlySpan<byte> value)
    {
        if (value.Length != 32)
            throw new CurveException(CurveError.BadKeyLength, $"Invalid public key length {value.Length}.");
        return new PublicKey(value.ToArray());
    }

    /// <summary>Returns the raw 32-byte public key.</summary>
    public byte[] GetPublicKeyBytes() => (byte[])key.Clone();

    /// <summary>Returns the public key prefixed by its type byte.</summary>
    public byte[] Serialize() => [(byte)KeyType, .. key];

    /// <summary>Seals plaintext with Signal's base-mode X25519 HPKE suite and the given context and associated data.</summary>
    public byte[] HpkeSeal(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> info, ReadOnlySpan<byte> associatedData) =>
        SignalHpke.Seal(this, plaintext, info, associatedData);

    /// <summary>Checks whether the key has a canonical representation in the prime-order subgroup.</summary>
    public bool IsCanonical() => CurvePrimitives.IsCanonical(key);

    /// <summary>Verifies a Signal XEdDSA signature.</summary>
    public bool VerifySignature(ReadOnlyMemory<byte> message, ReadOnlySpan<byte> signature) =>
        CurvePrimitives.Verify(key, [message], signature);

    /// <summary>Verifies a Signal XEdDSA signature over the concatenation of the message parts.</summary>
    public bool VerifySignatureForMultipartMessage(IReadOnlyList<ReadOnlyMemory<byte>> message,
        ReadOnlySpan<byte> signature) => CurvePrimitives.Verify(key, message, signature);

    /// <inheritdoc/>
    public bool Equals(PublicKey? other) => other is not null &&
        CryptographicOperations.FixedTimeEquals(key, other.key);

    /// <inheritdoc/>
    public override bool Equals(object? obj) => obj is PublicKey other && Equals(other);

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.AddBytes(key);
        return hash.ToHashCode();
    }

    internal byte[] Agree(byte[] privateKey) => CurvePrimitives.Agree(privateKey, key);
}

/// <summary>A Signal Curve25519 private key.</summary>
public sealed class PrivateKey
{
    private readonly byte[] key;

    private PrivateKey(byte[] key)
    {
        key[0] &= 248;
        key[31] &= 127;
        key[31] |= 64;
        this.key = key;
    }

    /// <summary>Gets the type of this key.</summary>
    public CurveKeyType KeyType => CurveKeyType.Djb;

    /// <summary>Reads and clamps a 32-byte private key.</summary>
    public static PrivateKey Deserialize(ReadOnlySpan<byte> value)
    {
        if (value.Length != 32)
            throw new CurveException(CurveError.BadKeyLength, $"Invalid private key length {value.Length}.");
        return new PrivateKey(value.ToArray());
    }

    /// <summary>Generates a private key using the supplied random source or the system CSPRNG.</summary>
    public static PrivateKey Generate(RandomNumberGenerator? random = null)
    {
        byte[] bytes = new byte[32];
        if (random is null)
            RandomNumberGenerator.Fill(bytes);
        else
            random.GetBytes(bytes);
        return new PrivateKey(bytes);
    }

    /// <summary>Returns the clamped 32-byte private key.</summary>
    public byte[] Serialize() => (byte[])key.Clone();

    /// <summary>Derives the corresponding Curve25519 public key.</summary>
    public PublicKey GetPublicKey() => PublicKey.FromDjbPublicKeyBytes(CurvePrimitives.DerivePublicKey(key));

    /// <summary>Authenticates and opens a Signal base-mode HPKE ciphertext with the given context and associated data.</summary>
    public byte[] HpkeOpen(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> info, ReadOnlySpan<byte> associatedData) =>
        SignalHpke.Open(this, ciphertext, info, associatedData);

    /// <summary>Creates a randomized Signal XEdDSA signature.</summary>
    public byte[] CalculateSignature(ReadOnlyMemory<byte> message, RandomNumberGenerator? random = null) =>
        CurvePrimitives.Sign(key, [message], random);

    /// <summary>Creates a randomized XEdDSA signature over the concatenation of the message parts.</summary>
    public byte[] CalculateSignatureForMultipartMessage(IReadOnlyList<ReadOnlyMemory<byte>> message,
        RandomNumberGenerator? random = null) => CurvePrimitives.Sign(key, message, random);

    /// <summary>Performs X25519 key agreement and rejects an all-zero shared secret.</summary>
    public byte[] CalculateAgreement(PublicKey theirKey)
    {
        byte[] shared = theirKey.Agree(key);
        Span<byte> zero = stackalloc byte[32];
        zero.Clear();
        if (CryptographicOperations.FixedTimeEquals(shared, zero))
            throw new CurveException(CurveError.InvalidKeyAgreement, "Invalid all-zero shared secret.");
        return shared;
    }
}

/// <summary>A Signal Curve25519 key pair.</summary>
/// <param name="PublicKey">The public key.</param>
/// <param name="PrivateKey">The private key.</param>
public sealed record KeyPair(PublicKey PublicKey, PrivateKey PrivateKey)
{
    /// <summary>Creates a key pair from a private key.</summary>
    public static KeyPair FromPrivateKey(PrivateKey privateKey) => new(privateKey.GetPublicKey(), privateKey);

    /// <summary>Reads a serialized public and private key.</summary>
    public static KeyPair FromPublicAndPrivate(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> privateKey) =>
        new(PublicKey.Deserialize(publicKey), PrivateKey.Deserialize(privateKey));

    /// <summary>Generates a new Curve25519 key pair.</summary>
    public static KeyPair Generate(RandomNumberGenerator? random = null) => FromPrivateKey(PrivateKey.Generate(random));

    /// <summary>Creates a randomized Signal XEdDSA signature.</summary>
    public byte[] CalculateSignature(ReadOnlyMemory<byte> message, RandomNumberGenerator? random = null) =>
        PrivateKey.CalculateSignature(message, random);

    /// <summary>Performs X25519 key agreement with the given public key.</summary>
    public byte[] CalculateAgreement(PublicKey theirKey) => PrivateKey.CalculateAgreement(theirKey);
}
