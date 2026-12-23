// Copyright 2023 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/kem.rs, kem/kyber1024.rs and kem/mlkem1024.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using MlKem = LibSignal.Crypto.MlKem.MlKem;

namespace LibSignal.Protocol;

/// <summary>Identifies a key encapsulation mechanism in Signal's serialized format.</summary>
public enum KemKeyType : byte
{
    /// <summary>Round 3 Kyber1024.</summary>
    Kyber1024 = 0x08,
    /// <summary>FIPS 203 ML-KEM-1024.</summary>
    MlKem1024 = 0x0A,
}

/// <summary>A public key that can be used to encapsulate a shared secret.</summary>
public sealed class KemPublicKey : IEquatable<KemPublicKey>
{
    private readonly byte[] key;

    internal KemPublicKey(KemKeyType type, byte[] key)
    {
        KeyType = type;
        this.key = key;
    }

    /// <summary>Gets the KEM algorithm used by the key.</summary>
    public KemKeyType KeyType { get; }

    /// <summary>Reads a typed KEM public key.</summary>
    public static KemPublicKey Deserialize(ReadOnlySpan<byte> value)
    {
        KemKeyType type = KemEncoding.ReadType(value);
        KemEncoding.RequireLength(value, KemEncoding.GetAlgorithm(type).PublicKeySize, type, ciphertext: false);
        return new KemPublicKey(type, value[1..].ToArray());
    }

    /// <summary>Returns the expanded public key prefixed by its algorithm byte.</summary>
    public byte[] Serialize() => [(byte)KeyType, .. key];

    /// <summary>Encapsulates a secret and returns it with the typed ciphertext.</summary>
    public (byte[] SharedSecret, byte[] Ciphertext) Encapsulate(RandomNumberGenerator? random = null)
    {
        var algorithm = KemEncoding.GetAlgorithm(KeyType);
        Span<byte> seed = stackalloc byte[MlKem.EncapsulationSeedSize];
        try
        {
            KemEncoding.FillRandom(random, seed);
            var (ciphertext, secret) = algorithm.Encapsulate(key, seed);
            return (secret, [(byte)KeyType, .. ciphertext]);
        }
        catch (CryptographicException exception)
        {
            throw new SignalProtocolException(SignalProtocolError.BadKemPublicKey,
                $"Invalid public key for {KeyType}.", exception);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    /// <inheritdoc/>
    public bool Equals(KemPublicKey? other) => other is not null && KeyType == other.KeyType &&
        CryptographicOperations.FixedTimeEquals(key, other.key);

    /// <inheritdoc/>
    public override bool Equals(object? obj) => obj is KemPublicKey other && Equals(other);

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(KeyType);
        hash.AddBytes(key);
        return hash.ToHashCode();
    }
}

/// <summary>A secret key that can recover an encapsulated shared secret.</summary>
public sealed class KemSecretKey
{
    private readonly byte[] key;

    internal KemSecretKey(KemKeyType type, byte[] key)
    {
        KeyType = type;
        this.key = key;
    }

    /// <summary>Gets the KEM algorithm used by the key.</summary>
    public KemKeyType KeyType { get; }

    /// <summary>Reads a typed KEM secret key.</summary>
    public static KemSecretKey Deserialize(ReadOnlySpan<byte> value)
    {
        KemKeyType type = KemEncoding.ReadType(value);
        KemEncoding.RequireLength(value, KemEncoding.GetAlgorithm(type).PrivateKeySize, type, ciphertext: false);
        return new KemSecretKey(type, value[1..].ToArray());
    }

    /// <summary>Returns the expanded secret key prefixed by its algorithm byte.</summary>
    public byte[] Serialize() => [(byte)KeyType, .. key];

    /// <summary>Decapsulates a typed ciphertext using this secret key.</summary>
    public byte[] Decapsulate(ReadOnlySpan<byte> ciphertext)
    {
        KemKeyType type = KemEncoding.ReadType(ciphertext);
        var algorithm = KemEncoding.GetAlgorithm(type);
        KemEncoding.RequireLength(ciphertext, algorithm.CiphertextSize, type, ciphertext: true);
        KemEncoding.RequireSameType(type, KeyType);
        // libsignal decapsulates expanded keys after checking their lengths.
        return algorithm.DecapsulateUnchecked(key, ciphertext[1..]);
    }
}

/// <summary>A public and secret KEM key for the same algorithm.</summary>
public sealed class KemKeyPair
{
    /// <summary>Creates a key pair for a single KEM algorithm.</summary>
    public KemKeyPair(KemPublicKey publicKey, KemSecretKey secretKey)
    {
        KemEncoding.RequireSameType(secretKey.KeyType, publicKey.KeyType);
        PublicKey = publicKey;
        SecretKey = secretKey;
    }

    /// <summary>Gets the encapsulation key.</summary>
    public KemPublicKey PublicKey { get; }

    /// <summary>Gets the decapsulation key.</summary>
    public KemSecretKey SecretKey { get; }

    /// <summary>Reads both keys from their typed encodings.</summary>
    public static KemKeyPair FromPublicAndPrivate(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> secretKey) =>
        new(KemPublicKey.Deserialize(publicKey), KemSecretKey.Deserialize(secretKey));

    /// <summary>Generates a KEM key pair for the selected algorithm.</summary>
    public static KemKeyPair Generate(KemKeyType type, RandomNumberGenerator? random = null)
    {
        var algorithm = KemEncoding.GetAlgorithm(type);
        Span<byte> seed = stackalloc byte[MlKem.KeyGenerationSeedSize];
        try
        {
            KemEncoding.FillRandom(random, seed);
            var (publicKey, privateKey) = algorithm.GenerateKeyPair(seed);
            return new(new KemPublicKey(type, publicKey), new KemSecretKey(type, privateKey));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }
}

internal static class KemEncoding
{
    internal static KemKeyType ReadType(ReadOnlySpan<byte> value)
    {
        if (value.IsEmpty)
            throw new SignalProtocolException(SignalProtocolError.NoKeyTypeIdentifier, "No KEM type identifier.");
        return value[0] switch
        {
            0x08 => KemKeyType.Kyber1024,
            0x0A => KemKeyType.MlKem1024,
            byte type => throw BadType(type),
        };
    }

    internal static MlKem GetAlgorithm(KemKeyType type) => type switch
    {
        KemKeyType.Kyber1024 => MlKem.Kyber1024,
        KemKeyType.MlKem1024 => MlKem.MlKem1024,
        _ => throw BadType((byte)type),
    };

    internal static void RequireLength(ReadOnlySpan<byte> value, int expected, KemKeyType type, bool ciphertext)
    {
        if (value.Length != expected + 1)
            throw new SignalProtocolException(ciphertext ? SignalProtocolError.BadKemCiphertextLength :
                SignalProtocolError.BadKemKeyLength, $"Invalid {type} data length {value.Length}.");
    }

    internal static void RequireSameType(KemKeyType actual, KemKeyType expected)
    {
        if (actual != expected)
            throw new SignalProtocolException(SignalProtocolError.WrongKemKeyType,
                $"Unexpected KEM type {actual}, expected {expected}.");
    }

    internal static void FillRandom(RandomNumberGenerator? random, Span<byte> destination)
    {
        if (random is null)
            RandomNumberGenerator.Fill(destination);
        else
            random.GetBytes(destination);
    }

    private static SignalProtocolException BadType(byte type) =>
        new(SignalProtocolError.BadKemKeyType, $"Unsupported KEM type 0x{type:X2}.");
}
