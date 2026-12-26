// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/provisioning/src/v2.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using Google.Protobuf;
using LibSignal.Crypto.MlKem;
using LibSignal.Provisioning.Proto;

namespace LibSignal.Provisioning;

/// <summary>Holds the secondary device's single-use post-quantum receive state.</summary>
public sealed class ProvisioningCipherV2 : IDisposable
{
    /// <summary>The serialized hybrid public key size in bytes.</summary>
    public const int PublicKeySize = ProvisioningHpke.KemSize + ProvisioningHpke.PointSize;

    private const int PskSize = 32;
    private static ReadOnlySpan<byte> ProvisionTimeContext => "signal.org/provisioning/v2/pts_export"u8;
    private static ReadOnlySpan<byte> SecondaryUidContext => "signal.org/provisioning/v2/uid_export"u8;
    private readonly object gate = new();
    private readonly byte[] publicKey;
    private readonly byte[] privateKey;
    private readonly byte[] psk;
    private readonly ProvisioningType type;
    private bool disposed;

    internal ProvisioningCipherV2(ReadOnlySpan<byte> ikm, ReadOnlySpan<byte> psk, ProvisioningType type)
    {
        _ = GetInfo(type);
        ArgumentOutOfRangeException.ThrowIfNotEqual(psk.Length, PskSize, nameof(psk));
        Span<byte> seed = stackalloc byte[32];
        ProvisioningHpke.DeriveKeyPairSeed(ikm, seed);
        try
        {
            (publicKey, privateKey) = ProvisioningHpke.DeriveKeys(seed);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }

        this.psk = psk.ToArray();
        this.type = type;
    }

    /// <summary>Generates a fresh secondary device key pair and preshared key.</summary>
    public static ProvisioningCipherV2 Generate(ProvisioningType type)
    {
        Span<byte> random = stackalloc byte[64 + PskSize];
        RandomNumberGenerator.Fill(random);
        try
        {
            return new ProvisioningCipherV2(random[..64], random[64..], type);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(random);
        }
    }

    /// <summary>Returns the public key for the secondary device to upload to the server.</summary>
    public byte[] GetPublicKey() => (byte[])publicKey.Clone();

    /// <summary>Returns the public key hash for the secondary device's QR code.</summary>
    public byte[] GetPublicKeyHash() => HashPublicKey(publicKey);

    /// <summary>Returns a copy of the preshared key for the secondary device's QR code.</summary>
    public byte[] GetPresharedKey()
    {
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            return (byte[])psk.Clone();
        }
    }

    /// <summary>Computes the QR code hash of a serialized provisioning v2 public key.</summary>
    public static byte[] HashPublicKey(ReadOnlySpan<byte> publicKey)
    {
        ArgumentOutOfRangeException.ThrowIfNotEqual(publicKey.Length, PublicKeySize, nameof(publicKey));
        byte[] output = new byte[32];
        Keccak.TurboShake256(publicKey, output);
        return output;
    }

    /// <summary>Checks the public key against the hash from the secondary device's QR code.</summary>
    public static bool PublicKeyHashMatches(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> hash) =>
        CryptographicOperations.FixedTimeEquals(HashPublicKey(publicKey), hash);

    /// <summary>Encrypts a serialized provisioning message using the secondary's public and preshared keys.</summary>
    public static EncryptedProvisioningMessage Encrypt(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> psk,
        ReadOnlySpan<byte> message, ProvisioningType type)
    {
        Span<byte> randomness = stackalloc byte[80];
        RandomNumberGenerator.Fill(randomness);
        try
        {
            return Encrypt(publicKey, psk, message, type, randomness);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(randomness);
        }
    }

    internal static EncryptedProvisioningMessage Encrypt(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> psk,
        ReadOnlySpan<byte> message, ProvisioningType type, ReadOnlySpan<byte> randomness)
    {
        ArgumentOutOfRangeException.ThrowIfNotEqual(psk.Length, PskSize, nameof(psk));
        if (publicKey.Length != PublicKeySize || !MlKem.MlKem1024.ValidatePublicKey(publicKey[..ProvisioningHpke.KemSize]))
            throw new ProvisioningException(ProvisioningError.MalformedPublicKey);

        ReadOnlySpan<byte> info = GetInfo(type);
        Span<byte> shared = stackalloc byte[32];
        Span<byte> schedule = stackalloc byte[ProvisioningHpke.ScheduleSize];
        try
        {
            byte[] encapsulated = ProvisioningHpke.Encapsulate(publicKey, randomness, shared);
            ProvisioningHpke.Schedule(shared, psk, info, schedule);
            using var aes = new AesGcm(schedule[..ProvisioningHpke.KeySize], ProvisioningHpke.TagSize);
            byte[] body = new byte[message.Length + ProvisioningHpke.TagSize];
            aes.Encrypt(schedule.Slice(ProvisioningHpke.KeySize, ProvisioningHpke.NonceSize), message,
                body.AsSpan(0, message.Length), body.AsSpan(message.Length));
            byte[] envelope = new ProvisionEnvelope
            {
                Body = ByteString.CopyFrom(body),
                EncappedKeyV2 = ByteString.CopyFrom(encapsulated),
            }.ToByteArray();
            return new EncryptedProvisioningMessage(envelope, ProvisioningHpke.Export(schedule, ProvisionTimeContext),
                ProvisioningHpke.Export(schedule, SecondaryUidContext));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(shared);
            CryptographicOperations.ZeroMemory(schedule);
        }
    }

    /// <summary>Authenticates and decrypts one envelope and erases the receive secrets after the attempt.</summary>
    public DecryptedProvisioningMessage Decrypt(ReadOnlySpan<byte> envelope)
    {
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            try
            {
                return DecryptCore(envelope);
            }
            finally
            {
                Dispose();
            }
        }
    }

    private DecryptedProvisioningMessage DecryptCore(ReadOnlySpan<byte> envelope)
    {
        ProvisionEnvelope value = ProvisioningException.ParseEnvelope(envelope);
        if (value.EncappedKeyV2.Length != PublicKeySize)
            throw new ProvisioningException(ProvisioningError.MalformedPublicKey);
        if (value.Body.Length < ProvisioningHpke.TagSize)
            throw new ProvisioningException(ProvisioningError.InvalidHpkeSealedMessage);

        Span<byte> shared = stackalloc byte[32];
        Span<byte> schedule = stackalloc byte[ProvisioningHpke.ScheduleSize];
        try
        {
            ProvisioningHpke.Decapsulate(privateKey, publicKey, value.EncappedKeyV2.Span, shared);
            ProvisioningHpke.Schedule(shared, psk, GetInfo(type), schedule);
            using var aes = new AesGcm(schedule[..ProvisioningHpke.KeySize], ProvisioningHpke.TagSize);
            ReadOnlySpan<byte> body = value.Body.Span;
            byte[] message = new byte[body.Length - ProvisioningHpke.TagSize];
            aes.Decrypt(schedule.Slice(ProvisioningHpke.KeySize, ProvisioningHpke.NonceSize),
                body[..message.Length], body[message.Length..], message);
            return new DecryptedProvisioningMessage(message, ProvisioningHpke.Export(schedule, ProvisionTimeContext),
                ProvisioningHpke.Export(schedule, SecondaryUidContext));
        }
        catch (CryptographicException error)
        {
            throw new ProvisioningException(ProvisioningError.InvalidHpkeSealedMessage, error);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(shared);
            CryptographicOperations.ZeroMemory(schedule);
        }
    }

    /// <summary>Erases the receive secrets without attempting decryption.</summary>
    public void Dispose()
    {
        lock (gate)
        {
            CryptographicOperations.ZeroMemory(privateKey);
            CryptographicOperations.ZeroMemory(psk);
            disposed = true;
        }
    }

    private static ReadOnlySpan<byte> GetInfo(ProvisioningType type) => type switch
    {
        ProvisioningType.Link => "signal.org/provisioning/v2/linkdevice/ProvisionEnvelope"u8,
        ProvisioningType.Rereg => "signal.org/provisioning/v2/rereg/ProvisionEnvelope"u8,
        _ => throw new ArgumentOutOfRangeException(nameof(type)),
    };
}

internal static class ProvisioningLinkingSecrets
{
    // Order matches append_linking_secrets in rust/bridge/shared/types/src/lib.rs.
    internal static byte[] Append(ReadOnlySpan<byte> previous, ReadOnlySpan<byte> secret, ReadOnlySpan<byte> uid) =>
        [.. previous, .. secret, .. uid];
}

/// <summary>The primary device's provisioning envelope and exported secrets.</summary>
/// <param name="Envelope">The serialized provisioning envelope to send.</param>
/// <param name="ProvisionTimeSecret">The 32-byte provision-time secret.</param>
/// <param name="SecondaryUid">The 32-byte secondary device identifier.</param>
public sealed record EncryptedProvisioningMessage(byte[] Envelope, byte[] ProvisionTimeSecret, byte[] SecondaryUid)
{
    /// <summary>Appends this secondary's entry to the primary's existing linking secrets blob.</summary>
    public byte[] AppendLinkingSecrets(ReadOnlySpan<byte> previous = default) =>
        ProvisioningLinkingSecrets.Append(previous, ProvisionTimeSecret, SecondaryUid);
}

/// <summary>The decrypted provisioning message and exported secrets.</summary>
/// <param name="Message">The serialized provisioning message from the primary device.</param>
/// <param name="ProvisionTimeSecret">The 32-byte provision-time secret.</param>
/// <param name="SecondaryUid">The 32-byte secondary device identifier.</param>
public sealed record DecryptedProvisioningMessage(byte[] Message, byte[] ProvisionTimeSecret, byte[] SecondaryUid);
