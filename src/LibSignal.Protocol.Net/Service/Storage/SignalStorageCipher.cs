// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/storage/SignalStorageCipher.kt,
// RecordIkm.kt and core/util-jvm/src/main/java/org/signal/core/models/storageservice/StorageKey.kt
// (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Security.Cryptography;
using System.Text;
using Google.Protobuf;
using LibSignal.AccountKeys;
using LibSignal.Service.Crypto;

namespace LibSignal.Service.Storage;

/// <summary>Encrypts storage service data as a 12-byte nonce, AES-256-GCM ciphertext and 16-byte tag.</summary>
public static class SignalStorageCipher
{
    private const int NonceLength = 12;
    private const int TagLength = 16;

    /// <summary>Encrypts a manifest or record with a fresh nonce and its derived key.</summary>
    public static byte[] Encrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> plaintext)
    {
        ArgumentOutOfRangeException.ThrowIfNotEqual(key.Length, 32);
        var result = new byte[checked(NonceLength + plaintext.Length + TagLength)];
        var nonce = result.AsSpan(0, NonceLength);
        RandomNumberGenerator.Fill(nonce);
        using var cipher = new AesGcm(key, TagLength);
        cipher.Encrypt(nonce, plaintext, result.AsSpan(NonceLength, plaintext.Length), result.AsSpan(^TagLength));
        return result;
    }

    /// <summary>Authenticates and decrypts a manifest or record with its derived key.</summary>
    /// <exception cref="CryptographicException">The ciphertext is truncated or fails authentication.</exception>
    public static byte[] Decrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> ciphertext)
    {
        ArgumentOutOfRangeException.ThrowIfNotEqual(key.Length, 32);
        if (ciphertext.Length < NonceLength + TagLength)
            throw new CryptographicException("Truncated storage service ciphertext.");
        var result = new byte[ciphertext.Length - NonceLength - TagLength];
        using var cipher = new AesGcm(key, TagLength);
        cipher.Decrypt(ciphertext[..NonceLength], ciphertext[NonceLength..^TagLength], ciphertext[^TagLength..], result);
        return result;
    }
}

/// <summary>The root key for storage service manifest keys and legacy record keys.</summary>
public sealed class StorageKey
{
    private readonly byte[] key;

    /// <summary>Copies a serialized 32-byte storage service root key.</summary>
    public StorageKey(ReadOnlySpan<byte> key)
    {
        ArgumentOutOfRangeException.ThrowIfNotEqual(key.Length, 32);
        this.key = key.ToArray();
    }

    /// <summary>Derives the storage service root key from the account master key.</summary>
    public static StorageKey FromSvrKey(SvrKey key) => new(key.DeriveStorageServiceKey());

    /// <summary>Returns a copy of the serialized root key.</summary>
    public byte[] Serialize() => (byte[])key.Clone();

    /// <summary>Derives the encryption key for a specific manifest version.</summary>
    public byte[] DeriveManifestKey(ulong version) =>
        Derive(FormattableString.Invariant($"Manifest_{unchecked((long)version)}"));

    /// <summary>Derives an item key for a manifest created without record input key material.</summary>
    public byte[] DeriveItemKey(ReadOnlySpan<byte> rawId) => Derive("Item_" + Convert.ToBase64String(rawId));

    private byte[] Derive(string label) => HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(label));
}

/// <summary>The input key material supplied by a manifest for deriving its record keys.</summary>
public sealed record RecordIkm(ByteString Value)
{
    /// <summary>Generates fresh 32-byte input key material.</summary>
    public static RecordIkm Generate() => new(ByteString.CopyFrom(RandomNumberGenerator.GetBytes(32)));

    /// <summary>Derives a record encryption key for the supplied raw storage ID.</summary>
    public byte[] DeriveStorageItemKey(ReadOnlySpan<byte> rawId)
    {
        ReadOnlySpan<byte> label = "20240801_SIGNAL_STORAGE_SERVICE_ITEM_"u8;
        var info = new byte[label.Length + rawId.Length];
        label.CopyTo(info);
        rawId.CopyTo(info.AsSpan(label.Length));
        return ServiceCrypto.Hkdf(Value.Span, info, 32);
    }
}
