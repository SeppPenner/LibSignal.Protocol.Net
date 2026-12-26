// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/crypto/src/hpke.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Security.Cryptography;
using LibSignal.Core;

namespace LibSignal.Crypto;

internal static class SignalHpke
{
    private const byte CiphertextType = 1;
    private const int EncapsulatedSize = 32;
    private const int HeaderSize = 1 + EncapsulatedSize;
    internal const int CiphertextOverhead = HeaderSize + Aes256Gcm.TagSize;
    private static ReadOnlySpan<byte> KemSuite => "KEM\x00\x20"u8;
    private static ReadOnlySpan<byte> Suite => "HPKE\x00\x20\x00\x01\x00\x02"u8;

    internal static byte[] Seal(PublicKey recipient, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> info,
        ReadOnlySpan<byte> associatedData)
    {
        PrivateKey ephemeral = PrivateKey.Generate();
        byte[] encapsulated = ephemeral.GetPublicKey().GetPublicKeyBytes();
        Span<byte> key = stackalloc byte[32];
        Span<byte> nonce = stackalloc byte[Aes256Gcm.NonceSize];
        try
        {
            Schedule(ephemeral.CalculateAgreement(recipient), encapsulated, recipient.GetPublicKeyBytes(), info, key, nonce);
            var (ciphertext, tag) = Aes256Gcm.Encrypt(plaintext, key, nonce, associatedData);
            return [CiphertextType, .. encapsulated, .. ciphertext, .. tag];
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(nonce);
        }
    }

    internal static byte[] Open(PrivateKey recipient, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> info,
        ReadOnlySpan<byte> associatedData)
    {
        if (ciphertext.IsEmpty)
            throw new CryptographicException("Missing Signal HPKE ciphertext type.");
        if (ciphertext[0] != CiphertextType)
            throw new CryptographicException("Unsupported Signal HPKE ciphertext type.");
        if (ciphertext.Length < CiphertextOverhead)
            throw new CryptographicException("Truncated Signal HPKE ciphertext.");

        var encapsulated = ciphertext.Slice(1, EncapsulatedSize);
        Span<byte> key = stackalloc byte[32];
        Span<byte> nonce = stackalloc byte[Aes256Gcm.NonceSize];
        try
        {
            Schedule(recipient.CalculateAgreement(PublicKey.FromDjbPublicKeyBytes(encapsulated)),
                encapsulated, recipient.GetPublicKey().GetPublicKeyBytes(), info, key, nonce);
            return Aes256Gcm.Decrypt(ciphertext[HeaderSize..^Aes256Gcm.TagSize], key, nonce,
                ciphertext[^Aes256Gcm.TagSize..], associatedData);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(nonce);
        }
    }

    private static void Schedule(Span<byte> dh, ReadOnlySpan<byte> encapsulated, ReadOnlySpan<byte> recipient,
        ReadOnlySpan<byte> info, Span<byte> key, Span<byte> nonce)
    {
        Span<byte> extractKey = stackalloc byte[32];
        Span<byte> shared = stackalloc byte[32];
        Span<byte> context = stackalloc byte[65];
        context[0] = 0; // Base mode.
        try
        {
            Extract(KemSuite, "eae_prk"u8, dh, [], extractKey);
            Expand(KemSuite, "shared_secret"u8, [.. encapsulated, .. recipient], extractKey, shared);
            Extract(Suite, "psk_id_hash"u8, [], [], context.Slice(1, 32));
            Extract(Suite, "info_hash"u8, info, [], context[33..]);
            Extract(Suite, "secret"u8, [], shared, extractKey);
            Expand(Suite, "key"u8, context, extractKey, key);
            Expand(Suite, "base_nonce"u8, context, extractKey, nonce);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dh);
            CryptographicOperations.ZeroMemory(extractKey);
            CryptographicOperations.ZeroMemory(shared);
        }
    }

    private static void Extract(ReadOnlySpan<byte> suite, ReadOnlySpan<byte> label, ReadOnlySpan<byte> input,
        ReadOnlySpan<byte> salt, Span<byte> output)
    {
        using var mac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, salt);
        mac.AppendData("HPKE-v1"u8);
        mac.AppendData(suite);
        mac.AppendData(label);
        mac.AppendData(input);
        mac.GetHashAndReset(output);
    }

    private static void Expand(ReadOnlySpan<byte> suite, ReadOnlySpan<byte> label, ReadOnlySpan<byte> context,
        ReadOnlySpan<byte> key, Span<byte> output)
    {
        Span<byte> length = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(length, checked((ushort)output.Length));
        HKDF.Expand(HashAlgorithmName.SHA256, key, output, [.. length, .. "HPKE-v1"u8, .. suite, .. label, .. context]);
    }
}
