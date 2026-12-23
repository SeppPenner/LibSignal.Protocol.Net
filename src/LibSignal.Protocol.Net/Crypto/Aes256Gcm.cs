// Copyright 2021 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/crypto/src/aes_gcm.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;

namespace LibSignal.Crypto;

/// <summary>One-shot AES-256-GCM with the Signal nonce and tag sizes.</summary>
public static class Aes256Gcm
{
    /// <summary>The required nonce length in bytes.</summary>
    public const int NonceSize = 12;

    /// <summary>The authentication tag length in bytes.</summary>
    public const int TagSize = 16;

    /// <summary>Encrypts a message and returns the ciphertext and detached authentication tag.</summary>
    public static (byte[] Ciphertext, byte[] Tag) Encrypt(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> associatedData = default)
    {
        ValidateInputs(key, nonce);
        using var aes = new AesGcm(key, TagSize);
        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[TagSize];
        aes.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);
        return (ciphertext, tag);
    }

    /// <summary>Authenticates and decrypts a message with a detached tag.</summary>
    public static byte[] Decrypt(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> tag, ReadOnlySpan<byte> associatedData = default)
    {
        ValidateInputs(key, nonce);
        if (tag.Length != TagSize)
            throw new CryptographicException("Invalid AES-GCM authentication tag.");
        using var aes = new AesGcm(key, TagSize);
        byte[] plaintext = new byte[ciphertext.Length];
        aes.Decrypt(nonce, ciphertext, tag, plaintext, associatedData);
        return plaintext;
    }

    private static void ValidateInputs(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce)
    {
        if (nonce.Length != NonceSize)
            throw new ArgumentException("AES-GCM requires a 12-byte nonce.", nameof(nonce));
        if (key.Length != 32)
            throw new ArgumentException("AES-256 requires a 32-byte key.", nameof(key));
    }
}
