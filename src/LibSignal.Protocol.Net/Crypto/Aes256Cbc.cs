// Copyright 2023 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/crypto/src/aes_cbc.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;

namespace LibSignal.Crypto;

/// <summary>AES-256 in CBC mode with PKCS#7 padding.</summary>
public static class Aes256Cbc
{
    /// <summary>Encrypts plaintext with a 32-byte key and a 16-byte IV.</summary>
    public static byte[] Encrypt(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv)
    {
        using Aes aes = Create(key, iv);
        return aes.EncryptCbc(plaintext, iv, PaddingMode.PKCS7);
    }

    /// <summary>Decrypts CBC ciphertext with a 32-byte key and a 16-byte IV.</summary>
    public static byte[] Decrypt(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv)
    {
        if (ciphertext.IsEmpty || ciphertext.Length % 16 != 0)
            throw new CryptographicException("Ciphertext length must be a nonzero multiple of 16.");
        using Aes aes = Create(key, iv);
        return aes.DecryptCbc(ciphertext, iv, PaddingMode.PKCS7);
    }

    private static Aes Create(ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv)
    {
        if (key.Length != 32 || iv.Length != 16)
            throw new ArgumentException("AES-256-CBC requires a 32-byte key and a 16-byte IV.");
        var aes = Aes.Create();
        aes.SetKey(key);
        return aes;
    }
}
