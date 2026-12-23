// Copyright 2020-2022 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/bridge/shared/src/crypto.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Modes.Gcm;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;

namespace LibSignal.Crypto;

/// <summary>One-shot AES-256-GCM-SIV with a 12-byte nonce and a 16-byte appended tag.</summary>
public static class Aes256GcmSiv
{
    /// <summary>Encrypts and authenticates plaintext and returns the ciphertext followed by its tag.</summary>
    public static byte[] Encrypt(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default) => Transform(true, plaintext, key, nonce, associatedData);

    /// <summary>Verifies the tag and returns the plaintext, or throws if authentication fails.</summary>
    public static byte[] Decrypt(ReadOnlySpan<byte> input, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default) => Transform(false, input, key, nonce, associatedData);

    private static byte[] Transform(bool encrypt, ReadOnlySpan<byte> input, ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> associatedData)
    {
        if (key.Length != 32)
            throw new ArgumentException("AES-256 requires a 32-byte key.", nameof(key));
        if (nonce.Length != 12)
            throw new ArgumentException("AES-GCM-SIV requires a 12-byte nonce.", nameof(nonce));
        if (!encrypt && input.Length < 16)
            throw new CryptographicException("Truncated AES-GCM-SIV ciphertext.");

        // Select the basic multiplier on platforms without hardware support as well.
#pragma warning disable CS0618 // The provider exposes this choice through its obsolete constructor.
        var cipher = new GcmSivBlockCipher(AesUtilities.CreateEngine(), new BasicGcmMultiplier());
#pragma warning restore CS0618
        cipher.Init(encrypt, new AeadParameters(new KeyParameter(key), 128, nonce.ToArray()));
        cipher.ProcessAadBytes(associatedData);
        var output = new byte[cipher.GetOutputSize(input.Length)];
        try
        {
            int written = cipher.ProcessBytes(input, output);
            cipher.DoFinal(output.AsSpan(written));
            return output;
        }
        catch (InvalidCipherTextException exception)
        {
            CryptographicOperations.ZeroMemory(output);
            throw new CryptographicException("AES-GCM-SIV authentication failed.", exception);
        }
    }
}
