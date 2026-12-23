// Copyright 2020 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/crypto.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using LibSignal.Crypto;

namespace LibSignal.Protocol;

internal static class ProtocolCrypto
{
    private static readonly byte[] ZeroNonce = new byte[Aes256Ctr32.NonceSize];
    private const int MacSize = 10;

    internal static byte[] EncryptCtrHmac(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> cipherKey,
        ReadOnlySpan<byte> macKey)
    {
        byte[] output = new byte[checked(plaintext.Length + MacSize)];
        plaintext.CopyTo(output);
        Span<byte> ciphertext = output.AsSpan(0, plaintext.Length);
        using var ctr = new Aes256Ctr32(cipherKey, ZeroNonce, 0);
        ctr.Process(ciphertext);
        Span<byte> mac = stackalloc byte[32];
        HMACSHA256.HashData(macKey, ciphertext, mac);
        mac[..MacSize].CopyTo(output.AsSpan(plaintext.Length));
        return output;
    }

    internal static byte[] DecryptCtrHmac(ReadOnlySpan<byte> input, ReadOnlySpan<byte> cipherKey,
        ReadOnlySpan<byte> macKey)
    {
        if (input.Length < MacSize)
            throw new CryptographicException("Truncated ciphertext.");
        var ciphertext = input[..^MacSize];
        Span<byte> mac = stackalloc byte[32];
        HMACSHA256.HashData(macKey, ciphertext, mac);
        if (!CryptographicOperations.FixedTimeEquals(mac[..MacSize], input[^MacSize..]))
            throw new CryptographicException("MAC verification failed.");

        byte[] plaintext = ciphertext.ToArray();
        using var ctr = new Aes256Ctr32(cipherKey, ZeroNonce, 0);
        ctr.Process(plaintext);
        return plaintext;
    }
}
