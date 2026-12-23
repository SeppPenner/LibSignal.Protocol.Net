// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/attest/src/snow_resolver.rs (libsignal v0.110.0).
// Noise nonce and cipher state follow snow 0.10.3 src/cipherstate.rs.

#nullable enable

using System;
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace LibSignal.Attest.Noise;

internal sealed class NoiseCipherState : IDisposable
{
    internal const int TagSize = 16;
    internal const int KeySize = 32;
    private ChaCha20Poly1305 cipher;
    private ulong nonce;

    internal NoiseCipherState(ReadOnlySpan<byte> key) => cipher = new ChaCha20Poly1305(key);

    internal void Rekey(ReadOnlySpan<byte> key)
    {
        var next = new ChaCha20Poly1305(key);
        cipher.Dispose();
        cipher = next;
        nonce = 0;
    }

    internal int Encrypt(ReadOnlySpan<byte> plaintext, Span<byte> output, ReadOnlySpan<byte> associatedData = default)
    {
        Span<byte> nonceBytes = stackalloc byte[12];
        WriteNonce(nonceBytes);
        cipher.Encrypt(nonceBytes, plaintext, output[..plaintext.Length],
            output.Slice(plaintext.Length, TagSize), associatedData);
        nonce++;
        return plaintext.Length + TagSize;
    }

    internal int Decrypt(ReadOnlySpan<byte> ciphertext, Span<byte> output, ReadOnlySpan<byte> associatedData = default)
    {
        if (ciphertext.Length < TagSize || output.Length < ciphertext.Length - TagSize)
            throw new CryptographicException("Invalid Noise ciphertext or payload length.");

        Span<byte> nonceBytes = stackalloc byte[12];
        WriteNonce(nonceBytes);
        int length = ciphertext.Length - TagSize;
        cipher.Decrypt(nonceBytes, ciphertext[..length], ciphertext[length..], output[..length], associatedData);
        nonce++;
        return length;
    }

    private void WriteNonce(Span<byte> output)
    {
        if (nonce == ulong.MaxValue)
            throw new CryptographicException("Noise nonce exhausted.");

        output[..4].Clear();
        BinaryPrimitives.WriteUInt64LittleEndian(output[4..], nonce);
    }

    /// <inheritdoc/>
    public void Dispose() => cipher.Dispose();
}
