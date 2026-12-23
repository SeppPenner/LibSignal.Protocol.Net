// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/attest/src/snow_resolver.rs (libsignal v0.110.0).
// Noise state transitions follow snow 0.10.3 src/symmetricstate.rs and src/types.rs.

#nullable enable

using System;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;

namespace LibSignal.Attest.Noise;

internal sealed class NoiseSymmetricState : IDisposable
{
    private readonly byte[] chainingKey;
    private readonly byte[] hash;
    private readonly bool blake2b;
    private NoiseCipherState? cipher;

    internal NoiseSymmetricState(ReadOnlySpan<byte> name, bool blake2b)
    {
        this.blake2b = blake2b;
        hash = new byte[blake2b ? 64 : 32];
        if (name.Length <= hash.Length)
            name.CopyTo(hash);
        else
            Hash(name, default, hash);
        chainingKey = (byte[])hash.Clone();
    }

    internal void MixHash(ReadOnlySpan<byte> data) => Hash(hash, data, hash);

    internal void MixKey(Span<byte> secret)
    {
        Span<byte> keys = stackalloc byte[2 * hash.Length];
        try
        {
            DeriveKeys(secret, keys);
            keys[..hash.Length].CopyTo(chainingKey);
            ReadOnlySpan<byte> key = keys.Slice(hash.Length, NoiseCipherState.KeySize);
            if (cipher is null)
                cipher = new NoiseCipherState(key);
            else
                cipher.Rekey(key);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keys);
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    internal int EncryptAndHash(ReadOnlySpan<byte> plaintext, Span<byte> output)
    {
        int length = cipher!.Encrypt(plaintext, output, hash);
        MixHash(output[..length]);
        return length;
    }

    internal int DecryptAndHash(ReadOnlySpan<byte> ciphertext, Span<byte> output)
    {
        int length = cipher!.Decrypt(ciphertext, output, hash);
        MixHash(ciphertext);
        return length;
    }

    internal ClientConnection Split(bool initiator)
    {
        Span<byte> keys = stackalloc byte[2 * hash.Length];
        try
        {
            DeriveKeys(default, keys);
            ReadOnlySpan<byte> first = keys[..NoiseCipherState.KeySize];
            ReadOnlySpan<byte> second = keys.Slice(hash.Length, NoiseCipherState.KeySize);
            return new ClientConnection(hash, initiator ? first : second, initiator ? second : first);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keys);
        }
    }

    private void DeriveKeys(ReadOnlySpan<byte> input, Span<byte> output)
    {
        if (!blake2b)
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, input, output, chainingKey, default);
            return;
        }

        Span<byte> prk = stackalloc byte[64];
        Span<byte> secondInput = stackalloc byte[65];
        try
        {
            HmacBlake2b(chainingKey, input, prk);
            HmacBlake2b(prk, [1], output[..64]);
            output[..64].CopyTo(secondInput);
            secondInput[64] = 2;
            HmacBlake2b(prk, secondInput, output[64..]);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(prk);
            CryptographicOperations.ZeroMemory(secondInput);
        }
    }

    private void Hash(ReadOnlySpan<byte> first, ReadOnlySpan<byte> second, Span<byte> output)
    {
        if (blake2b)
        {
            var digest = new Blake2bDigest();
            digest.BlockUpdate(first);
            digest.BlockUpdate(second);
            digest.DoFinal(output);
        }
        else
        {
            using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            digest.AppendData(first);
            digest.AppendData(second);
            digest.GetHashAndReset(output);
        }
    }

    private static void HmacBlake2b(ReadOnlySpan<byte> key, ReadOnlySpan<byte> input, Span<byte> output)
    {
        var parameter = new KeyParameter(key);
        var hmac = new HMac(new Blake2bDigest());
        hmac.Init(parameter);
        hmac.BlockUpdate(input);
        hmac.DoFinal(output);
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        cipher?.Dispose();
        CryptographicOperations.ZeroMemory(chainingKey);
    }
}
