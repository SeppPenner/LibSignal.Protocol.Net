// Copyright 2021 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/crypto/src/aes_ctr.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace LibSignal.Crypto;

/// <summary>AES-256 in CTR mode with a 32-bit big-endian counter.</summary>
public sealed class Aes256Ctr32 : IDisposable
{
    /// <summary>The required nonce length in bytes.</summary>
    public const int NonceSize = 12;
    private const int BlockSize = 16;

    private readonly Aes aes;
    private readonly byte[] counterBlock = new byte[BlockSize];
    private readonly byte[] keystream = new byte[BlockSize];
    private uint counter;
    private int keystreamOffset = BlockSize;
    private bool disposed;

    /// <summary>Creates a stream with a 32-byte key, a 12-byte nonce and an initial counter.</summary>
    public Aes256Ctr32(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, uint initialCounter)
    {
        if (key.Length != 32)
            throw new ArgumentException("AES-256 requires a 32-byte key.", nameof(key));
        if (nonce.Length != NonceSize)
            throw new ArgumentException("AES-CTR requires a 12-byte nonce.", nameof(nonce));
        aes = Aes.Create();
        aes.SetKey(key);
        nonce.CopyTo(counterBlock);
        counter = initialCounter;
    }

    /// <summary>Applies the keystream to the buffer in place and advances the stream position.</summary>
    public void Process(Span<byte> buffer)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        ulong bytesRemaining = BlockSize - (ulong)keystreamOffset + BlockSize * (ulong)(uint.MaxValue - counter);
        if ((ulong)buffer.Length > bytesRemaining)
            throw new CryptographicException("The AES-CTR counter would overflow.");
        while (!buffer.IsEmpty)
        {
            if (keystreamOffset == BlockSize)
            {
                BinaryPrimitives.WriteUInt32BigEndian(counterBlock.AsSpan(NonceSize), counter++);
                aes.EncryptEcb(counterBlock, keystream, PaddingMode.None);
                keystreamOffset = 0;
            }

            int take = Math.Min(buffer.Length, BlockSize - keystreamOffset);
            for (int i = 0; i < take; i++)
                buffer[i] ^= keystream[keystreamOffset + i];

            keystreamOffset += take;
            buffer = buffer[take..];
        }
    }

    /// <summary>Clears the buffered keystream and releases the AES implementation.</summary>
    public void Dispose()
    {
        if (disposed)
            return;
        CryptographicOperations.ZeroMemory(keystream);
        aes.Dispose();
        disposed = true;
    }
}
