// Copyright 2014-2017 Open Whisper Systems.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/crypto/AttachmentCipherOutputStream.kt,
// internal/crypto/AttachmentDigest.kt and internal/push/http/AttachmentCipherOutputStreamFactory.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Buffers;
using System.IO;
using System.Security.Cryptography;
using LibSignal.Protocol;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Paddings;
using Org.BouncyCastle.Crypto.Parameters;

namespace LibSignal.Service.Crypto;

/// <summary>Encrypts attachments as IV, AES-256-CBC ciphertext and HMAC-SHA256.</summary>
public sealed class AttachmentCipherOutputStream : DigestingOutputStream
{
    internal const int IvSize = 16;
    internal const int MacSize = 32;
    internal const int KeySize = 64;

    private readonly PaddedBufferedBlockCipher cipher = new(new CbcBlockCipher(new AesEngine()));
    private readonly IncrementalHash mac;
    private readonly IncrementalMac? incremental;
    private readonly Stream? incrementalOutput;
    private bool released;

    /// <summary>
    /// Starts an attachment with an AES key followed by a MAC key. Supply a separate writable
    /// digest stream and a positive chunk size to produce cumulative HMACs over the transmitted bytes.
    /// </summary>
    public AttachmentCipherOutputStream(Stream output, ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv = default,
        bool leaveOpen = false, Stream? incrementalDigestOutput = null, int incrementalMacChunkSize = 0)
        : base(output, leaveOpen)
    {
        ArgumentOutOfRangeException.ThrowIfNotEqual(key.Length, KeySize, nameof(key));
        if (iv.IsEmpty)
            iv = RandomNumberGenerator.GetBytes(IvSize);
        ArgumentOutOfRangeException.ThrowIfNotEqual(iv.Length, IvSize, nameof(iv));
        if (incrementalDigestOutput is not null)
        {
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(incrementalMacChunkSize);
            if (!incrementalDigestOutput.CanWrite || ReferenceEquals(output, incrementalDigestOutput))
                throw new ArgumentException("Expected a separate writable digest stream.", nameof(incrementalDigestOutput));
        }
        else
        {
            ArgumentOutOfRangeException.ThrowIfNotEqual(incrementalMacChunkSize, 0);
        }

        cipher.Init(true, new ParametersWithIV(new KeyParameter(key[..32]), iv));
        incrementalOutput = incrementalDigestOutput;
        mac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key[32..]);
        try
        {
            if (incrementalOutput is not null)
                incremental = new IncrementalMac(key[32..], incrementalMacChunkSize);
            WriteCiphertext(iv);
        }
        catch
        {
            incremental?.Dispose();
            mac.Dispose();
            throw;
        }
    }

    /// <inheritdoc/>
    protected override void WriteCore(ReadOnlySpan<byte> buffer)
    {
        byte[] ciphertext = ArrayPool<byte>.Shared.Rent(cipher.GetUpdateOutputSize(buffer.Length));
        try
        {
            int count = cipher.ProcessBytes(buffer, ciphertext.AsSpan());
            WriteCiphertext(ciphertext.AsSpan(0, count));
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(ciphertext);
        }
    }

    private void WriteCiphertext(ReadOnlySpan<byte> ciphertext)
    {
        if (ciphertext.IsEmpty)
            return;
        mac.AppendData(ciphertext);
        WriteWithIncrementalMac(ciphertext);
    }

    private void WriteWithIncrementalMac(ReadOnlySpan<byte> bytes)
    {
        WriteTransmitted(bytes);
        if (incremental is not null)
        {
            foreach (byte[] chunk in incremental.Update(bytes))
                incrementalOutput!.Write(chunk);
        }
    }

    /// <inheritdoc/>
    protected override void Finish()
    {
        Span<byte> tail = stackalloc byte[2 * IvSize];
        int count = cipher.DoFinal(tail);
        WriteCiphertext(tail[..count]);
        WriteWithIncrementalMac(mac.GetHashAndReset());
        if (incremental is not null)
        {
            incrementalOutput!.Write(incremental.Finish());
            incrementalOutput.Flush();
        }
    }

    /// <inheritdoc/>
    protected override void Dispose(bool disposing)
    {
        try
        {
            base.Dispose(disposing);
        }
        finally
        {
            if (disposing && !released)
            {
                released = true;
                mac.Dispose();
                incremental?.Dispose();
            }
        }
    }
}

/// <summary>Cryptographic integrity data for a transmitted attachment.</summary>
/// <param name="Digest">The SHA-256 digest of the complete transmitted attachment.</param>
/// <param name="IncrementalDigest">Concatenated cumulative MACs when incremental authentication is enabled.</param>
/// <param name="IncrementalMacChunkSize">The chunk length in bytes, or zero when disabled.</param>
public sealed record AttachmentDigest(ReadOnlyMemory<byte> Digest, ReadOnlyMemory<byte>? IncrementalDigest,
    int IncrementalMacChunkSize);
