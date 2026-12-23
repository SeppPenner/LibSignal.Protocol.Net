// Copyright 2023 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/incremental_mac.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;

namespace LibSignal.Protocol;

/// <summary>Computes cumulative HMAC digests for a stream of data.</summary>
public sealed class IncrementalMac : IDisposable
{
    private const int MinimumChunkSize = 64 * 1024;
    private const int MaximumChunkSize = 2 * 1024 * 1024;
    private const int TargetTotalDigestSize = 8 * 1024;

    private readonly IncrementalHash mac;
    private readonly int chunkSize;
    private int unusedLength;

    /// <summary>Creates an incremental HMAC, using SHA-256 by default.</summary>
    public IncrementalMac(ReadOnlySpan<byte> key, int chunkSize, HashAlgorithmName? algorithm = null)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(chunkSize);
        this.chunkSize = unusedLength = chunkSize;
        mac = IncrementalHash.CreateHMAC(algorithm ?? HashAlgorithmName.SHA256, key);
    }

    internal int PendingBytes => chunkSize - unusedLength;

    /// <summary>Chooses the chunk size for the expected data length and digest size.</summary>
    public static int CalculateChunkSize(ulong dataSize, int digestSize = 32)
    {
        if (digestSize <= 0 || TargetTotalDigestSize % digestSize != 0)
            throw new ArgumentOutOfRangeException(nameof(digestSize));
        ulong chunks = (ulong)(TargetTotalDigestSize / digestSize);
        if (dataSize < chunks * MinimumChunkSize)
            return MinimumChunkSize;
        if (dataSize < chunks * MaximumChunkSize)
            return (int)((dataSize + chunks - 1) / chunks);
        return MaximumChunkSize;
    }

    /// <summary>Appends bytes and returns a cumulative MAC for each completed chunk.</summary>
    public IReadOnlyList<byte[]> Update(ReadOnlySpan<byte> bytes)
    {
        List<byte[]> digests = [];
        while (!bytes.IsEmpty)
        {
            int take = Math.Min(bytes.Length, unusedLength);
            mac.AppendData(bytes[..take]);
            bytes = bytes[take..];
            unusedLength -= take;
            if (unusedLength == 0)
            {
                digests.Add(mac.GetCurrentHash());
                unusedLength = chunkSize;
            }
        }
        return digests;
    }

    /// <summary>Returns the final digest, including when the last update ended at a chunk boundary.</summary>
    public byte[] Finish()
    {
        byte[] digest = mac.GetCurrentHash();
        Dispose();
        return digest;
    }

    /// <summary>Releases the HMAC state.</summary>
    public void Dispose() => mac.Dispose();
}

/// <summary>Validates cumulative HMAC digests as data is received.</summary>
public sealed class ValidatingMac : IDisposable
{
    private readonly IncrementalMac incremental;
    private readonly byte[][] expected;
    private readonly int chunkSize;
    private int next;

    /// <summary>Creates a validator for the expected digests in stream order, including the final digest.</summary>
    public ValidatingMac(ReadOnlySpan<byte> key, int chunkSize, IEnumerable<byte[]> expected,
        HashAlgorithmName? algorithm = null)
    {
        this.expected = expected.Select(digest => (byte[])digest.Clone()).ToArray();
        this.chunkSize = chunkSize;
        incremental = new IncrementalMac(key, chunkSize, algorithm);
    }

    /// <summary>Appends data and returns the byte count authenticated by completed chunk digests.</summary>
    public int Update(ReadOnlySpan<byte> bytes)
    {
        bool valid = true;
        int validated = 0;
        foreach (byte[] digest in incremental.Update(bytes))
        {
            if (next < expected.Length && CryptographicOperations.FixedTimeEquals(expected[next], digest))
            {
                next++;
                validated += chunkSize;
            }
            else
            {
                valid = false;
            }
        }
        if (!valid)
            throw new CryptographicException("Incremental MAC verification failed.");
        return validated;
    }

    /// <summary>Authenticates the final digest and returns the remaining authenticated byte count.</summary>
    public int Finish()
    {
        int pending = incremental.PendingBytes;
        byte[] digest = incremental.Finish();
        if (expected.Length - next != 1 || !CryptographicOperations.FixedTimeEquals(expected[next], digest))
            throw new CryptographicException("Final MAC verification failed.");
        return pending;
    }

    /// <summary>Releases the HMAC state.</summary>
    public void Dispose() => incremental.Dispose();
}
