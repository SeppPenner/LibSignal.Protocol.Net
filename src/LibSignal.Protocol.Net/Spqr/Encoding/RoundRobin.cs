// Copyright 2025 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of src/encoding/round_robin.rs (spqr v1.7.1).

#nullable enable

using System;
using System.Linq;

namespace LibSignal.Spqr.Encoding;

internal sealed class RoundRobinEncoder(ReadOnlySpan<byte> message)
{
    private readonly byte[] data = message.ToArray();
    private ushort nextIndex;

    internal Chunk NextChunk()
    {
        ushort index = nextIndex++;
        int chunkCount = (int)((data.Length + (long)Chunk.Size - 1) / Chunk.Size);
        return new Chunk(index, data.AsSpan(index % chunkCount * Chunk.Size, Chunk.Size).ToArray());
    }
}

internal sealed class RoundRobinDecoder(int length)
{
    private readonly byte[]?[] chunks = new byte[(int)((length + (long)Chunk.Size - 1) / Chunk.Size)][];

    internal void AddChunk(Chunk chunk)
    {
        int index = chunk.Index % chunks.Length;
        var previous = chunks[index];
        if (previous is null)
            chunks[index] = (byte[])chunk.Data.Clone();
        else if (!previous.AsSpan().SequenceEqual(chunk.Data))
            throw new InvalidOperationException("Round-robin chunk data differs from the previous chunk.");
    }

    internal byte[]? DecodedMessage() => chunks.All(chunk => chunk is not null)
        ? chunks.SelectMany(chunk => chunk!).ToArray()
        : null;
}
