// Copyright 2023 Signal Messenger, LLC.
// Includes code derived from mp4san, Copyright (c) 2022 jessa0 (MIT).
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/media/src/sanitize/mp4.rs (libsignal v0.110.0) and mp4san 0.5.4 src/lib.rs,
// src/parse/header.rs, ftyp.rs, moov.rs, trak.rs, mdia.rs, minf.rs, stbl.rs, stco.rs and co64.rs.

#nullable enable

using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace LibSignal.Media;

/// <summary>Identifies a contiguous byte range in the original media input.</summary>
/// <param name="Offset">The zero-based byte offset from the start of the input.</param>
/// <param name="Length">The number of bytes in the range.</param>
public readonly record struct MediaInputSpan(long Offset, long Length);

/// <summary>The metadata and media data span for an MP4 that can be streamed.</summary>
/// <param name="Metadata">Replacement metadata, or null when the original input can be used as-is.</param>
/// <param name="Data">The span to append to the replacement metadata.</param>
public sealed record SanitizedMp4(ReadOnlyMemory<byte>? Metadata, MediaInputSpan Data);

/// <summary>Validates an MP4 and places its presentation metadata before the media payload.</summary>
public static class Mp4Sanitizer
{
    private const uint Ftyp = 0x66747970;
    private const uint Mdat = 0x6d646174;
    private const uint Moov = 0x6d6f6f76;
    private const uint Free = 0x66726565;
    private const uint Skip = 0x736b6970;
    private const uint Meta = 0x6d657461;
    private const uint Meco = 0x6d65636f;
    private const uint Uuid = 0x75756964;
    private const uint Trak = 0x7472616b;
    private const uint Mdia = 0x6d646961;
    private const uint Minf = 0x6d696e66;
    private const uint Stbl = 0x7374626c;
    private const uint Stco = 0x7374636f;
    private const uint Co64 = 0x636f3634;

    /// <summary>The metadata payload limit used by libsignal's MP4 sanitizer.</summary>
    public const int DefaultMaxMetadataSize = 300 * 1024 * 1024;

    /// <summary>Sanitizes the remaining bytes of a seekable MP4 input.</summary>
    public static SanitizedMp4 Sanitize(Stream input, uint? cumulativeMdatBoxSize = null) =>
        Sanitize(input, input.Length - input.Position, cumulativeMdatBoxSize);

    /// <summary>Sanitizes an MP4 of known length, starting at the stream's current position.</summary>
    public static SanitizedMp4 Sanitize(Stream input, long inputLength, uint? cumulativeMdatBoxSize = null,
        int maxMetadataSize = DefaultMaxMetadataSize)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentOutOfRangeException.ThrowIfNegative(inputLength);
        ArgumentOutOfRangeException.ThrowIfNegative(maxMetadataSize);
        if (input.CanSeek && inputLength > input.Length - input.Position)
            throw new EndOfStreamException("MP4 input is shorter than its declared length.");

        byte[]? fileType = null;
        byte[]? movie = null;
        List<ChunkTable> tables = [];
        MediaInputSpan? data = null;
        long movieOffset = 0;
        long position = 0;
        Span<byte> headerBytes = stackalloc byte[32];

        while (position < inputLength)
        {
            long remaining = inputLength - position;
            if (remaining < 8)
                throw new EndOfStreamException("Truncated MP4 box header.");
            input.ReadExactly(headerBytes[..8]);
            int headerLength = HeaderLength(headerBytes);
            if (remaining < headerLength)
                throw new EndOfStreamException("Truncated extended MP4 box header.");
            input.ReadExactly(headerBytes[8..headerLength]);
            var box = ReadBox(headerBytes, remaining, cumulativeMdatBoxSize);
            long payload = box.Length - box.HeaderLength;

            if (fileType is null && box.Type is not (Free or Skip or Ftyp))
                throw new InvalidDataException("ftyp must be the first significant MP4 box.");

            switch (box.Type)
            {
                case Free or Skip:
                    SkipBytes(input, payload);
                    ExtendData(ref data, position, box.Length);
                    break;
                case Ftyp:
                    if (fileType is not null)
                        throw new InvalidDataException("Multiple ftyp boxes.");
                    fileType = ReadMetadata(input, payload, 1024);
                    CheckFileType(fileType);
                    break;
                case Mdat:
                    if (data is { } existing && existing.Offset + existing.Length != position)
                        throw new InvalidDataException("Discontiguous mdat boxes.");
                    SkipBytes(input, payload);
                    if (data is null)
                        data = new(position, box.Length);
                    else
                        ExtendData(ref data, position, box.Length);
                    break;
                case Moov:
                    movie = ReadMetadata(input, payload, maxMetadataSize);
                    tables = ReadMovie(movie);
                    movieOffset = position;
                    break;
                case Meta or Meco:
                    SkipBytes(input, payload);
                    ExtendData(ref data, position, box.Length);
                    break;
                default:
                    throw new InvalidDataException($"Unsupported MP4 box {TypeName(box.Type)}.");
            }
            position += box.Length;
        }

        if (fileType is null || movie is null || data is not { } media)
            throw new InvalidDataException("The MP4 requires ftyp, moov and mdat boxes.");
        if (movieOffset < media.Offset)
            return new(null, media);

        long metadataLength = (long)fileType.Length + movie.Length + 16;
        long gap = media.Offset - metadataLength;
        long padding = gap is >= 8 and <= uint.MaxValue - 8 ? gap : 0;
        if (padding == 0 && gap != 0)
        {
            if (-gap is < int.MinValue or > int.MaxValue)
                throw new InvalidDataException("The mdat displacement is too large.");
            foreach (var table in tables)
                Displace(table, (int)-gap);
        }

        if (metadataLength + padding > Array.MaxLength)
            throw new InvalidDataException("Replacement MP4 metadata exceeds the maximum managed buffer size.");
        var metadata = new byte[(int)(metadataLength + padding)];
        WriteMetadata(metadata, Ftyp, fileType);
        WriteMetadata(metadata.AsSpan(fileType.Length + 8), Moov, movie);
        if (padding != 0)
        {
            BinaryPrimitives.WriteUInt32BigEndian(metadata.AsSpan((int)metadataLength), (uint)padding);
            BinaryPrimitives.WriteUInt32BigEndian(metadata.AsSpan((int)metadataLength + 4), Free);
        }
        return new(metadata, media);
    }

    private static void ExtendData(ref MediaInputSpan? data, long position, long size)
    {
        if (data is { } existing && existing.Offset + existing.Length == position)
            data = existing with { Length = existing.Length + size };
    }

    private static void SkipBytes(Stream input, long count)
    {
        if (input.CanSeek)
        {
            if (count > input.Length - input.Position)
                throw new EndOfStreamException("Truncated MP4 box payload.");
            input.Seek(count, SeekOrigin.Current);
            return;
        }

        byte[] buffer = ArrayPool<byte>.Shared.Rent((int)Math.Min(count, 64 * 1024));
        try
        {
            while (count > 0)
            {
                int size = (int)Math.Min(count, buffer.Length);
                input.ReadExactly(buffer.AsSpan(0, size));
                count -= size;
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static byte[] ReadMetadata(Stream input, long size, int limit)
    {
        if (size > limit)
            throw new InvalidDataException("MP4 metadata box exceeds its size limit.");
        byte[] result = new byte[(int)size];
        input.ReadExactly(result);
        return result;
    }

    private static void CheckFileType(ReadOnlySpan<byte> payload)
    {
        if (payload.Length < 8 || payload.Length % 4 != 0)
            throw new InvalidDataException("Invalid ftyp payload.");
        for (int position = 8; position < payload.Length; position += 4)
        {
            if (payload.Slice(position, 4).SequenceEqual("isom"u8))
                return;
        }
        throw new InvalidDataException("The MP4 does not declare isom compatibility.");
    }

    private static List<ChunkTable> ReadMovie(Memory<byte> movie)
    {
        List<ChunkTable> tables = [];
        foreach (var child in Children(movie))
        {
            if (child.Type != Trak)
                continue;
            var media = OnlyChild(child.Payload, Mdia);
            var information = OnlyChild(media, Minf);
            var samples = OnlyChild(information, Stbl);
            ChunkTable? table = null;
            foreach (var box in Children(samples))
            {
                if (box.Type is not (Stco or Co64))
                    continue;
                if (table.HasValue)
                    throw new InvalidDataException("Multiple MP4 chunk offset tables in a track.");
                int width = box.Type == Stco ? 4 : 8;
                ReadOnlySpan<byte> payload = box.Payload.Span;
                if (payload.Length < 8 || BinaryPrimitives.ReadUInt32BigEndian(payload) != 0 ||
                    BinaryPrimitives.ReadUInt32BigEndian(payload[4..]) * (long)width != payload.Length - 8)
                    throw new InvalidDataException("Invalid MP4 chunk offset table.");
                table = new ChunkTable(box.Payload[8..], width);
            }
            tables.Add(table ?? throw new InvalidDataException("The MP4 track is missing its chunk offset table."));
        }
        if (tables.Count == 0)
            throw new InvalidDataException("The MP4 has no tracks.");
        return tables;
    }

    private static Memory<byte> OnlyChild(Memory<byte> parent, uint type)
    {
        Memory<byte>? result = null;
        foreach (var child in Children(parent))
        {
            if (child.Type != type)
                continue;
            if (result.HasValue)
                throw new InvalidDataException($"Multiple MP4 boxes of type {TypeName(type)}.");
            result = child.Payload;
        }
        return result ?? throw new InvalidDataException($"Missing MP4 box {TypeName(type)}.");
    }

    private static IEnumerable<(uint Type, Memory<byte> Payload)> Children(Memory<byte> parent)
    {
        while (!parent.IsEmpty)
        {
            var header = ReadBox(parent.Span, parent.Length, null);
            yield return (header.Type, parent.Slice(header.HeaderLength, (int)header.Length - header.HeaderLength));
            parent = parent[(int)header.Length..];
        }
    }

    private static Box ReadBox(ReadOnlySpan<byte> input, long remaining, uint? cumulativeMdatBoxSize)
    {
        if (input.Length < 8)
            throw new InvalidDataException("Truncated MP4 box header.");
        int headerLength = HeaderLength(input);
        if (input.Length < headerLength)
            throw new InvalidDataException("Truncated extended MP4 box header.");
        uint type = BinaryPrimitives.ReadUInt32BigEndian(input[4..]);
        uint shortSize = BinaryPrimitives.ReadUInt32BigEndian(input);
        ulong size = shortSize switch
        {
            0 when type == Mdat && cumulativeMdatBoxSize.HasValue => cumulativeMdatBoxSize.Value,
            0 => (ulong)remaining,
            1 => BinaryPrimitives.ReadUInt64BigEndian(input[8..]),
            _ => shortSize
        };
        if (size < (ulong)headerLength || size > (ulong)remaining)
            throw new InvalidDataException($"Invalid size for MP4 box {TypeName(type)}.");
        return new(type, headerLength, (long)size);
    }

    private static int HeaderLength(ReadOnlySpan<byte> input) =>
        8 + (BinaryPrimitives.ReadUInt32BigEndian(input) == 1 ? 8 : 0) +
        (BinaryPrimitives.ReadUInt32BigEndian(input[4..]) == Uuid ? 16 : 0);

    private static void Displace(ChunkTable table, int offset)
    {
        for (Span<byte> bytes = table.Entries.Span; !bytes.IsEmpty; bytes = bytes[table.Width..])
        {
            try
            {
                if (table.Width == 4)
                {
                    uint original = BinaryPrimitives.ReadUInt32BigEndian(bytes);
                    BinaryPrimitives.WriteUInt32BigEndian(bytes, checked((uint)(original + (long)offset)));
                }
                else
                {
                    ulong original = BinaryPrimitives.ReadUInt64BigEndian(bytes);
                    ulong displaced = offset >= 0 ? checked(original + (ulong)offset) : checked(original - (ulong)-(long)offset);
                    BinaryPrimitives.WriteUInt64BigEndian(bytes, displaced);
                }
            }
            catch (OverflowException ex)
            {
                throw new InvalidDataException("The displaced MP4 chunk offset is out of range.", ex);
            }
        }
    }

    private static void WriteMetadata(Span<byte> target, uint type, ReadOnlySpan<byte> payload)
    {
        BinaryPrimitives.WriteUInt32BigEndian(target, (uint)payload.Length + 8);
        BinaryPrimitives.WriteUInt32BigEndian(target[4..], type);
        payload.CopyTo(target[8..]);
    }

    private static string TypeName(uint type)
    {
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, type);
        return Encoding.ASCII.GetString(bytes);
    }

    private readonly record struct Box(uint Type, int HeaderLength, long Length);
    private readonly record struct ChunkTable(Memory<byte> Entries, int Width);
}
