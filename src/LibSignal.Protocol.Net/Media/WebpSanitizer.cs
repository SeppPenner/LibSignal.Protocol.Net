// Copyright 2023 Signal Messenger, LLC.
// Includes code derived from webpsan, Copyright (c) 2022 jessa0 (MIT).
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/media/src/sanitize/webp.rs (libsignal v0.110.0) and webpsan 0.5.4 src/lib.rs,
// src/reader.rs, src/parse/alph.rs, anim.rs, anmf.rs, header.rs, vp8l.rs and vp8x.rs.

#nullable enable

using System;
using System.Buffers.Binary;
using System.IO;

namespace LibSignal.Media;

/// <summary>Validates WebP chunk layout and lossless prefix codes using libsignal's sanitizer rules.</summary>
public static class WebpSanitizer
{
    private const uint Vp8 = 0x20385056;
    private const uint Vp8l = 0x4c385056;
    private const uint Vp8x = 0x58385056;
    private const uint Iccp = 0x50434349;
    private const uint Alph = 0x48504c41;
    private const uint Anim = 0x4d494e41;
    private const uint Anmf = 0x464d4e41;
    private const uint Exif = 0x46495845;
    private const uint Xmp = 0x20504d58;

    /// <summary>Reads one complete WebP file. Unknown chunks are allowed in positions accepted by libsignal.</summary>
    public static void Sanitize(Stream input, bool allowUnknownChunks = true)
    {
        ArgumentNullException.ThrowIfNull(input);
        Span<byte> header = stackalloc byte[12];
        input.ReadExactly(header);
        if (!header[..4].SequenceEqual("RIFF"u8) || !header[8..].SequenceEqual("WEBP"u8))
            throw new InvalidDataException("Expected a RIFF WebP file.");
        long payloadLength = BinaryPrimitives.ReadUInt32LittleEndian(header[4..]);
        if (payloadLength < 4 || payloadLength + 8 > uint.MaxValue - 2)
            throw new InvalidDataException("Invalid WebP file length.");

        var content = new ChunkReader(input, payloadLength - 4);
        int first = content.PeekType();
        if (first == Vp8x)
            CheckExtended(content, allowUnknownChunks);
        else
            CheckImage(content, null, false);
        CheckTrailingChunks(content, allowUnknownChunks);
        if (input.ReadByte() != -1)
            throw new InvalidDataException("Unexpected bytes after the WebP file.");
    }

    private static void CheckExtended(ChunkReader parent, bool allowUnknown)
    {
        var extension = parent.Take(Vp8x);
        Span<byte> header = stackalloc byte[10];
        extension.Payload.ReadExactly(header);
        if (extension.Payload.Remaining != 0 || (header[0] & ~0x3e) != 0 || header[1..4].IndexOfAnyExcept((byte)0) >= 0)
            throw new InvalidDataException("Invalid WebP extended header.");

        var canvas = new Canvas(ReadUInt24(header[4..]) + 1, ReadUInt24(header[7..]) + 1);
        if ((ulong)canvas.Width * canvas.Height > uint.MaxValue)
            throw new InvalidDataException("WebP canvas dimensions are too large.");
        extension.Finish();

        byte flags = header[0];
        if ((flags & 0x20) != 0)
            parent.Take(Iccp).Finish();
        bool allowsAlpha = (flags & 0x10) != 0;
        if ((flags & 2) != 0)
            CheckAnimation(parent, canvas, allowsAlpha, allowUnknown);
        else
            CheckImage(parent, canvas, allowsAlpha);
        if ((flags & 8) != 0)
            parent.Take(Exif).Finish();
        if ((flags & 4) != 0)
            parent.Take(Xmp).Finish();
    }

    private static void CheckAnimation(ChunkReader parent, Canvas canvas, bool allowsAlpha, bool allowUnknown)
    {
        var animation = parent.Take(Anim);
        if (animation.Payload.Remaining != 6)
            throw new InvalidDataException("Invalid WebP animation header.");
        animation.Finish();
        if (parent.PeekType() != Anmf)
            throw new InvalidDataException("Missing the first WebP animation frame.");

        Span<byte> prefix = stackalloc byte[16];
        do
        {
            var frame = parent.Take(Anmf);
            frame.Payload.ReadExactly(prefix);
            if ((prefix[15] & ~3) != 0)
                throw new InvalidDataException("Invalid WebP animation frame flags.");
            CheckImage(frame.Payload, canvas, allowsAlpha);
            CheckTrailingChunks(frame.Payload, allowUnknown);
            frame.Finish();
        }
        while (parent.PeekType() == Anmf);
    }

    private static void CheckImage(ChunkReader parent, Canvas? canvas, bool allowsAlpha)
    {
        bool hasAlpha = allowsAlpha && parent.PeekType() == Alph;
        if (hasAlpha)
        {
            var alpha = parent.Take(Alph);
            Span<byte> flags = stackalloc byte[1];
            alpha.Payload.ReadExactly(flags);
            if ((flags[0] & ~0x1d) != 0)
                throw new InvalidDataException("Invalid WebP alpha flags.");
            if ((flags[0] & 1) != 0 && canvas is { } size)
                WebpLossless.Validate(alpha.Payload.Read, size.Width, size.Height);
            alpha.Finish();
        }

        var image = parent.Take();
        if (image.Type == Vp8l && !hasAlpha)
        {
            Span<byte> header = stackalloc byte[5];
            image.Payload.ReadExactly(header);
            uint fields = BinaryPrimitives.ReadUInt32LittleEndian(header[1..]);
            if (header[0] != 0x2f || fields >> 29 != 0)
                throw new InvalidDataException("Invalid WebP lossless signature or version.");
            var size = new Canvas((fields & 0x3fff) + 1, ((fields >> 14) & 0x3fff) + 1);
            if (canvas.HasValue && size != canvas.Value)
                throw new InvalidDataException("WebP lossless image dimensions do not match the canvas.");
            WebpLossless.Validate(image.Payload.Read, size.Width, size.Height);
        }
        else if (image.Type != Vp8)
        {
            throw new InvalidDataException("Unexpected chunk in place of WebP image data.");
        }
        image.Finish();
    }

    private static void CheckTrailingChunks(ChunkReader parent, bool allowUnknown)
    {
        while (parent.HasMoreChunks)
        {
            var chunk = parent.Take();
            if (!allowUnknown || chunk.Type is Alph or Anmf or Anim or Exif or Iccp or Vp8 or Vp8l or Vp8x or Xmp)
                throw new InvalidDataException("Unexpected WebP chunk.");
            chunk.Finish();
        }
    }

    private static uint ReadUInt24(ReadOnlySpan<byte> buffer) => (uint)(buffer[0] | buffer[1] << 8 | buffer[2] << 16);

    private readonly record struct Canvas(uint Width, uint Height);

    private sealed class ChunkReader(Stream input, long size)
    {
        private uint nextType;
        private long nextSize;
        private bool hasHeader;

        internal long Remaining { get; private set; } = size;
        internal bool HasMoreChunks => hasHeader || Remaining > 0;
        internal Stream Input { get; } = input;

        internal int Read(Span<byte> buffer)
        {
            int count = Input.Read(buffer[..(int)Math.Min(buffer.Length, Remaining)]);
            Remaining -= count;
            return count;
        }

        internal void ReadExactly(Span<byte> buffer)
        {
            if (buffer.Length > Remaining)
                throw new InvalidDataException("WebP chunk is too short.");
            Input.ReadExactly(buffer);
            Remaining -= buffer.Length;
        }

        internal int PeekType()
        {
            if (!hasHeader)
            {
                if (Remaining == 0)
                    return -1;
                Span<byte> header = stackalloc byte[8];
                ReadExactly(header);
                nextType = BinaryPrimitives.ReadUInt32LittleEndian(header);
                nextSize = BinaryPrimitives.ReadUInt32LittleEndian(header[4..]);
                hasHeader = true;
            }
            return unchecked((int)nextType);
        }

        internal Chunk Take(uint? required = null)
        {
            PeekType();
            if (!hasHeader || required.HasValue && nextType != required)
                throw new InvalidDataException("Required WebP chunk is missing or out of order.");
            long totalSize = nextSize + (nextSize & 1);
            if (totalSize > Remaining)
                throw new InvalidDataException("WebP chunk exceeds the enclosing chunk.");
            var chunk = new Chunk(nextType, new ChunkReader(Input, nextSize), (nextSize & 1) != 0);
            Remaining -= totalSize;
            hasHeader = false;
            return chunk;
        }

        internal void SkipRemaining()
        {
            if (Input.CanSeek)
            {
                if (Remaining > Input.Length - Input.Position)
                    throw new EndOfStreamException("Truncated WebP chunk.");
                Input.Seek(Remaining, SeekOrigin.Current);
                Remaining = 0;
                return;
            }
            Span<byte> buffer = stackalloc byte[4096];
            while (Remaining > 0)
                ReadExactly(buffer[..(int)Math.Min(buffer.Length, Remaining)]);
        }
    }

    private readonly record struct Chunk(uint Type, ChunkReader Payload, bool HasPadding)
    {
        internal void Finish()
        {
            Payload.SkipRemaining();
            if (HasPadding && Payload.Input.ReadByte() != 0)
                throw new InvalidDataException("Missing or nonzero WebP chunk padding.");
        }
    }
}
