// Includes code derived from webpsan, Copyright (c) 2022 jessa0 (MIT).
// SPDX-License-Identifier: AGPL-3.0-only
// Port of webpsan 0.5.4 src/parse/lossless.rs and src/parse/bitstream.rs.

#nullable enable

using System;
using System.IO;

namespace LibSignal.Media;

internal static class WebpLossless
{
    private static ReadOnlySpan<byte> CodeOrder => [17, 18, 0, 1, 2, 3, 4, 5, 16, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

    private static readonly (sbyte X, byte Y)[] DistanceMap =
    [
        (0, 1), (1, 0), (1, 1), (-1, 1), (0, 2), (2, 0), (1, 2), (-1, 2), (2, 1), (-2, 1),
        (2, 2), (-2, 2), (0, 3), (3, 0), (1, 3), (-1, 3), (3, 1), (-3, 1), (2, 3), (-2, 3),
        (3, 2), (-3, 2), (0, 4), (4, 0), (1, 4), (-1, 4), (4, 1), (-4, 1), (3, 3), (-3, 3),
        (2, 4), (-2, 4), (4, 2), (-4, 2), (0, 5), (3, 4), (-3, 4), (4, 3), (-4, 3), (5, 0),
        (1, 5), (-1, 5), (5, 1), (-5, 1), (2, 5), (-2, 5), (5, 2), (-5, 2), (4, 4), (-4, 4),
        (3, 5), (-3, 5), (5, 3), (-5, 3), (0, 6), (6, 0), (1, 6), (-1, 6), (6, 1), (-6, 1),
        (2, 6), (-2, 6), (6, 2), (-6, 2), (4, 5), (-4, 5), (5, 4), (-5, 4), (3, 6), (-3, 6),
        (6, 3), (-6, 3), (0, 7), (7, 0), (1, 7), (-1, 7), (5, 5), (-5, 5), (7, 1), (-7, 1),
        (4, 6), (-4, 6), (6, 4), (-6, 4), (2, 7), (-2, 7), (7, 2), (-7, 2), (3, 7), (-3, 7),
        (7, 3), (-7, 3), (5, 6), (-5, 6), (6, 5), (-6, 5), (8, 0), (4, 7), (-4, 7), (7, 4),
        (-7, 4), (8, 1), (8, 2), (6, 6), (-6, 6), (8, 3), (5, 7), (-5, 7), (7, 5), (-7, 5),
        (8, 4), (6, 7), (-6, 7), (7, 6), (-7, 6), (8, 5), (7, 7), (-7, 7), (8, 6), (8, 7)
    ];

    internal delegate int ReadBytes(Span<byte> buffer);

    internal static void Validate(ReadBytes read, uint width, uint height)
    {
        var bits = new Bits(read);
        int transforms = 0;
        while (bits.Read(1) != 0)
        {
            int kind = bits.Read(2);
            int mask = 1 << kind;
            if ((transforms & mask) != 0)
                throw new InvalidDataException("Duplicate WebP lossless transform.");
            transforms |= mask;
            switch (kind)
            {
                case 0 or 1:
                    int blockSize = 1 << (2 + bits.Read(3));
                    CheckEntropyImage(bits, Blocks(width, blockSize), Blocks(height, blockSize),
                        kind == 0 ? CheckPredictor : null);
                    break;
                case 3:
                    int colors = 1 + bits.Read(8);
                    CheckEntropyImage(bits, (uint)colors, 1, null);
                    width = Blocks(width, colors switch { <= 2 => 8, <= 4 => 4, <= 16 => 2, _ => 1 });
                    break;
            }
        }

        int cacheSize = GetCacheSize(bits);
        int maxGroup = 0;
        if (bits.Read(1) != 0)
        {
            int blockSize = 1 << (2 + bits.Read(3));
            CheckEntropyImage(bits, Blocks(width, blockSize), Blocks(height, blockSize),
                (red, green) => maxGroup = Math.Max(maxGroup, (red << 8) | green));
        }
        for (int i = 0; i <= maxGroup; i++)
            ReadGroup(bits, cacheSize);
    }

    private static void CheckPredictor(int red, int green)
    {
        if (green > 13)
            throw new InvalidDataException("Invalid WebP lossless predictor.");
    }

    private static uint Blocks(uint size, int blockSize) => (size + (uint)blockSize - 1) / (uint)blockSize;

    private static void CheckEntropyImage(Bits bits, uint width, uint height, Action<int, int>? onLiteral)
    {
        int cacheSize = GetCacheSize(bits);
        Group codes = ReadGroup(bits, cacheSize);
        long length = (long)width * height;
        long pixel = 0;
        while (pixel < length)
        {
            int green = codes.Green.Decode(bits);
            if (green < 256)
            {
                int red = codes.Red.Decode(bits);
                codes.Blue.Decode(bits);
                codes.Alpha.Decode(bits);
                onLiteral?.Invoke(red, green);
                if (codes.Green.IsConstant && codes.Red.IsConstant && codes.Blue.IsConstant && codes.Alpha.IsConstant)
                    return;
                pixel++;
            }
            else if (green < 280)
            {
                int copies = ReadLz77(bits, green - 256);
                int distanceCode = ReadLz77(bits, codes.Distance.Decode(bits));
                long distance;
                if (distanceCode <= DistanceMap.Length)
                {
                    var (x, y) = DistanceMap[distanceCode - 1];
                    distance = Math.Max(1L, (long)y * width + x);
                }
                else
                {
                    distance = distanceCode - DistanceMap.Length;
                }
                if (distance > pixel || copies > length - pixel)
                    throw new InvalidDataException("WebP lossless back-reference exceeds image bounds.");
                pixel += copies;
            }
            else
            {
                if (green - 280 >= cacheSize)
                    throw new InvalidDataException("WebP lossless cache index is out of range.");
                if (codes.Green.IsConstant)
                    return;
                pixel++;
            }
        }
    }

    private static int ReadLz77(Bits bits, int code)
    {
        if (code > 39)
            throw new InvalidDataException("Invalid WebP lossless distance code.");
        if (code <= 3)
            return code + 1;
        int extra = (code - 2) >> 1;
        return 1 + ((2 + (code & 1)) << extra) + bits.Read(extra);
    }

    private static int GetCacheSize(Bits bits)
    {
        if (bits.Read(1) == 0)
            return 0;
        int order = bits.Read(4);
        if (order is < 1 or > 11)
            throw new InvalidDataException("Invalid WebP lossless color cache order.");
        return 1 << order;
    }

    private static Group ReadGroup(Bits bits, int cacheSize) =>
        new(ReadCode(bits, 280 + cacheSize), ReadCode(bits, 256), ReadCode(bits, 256), ReadCode(bits, 256), ReadCode(bits, 40));

    private static Code ReadCode(Bits bits, int alphabetSize)
    {
        if (bits.Read(1) != 0)
        {
            bool hasSecond = bits.Read(1) != 0;
            int first = bits.Read(bits.Read(1) != 0 ? 8 : 1);
            return hasSecond ? new Code(first, bits.Read(8)) : new Code(first);
        }

        int codeLengthCount = 4 + bits.Read(4);
        Span<byte> lengthCode = stackalloc byte[19];
        lengthCode.Clear();
        for (int i = 0; i < codeLengthCount; i++)
            lengthCode[CodeOrder[i]] = (byte)bits.Read(3);
        var lengths = new Code(lengthCode);
        int reads = bits.Read(1) != 0 ? 2 + bits.Read(2 + 2 * bits.Read(3)) : alphabetSize;
        if (reads > alphabetSize)
            throw new InvalidDataException("Invalid WebP lossless symbol count.");

        Span<byte> symbols = stackalloc byte[alphabetSize];
        int position = 0;
        byte previousNonzero = 8;
        for (int i = 0; i < reads && position < alphabetSize; i++)
        {
            int symbol = lengths.Decode(bits);
            var (width, repeat) = symbol switch
            {
                16 => (previousNonzero, 3 + bits.Read(2)),
                17 => ((byte)0, 3 + bits.Read(3)),
                18 => ((byte)0, 11 + bits.Read(7)),
                _ => ((byte)symbol, 1)
            };
            if (repeat > alphabetSize - position)
                throw new InvalidDataException("WebP lossless code length run exceeds the alphabet.");
            symbols.Slice(position, repeat).Fill(width);
            position += repeat;
            if (width != 0)
                previousNonzero = width;
        }
        return new Code(symbols[..position]);
    }

    private sealed class Bits(ReadBytes source)
    {
        private readonly byte[] buffer = new byte[4096];
        private uint pending;
        private int pendingCount;
        private int index;
        private int count;

        internal int Read(int bits)
        {
            while (pendingCount < bits)
            {
                if (index == count)
                {
                    count = source(buffer);
                    index = 0;
                    if (count == 0)
                        throw new InvalidDataException("Truncated WebP lossless bitstream.");
                }
                pending |= (uint)buffer[index++] << pendingCount;
                pendingCount += 8;
            }
            int result = (int)(pending & ((1U << bits) - 1));
            pending >>= bits;
            pendingCount -= bits;
            return result;
        }
    }

    private sealed class Code
    {
        private readonly int[] symbols;
        private readonly int[]? offsets;
        private readonly int[]? firstCodes;

        internal Code(int symbol) => symbols = [symbol];

        internal Code(int first, int second) => symbols = [first, second];

        internal Code(ReadOnlySpan<byte> widths)
        {
            Span<int> counts = stackalloc int[16];
            counts.Clear();
            int single = 0;
            int longest = 0;
            for (int i = 0; i < widths.Length; i++)
            {
                if (widths[i] == 0)
                    continue;
                counts[widths[i]]++;
                longest = Math.Max(longest, widths[i]);
                single = i;
            }
            if (longest == 1 && counts[1] == 1)
            {
                symbols = [single];
                return;
            }

            offsets = new int[longest + 2];
            firstCodes = new int[longest + 1];
            int code = 0;
            for (int i = 1; i <= longest; i++)
            {
                code = (code + counts[i - 1]) << 1;
                if (code + counts[i] > 1 << i)
                    throw new InvalidDataException("Oversubscribed WebP lossless prefix code.");
                firstCodes[i] = code;
                offsets[i + 1] = offsets[i] + counts[i];
            }
            if (code + counts[longest] != 1 << longest)
                throw new InvalidDataException("Incomplete WebP lossless prefix code.");
            symbols = new int[offsets[^1]];
            offsets.AsSpan(0, longest + 1).CopyTo(counts);
            for (int i = 0; i < widths.Length; i++)
            {
                if (widths[i] != 0)
                    symbols[counts[widths[i]]++] = i;
            }
        }

        internal bool IsConstant => symbols.Length == 1;

        internal int Decode(Bits bits)
        {
            if (offsets is null)
                return symbols[IsConstant ? 0 : bits.Read(1)];
            int candidate = 0;
            for (int width = 1; width < firstCodes!.Length; width++)
            {
                candidate = (candidate << 1) | bits.Read(1);
                int rank = candidate - firstCodes[width];
                int size = offsets[width + 1] - offsets[width];
                if ((uint)rank < (uint)size)
                    return symbols[offsets[width] + rank];
            }
            throw new InvalidDataException("Invalid WebP lossless prefix symbol.");
        }
    }

    private readonly record struct Group(Code Green, Code Red, Code Blue, Code Alpha, Code Distance);
}
