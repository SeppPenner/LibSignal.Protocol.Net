// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/padding.rs and rust/message-backup/src/lib.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace LibSignal.MessageBackup;

/// <summary>Computes DEFLATE block intervals and message backup padding sizes.</summary>
public static class BackupSizing
{
    /// <summary>The minimum uncompressed DEFLATE block interval, in bytes.</summary>
    public const ulong MinimumIntervalBytes = 8 * 1024;

    /// <summary>The maximum recommended uncompressed DEFLATE block interval, in bytes.</summary>
    public const ulong MaximumIntervalBytes = 512 * 1024;

    /// <summary>The minimum size of a gzip stream after randomized padding, in bytes.</summary>
    public const ulong MinimumBackupBytes = 64 * 1024;

    private const double Sensitivity = 4;
    private const double FlushCostBytes = 1024;
    private const double TruncationSigmas = 3;
    private const double NoiseScale = 2;

    /// <summary>Calculates the uncompressed bytes to write before ending the current DEFLATE block.</summary>
    public static ulong FlushInterval(ulong uncompressedLength, ulong estimatedTotalUncompressedLength = 0)
    {
        double assumed = estimatedTotalUncompressedLength == 0
            ? 2.0 * uncompressedLength
            : Math.Max(estimatedTotalUncompressedLength, uncompressedLength);
        double optimal = Math.Sqrt(Sensitivity * FlushCostBytes * assumed / (TruncationSigmas * NoiseScale));
        return Math.Clamp((ulong)optimal, MinimumIntervalBytes, MaximumIntervalBytes);
    }

    /// <summary>
    /// Samples the number of zero bytes to append after gzip compression, given the largest actual
    /// chat item DEFLATE block in uncompressed bytes and the compressed stream length.
    /// </summary>
    public static ulong PaddingSize(ulong maxIntervalBytes, ulong compressedLength) =>
        PaddingSize(maxIntervalBytes, compressedLength, RandomNumberGenerator.Fill);

    internal delegate void FillRandomBytes(Span<byte> destination);

    internal static ulong PaddingSize(ulong maxIntervalBytes, ulong compressedLength, FillRandomBytes fill)
    {
        double sigma = NoiseScale * Math.Max(maxIntervalBytes, MinimumIntervalBytes) / Sensitivity;
        Span<byte> randomness = stackalloc byte[16];
        double sample;
        do
        {
            fill(randomness);
            const double scale = 1.0 / (1UL << 53);
            double radius = ((BinaryPrimitives.ReadUInt64LittleEndian(randomness) >> 11) + 1) * scale;
            double angle = (BinaryPrimitives.ReadUInt64LittleEndian(randomness[8..]) >> 11) * scale;
            double standardNormal = Math.Sqrt(-2 * Math.Log(radius)) * Math.Cos(2 * Math.PI * angle);
            sample = sigma * (TruncationSigmas + standardNormal);
        } while (sample < 1);

        ulong minimum = MinimumBackupBytes - Math.Min(MinimumBackupBytes, compressedLength);
        return Math.Max(ulong.CreateSaturating(sample), minimum);
    }

    /// <summary>Rounds a gzip stream length up to the legacy padding bucket.</summary>
    public static uint BucketedLength(uint compressedLength)
    {
        const double ratio = 1.05;
        double exponent = Math.Ceiling(Math.Log(compressedLength, ratio));
        return Math.Max(541, uint.CreateSaturating(Math.Floor(Math.Pow(ratio, exponent))));
    }
}
