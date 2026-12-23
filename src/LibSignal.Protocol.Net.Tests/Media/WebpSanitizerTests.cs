// Includes code derived from webpsan, Copyright (c) 2022 jessa0 (MIT).
// SPDX-License-Identifier: AGPL-3.0-only
// Port of webpsan 0.5.4 src/lib.rs and src/util/test/webp.rs test cases.

#nullable enable

using System;
using System.Buffers.Binary;
using System.IO;
using System.Text;
using LibSignal.Media;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Media;

/// <summary>Exercises simple, extended and animated WebP layouts and their lossless bitstreams.</summary>
[TestClass]
public sealed class WebpSanitizerTests
{
    private static readonly byte[] Lossy = Chunk("VP8 ",
        [18, 1, 0, 157, 1, 42, 1, 0, 1, 0, 18, 0, 52, 0, 0, 13, 192, 0, 254, 251, 253, 80, 0, 0]);
    private static readonly byte[] Lossless = Chunk("VP8L", Convert.FromHexString("2F00000000888808"));
    private static readonly byte[] Animation = Chunk("ANIM", new byte[6]);
    private static readonly byte[] CompressedAlpha = Chunk("ALPH", [1, 0x88, 0x88, 0x08]);
    private static readonly byte[] RawAlpha = Chunk("ALPH", [0, 0xff]);
    private static readonly byte[] ColorProfile = Chunk("ICCP", [1, 2]);
    private static readonly byte[] Exif = Chunk("EXIF", [3, 4]);
    private static readonly byte[] Xmp = Chunk("XMP ", [5, 6]);

    /// <summary>Accepts the upstream simple, extended, animation and maximum-size bitstream fixtures.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    [DataRow(3)]
    [DataRow(4)]
    [DataRow(5)]
    [DataRow(6)]
    [DataRow(7)]
    [DataRow(8)]
    [DataRow(9)]
    [DataRow(10)]
    [DataRow(11)]
    [DataRow(12)]
    [DataRow(13)]
    [DataRow(14)]
    [DataRow(15)]
    [DataRow(16)]
    public void ValidLayouts(int scenario)
    {
        byte[][] payloads =
        [
            Lossy,
            Lossless,
            [.. Extension(0), .. Lossy],
            [.. Extension(0x10), .. CompressedAlpha, .. Lossy],
            [.. Extension(0x10), .. RawAlpha, .. Lossy],
            [.. Extension(0), .. Lossless],
            [.. Extension(0x10), .. Lossless],
            [.. Extension(2), .. Animation, .. Frame(Lossless)],
            [.. Extension(2), .. Animation, .. Frame(Lossy), .. Frame(Lossy)],
            [.. Extension(2), .. Animation, .. Frame(Lossy), .. Frame(Lossless)],
            [.. Extension(0x12), .. Animation, .. Frame(Lossless), .. Frame([.. RawAlpha, .. Lossy])],
            [.. Extension(0x12), .. Animation, .. Frame([.. CompressedAlpha, .. Lossy]), .. Frame(Lossy)],
            [.. Extension(0x20), .. ColorProfile, .. Lossy],
            [.. Extension(8), .. Lossy, .. Exif],
            [.. Extension(4), .. Lossy, .. Xmp],
            [.. Extension(0x2c), .. ColorProfile, .. Lossy, .. Exif, .. Xmp],
            Chunk("VP8L", Convert.FromHexString("2FFFFFFF0F818888184444C4FF454404212222222202"))
        ];
        Sanitize(File(payloads[scenario]));
    }

    /// <summary>Rejects missing, duplicate, unexpected, and out-of-order required chunks.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    [DataRow(3)]
    [DataRow(4)]
    [DataRow(5)]
    [DataRow(6)]
    [DataRow(7)]
    [DataRow(8)]
    [DataRow(9)]
    [DataRow(10)]
    [DataRow(11)]
    [DataRow(12)]
    [DataRow(13)]
    [DataRow(14)]
    [DataRow(15)]
    [DataRow(16)]
    [DataRow(17)]
    [DataRow(18)]
    [DataRow(19)]
    [DataRow(20)]
    [DataRow(21)]
    [DataRow(22)]
    public void InvalidLayouts(int scenario)
    {
        byte[][] payloads =
        [
            [],
            Extension(0),
            [.. Extension(2), .. Animation],
            [.. Extension(2), .. Frame(Lossy)],
            [.. Extension(0x10), .. CompressedAlpha, .. Lossless],
            [.. Extension(0), .. RawAlpha, .. Lossy],
            [.. Extension(2), .. Animation, .. Frame([.. RawAlpha, .. Lossy])],
            [.. Extension(0x12), .. Animation, .. Frame([.. Lossy, .. RawAlpha])],
            [.. Extension(0x12), .. Animation, .. Frame(RawAlpha)],
            [.. Extension(0), .. Lossy, .. Animation],
            [.. Extension(0), .. Lossy, .. Frame(Lossy)],
            [.. Lossless, .. Extension(0)],
            [.. Extension(0x10), .. Lossy, .. RawAlpha],
            [.. Extension(0x20), .. Lossy, .. ColorProfile],
            [.. Extension(8), .. Exif, .. Lossy],
            [.. Extension(4), .. Xmp, .. Lossy],
            [.. Extension(0x20), .. Lossy],
            [.. Extension(8), .. Lossy],
            [.. Extension(4), .. Lossy],
            [.. Extension(0), .. ColorProfile, .. Lossy],
            [.. Extension(0), .. Lossy, .. Exif],
            [.. Extension(0), .. Lossy, .. Xmp],
            [.. Extension(2), .. Animation, .. Frame(Lossy), .. Chunk("junk", []), .. Frame(Lossy)]
        ];
        Assert.ThrowsExactly<InvalidDataException>(() => Sanitize(File(payloads[scenario])));
    }

    /// <summary>Rejects invalid RIFF identifiers, lengths, and extra input.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    [DataRow(3)]
    [DataRow(4)]
    public void InvalidRiff(int scenario)
    {
        byte[] bytes = File(Lossy);
        switch (scenario)
        {
            case 0:
                bytes[0] = 0;
                break;
            case 1:
                bytes[8] = 0;
                break;
            case 2:
                bytes.AsSpan(4, 4).Clear();
                break;
            case 3:
                bytes.AsSpan(4, 4).Fill(0xff);
                break;
            case 4:
                bytes = [.. bytes, 42];
                break;
        }
        Assert.ThrowsExactly<InvalidDataException>(() => Sanitize(bytes));
    }

    /// <summary>Applies libsignal's unknown-chunk configuration and enforces chunk padding.</summary>
    [TestMethod]
    public void UnknownChunkAndPadding()
    {
        byte[] bytes = File([.. Extension(2), .. Animation, .. Frame(Lossy), .. Chunk("junk", [12])]);
        Sanitize(bytes);
        Assert.ThrowsExactly<InvalidDataException>(() => Sanitize(bytes, allowUnknownChunks: false));
        bytes[^1] = 0xff;
        Assert.ThrowsExactly<InvalidDataException>(() => Sanitize(bytes));
    }

    /// <summary>Checks lossless dimensions and truncated bitstreams independently of RIFF length.</summary>
    [TestMethod]
    public void InvalidLossless()
    {
        byte[] wrongSize = Extension(0);
        wrongSize[12] = 1;
        Assert.ThrowsExactly<InvalidDataException>(() => Sanitize(File([.. wrongSize, .. Lossless])));
        Assert.ThrowsExactly<InvalidDataException>(() => Sanitize(File(Chunk("VP8L", Convert.FromHexString("2F00000000")))));
    }

    private static void Sanitize(byte[] bytes, bool allowUnknownChunks = true)
    {
        using var input = new MemoryStream(bytes);
        WebpSanitizer.Sanitize(input, allowUnknownChunks);
    }

    private static byte[] Extension(byte flags) => Chunk("VP8X", [flags, 0, 0, 0, 0, 0, 0, 0, 0, 0]);

    private static byte[] Frame(byte[] children) => Chunk("ANMF", [.. new byte[16], .. children]);

    private static byte[] File(byte[] children) => Chunk("RIFF", [.. "WEBP"u8, .. children]);

    private static byte[] Chunk(string name, ReadOnlySpan<byte> payload)
    {
        byte[] bytes = new byte[8 + payload.Length + (payload.Length & 1)];
        Encoding.ASCII.GetBytes(name, bytes);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(4), (uint)payload.Length);
        payload.CopyTo(bytes.AsSpan(8));
        return bytes;
    }
}
