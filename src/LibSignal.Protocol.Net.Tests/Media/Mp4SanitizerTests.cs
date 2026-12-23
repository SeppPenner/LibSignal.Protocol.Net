// Includes code derived from mp4san, Copyright (c) 2022 jessa0 (MIT).
// SPDX-License-Identifier: AGPL-3.0-only
// Port of mp4san 0.5.4 src/lib.rs and src/util/test/mp4.rs test cases.

#nullable enable

using System;
using System.Buffers.Binary;
using System.IO;
using System.Text;
using LibSignal.Media;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Media;

/// <summary>Checks MP4 metadata relocation, media spans and format validation.</summary>
[TestClass]
public sealed class Mp4SanitizerTests
{
    private static readonly byte[] Ftyp = Box("ftyp", "isom\0\0\0\0isom"u8);
    private static readonly byte[] Mdat = Box("mdat", [0xba, 0xdc, 0x0f, 0xfe, 0xbe, 0xef]);

    /// <summary>Normalizes an EOF-sized moov and relocates its 32-bit or 64-bit chunk offsets.</summary>
    [TestMethod]
    [DataRow(false, false)]
    [DataRow(false, true)]
    [DataRow(true, false)]
    [DataRow(true, true)]
    public void RelocatesMetadata(bool use64Bit, bool moovUntilEof)
    {
        byte[] moov = Movie((ulong)Ftyp.Length + 8, use64Bit);
        if (moovUntilEof)
            moov.AsSpan(0, 4).Clear();
        byte[] input = [.. Ftyp, .. Mdat, .. moov];
        var result = Sanitize(input);

        Assert.AreEqual(new MediaInputSpan(Ftyp.Length, Mdat.Length), result.Data);
        byte[] expected = [.. Ftyp, .. Movie((ulong)(Ftyp.Length + moov.Length + 8), use64Bit)];
        CollectionAssert.AreEqual(expected, result.Metadata!.Value.ToArray());
        Assert.IsNull(Sanitize([.. expected, .. Mdat]).Metadata);
    }

    /// <summary>Accepts an EOF-sized mdat after already streamable metadata.</summary>
    [TestMethod]
    public void MdatAfterMoov()
    {
        byte[] moov = Movie(0);
        byte[] mdat = (byte[])Mdat.Clone();
        mdat.AsSpan(0, 4).Clear();
        var result = Sanitize([.. Ftyp, .. moov, .. mdat]);
        Assert.IsNull(result.Metadata);
        Assert.AreEqual(new MediaInputSpan(Ftyp.Length + moov.Length, mdat.Length), result.Data);
    }

    /// <summary>Applies an explicit cumulative media box size from the transcoder.</summary>
    [TestMethod]
    public void CumulativeMdatSize()
    {
        byte[] mdat = (byte[])Mdat.Clone();
        mdat.AsSpan(0, 4).Clear();
        byte[] bytes = [.. Ftyp, .. mdat, .. Movie((ulong)Ftyp.Length + 8)];
        Assert.ThrowsExactly<InvalidDataException>(() => Sanitize(bytes));
        using var input = new MemoryStream(bytes);
        Assert.AreEqual(new MediaInputSpan(Ftyp.Length, mdat.Length),
            Mp4Sanitizer.Sanitize(input, cumulativeMdatBoxSize: (uint)mdat.Length).Data);
    }

    /// <summary>Accumulates contiguous media and optional boxes, keeping original offsets when padding fits.</summary>
    [TestMethod]
    public void MultipleMdatAndFreeBoxes()
    {
        byte[] free = Box("free", new byte[128]);
        byte[] skip = Box("skip", [1, 2]);
        byte[] meta = Box("meta", [3, 4]);
        byte[] meco = Box("meco", [5, 6]);
        long offset = free.Length + Ftyp.Length;
        byte[] moov = Movie((ulong)offset + 8);
        var result = Sanitize([.. free, .. Ftyp, .. Mdat, .. skip, .. meta, .. Mdat, .. meco, .. moov, .. free]);

        Assert.AreEqual(new MediaInputSpan(offset, Mdat.Length * 2 + skip.Length + meta.Length + meco.Length), result.Data);
        var metadata = result.Metadata!.Value.Span;
        Assert.AreEqual(offset, metadata.Length);
        Assert.IsTrue(metadata.Slice(Ftyp.Length, moov.Length).SequenceEqual(moov));
        Assert.IsTrue(metadata.Slice(Ftyp.Length + moov.Length + 4, 4).SequenceEqual("free"u8));
    }

    /// <summary>Enforces required boxes, order, compatibility and known layout.</summary>
    [TestMethod]
    [DataRow("missing ftyp")]
    [DataRow("multiple ftyp")]
    [DataRow("late ftyp")]
    [DataRow("missing moov")]
    [DataRow("missing mdat")]
    [DataRow("discontiguous mdat")]
    [DataRow("unknown uuid")]
    [DataRow("mp41")]
    [DataRow("missing compatible brands")]
    [DataRow("oversized ftyp")]
    public void InvalidLayout(string scenario)
    {
        byte[] moov = Movie(10);
        byte[] bytes = scenario switch
        {
            "missing ftyp" => [.. moov, .. Mdat],
            "multiple ftyp" => [.. Ftyp, .. Ftyp, .. moov, .. Mdat],
            "late ftyp" => [.. moov, .. Ftyp, .. Mdat],
            "missing moov" => [.. Ftyp, .. Mdat],
            "missing mdat" => [.. Ftyp, .. moov],
            "discontiguous mdat" => [.. Ftyp, .. Mdat, .. moov, .. Mdat],
            "unknown uuid" => [.. Ftyp, .. moov, .. Box("uuid", new byte[16]), .. Mdat],
            "mp41" => [.. Box("ftyp", "mp41\0\0\0\0mp41"u8), .. moov, .. Mdat],
            "missing compatible brands" => [.. Box("ftyp", "isom\0\0\0\0"u8), .. moov, .. Mdat],
            "oversized ftyp" => [.. Box("ftyp", new byte[1032]), .. moov, .. Mdat],
            _ => throw new ArgumentOutOfRangeException(nameof(scenario))
        };
        Assert.ThrowsExactly<InvalidDataException>(() => Sanitize(bytes));
    }

    /// <summary>Validates that each track has exactly one sample table and chunk offset type.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    [DataRow(3)]
    [DataRow(4)]
    [DataRow(5)]
    public void InvalidMovie(int scenario)
    {
        byte[] offset = Box("stco", new byte[8]);
        byte[][] children =
        [
            [],
            Box("trak", []),
            Box("trak", Box("mdia", [])),
            Box("trak", Box("mdia", Box("minf", []))),
            Box("trak", Box("mdia", Box("minf", Box("stbl", [])))),
            Box("trak", Box("mdia", Box("minf", Box("stbl", [.. offset, .. Box("co64", new byte[8])]))))
        ];
        Assert.ThrowsExactly<InvalidDataException>(() => Sanitize([.. Ftyp, .. Mdat, .. Box("moov", children[scenario])]));
    }

    /// <summary>Enforces the metadata limit on its payload bytes.</summary>
    [TestMethod]
    public void MetadataLimit()
    {
        byte[] moov = Movie((ulong)Ftyp.Length + 8);
        byte[] bytes = [.. Ftyp, .. Mdat, .. moov];
        using var input = new MemoryStream(bytes);
        Assert.IsNotNull(Mp4Sanitizer.Sanitize(input, bytes.Length, maxMetadataSize: moov.Length - 8).Metadata);
        input.Position = 0;
        Assert.ThrowsExactly<InvalidDataException>(() =>
            Mp4Sanitizer.Sanitize(input, bytes.Length, maxMetadataSize: moov.Length - 9));
    }

    private static SanitizedMp4 Sanitize(byte[] bytes)
    {
        using var input = new MemoryStream(bytes);
        return Mp4Sanitizer.Sanitize(input);
    }

    private static byte[] Movie(ulong chunkOffset, bool use64Bit = false)
    {
        byte[] offsets = new byte[use64Bit ? 16 : 12];
        BinaryPrimitives.WriteUInt32BigEndian(offsets.AsSpan(4), 1);
        if (use64Bit)
            BinaryPrimitives.WriteUInt64BigEndian(offsets.AsSpan(8), chunkOffset);
        else
            BinaryPrimitives.WriteUInt32BigEndian(offsets.AsSpan(8), (uint)chunkOffset);
        return Box("moov", Box("trak", Box("mdia", Box("minf", Box("stbl", Box(use64Bit ? "co64" : "stco", offsets))))));
    }

    private static byte[] Box(string type, ReadOnlySpan<byte> payload)
    {
        var box = new byte[payload.Length + 8];
        BinaryPrimitives.WriteUInt32BigEndian(box, (uint)box.Length);
        Encoding.ASCII.GetBytes(type, box.AsSpan(4));
        payload.CopyTo(box.AsSpan(8));
        return box;
    }
}
