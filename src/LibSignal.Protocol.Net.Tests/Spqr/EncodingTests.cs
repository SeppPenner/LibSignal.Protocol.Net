// Copyright 2025 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of src/encoding/gf.rs, src/encoding/polynomial.rs and src/encoding/round_robin.rs (spqr v1.7.1).

#nullable enable

using System;
using System.Linq;
using Google.Protobuf;
using LibSignal.Spqr.Encoding;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Spqr.Tests;

/// <summary>Checks GF(2^16), interpolation, and both chunk codecs.</summary>
[TestClass]
public sealed class EncodingTests
{
    private static ushort ReferenceMultiply(ushort a, ushort b)
    {
        uint product = 0;
        for (int i = 0; i < 16; i++)
            if ((b & (1 << i)) != 0)
                product ^= (uint)a << i;
        for (int i = 30; i >= 16; i--)
            if ((product & (1U << i)) != 0)
                product ^= Gf16.Polynomial << (i - 16);
        return (ushort)product;
    }

    /// <summary>Addition in the polynomial basis compares to coefficient-by-coefficient addition.</summary>
    [TestMethod]
    public void Add()
    {
        var rng = new Random(783);
        for (int i = 0; i < 100; i++)
        {
            ushort a = (ushort)rng.Next(65536);
            ushort b = (ushort)rng.Next(65536);
            ushort expected = 0;
            for (int bit = 0; bit < 16; bit++)
                expected |= (ushort)((((a >> bit) + (b >> bit)) % 2) << bit);
            Assert.AreEqual(expected, Polynomial.Evaluate([a, b], 1));
        }
    }

    /// <summary>Products match independent carryless multiplication with long reduction.</summary>
    [TestMethod]
    public void Multiply()
    {
        var rng = new Random(795);
        for (int i = 0; i < 100; i++)
        {
            ushort a = (ushort)rng.Next(65536);
            ushort b = (ushort)rng.Next(65536);
            Assert.AreEqual(ReferenceMultiply(a, b), Gf16.Multiply(a, b));
        }
    }

    /// <summary>The selected multiplication path agrees with portable multiplication for every probe.</summary>
    [TestMethod]
    public void AcceleratedMatchesUnaccelerated()
    {
        var rng = new Random(810);
        ushort[] probes = [0, 1, 2, 3, 0x000F, 0x0100, 0x1000, 0x4000, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF];
        foreach (ushort a in probes.Concat(Enumerable.Range(0, 8).Select(_ => (ushort)rng.Next(65536))))
        {
            for (int b = 0; b < 65536; b++)
                if (Gf16.MultiplyPortable(a, (ushort)b) != Gf16.Multiply(a, (ushort)b))
                    Assert.Fail($"Field product differs for {a:X4}, {b:X4}.");
        }
    }

    /// <summary>Every nonzero field element satisfies Fermat's identity.</summary>
    [TestMethod]
    public void Fermat()
    {
        for (int a = 1; a < 65536; a++)
        {
            ushort value = (ushort)a;
            ushort power = 1;
            for (int i = 0; i < 16; i++)
            {
                power = Gf16.Multiply(power, value);
                value = Gf16.Multiply(value, value);
            }
            if (power != 1)
                Assert.Fail($"Field identity failed for {a:X4}.");
        }
    }

    /// <summary>Division agrees with field multiplication and preserves the Rust zero convention.</summary>
    [TestMethod]
    public void Divide()
    {
        var rng = new Random(871);
        for (int i = 0; i < 100; i++)
        {
            ushort a = (ushort)rng.Next(65536);
            ushort b = (ushort)rng.Next(1, 65536);
            Assert.AreEqual(a, ReferenceMultiply(Gf16.Divide(a, b), b));
        }
        Assert.AreEqual((ushort)0, Gf16.Divide(0x1234, 0));
    }

    /// <summary>The Rust x86 Barrett probe produces the expected reduced polynomial.</summary>
    [TestMethod]
    public void X86BarrettReduction()
    {
        Assert.AreEqual(ReferenceMultiply(0xF5, 0x93), Gf16.Multiply(0xF5, 0x93));
        Assert.AreEqual(ReferenceMultiply(0xF500, 0x9300), Gf16.Multiply(0xF500, 0x9300));
    }

    /// <summary>A short input can be recovered entirely from repair chunks.</summary>
    [TestMethod]
    public void EncodeAndDecodeSmall()
    {
        var encoder = PolynomialEncoder.Create("abcdefghij"u8);
        var decoder = PolynomialDecoder.Create(10);
        decoder.AddChunk(encoder.ChunkAt(1));
        decoder.AddChunk(encoder.ChunkAt(2));
        CollectionAssert.AreEqual("abcdefghij"u8.ToArray(), decoder.DecodedMessage());
    }

    /// <summary>A large input can be recovered when none of the original chunks arrive.</summary>
    [TestMethod]
    public void EncodeAndDecodeLarge()
    {
        byte[] expected = Enumerable.Repeat((byte)3, 1088).ToArray();
        var encoder = PolynomialEncoder.Create(expected);
        var decoder = PolynomialDecoder.Create(expected.Length);
        for (ushort i = 35; i < 71; i++)
            decoder.AddChunk(encoder.ChunkAt(i));
        CollectionAssert.AreEqual(expected, decoder.DecodedMessage());
    }

    /// <summary>Interpolated polynomials agree at original and independent evaluation points.</summary>
    [TestMethod]
    public void LagrangeInterpolate()
    {
        var rng = new Random(1092);
        Point[] original = Enumerable.Range(0, 30)
            .Select(i => new Point((ushort)i, (ushort)rng.Next(65536))).ToArray();
        var polynomial = Polynomial.Interpolate(original);
        var alternate = Enumerable.Range(30, 30)
            .Select(i => new Point((ushort)i, Polynomial.Evaluate(polynomial, (ushort)i))).ToArray();
        var recovered = Polynomial.Interpolate(alternate);
        foreach (var point in original)
        {
            Assert.AreEqual(point.Y, Polynomial.Evaluate(polynomial, point.X));
            Assert.AreEqual(point.Y, Polynomial.Evaluate(recovered, point.X));
        }
    }

    /// <summary>Points use big-endian coordinates in stored state.</summary>
    [TestMethod]
    public void PointSerializeDeserialize()
    {
        var point = new Point(0x1234, 0x5678);
        var data = new byte[4];
        point.Write(data);
        CollectionAssert.AreEqual(new byte[] { 0x12, 0x34, 0x56, 0x78 }, data);
        Assert.AreEqual(point, Point.Read(data));
    }

    /// <summary>Both codecs resume after a protobuf round trip with missing input chunks.</summary>
    [TestMethod]
    public void ToAndFromProto()
    {
        byte[] data = Enumerable.Repeat((byte)3, 1088).ToArray();
        var encoder = PolynomialEncoder.Create(data);
        var decoder = PolynomialDecoder.Create(data.Length);
        for (ushort i = 2; i < 34; i++)
            decoder.AddChunk(encoder.ChunkAt(i));
        var storedEncoder = encoder.ToProto();
        var storedDecoder = decoder.ToProto();
        encoder = PolynomialEncoder.FromProto(Proto.PolynomialEncoder.Parser.ParseFrom(storedEncoder.ToByteArray()));
        decoder = PolynomialDecoder.FromProto(Proto.PolynomialDecoder.Parser.ParseFrom(storedDecoder.ToByteArray()));
        for (ushort i = 34; i < 36; i++)
            decoder.AddChunk(encoder.ChunkAt(i));
        CollectionAssert.AreEqual(data, decoder.DecodedMessage());
        CollectionAssert.AreEqual(encoder.ToProto().ToByteArray(),
            PolynomialEncoder.FromProto(encoder.ToProto()).ToProto().ToByteArray());
    }

    /// <summary>Serialized point counts without a consecutive-point basis are rejected.</summary>
    [TestMethod]
    public void FromProtoRejectsPointCountsWithoutPolys()
    {
        var proto = PolynomialEncoder.Create(new byte[96]).ToProto();
        for (int i = 0; i < proto.Pts.Count; i++)
            proto.Pts[i] = ByteString.CopyFrom(new byte[4]);
        Assert.AreEqual(PolynomialError.SerializationInvalid,
            Assert.ThrowsExactly<SpqrException>(() => PolynomialEncoder.FromProto(proto)).PolynomialCause);
    }

    /// <summary>Consecutive-point bases agree with general interpolation, including the size-35 fallback.</summary>
    [TestMethod]
    public void CompletePointPolynomials()
    {
        var rng = new Random(1170);
        foreach (int count in new[] { 0, 1, 3, 5, 30, 34, 35, 36 })
        {
            ushort[] values = Enumerable.Range(0, count).Select(_ => (ushort)rng.Next(65536)).ToArray();
            Point[] points = values.Select((value, i) => new Point((ushort)i, value)).ToArray();
            CollectionAssert.AreEqual(Polynomial.Interpolate(points), Polynomial.FromCompletePoints(values));
        }
    }

    /// <summary>Encoder sizes, duplicate points, and the wrapped chunk index match Rust behavior.</summary>
    [TestMethod]
    public void PolynomialCodecEdges()
    {
        Assert.HasCount(0, PolynomialDecoder.Create(0).DecodedMessage()!);
        Assert.AreEqual(PolynomialError.MessageLengthEven,
            Assert.ThrowsExactly<SpqrException>(() => PolynomialEncoder.Create(new byte[3])).PolynomialCause);
        Assert.AreEqual(PolynomialError.MessageLengthTooLong,
            Assert.ThrowsExactly<SpqrException>(() => PolynomialDecoder.Create(1154)).PolynomialCause);
        var stored = PolynomialEncoder.Create(new byte[96]).ToProto();
        stored.Idx = uint.MaxValue;
        var encoder = PolynomialEncoder.FromProto(stored);
        Assert.AreEqual(ushort.MaxValue, encoder.NextChunk().Index);
        Assert.AreEqual((ushort)0, encoder.NextChunk().Index);

        var decoder = PolynomialDecoder.Create(96);
        decoder.AddChunk(new Chunk(0, new byte[32]));
        decoder.AddChunk(new Chunk(0, Enumerable.Repeat((byte)9, 32).ToArray()));
        decoder.AddChunk(new Chunk(2, new byte[32]));
        Assert.IsNull(decoder.DecodedMessage());
        decoder.AddChunk(new Chunk(1, new byte[32]));
        Assert.AreEqual((byte)9, decoder.DecodedMessage()![0]);
    }

    /// <summary>Round robin cycles through chunks and rejects conflicting duplicates.</summary>
    [TestMethod]
    public void RoundRobinCyclesAndDecodes()
    {
        byte[] data = Enumerable.Range(0, 96).Select(i => (byte)i).ToArray();
        var encoder = new RoundRobinEncoder(data);
        var decoder = new RoundRobinDecoder(data.Length);
        var chunks = Enumerable.Range(0, 4).Select(_ => encoder.NextChunk()).ToArray();
        decoder.AddChunk(chunks[3]);
        Assert.IsNull(decoder.DecodedMessage());
        decoder.AddChunk(chunks[2]);
        decoder.AddChunk(chunks[1]);
        decoder.AddChunk(chunks[0]);
        CollectionAssert.AreEqual(data, decoder.DecodedMessage());
        Assert.ThrowsExactly<InvalidOperationException>(() => decoder.AddChunk(new Chunk(3, new byte[32])));
        Assert.HasCount(0, new RoundRobinDecoder(0).DecodedMessage()!);
    }
}
