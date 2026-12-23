// Copyright 2025 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of src/encoding/polynomial.rs (spqr v1.7.1).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Linq;
using Google.Protobuf;
using ProtoDecoder = LibSignal.Spqr.Proto.PolynomialDecoder;
using ProtoEncoder = LibSignal.Spqr.Proto.PolynomialEncoder;

namespace LibSignal.Spqr.Encoding;

internal readonly record struct Point(ushort X, ushort Y)
{
    internal void Write(Span<byte> destination)
    {
        BinaryPrimitives.WriteUInt16BigEndian(destination, X);
        BinaryPrimitives.WriteUInt16BigEndian(destination[2..], Y);
    }

    internal static Point Read(ReadOnlySpan<byte> source) =>
        new(BinaryPrimitives.ReadUInt16BigEndian(source), BinaryPrimitives.ReadUInt16BigEndian(source[2..]));
}

internal static class Polynomial
{
    internal const int Count = Chunk.Size / 2;
    internal const int MaxPoints = 576;
    internal const int MaxIntermediateDegree = 36;

    // Generate the same Lagrange basis for consecutive points that Rust builds at compile time.
    internal static readonly Dictionary<int, ushort[][]> CompletePointBases =
        new[] { 0, 1, 3, 5, 30, 34, 36 }.ToDictionary(count => count, CreateBasis);

    internal static void ValidateLength(int length)
    {
        if ((length & 1) != 0)
            throw SpqrException.Polynomial(PolynomialError.MessageLengthEven);
        if (length < 0 || length > MaxPoints * 2)
            throw SpqrException.Polynomial(PolynomialError.MessageLengthTooLong);
    }

    internal static ushort Evaluate(ReadOnlySpan<ushort> coefficients, ushort x)
    {
        ushort result = 0;
        for (int i = coefficients.Length - 1; i >= 0; i--)
            result = (ushort)(Gf16.Multiply(result, x) ^ coefficients[i]);
        return result;
    }

    internal static ushort[] Interpolate(ReadOnlySpan<Point> points)
    {
        var product = Prepare(points);
        var result = new ushort[points.Length];
        for (int i = 0; i < points.Length; i++)
            AddScaledBasis(result, product, points, i, points[i].Y);
        return result;
    }

    private static ushort[][] CreateBasis(int count)
    {
        var points = new Point[count];
        for (int i = 0; i < count; i++)
            points[i] = new Point((ushort)i, 1);

        var product = Prepare(points);
        var basis = new ushort[count][];
        for (int i = 0; i < count; i++)
        {
            basis[i] = new ushort[count];
            AddScaledBasis(basis[i], product, points, i, 1);
        }

        return basis;
    }

    internal static ushort[] FromCompletePoints(ushort[] values)
    {
        if (!CompletePointBases.TryGetValue(values.Length, out var basis))
        {
            var points = new Point[values.Length];
            for (int i = 0; i < values.Length; i++)
                points[i] = new Point((ushort)i, values[i]);
            return Interpolate(points);
        }

        var coefficients = new ushort[values.Length];
        for (int i = 0; i < values.Length; i++)
            for (int j = 0; j < coefficients.Length; j++)
                coefficients[j] ^= Gf16.Multiply(values[i], basis[i][j]);
        return coefficients;
    }

    private static ushort[] Prepare(ReadOnlySpan<Point> points)
    {
        // Build the product of (x - point.X) in ascending coefficient order.
        var product = new ushort[points.Length + 1];
        product[^1] = 1;
        for (int i = 0; i < points.Length; i++)
            for (int j = points.Length - i; j < product.Length; j++)
                product[j - 1] ^= Gf16.Multiply(product[j], points[i].X);
        return product;
    }

    private static void AddScaledBasis(Span<ushort> result, ReadOnlySpan<ushort> product,
        ReadOnlySpan<Point> points, int index, ushort y)
    {
        ushort x = points[index].X;
        ushort denominator = 1;
        foreach (var point in points)
            if (point.X != x)
                denominator = Gf16.Multiply(denominator, (ushort)(x ^ point.X));

        // Divide by (x - points[index].X), then add the scaled quotient.
        ushort scale = Gf16.Divide(y, denominator);
        ushort carry = 0;
        for (int j = result.Length - 1; j >= 0; j--)
        {
            carry = (ushort)(product[j + 1] ^ Gf16.Multiply(carry, x));
            result[j] ^= Gf16.Multiply(carry, scale);
        }
    }

    internal static ByteString WriteValues(ushort[] values)
    {
        var bytes = new byte[values.Length * 2];
        for (int i = 0; i < values.Length; i++)
            BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(2 * i), values[i]);
        return ByteString.CopyFrom(bytes);
    }

    internal static ushort[] ReadValues(ByteString data)
    {
        var values = new ushort[data.Length / 2];
        for (int i = 0; i < values.Length; i++)
            values[i] = BinaryPrimitives.ReadUInt16BigEndian(data.Span[(2 * i)..]);
        return values;
    }
}

internal sealed class PolynomialEncoder
{
    private uint index;
    private ushort[][] values;
    private bool coefficients;

    private PolynomialEncoder(uint index, ushort[][] values, bool coefficients)
    {
        this.index = index;
        this.values = values;
        this.coefficients = coefficients;
    }

    internal static PolynomialEncoder Create(ReadOnlySpan<byte> message)
    {
        Polynomial.ValidateLength(message.Length);
        int points = message.Length / 2;
        var values = new ushort[Polynomial.Count][];
        for (int poly = 0; poly < values.Length; poly++)
        {
            values[poly] = new ushort[(points + Polynomial.Count - 1 - poly) / Polynomial.Count];
            for (int i = 0; i < values[poly].Length; i++)
                values[poly][i] = BinaryPrimitives.ReadUInt16BigEndian(message[(2 * (i * Polynomial.Count + poly))..]);
        }

        return new PolynomialEncoder(0, values, false);
    }

    internal Chunk NextChunk()
    {
        var chunk = ChunkAt((ushort)index);
        index = unchecked(index + 1);
        return chunk;
    }

    internal Chunk ChunkAt(ushort at)
    {
        var output = new byte[Chunk.Size];
        for (int poly = 0; poly < values.Length; poly++)
        {
            if (!coefficients && at >= values[poly].Length)
            {
                values = Array.ConvertAll(values, Polynomial.FromCompletePoints);
                coefficients = true;
            }

            ushort value = coefficients ? Polynomial.Evaluate(values[poly], at) : values[poly][at];
            BinaryPrimitives.WriteUInt16BigEndian(output.AsSpan(2 * poly), value);
        }

        return new Chunk(at, output);
    }

    internal ProtoEncoder ToProto()
    {
        var proto = new ProtoEncoder { Idx = index };
        (coefficients ? proto.Polys : proto.Pts).Add(values.Select(Polynomial.WriteValues));
        return proto;
    }

    internal static PolynomialEncoder FromProto(ProtoEncoder proto)
    {
        bool coefficients = proto.Pts.Count == 0;
        var data = coefficients ? proto.Polys : proto.Pts;
        if (data.Count != Polynomial.Count || (!coefficients && proto.Polys.Count != 0))
            throw SpqrException.Polynomial(PolynomialError.SerializationInvalid);

        var values = new ushort[Polynomial.Count][];
        for (int i = 0; i < values.Length; i++)
        {
            int length = data[i].Length;
            if ((length & 1) != 0 || (coefficients
                ? length == 0 || length / 2 > Polynomial.MaxIntermediateDegree + 1
                : !Polynomial.CompletePointBases.ContainsKey(length / 2)))
                throw SpqrException.Polynomial(PolynomialError.SerializationInvalid);
            values[i] = Polynomial.ReadValues(data[i]);
        }

        return new PolynomialEncoder(proto.Idx, values, coefficients);
    }
}

internal sealed class PolynomialDecoder
{
    private readonly SortedDictionary<ushort, ushort>[] points;
    private readonly int pointsNeeded;
    private readonly bool isComplete;

    private PolynomialDecoder(int pointsNeeded, bool isComplete)
    {
        this.pointsNeeded = pointsNeeded;
        this.isComplete = isComplete;
        points = new SortedDictionary<ushort, ushort>[Polynomial.Count];
        for (int i = 0; i < points.Length; i++)
            points[i] = new SortedDictionary<ushort, ushort>();
    }

    internal static PolynomialDecoder Create(int length)
    {
        Polynomial.ValidateLength(length);
        return new PolynomialDecoder(length / 2, false);
    }

    private int NecessaryPoints(int poly) => (pointsNeeded + Polynomial.Count - 1 - poly) / Polynomial.Count;

    internal void AddChunk(Chunk chunk)
    {
        for (int poly = 0; poly < points.Length; poly++)
        {
            int needed = NecessaryPoints(poly);
            var set = points[poly];
            if (chunk.Index < needed || set.Count < needed)
                set[chunk.Index] = BinaryPrimitives.ReadUInt16BigEndian(chunk.Data.AsSpan(poly * 2));
        }
    }

    internal byte[]? DecodedMessage()
    {
        if (isComplete)
            return null;
        for (int poly = 0; poly < points.Length; poly++)
            if (points[poly].Count < NecessaryPoints(poly))
                return null;

        var message = new byte[pointsNeeded * 2];
        for (int poly = 0; poly < points.Length; poly++)
        {
            var set = points[poly];
            int needed = NecessaryPoints(poly);
            ushort[]? coefficients = null;
            for (ushort x = 0; x < needed; x++)
            {
                if (!set.TryGetValue(x, out ushort y))
                {
                    coefficients ??= Polynomial.Interpolate(set.Take(needed)
                        .Select(pair => new Point(pair.Key, pair.Value)).ToArray());
                    y = Polynomial.Evaluate(coefficients, x);
                }

                BinaryPrimitives.WriteUInt16BigEndian(message.AsSpan(2 * (x * Polynomial.Count + poly)), y);
            }
        }

        return message;
    }

    internal ProtoDecoder ToProto()
    {
        var proto = new ProtoDecoder { PtsNeeded = (uint)pointsNeeded, Polys = Polynomial.Count, IsComplete = isComplete };
        foreach (var set in points)
        {
            var data = new byte[4 * set.Count];
            int offset = 0;
            foreach (var pair in set)
            {
                new Point(pair.Key, pair.Value).Write(data.AsSpan(offset));
                offset += 4;
            }

            proto.Pts.Add(ByteString.CopyFrom(data));
        }

        return proto;
    }

    internal static PolynomialDecoder FromProto(ProtoDecoder proto)
    {
        if (proto.Pts.Count != Polynomial.Count || proto.PtsNeeded > Polynomial.MaxPoints)
            throw SpqrException.Polynomial(PolynomialError.SerializationInvalid);

        var result = new PolynomialDecoder((int)proto.PtsNeeded, proto.IsComplete);
        for (int poly = 0; poly < result.points.Length; poly++)
        {
            var data = proto.Pts[poly].Span;
            if (data.Length % 4 != 0)
                throw SpqrException.Polynomial(PolynomialError.SerializationInvalid);
            for (int offset = 0; offset < data.Length; offset += 4)
            {
                var point = Point.Read(data[offset..]);
                result.points[poly][point.X] = point.Y;
            }
        }

        return result;
    }
}
