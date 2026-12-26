// SPDX-License-Identifier: AGPL-3.0-only
// Port of src/edwards.rs, src/window.rs, src/backend/serial/curve_models.rs and
// src/backend/serial/scalar_mul/vartime_double_base.rs (curve25519-dalek 5.1.0).
// Original license: BSD-3-Clause.
// Copyright (c) 2016-2021 isis agora lovecruft. All rights reserved.
// Copyright (c) 2016-2021 Henry de Valence. All rights reserved.
// Copyright (c) 2025-2026 The Beneficial AI Foundation. All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are
// met:
//
// 1. Redistributions of source code must retain the above copyright
// notice, this list of conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright
// notice, this list of conditions and the following disclaimer in the
// documentation and/or other materials provided with the distribution.
//
// 3. Neither the name of the copyright holder nor the names of its
// contributors may be used to endorse or promote products derived from
// this software without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
// IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
// TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
// PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
// HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
// TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
// PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
// LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
// NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
// SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

#nullable enable

using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace LibSignal.Crypto.Ristretto;

internal readonly struct EdwardsPoint(FieldElement x, FieldElement y, FieldElement z, FieldElement t)
{
    internal readonly FieldElement X = x, Y = y, Z = z, T = t;

    private static readonly FieldElement EdwardsD2 = FieldElement.EdwardsD + FieldElement.EdwardsD;

    internal static readonly EdwardsPoint Identity = new(FieldElement.Zero, FieldElement.One, FieldElement.One, FieldElement.Zero);

    internal EdwardsPoint Add(EdwardsPoint other)
    {
        var a = (Y - X) * (other.Y - other.X);
        var b = (Y + X) * (other.Y + other.X);
        var c = (T * other.T) * EdwardsD2;
        var zz = Z * other.Z;
        var d = zz + zz;
        return FromCompleted(b - a, b + a, d + c, d - c);
    }

    internal EdwardsPoint Double()
    {
        var xx = X.Square();
        var yy = Y.Square();
        var zz = Z.Square();
        var sum = yy + xx;
        var difference = yy - xx;
        return FromCompleted((X + Y).Square() - sum, sum, difference, zz + zz - difference);
    }

    internal EdwardsPoint Negate() => new(-X, Y, Z, -T);

    internal void Compress(Span<byte> destination)
    {
        var inverseZ = Z.Invert();
        WriteCompressed(X * inverseZ, Y * inverseZ, destination);
    }

    // Decompression returns affine coordinates, with Z = 1.
    internal void CompressAffine(Span<byte> destination) => WriteCompressed(X, Y, destination);

    private static void WriteCompressed(FieldElement x, FieldElement y, Span<byte> destination)
    {
        y.WriteBytes(destination);
        destination[31] |= (byte)(x.NegativeMask() & 0x80);
    }

    internal static bool TryDecompressVartime(ReadOnlySpan<byte> encoded, out EdwardsPoint point) =>
        TryDecompressVartime(FieldElement.FromBytes(encoded), encoded[31] >> 7, out point);

    internal static bool TryDecompressVartime(FieldElement y, int sign, out EdwardsPoint point)
    {
        var yy = y.Square();
        var (wasSquare, x) = FieldElement.SqrtRatio(yy - FieldElement.One, FieldElement.EdwardsD * yy + FieldElement.One);
        x = FieldElement.Select(x, -x, 0UL - (ulong)sign);
        point = new(x, y, FieldElement.One, x * y);
        return wasSquare != 0;
    }

    internal void WriteMontgomery(Span<byte> destination) => ((Z + Y) * (Z - Y).Invert()).WriteBytes(destination);

    internal static EdwardsPoint MultiplyBase(Scalar scalar)
    {
        var table = BasepointTable.Points;
        Span<sbyte> digits = stackalloc sbyte[64];
        scalar.WriteRadix16(digits);
        var point = Identity;
        // The odd and even digits share the table of multiples of 256^i B.
        for (int i = 0; i < 32; i++)
            point = point.AddAffine(SelectBasepoint(table.AsSpan(i * 8, 8), digits[2 * i + 1]));
        point = point.Double().Double().Double().Double();
        for (int i = 0; i < 32; i++)
            point = point.AddAffine(SelectBasepoint(table.AsSpan(i * 8, 8), digits[2 * i]));
        CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(digits));
        return point;
    }

    internal static EdwardsPoint DoubleScalarMultiplyBaseVartime(Scalar a, EdwardsPoint point, Scalar b)
    {
        Span<sbyte> aDigits = stackalloc sbyte[256];
        Span<sbyte> bDigits = stackalloc sbyte[256];
        a.WriteNonAdjacentFormVartime(5, aDigits);
        b.WriteNonAdjacentFormVartime(8, bDigits);
        return DoubleScalarMultiplyBaseVartime(aDigits, point, bDigits);
    }

    internal bool IsTorsionFreeVartime()
    {
        Span<sbyte> order = stackalloc sbyte[256];
        Scalar.WriteOrderNonAdjacentFormVartime(order);
        var product = DoubleScalarMultiplyBaseVartime(order, this, []);
        return product.X.ZeroMask() != 0 && product.Y.EqualMask(product.Z) != 0;
    }

    private static EdwardsPoint DoubleScalarMultiplyBaseVartime(
        ReadOnlySpan<sbyte> a, EdwardsPoint point, ReadOnlySpan<sbyte> b)
    {
        Span<EdwardsPoint> oddMultiples = stackalloc EdwardsPoint[8];
        FillOddMultiples(point, oddMultiples);
        var basepoints = BasepointTable.Points.AsSpan(32 * 8);
        var result = Identity;
        int i = a.Length - 1;
        while (i > 0 && a[i] == 0 && (b.IsEmpty || b[i] == 0))
            i--;
        for (; i >= 0; i--)
        {
            result = result.Double();
            int digit = a[i];
            if (digit != 0)
            {
                var multiple = oddMultiples[Math.Abs(digit) >> 1];
                result = result.Add(digit < 0 ? multiple.Negate() : multiple);
            }
            if (!b.IsEmpty && b[i] != 0)
            {
                digit = b[i];
                var multiple = basepoints[Math.Abs(digit) >> 1];
                result = result.AddAffine(digit < 0 ? multiple.Negate() : multiple);
            }
        }
        return result;
    }

    private static void FillOddMultiples(EdwardsPoint point, Span<EdwardsPoint> multiples)
    {
        var twice = point.Double();
        multiples[0] = point;
        for (int i = 1; i < multiples.Length; i++)
            multiples[i] = multiples[i - 1].Add(twice);
    }

    private readonly struct AffineNielsPoint(FieldElement yPlusX, FieldElement yMinusX, FieldElement xy2d)
    {
        internal readonly FieldElement YPlusX = yPlusX, YMinusX = yMinusX, XY2D = xy2d;

        internal AffineNielsPoint Negate() => new(YMinusX, YPlusX, -XY2D);
    }

    private EdwardsPoint AddAffine(AffineNielsPoint other)
    {
        var a = (Y - X) * other.YMinusX;
        var b = (Y + X) * other.YPlusX;
        var c = T * other.XY2D;
        var d = Z + Z;
        return FromCompleted(b - a, b + a, d + c, d - c);
    }

    private static AffineNielsPoint SelectBasepoint(ReadOnlySpan<AffineNielsPoint> table, int digit)
    {
        int negative = digit >> 31;
        int absolute = (digit ^ negative) - negative;
        var plus = FieldElement.One;
        var minus = FieldElement.One;
        var xy2d = FieldElement.Zero;
        for (int i = 0; i < table.Length; i++)
        {
            ulong mask = FieldElement.ZeroMask((ulong)(absolute ^ (i + 1)));
            ref readonly var point = ref table[i];
            plus = FieldElement.Select(plus, point.YPlusX, mask);
            minus = FieldElement.Select(minus, point.YMinusX, mask);
            xy2d = FieldElement.Select(xy2d, point.XY2D, mask);
        }
        ulong sign = (ulong)negative;
        return new(FieldElement.Select(plus, minus, sign), FieldElement.Select(minus, plus, sign),
            FieldElement.Select(xy2d, -xy2d, sign));
    }

    private static class BasepointTable
    {
        internal static readonly AffineNielsPoint[] Points = Create();

        private static AffineNielsPoint[] Create()
        {
            Span<byte> encoded = stackalloc byte[32];
            encoded.Fill(0x66);
            encoded[0] = 0x58;
            if (!TryDecompressVartime(encoded, out var basepoint))
                throw new InvalidOperationException("Invalid Ed25519 basepoint.");

            var points = new EdwardsPoint[32 * 8 + 64];
            var window = basepoint;
            for (int i = 0; i < 32; i++)
            {
                points[i * 8] = window;
                for (int j = 1; j < 8; j++)
                    points[i * 8 + j] = points[i * 8 + j - 1].Add(window);
                for (int j = 0; j < 8; j++)
                    window = window.Double();
            }
            FillOddMultiples(basepoint, points.AsSpan(32 * 8));

            // Batch-invert the public Z coordinates with one field inversion.
            var prefixes = new FieldElement[points.Length];
            var product = FieldElement.One;
            for (int i = 0; i < points.Length; i++)
            {
                prefixes[i] = product;
                product *= points[i].Z;
            }
            var inverse = product.Invert();
            var table = new AffineNielsPoint[points.Length];
            for (int i = points.Length - 1; i >= 0; i--)
            {
                var inverseZ = inverse * prefixes[i];
                var x = points[i].X * inverseZ;
                var y = points[i].Y * inverseZ;
                table[i] = new(y + x, y - x, x * y * EdwardsD2);
                inverse *= points[i].Z;
            }
            return table;
        }
    }

    internal static EdwardsPoint FromCompleted(FieldElement x, FieldElement y, FieldElement z, FieldElement t) =>
        new(x * t, y * z, z * t, x * y);

    internal static EdwardsPoint Select(EdwardsPoint a, EdwardsPoint b, ulong mask) =>
        new(FieldElement.Select(a.X, b.X, mask), FieldElement.Select(a.Y, b.Y, mask),
            FieldElement.Select(a.Z, b.Z, mask), FieldElement.Select(a.T, b.T, mask));
}
