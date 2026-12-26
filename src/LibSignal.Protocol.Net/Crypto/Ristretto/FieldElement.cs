// SPDX-License-Identifier: AGPL-3.0-only
// Port of src/field.rs, src/backend/serial/u64/field.rs and src/backend/serial/u64/constants.rs (curve25519-dalek 5.1.0).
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
using System.Buffers.Binary;
using System.Runtime.CompilerServices;

namespace LibSignal.Crypto.Ristretto;

internal readonly struct FieldElement(ulong a, ulong b, ulong c, ulong d, ulong e)
{
    private const ulong Mask = (1UL << 51) - 1;
    private readonly ulong a = a, b = b, c = c, d = d, e = e;

    internal static readonly FieldElement Zero = default;
    internal static readonly FieldElement One = new(1, 0, 0, 0, 0);
    internal static readonly FieldElement EdwardsD = new(929955233495203, 466365720129213, 1662059464998953, 2033849074728123, 1442794654840575);
    internal static readonly FieldElement SqrtM1 = new(1718705420411056, 234908883556509, 2233514472574048, 2117202627021982, 765476049583133);
    internal static readonly FieldElement InvSqrtAMinusD = new(278908739862762, 821645201101625, 8113234426968, 1777959178193151, 2118520810568447);

    internal static FieldElement FromBytes(ReadOnlySpan<byte> bytes) => new(
        BinaryPrimitives.ReadUInt64LittleEndian(bytes) & Mask,
        (BinaryPrimitives.ReadUInt64LittleEndian(bytes[6..]) >> 3) & Mask,
        (BinaryPrimitives.ReadUInt64LittleEndian(bytes[12..]) >> 6) & Mask,
        (BinaryPrimitives.ReadUInt64LittleEndian(bytes[19..]) >> 1) & Mask,
        (BinaryPrimitives.ReadUInt64LittleEndian(bytes[24..]) >> 12) & Mask);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static FieldElement Carry(ulong a, ulong b, ulong c, ulong d, ulong e)
    {
        // With radix 2^51, a carry out of limb 4 is worth 19 in limb 0.
        return new((a & Mask) + 19 * (e >> 51), (b & Mask) + (a >> 51),
            (c & Mask) + (b >> 51), (d & Mask) + (c >> 51), (e & Mask) + (d >> 51));
    }

    private FieldElement Canonical()
    {
        var h = Carry(a, b, c, d, e);
        // A carry out of h + 19 signals h >= 2^255 - 19.
        ulong q = (h.a + 19) >> 51;
        q = (h.b + q) >> 51;
        q = (h.c + q) >> 51;
        q = (h.d + q) >> 51;
        q = (h.e + q) >> 51;
        ulong x0 = h.a + 19 * q;
        ulong x1 = h.b + (x0 >> 51);
        ulong x2 = h.c + (x1 >> 51);
        ulong x3 = h.d + (x2 >> 51);
        ulong x4 = h.e + (x3 >> 51);
        return new(x0 & Mask, x1 & Mask, x2 & Mask, x3 & Mask, x4 & Mask);
    }

    internal void WriteBytes(Span<byte> destination)
    {
        var h = Canonical();
        BinaryPrimitives.WriteUInt64LittleEndian(destination, h.a | (h.b << 51));
        BinaryPrimitives.WriteUInt64LittleEndian(destination[8..], (h.b >> 13) | (h.c << 38));
        BinaryPrimitives.WriteUInt64LittleEndian(destination[16..], (h.c >> 26) | (h.d << 25));
        BinaryPrimitives.WriteUInt64LittleEndian(destination[24..], (h.d >> 39) | (h.e << 12));
    }

    internal ulong NegativeMask() => 0UL - (Canonical().a & 1);
    internal FieldElement Abs() => Select(this, -this, NegativeMask());
    internal ulong ZeroMask() => EqualMask(Zero);

    internal ulong EqualMask(FieldElement other)
    {
        var x = Canonical();
        var y = other.Canonical();
        ulong difference = (x.a ^ y.a) | (x.b ^ y.b) | (x.c ^ y.c) | (x.d ^ y.d) | (x.e ^ y.e);
        return ZeroMask(difference);
    }

    internal static ulong ZeroMask(ulong value) => ((value | (0UL - value)) >> 63) - 1;

    internal static FieldElement Select(FieldElement x, FieldElement y, ulong mask) => new(
        x.a ^ (mask & (x.a ^ y.a)), x.b ^ (mask & (x.b ^ y.b)), x.c ^ (mask & (x.c ^ y.c)),
        x.d ^ (mask & (x.d ^ y.d)), x.e ^ (mask & (x.e ^ y.e)));

    /// <summary>Adds two field elements.</summary>
    public static FieldElement operator +(FieldElement x, FieldElement y) =>
        new(x.a + y.a, x.b + y.b, x.c + y.c, x.d + y.d, x.e + y.e);

    /// <summary>Subtracts two field elements.</summary>
    public static FieldElement operator -(FieldElement x, FieldElement y)
    {
        const ulong sixteenP0 = (1UL << 55) - 304;
        const ulong sixteenP = (1UL << 55) - 16;
        return Carry(x.a + sixteenP0 - y.a, x.b + sixteenP - y.b, x.c + sixteenP - y.c,
            x.d + sixteenP - y.d, x.e + sixteenP - y.e);
    }

    /// <summary>Negates a field element.</summary>
    public static FieldElement operator -(FieldElement x) => Zero - x;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static UInt128 Product(ulong x, ulong y) => new(Math.BigMul(x, y, out ulong low), low);

    /// <summary>Multiplies two field elements.</summary>
    public static FieldElement operator *(FieldElement x, FieldElement y)
    {
        ulong b19 = 19 * y.b, c19 = 19 * y.c, d19 = 19 * y.d, e19 = 19 * y.e;
        UInt128 h0 = Product(x.a, y.a) + Product(x.e, b19) + Product(x.d, c19) + Product(x.c, d19) + Product(x.b, e19);
        UInt128 h1 = Product(x.b, y.a) + Product(x.a, y.b) + Product(x.e, c19) + Product(x.d, d19) + Product(x.c, e19);
        UInt128 h2 = Product(x.c, y.a) + Product(x.b, y.b) + Product(x.a, y.c) + Product(x.e, d19) + Product(x.d, e19);
        UInt128 h3 = Product(x.d, y.a) + Product(x.c, y.b) + Product(x.b, y.c) + Product(x.a, y.d) + Product(x.e, e19);
        UInt128 h4 = Product(x.e, y.a) + Product(x.d, y.b) + Product(x.c, y.c) + Product(x.b, y.d) + Product(x.a, y.e);

        return ReduceProduct(h0, h1, h2, h3, h4);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static FieldElement ReduceProduct(UInt128 h0, UInt128 h1, UInt128 h2, UInt128 h3, UInt128 h4)
    {
        h1 += (ulong)(h0 >> 51);
        h2 += (ulong)(h1 >> 51);
        h3 += (ulong)(h2 >> 51);
        h4 += (ulong)(h3 >> 51);
        ulong x0 = ((ulong)h0 & Mask) + 19 * (ulong)(h4 >> 51);
        return new(x0 & Mask, ((ulong)h1 & Mask) + (x0 >> 51), (ulong)h2 & Mask,
            (ulong)h3 & Mask, (ulong)h4 & Mask);
    }

    internal FieldElement Square()
    {
        // Pair symmetric terms before multiplying.
        ulong a2 = 2 * a, b2 = 2 * b, c2 = 2 * c, c19 = 19 * c, d19 = 19 * d, e19 = 19 * e;
        return ReduceProduct(
            Product(a, a) + Product(b2, e19) + Product(c2, d19),
            Product(a2, b) + Product(c2, e19) + Product(d, d19),
            Product(a2, c) + Product(b, b) + Product(2 * d, e19),
            Product(a2, d) + Product(b2, c) + Product(e, e19),
            Product(a2, e) + Product(b2, d) + Product(c, c));
    }

    internal FieldElement MultiplySmall(uint factor) =>
        ReduceProduct(Product(a, factor), Product(b, factor), Product(c, factor), Product(d, factor), Product(e, factor));

    private FieldElement SquareRepeatedly(int count)
    {
        var result = this;
        for (int i = 0; i < count; i++)
            result = result.Square();
        return result;
    }

    private (FieldElement Pow250, FieldElement Pow11) Pow22501()
    {
        var x2 = Square();
        var x9 = this * x2.SquareRepeatedly(2);
        var x11 = x2 * x9;
        var x31 = x9 * x11.Square();
        var x10Bits = x31.SquareRepeatedly(5) * x31;
        var x20Bits = x10Bits.SquareRepeatedly(10) * x10Bits;
        var x40Bits = x20Bits.SquareRepeatedly(20) * x20Bits;
        var x50Bits = x40Bits.SquareRepeatedly(10) * x10Bits;
        var x100Bits = x50Bits.SquareRepeatedly(50) * x50Bits;
        var x200Bits = x100Bits.SquareRepeatedly(100) * x100Bits;
        var x250Bits = x200Bits.SquareRepeatedly(50) * x50Bits;
        return (x250Bits, x11);
    }

    private FieldElement PowP58() => Pow22501().Pow250.SquareRepeatedly(2) * this;

    // The addition chain raises the input to p - 2, mapping zero to zero.
    internal FieldElement Invert()
    {
        var (pow250, pow11) = Pow22501();
        return pow250.SquareRepeatedly(5) * pow11;
    }

    internal static (ulong WasSquare, FieldElement Root) SqrtRatio(FieldElement u, FieldElement v)
    {
        var v3 = v.Square() * v;
        var v7 = v3.Square() * v;
        var root = u * v3 * (u * v7).PowP58();
        var check = v * root.Square();
        var negativeU = -u;
        ulong correct = check.EqualMask(u);
        ulong flipped = check.EqualMask(negativeU);
        ulong flippedI = check.EqualMask(negativeU * SqrtM1);
        root = Select(root, root * SqrtM1, flipped | flippedI);
        return (correct | flipped, root.Abs());
    }
}
