// SPDX-License-Identifier: AGPL-3.0-only
// Port of src/scalar.rs and src/backend/serial/u64/scalar.rs (curve25519-dalek 5.1.0).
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

namespace LibSignal.Crypto.Ristretto;

/// <summary>An element of the scalar field of the Ristretto255 group.</summary>
public readonly struct Scalar : IEquatable<Scalar>
{
    // The group order is 2^252 + 27742317777372353535851937790883648493.
    private static readonly Scalar Order = new(0x5812631a5cf5d3ed, 0x14def9dea2f79cd6, 0, 0x1000000000000000);
    private static readonly Scalar OrderMinusTwo = new(Order.low - 2, Order.middleLow, Order.middleHigh, Order.high);

    private readonly ulong low, middleLow, middleHigh, high;

    private Scalar(ulong low, ulong middleLow, ulong middleHigh, ulong high) =>
        (this.low, this.middleLow, this.middleHigh, this.high) = (low, middleLow, middleHigh, high);

    /// <summary>The length of the canonical scalar encoding in bytes.</summary>
    public const int EncodedSize = 32;

    /// <summary>The additive identity.</summary>
    public static Scalar Zero => default;

    /// <summary>The multiplicative identity.</summary>
    public static Scalar One => new(1, 0, 0, 0);

    /// <summary>Converts an unsigned 64-bit integer to a scalar.</summary>
    public static Scalar FromUInt64(ulong value) => new(value, 0, 0, 0);

    /// <summary>Reduces a 32-byte little-endian integer modulo the group order.</summary>
    public static Scalar FromBytesModOrder(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != EncodedSize)
            throw new ArgumentException("Expected 32 bytes.", nameof(bytes));
        return Reduce(bytes);
    }

    /// <summary>Reduces a 64-byte little-endian integer modulo the group order.</summary>
    public static Scalar FromBytesModOrderWide(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != 2 * EncodedSize)
            throw new ArgumentException("Expected 64 bytes.", nameof(bytes));
        return Reduce(bytes);
    }

    /// <summary>Decodes a canonical 32-byte little-endian scalar.</summary>
    public static bool TryFromCanonicalBytes(ReadOnlySpan<byte> bytes, out Scalar scalar)
    {
        scalar = Zero;
        if (bytes.Length != EncodedSize)
            return false;

        var input = new Scalar(BinaryPrimitives.ReadUInt64LittleEndian(bytes),
            BinaryPrimitives.ReadUInt64LittleEndian(bytes[8..]), BinaryPrimitives.ReadUInt64LittleEndian(bytes[16..]),
            BinaryPrimitives.ReadUInt64LittleEndian(bytes[24..]));
        var (_, borrow) = SubtractRaw(input, Order);
        scalar = Select(Zero, input, 0UL - borrow);
        return borrow != 0;
    }

    /// <summary>Returns the canonical 32-byte little-endian encoding.</summary>
    public byte[] ToBytes()
    {
        var bytes = new byte[EncodedSize];
        WriteBytes(bytes);
        return bytes;
    }

    internal void WriteBytes(Span<byte> bytes)
    {
        BinaryPrimitives.WriteUInt64LittleEndian(bytes, low);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes[8..], middleLow);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes[16..], middleHigh);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes[24..], high);
    }

    internal static void ClampInteger(Span<byte> bytes)
    {
        bytes[0] &= 248;
        bytes[31] &= 127;
        bytes[31] |= 64;
    }

    internal void WriteRadix16(Span<sbyte> digits)
    {
        int carry = 0;
        for (int i = 0; i < digits.Length - 1; i++)
        {
            int digit = (int)(Word(i >> 4) >> ((i & 15) * 4) & 15) + carry;
            carry = (digit + 8) >> 4;
            digits[i] = (sbyte)(digit - (carry << 4));
        }
        digits[63] = (sbyte)((high >> 60) + (ulong)carry);
    }

    internal static void WriteOrderNonAdjacentFormVartime(Span<sbyte> digits) =>
        Order.WriteNonAdjacentFormVartime(5, digits);

    // Only public scalars are recoded into sparse signed digits.
    internal void WriteNonAdjacentFormVartime(int width, Span<sbyte> digits)
    {
        digits.Clear();
        int radix = 1 << width;
        int carry = 0;
        for (int bit = 0; bit < digits.Length;)
        {
            int word = bit >> 6;
            int shift = bit & 63;
            ulong bits = Word(word) >> shift;
            if (shift > 64 - width && word < 3)
                bits |= Word(word + 1) << (64 - shift);
            int window = (int)(bits & (uint)(radix - 1)) + carry;
            if ((window & 1) == 0)
            {
                bit++;
                continue;
            }
            carry = (window + radix / 2) >> width;
            digits[bit] = (sbyte)(window - (carry << width));
            bit += width;
        }
    }

    /// <summary>Computes the multiplicative inverse of a nonzero scalar.</summary>
    /// <exception cref="InvalidOperationException">The scalar is zero.</exception>
    public Scalar Invert()
    {
        if (Equals(Zero))
            throw new InvalidOperationException("Zero has no scalar inverse.");

        var result = One;
        for (int bit = 252; bit >= 0; bit--)
        {
            result *= result;
            if (OrderMinusTwo.Bit(bit) != 0)
                result *= this;
        }
        return result;
    }

    /// <summary>Adds two scalars modulo the group order.</summary>
    public static Scalar operator +(Scalar x, Scalar y)
    {
        UInt128 a = (UInt128)x.low + y.low;
        UInt128 b = (UInt128)x.middleLow + y.middleLow + (ulong)(a >> 64);
        UInt128 c = (UInt128)x.middleHigh + y.middleHigh + (ulong)(b >> 64);
        ulong d = x.high + y.high + (ulong)(c >> 64);
        return ReduceOnce(new((ulong)a, (ulong)b, (ulong)c, d));
    }

    /// <summary>Subtracts two scalars modulo the group order.</summary>
    public static Scalar operator -(Scalar x, Scalar y)
    {
        // Compute x + (l - y), then reduce once.
        var (negation, _) = SubtractRaw(Order, y);
        return x + negation;
    }

    /// <summary>Negates a scalar modulo the group order.</summary>
    public static Scalar operator -(Scalar value) => Zero - value;

    /// <summary>Multiplies two scalars modulo the group order.</summary>
    public static Scalar operator *(Scalar x, Scalar y)
    {
        // Horner evaluation with a fixed number of additions and selections.
        var result = Zero;
        for (int bit = 252; bit >= 0; bit--)
        {
            result += result;
            result = Select(result, result + x, 0UL - y.Bit(bit));
        }
        return result;
    }

    /// <inheritdoc/>
    public bool Equals(Scalar other) =>
        ((low ^ other.low) | (middleLow ^ other.middleLow) | (middleHigh ^ other.middleHigh) | (high ^ other.high)) == 0;

    /// <inheritdoc/>
    public override bool Equals(object? obj) => obj is Scalar scalar && Equals(scalar);

    /// <inheritdoc/>
    public override int GetHashCode() => HashCode.Combine(low, middleLow, middleHigh, high);

    /// <summary>Tests whether two scalars are equal.</summary>
    public static bool operator ==(Scalar x, Scalar y) => x.Equals(y);

    /// <summary>Tests whether two scalars differ.</summary>
    public static bool operator !=(Scalar x, Scalar y) => !x.Equals(y);

    internal ulong Bit(int bit) => (Word(bit >> 6) >> (bit & 63)) & 1;

    private ulong Word(int index) => index switch
    {
        0 => low,
        1 => middleLow,
        2 => middleHigh,
        _ => high,
    };

    private static Scalar Reduce(ReadOnlySpan<byte> bytes)
    {
        var value = Zero;
        for (int i = bytes.Length - 1; i >= 0; i--)
        {
            for (int bit = 7; bit >= 0; bit--)
            {
                value = ReduceOnce(new((value.low << 1) | (((ulong)bytes[i] >> bit) & 1),
                    (value.middleLow << 1) | (value.low >> 63),
                    (value.middleHigh << 1) | (value.middleLow >> 63),
                    (value.high << 1) | (value.middleHigh >> 63)));
            }
        }
        return value;
    }

    private static Scalar ReduceOnce(Scalar input)
    {
        var (candidate, borrow) = SubtractRaw(input, Order);
        return Select(candidate, input, 0UL - borrow);
    }

    private static (Scalar Difference, ulong Borrow) SubtractRaw(Scalar x, Scalar y)
    {
        UInt128 a = (UInt128)x.low - y.low;
        UInt128 b = (UInt128)x.middleLow - y.middleLow - (ulong)(a >> 127);
        UInt128 c = (UInt128)x.middleHigh - y.middleHigh - (ulong)(b >> 127);
        UInt128 d = (UInt128)x.high - y.high - (ulong)(c >> 127);
        return (new((ulong)a, (ulong)b, (ulong)c, (ulong)d), (ulong)(d >> 127));
    }

    private static Scalar Select(Scalar x, Scalar y, ulong mask) => new(
        x.low ^ (mask & (x.low ^ y.low)), x.middleLow ^ (mask & (x.middleLow ^ y.middleLow)),
        x.middleHigh ^ (mask & (x.middleHigh ^ y.middleHigh)), x.high ^ (mask & (x.high ^ y.high)));
}
