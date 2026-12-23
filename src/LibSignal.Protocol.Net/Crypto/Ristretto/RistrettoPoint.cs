// SPDX-License-Identifier: AGPL-3.0-only
// Port of src/ristretto.rs, src/ristretto/elligator.rs and src/backend/serial/u64/constants.rs (curve25519-dalek 5.1.0).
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
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;

namespace LibSignal.Crypto.Ristretto;

/// <summary>A point of the prime-order Ristretto255 group.</summary>
public sealed partial class RistrettoPoint : IEquatable<RistrettoPoint>
{
    private static readonly FieldElement OneMinusDSquared = new(1136626929484150, 1998550399581263, 496427632559748, 118527312129759, 45110755273534);
    private static readonly FieldElement DMinusOneSquared = new(1507062230895904, 1572317787530805, 683053064812840, 317374165784489, 1572899562415810);
    private static readonly FieldElement SqrtADMinusOne = new(2241493124984347, 425987919032274, 2207028919301688, 1220490630685848, 974799131293748);

    private readonly EdwardsPoint point;

    private RistrettoPoint(EdwardsPoint point) => this.point = point;

    /// <summary>The length of a compressed point in bytes.</summary>
    public const int EncodedSize = 32;

    /// <summary>The additive identity of the group.</summary>
    public static RistrettoPoint Identity { get; } = new(EdwardsPoint.Identity);

    /// <summary>The standard Ristretto255 generator.</summary>
    public static RistrettoPoint BasePoint { get; } =
        Decode(Convert.FromHexString("e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76"));

    /// <summary>Decodes a canonical compressed point.</summary>
    /// <exception cref="ArgumentException">The bytes do not encode a Ristretto255 point.</exception>
    public static RistrettoPoint Decode(ReadOnlySpan<byte> bytes) =>
        TryDecode(bytes, out var result) ? result : throw new ArgumentException("Invalid Ristretto point.", nameof(bytes));

    /// <summary>Attempts to decode a canonical compressed point.</summary>
    public static bool TryDecode(ReadOnlySpan<byte> bytes, [NotNullWhen(true)] out RistrettoPoint? result)
    {
        result = null;
        if (bytes.Length != EncodedSize)
            return false;

        var s = FieldElement.FromBytes(bytes);
        Span<byte> encoded = stackalloc byte[EncodedSize];
        s.WriteBytes(encoded);
        if (!CryptographicOperations.FixedTimeEquals(bytes, encoded) | (s.NegativeMask() != 0))
            return false;

        var ss = s.Square();
        var u1 = FieldElement.One - ss;
        var u2 = FieldElement.One + ss;
        var u2Squared = u2.Square();
        var v = -FieldElement.EdwardsD * u1.Square() - u2Squared;
        var (ok, inverseRoot) = FieldElement.SqrtRatio(FieldElement.One, v * u2Squared);
        var dx = inverseRoot * u2;
        var dy = inverseRoot * dx * v;
        var x = ((s + s) * dx).Abs();
        var y = u1 * dy;
        var t = x * y;
        if ((ok & ~t.NegativeMask() & ~y.ZeroMask()) == 0)
            return false;

        result = new(new(x, y, FieldElement.One, t));
        return true;
    }

    /// <summary>Returns the canonical compressed encoding of this point.</summary>
    public byte[] Encode()
    {
        var output = new byte[EncodedSize];
        Encode(output);
        return output;
    }

    /// <summary>Writes the canonical compressed encoding of this point.</summary>
    public void Encode(Span<byte> destination)
    {
        if (destination.Length < EncodedSize)
            throw new ArgumentException("Expected space for 32 bytes.", nameof(destination));

        var x = point.X;
        var y = point.Y;
        var z = point.Z;
        var t = point.T;
        var u1 = (z + y) * (z - y);
        var u2 = x * y;
        var (_, inverseRoot) = FieldElement.SqrtRatio(FieldElement.One, u1 * u2.Square());
        var i1 = inverseRoot * u1;
        var i2 = inverseRoot * u2;
        var zInverse = i1 * i2 * t;
        ulong rotate = (t * zInverse).NegativeMask();
        var rotatedX = FieldElement.Select(x, y * FieldElement.SqrtM1, rotate);
        y = FieldElement.Select(y, x * FieldElement.SqrtM1, rotate);
        var denominator = FieldElement.Select(i2, i1 * FieldElement.InvSqrtAMinusD, rotate);
        y = FieldElement.Select(y, -y, (rotatedX * zInverse).NegativeMask());
        (denominator * (z - y)).Abs().WriteBytes(destination);
    }

    /// <summary>Maps 64 uniformly distributed bytes to a Ristretto255 point.</summary>
    public static RistrettoPoint FromUniformBytes(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != 2 * EncodedSize)
            throw new ArgumentException("Expected 64 bytes.", nameof(bytes));

        var first = Elligator(FieldElement.FromBytes(bytes));
        var second = Elligator(FieldElement.FromBytes(bytes[EncodedSize..]));
        return new(first.Add(second));
    }

    /// <summary>Hashes a message with SHA-512 and maps the digest to a Ristretto255 point.</summary>
    public static RistrettoPoint HashFromBytes(ReadOnlySpan<byte> message)
    {
        Span<byte> hash = stackalloc byte[64];
        SHA512.HashData(message, hash);
        return FromUniformBytes(hash);
    }

    /// <summary>Computes the sum of corresponding scalar and point products.</summary>
    public static RistrettoPoint MultiscalarMultiply(ReadOnlySpan<Scalar> scalars, ReadOnlySpan<RistrettoPoint> points)
    {
        if (scalars.Length != points.Length)
            throw new ArgumentException("There must be one scalar per point.", nameof(scalars));

        var result = EdwardsPoint.Identity;
        for (int bit = 252; bit >= 0; bit--)
        {
            result = result.Double();
            for (int i = 0; i < points.Length; i++)
                result = EdwardsPoint.Select(result, result.Add(points[i].point), 0UL - scalars[i].Bit(bit));
        }
        return new(result);
    }

    /// <summary>Adds two points.</summary>
    public static RistrettoPoint operator +(RistrettoPoint x, RistrettoPoint y) => new(x.point.Add(y.point));

    /// <summary>Subtracts two points.</summary>
    public static RistrettoPoint operator -(RistrettoPoint x, RistrettoPoint y) => new(x.point.Add(y.point.Negate()));

    /// <summary>Negates a point.</summary>
    public static RistrettoPoint operator -(RistrettoPoint value) => new(value.point.Negate());

    /// <summary>Multiplies a point by a scalar.</summary>
    public static RistrettoPoint operator *(Scalar scalar, RistrettoPoint value)
    {
        var result = EdwardsPoint.Identity;
        for (int bit = 252; bit >= 0; bit--)
        {
            result = result.Double();
            result = EdwardsPoint.Select(result, result.Add(value.point), 0UL - scalar.Bit(bit));
        }
        return new(result);
    }

    /// <summary>Multiplies a point by a scalar.</summary>
    public static RistrettoPoint operator *(RistrettoPoint value, Scalar scalar) => scalar * value;

    /// <inheritdoc/>
    public bool Equals(RistrettoPoint? other) => other is not null && EqualMask(other) != 0;

    internal ulong EqualMask(RistrettoPoint other)
    {
        var q = other.point;
        return (point.X * q.Y).EqualMask(point.Y * q.X) | (point.X * q.X).EqualMask(point.Y * q.Y);
    }

    /// <inheritdoc/>
    public override bool Equals(object? obj) => Equals(obj as RistrettoPoint);

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        Span<byte> bytes = stackalloc byte[EncodedSize];
        Encode(bytes);
        return HashCode.Combine(BinaryPrimitives.ReadUInt64LittleEndian(bytes),
            BinaryPrimitives.ReadUInt64LittleEndian(bytes[8..]), BinaryPrimitives.ReadUInt64LittleEndian(bytes[16..]),
            BinaryPrimitives.ReadUInt64LittleEndian(bytes[24..]));
    }

    /// <summary>Tests whether two points are equal.</summary>
    public static bool operator ==(RistrettoPoint? x, RistrettoPoint? y) => x is null ? y is null : x.Equals(y);

    /// <summary>Tests whether two points differ.</summary>
    public static bool operator !=(RistrettoPoint? x, RistrettoPoint? y) => !(x == y);

    private static EdwardsPoint Elligator(FieldElement input)
    {
        var one = FieldElement.One;
        var d = FieldElement.EdwardsD;
        var r = FieldElement.SqrtM1 * input.Square();
        var ns = (r + one) * OneMinusDSquared;
        var denominator = (-one - d * r) * (r + d);
        var (square, s) = FieldElement.SqrtRatio(ns, denominator);
        s = FieldElement.Select(-(s * input).Abs(), s, square);
        var c = FieldElement.Select(r, -one, square);
        var nt = c * (r - one) * DMinusOneSquared - denominator;
        var ss = s.Square();
        return EdwardsPoint.FromCompleted((s + s) * denominator, one - ss, nt * SqrtADMinusOne, one + ss);
    }
}
