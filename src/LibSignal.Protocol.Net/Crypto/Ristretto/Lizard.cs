// SPDX-License-Identifier: AGPL-3.0-only
// Port of src/lizard/lizard_ristretto.rs, src/lizard/jacobi_quartic.rs and src/lizard/u64_constants.rs (curve25519-dalek 5.1.0).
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
using System.Security.Cryptography;

namespace LibSignal.Crypto.Ristretto;

public sealed partial class RistrettoPoint
{
    private static readonly FieldElement SqrtID = new(2298852427963285, 3837146560810661, 4413131899466403, 3883177008057528, 2352084440532925);
    private static readonly FieldElement DPlusOneOverDMinusOne = new(2159851467815724, 1752228607624431, 1825604053920671, 1212587319275468, 253422448836237);
    private static readonly FieldElement MinusDoubleInvSqrtAMinusD = new(1693982333959686, 608509411481997, 2235573344831311, 947681270984193, 266558006233600);
    private static readonly FieldElement MinusIDoubleInvSqrtAMinusD = new(1608655899704280, 1999971613377227, 49908634785720, 1873700692181652, 353702208628067);
    private static readonly FieldElement MinusInvSqrtOnePlusD = new(321571956990465, 1251814006996634, 2226845496292387, 189049560751797, 2074948709371214);

    /// <summary>Encodes exactly 16 bytes as a point using Lizard with SHA-256.</summary>
    public static RistrettoPoint LizardEncode(ReadOnlySpan<byte> data)
    {
        if (data.Length != 16)
            throw new ArgumentException("Expected 16 bytes.", nameof(data));

        Span<byte> encoded = stackalloc byte[EncodedSize];
        EncodeLizardField(data, encoded);
        return MapToCurve(encoded);
    }

    /// <summary>Recovers the 16 bytes of a Lizard point when a unique encoding matches.</summary>
    public bool TryLizardDecode(Span<byte> destination)
    {
        if (destination.Length != 16)
            throw new ArgumentException("Expected space for 16 bytes.", nameof(destination));

        Span<Preimage> candidates = stackalloc Preimage[8];
        FindPositivePreimages(candidates);
        Span<byte> bytes = stackalloc byte[EncodedSize];
        Span<byte> expected = stackalloc byte[EncodedSize];
        destination.Clear();
        int matches = 0;
        foreach (var candidate in candidates)
        {
            candidate.Value.WriteBytes(bytes);
            EncodeLizardField(bytes.Slice(8, 16), expected);
            ulong difference = 0;
            for (int i = 0; i < bytes.Length; i++)
                difference |= (ulong)(uint)(bytes[i] ^ expected[i]);

            ulong mask = candidate.ValidMask & FieldElement.ZeroMask(difference);
            for (int i = 0; i < destination.Length; i++)
                destination[i] ^= (byte)(mask & (uint)(destination[i] ^ bytes[8 + i]));
            matches += (int)(mask & 1);
        }

        if (matches == 1)
            return true;
        destination.Clear();
        return false;
    }

    internal static RistrettoPoint MapToCurve(ReadOnlySpan<byte> bytes) =>
        new(Elligator(FieldElement.FromBytes(bytes)));

    internal void FindPreimages(Span<Preimage> candidates)
    {
        FindPositivePreimages(candidates[..8]);
        for (int i = 0; i < 8; i++)
            candidates[i + 8] = new(-candidates[i].Value, candidates[i].ValidMask);
    }

    private static void EncodeLizardField(ReadOnlySpan<byte> data, Span<byte> encoded)
    {
        SHA256.HashData(data, encoded);
        data.CopyTo(encoded[8..24]);
        encoded[0] &= 0xfe;
        encoded[31] &= 0x3f;
    }

    internal void FindPositivePreimages(Span<Preimage> candidates)
    {
        Span<JacobiPoint> quartic = stackalloc JacobiPoint[4];
        ToJacobiQuartic(quartic);
        for (int i = 0; i < quartic.Length; i++)
        {
            candidates[2 * i] = quartic[i].PositivePreimage();
            candidates[2 * i + 1] = quartic[i].Dual().PositivePreimage();
        }
    }

    private void ToJacobiQuartic(Span<JacobiPoint> result)
    {
        var x = point.X;
        var y = point.Y;
        var z = point.Z;
        var x2 = x.Square();
        var y2 = y.Square();
        var z2MinusY2 = z.Square() - y2;
        var (_, gamma) = FieldElement.SqrtRatio(FieldElement.One, y2.Square() * x2 * z2MinusY2);
        var denominator = gamma * y2;
        var sOverX = denominator * (z - y);
        var sPrimeOverXPrime = denominator * (z + y);
        var s0 = sOverX * x;
        var s1 = -sPrimeOverXPrime * x;
        var factor = MinusDoubleInvSqrtAMinusD * z;
        var t0 = factor * sOverX;
        var t1 = factor * sPrimeOverXPrime;

        denominator = -z2MinusY2 * MinusInvSqrtOnePlusD * gamma;
        var iz = FieldElement.SqrtM1 * z;
        var sOverY = denominator * (iz - x);
        var sPrimeOverYPrime = denominator * (iz + x);
        var s2 = sOverY * y;
        var s3 = -sPrimeOverYPrime * y;
        factor = MinusDoubleInvSqrtAMinusD * iz;
        var t2 = factor * sOverY;
        var t3 = factor * sPrimeOverYPrime;

        ulong zeroCoordinate = x.ZeroMask() | y.ZeroMask();
        var one = FieldElement.One;
        result[0] = new(s0, FieldElement.Select(t0, one, zeroCoordinate));
        result[1] = new(s1, FieldElement.Select(t1, one, zeroCoordinate));
        result[2] = new(FieldElement.Select(s2, one, zeroCoordinate),
            FieldElement.Select(t2, MinusIDoubleInvSqrtAMinusD, zeroCoordinate));
        result[3] = new(FieldElement.Select(s3, -one, zeroCoordinate),
            FieldElement.Select(t3, MinusIDoubleInvSqrtAMinusD, zeroCoordinate));
    }

    internal readonly record struct Preimage(FieldElement Value, ulong ValidMask);

    private readonly record struct JacobiPoint(FieldElement S, FieldElement T)
    {
        internal JacobiPoint Dual() => new(-S, -T);

        internal Preimage PositivePreimage()
        {
            var one = FieldElement.One;
            ulong sIsZero = S.ZeroMask();
            var special = FieldElement.Select(FieldElement.Zero, SqrtID, T.EqualMask(one));
            var a = (T + one) * DPlusOneOverDMinusOne;
            var s2 = S.Square();
            var (isSquare, inverseRoot) = FieldElement.SqrtRatio(one, (s2.Square() - a.Square()) * FieldElement.SqrtM1);
            var signedS2 = FieldElement.Select(s2, -s2, S.NegativeMask());
            var root = ((a + signedS2) * inverseRoot).Abs();
            var value = FieldElement.Select(special, root, ~sIsZero & isSquare);
            return new(value, sIsZero | isSquare);
        }
    }
}
