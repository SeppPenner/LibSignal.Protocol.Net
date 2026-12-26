// SPDX-License-Identifier: AGPL-3.0-only
// Port of src/montgomery.rs (curve25519-dalek 5.1.0).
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

internal static class MontgomeryPoint
{
    internal static void MultiplyClamped(ReadOnlySpan<byte> key, ReadOnlySpan<byte> coordinate, Span<byte> destination)
    {
        Span<byte> scalar = stackalloc byte[32];
        key.CopyTo(scalar);
        Scalar.ClampInteger(scalar);

        // Decoding ignores bit 255 and accepts non-canonical field representatives.
        var u = FieldElement.FromBytes(coordinate);
        var x0 = FieldElement.One;
        var z0 = FieldElement.Zero;
        var x1 = u;
        var z1 = FieldElement.One;
        ulong previousBit = 0;
        for (int i = 254; i >= 0; i--)
        {
            ulong bit = (ulong)(scalar[i >> 3] >> (i & 7)) & 1;
            ulong mask = 0UL - (previousBit ^ bit);
            Swap(ref x0, ref x1, mask);
            Swap(ref z0, ref z1, mask);
            previousBit = bit;

            var a = x0 + z0;
            var b = x0 - z0;
            var aa = a.Square();
            var bb = b.Square();
            var e = aa - bb;
            var da = (x1 - z1) * a;
            var cb = (x1 + z1) * b;
            x0 = aa * bb;
            z0 = e * (bb + e.MultiplySmall(121666));
            x1 = (da + cb).Square();
            z1 = u * (da - cb).Square();
        }

        // Clamping fixes the last bit to zero, so the final swap is implicit.
        CryptographicOperations.ZeroMemory(scalar);
        (x0 * z0.Invert()).WriteBytes(destination);
    }

    internal static bool TryToEdwardsVartime(ReadOnlySpan<byte> coordinate, int sign, out EdwardsPoint point)
    {
        var u = FieldElement.FromBytes(coordinate);
        var denominator = u + FieldElement.One;
        if (denominator.ZeroMask() != 0)
        {
            point = default;
            return false;
        }
        var y = (u - FieldElement.One) * denominator.Invert();
        return EdwardsPoint.TryDecompressVartime(y, sign, out point);
    }

    private static void Swap(ref FieldElement left, ref FieldElement right, ulong mask)
    {
        var selected = FieldElement.Select(left, right, mask);
        right = FieldElement.Select(right, left, mask);
        left = selected;
    }
}
