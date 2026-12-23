// SPDX-License-Identifier: AGPL-3.0-only
// Port of src/edwards.rs and src/backend/serial/curve_models.rs (curve25519-dalek 5.1.0).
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

    internal static EdwardsPoint FromCompleted(FieldElement x, FieldElement y, FieldElement z, FieldElement t) =>
        new(x * t, y * z, z * t, x * y);

    internal static EdwardsPoint Select(EdwardsPoint a, EdwardsPoint b, ulong mask) =>
        new(FieldElement.Select(a.X, b.X, mask), FieldElement.Select(a.Y, b.Y, mask),
            FieldElement.Select(a.Z, b.Z, mask), FieldElement.Select(a.T, b.T, mask));
}
