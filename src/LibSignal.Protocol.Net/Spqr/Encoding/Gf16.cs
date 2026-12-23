// Copyright 2025 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of src/encoding/gf.rs (spqr v1.7.1).

#nullable enable

using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;

namespace LibSignal.Spqr.Encoding;

internal static class Gf16
{
    internal const uint Polynomial = 0x1100B;
    private const uint BarrettPolynomial = 0x1111A;

    internal static ushort Multiply(ushort left, ushort right)
    {
        if (!Pclmulqdq.IsSupported)
            return MultiplyPortable(left, right);

        var product = Pclmulqdq.CarrylessMultiply(Vector128.CreateScalar((ulong)left),
            Vector128.CreateScalar((ulong)right), 0);
        var quotient = Pclmulqdq.CarrylessMultiply(Vector128.CreateScalar(product.GetElement(0) >> 16),
            Vector128.CreateScalar((ulong)BarrettPolynomial), 0);
        var reduction = Pclmulqdq.CarrylessMultiply(Vector128.CreateScalar(quotient.GetElement(0) >> 16),
            Vector128.CreateScalar((ulong)Polynomial), 0);
        return (ushort)(product.GetElement(0) ^ reduction.GetElement(0));
    }

    internal static ushort MultiplyPortable(ushort left, ushort right)
    {
        uint product = 0;
        uint term = left;
        for (int bit = 0; bit < 16; bit++)
        {
            product ^= term & (uint)-(int)((right >> bit) & 1);
            term = (term << 1) ^ (Polynomial & (uint)-(int)(term >> 15));
        }

        return (ushort)product;
    }

    internal static ushort Divide(ushort numerator, ushort denominator)
    {
        // Inversion is exponentiation to 2^16 - 2. A zero denominator yields zero.
        ushort square = denominator;
        for (int bit = 1; bit < 16; bit++)
        {
            square = Multiply(square, square);
            numerator = Multiply(numerator, square);
        }

        return numerator;
    }
}
