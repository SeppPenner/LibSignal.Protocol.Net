// SPDX-License-Identifier: AGPL-3.0-only
// Follows libcrux-ml-kem 0.0.13 src/ntt.rs, src/invert_ntt.rs, src/sampling.rs,
// src/serialize.rs and src/vector/portable/compress.rs.

#nullable enable

using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace LibSignal.Crypto.MlKem;

internal static class Polynomial
{
    internal const int Degree = 256;
    internal const int Modulus = 3329;
    internal const int EncodedSize = Degree * 12 / 8;
    private const int ReciprocalShift = 40;
    private const long Reciprocal = ((1L << ReciprocalShift) + Modulus - 1) / Modulus;
    private const int HalfModulus = Modulus / 2;
    private const int Inverse128 = 3303;

    // Powers of the public root 17 in 7-bit reversed order (FIPS 203, Algorithms 9 to 11).
    private static readonly int[] Zetas = BuildZetas();

    internal static int Reduce(int value)
    {
        int quotient = (int)((value * Reciprocal) >> ReciprocalShift);
        // For the products here, rounding the reciprocal up gives a residue in [0, q].
        int residue = value - (quotient + 1) * Modulus;
        return residue + ((residue >> 31) & Modulus);
    }

    internal static int Center(int value) => value - (((HalfModulus - value) >> 31) & Modulus);

    internal static int Compress(int value, int bits)
    {
        // The numerator is below 2^23, so the 40-bit reciprocal gives the exact quotient.
        int numerator = (Reduce(value) << bits) + HalfModulus;
        int quotient = (int)((numerator * Reciprocal) >> ReciprocalShift);
        return quotient & ((1 << bits) - 1);
    }

    internal static void ForwardNtt(Span<int> coefficients)
    {
        int zetaIndex = 1;
        for (int length = Degree / 2; length >= 2; length /= 2)
        {
            for (int start = 0; start < Degree; start += 2 * length)
            {
                int zeta = Zetas[zetaIndex++];
                for (int j = start; j < start + length; j++)
                {
                    int lower = coefficients[j];
                    int product = Reduce(zeta * coefficients[j + length]);
                    coefficients[j + length] = Reduce(lower - product);
                    coefficients[j] = Reduce(lower + product);
                }
            }
        }
    }

    internal static void InverseNtt(Span<int> coefficients)
    {
        int zetaIndex = Zetas.Length - 1;
        for (int length = 2; length < Degree; length *= 2)
        {
            for (int start = 0; start < Degree; start += 2 * length)
            {
                int zeta = Zetas[zetaIndex--];
                for (int j = start; j < start + length; j++)
                {
                    int lower = coefficients[j];
                    int upper = coefficients[j + length];
                    coefficients[j] = Reduce(lower + upper);
                    coefficients[j + length] = Reduce(zeta * (upper - lower));
                }
            }
        }

        for (int i = 0; i < Degree; i++)
            coefficients[i] = Reduce(coefficients[i] * Inverse128);
    }

    internal static void DotNtt(ReadOnlySpan<int> left, ReadOnlySpan<int> right, Span<int> result)
    {
        result.Clear();
        for (int offset = 0; offset < left.Length; offset += Degree)
        {
            for (int i = 0; i < Degree; i += 2)
            {
                // The two consecutive quadratic factors use opposite roots.
                int zeta = Zetas[64 + i / 4];
                zeta = (i & 2) == 0 ? zeta : -zeta;
                int a0 = left[offset + i];
                int a1 = left[offset + i + 1];
                int b0 = right[offset + i];
                int b1 = right[offset + i + 1];
                result[i] = Reduce(result[i] + a0 * b0 + Reduce(a1 * b1) * zeta);
                result[i + 1] = Reduce(result[i + 1] + a0 * b1 + a1 * b0);
            }
        }
    }

    internal static void SampleUniform(ReadOnlySpan<byte> rho, byte column, byte row, Span<int> result)
    {
        Span<byte> seed = stackalloc byte[34];
        rho.CopyTo(seed);
        seed[32] = column;
        seed[33] = row;
        Span<ulong> state = stackalloc ulong[25];
        Span<byte> block = stackalloc byte[Keccak.Shake128Rate];
        Keccak.Absorb(state, seed, Keccak.Shake128Rate, 0x1F);

        // Rejection sampling depends only on the public matrix seed.
        int count = 0;
        while (count < Degree)
        {
            Keccak.SqueezeBlock(state, block);
            for (int i = 0; i < block.Length && count < Degree; i += 3)
            {
                int first = block[i] | ((block[i + 1] & 15) << 8);
                int second = (block[i + 1] >> 4) | (block[i + 2] << 4);
                if (first < Modulus)
                    result[count++] = first;
                if (second < Modulus && count < Degree)
                    result[count++] = second;
            }
        }
    }

    internal static void SampleNoise(ReadOnlySpan<byte> sigma, byte nonce, int eta, Span<int> result)
    {
        Span<byte> input = stackalloc byte[33];
        Span<byte> random = stackalloc byte[192];
        sigma.CopyTo(input);
        input[32] = nonce;
        Keccak.Shake256(input, random[..(64 * eta)]);

        int bit = 0;
        for (int i = 0; i < Degree; i++)
        {
            int coefficient = 0;
            for (int j = 0; j < eta; j++)
            {
                int a = bit + j;
                int b = a + eta;
                coefficient += ((random[a / 8] >> (a % 8)) & 1) - ((random[b / 8] >> (b % 8)) & 1);
            }

            result[i] = coefficient;
            bit += 2 * eta;
        }

        CryptographicOperations.ZeroMemory(random);
        CryptographicOperations.ZeroMemory(input);
    }

    internal static void Encode(ReadOnlySpan<int> coefficients, int bits, Span<byte> output)
    {
        uint buffer = 0;
        int buffered = 0;
        int offset = 0;
        foreach (int coefficient in coefficients)
        {
            int value = bits == 12 ? Reduce(coefficient) : Compress(coefficient, bits);
            buffer |= (uint)value << buffered;
            buffered += bits;
            while (buffered >= 8)
            {
                output[offset++] = (byte)buffer;
                buffer >>= 8;
                buffered -= 8;
            }
        }
    }

    internal static void Decode(ReadOnlySpan<byte> input, int bits, Span<int> coefficients)
    {
        uint buffer = 0;
        int buffered = 0;
        int offset = 0;
        int mask = (1 << bits) - 1;
        for (int i = 0; i < coefficients.Length; i++)
        {
            while (buffered < bits)
            {
                buffer |= (uint)input[offset++] << buffered;
                buffered += 8;
            }

            int value = (int)buffer & mask;
            buffer >>= bits;
            buffered -= bits;
            coefficients[i] = bits == 12 ? Reduce(value) : (Modulus * value + (1 << (bits - 1))) >> bits;
        }
    }

    internal static bool IsCanonical(ReadOnlySpan<byte> input)
    {
        int invalid = 0;
        for (int i = 0; i < input.Length; i += 3)
        {
            int first = input[i] | ((input[i + 1] & 15) << 8);
            int second = (input[i + 1] >> 4) | (input[i + 2] << 4);
            invalid |= (Modulus - 1 - first) | (Modulus - 1 - second);
        }

        return invalid >= 0;
    }

    internal static void Clear(Span<int> coefficients) =>
        CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(coefficients));

    private static int[] BuildZetas()
    {
        int[] zetas = new int[128];
        int power = 1;
        for (int i = 0; i < zetas.Length; i++)
        {
            int reversed = 0;
            for (int bit = 0; bit < 7; bit++)
                reversed = (reversed << 1) | ((i >> bit) & 1);

            zetas[reversed] = power;
            power = Reduce(power * 17);
        }

        return zetas;
    }
}
