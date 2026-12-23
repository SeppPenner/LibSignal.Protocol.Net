// SPDX-License-Identifier: AGPL-3.0-only
// Follows libcrux-ml-kem 0.0.13 src/hash_functions.rs using the FIPS 202 sponge.

#nullable enable

using System;
using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace LibSignal.Crypto.MlKem;

internal static class Keccak
{
    internal const int Shake128Rate = 168;
    private const int Shake256Rate = 136;

    private static ReadOnlySpan<ulong> RoundConstants =>
    [
        0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
        0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
        0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
        0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008
    ];

    private static ReadOnlySpan<byte> Rotations =>
    [
         0,  1, 62, 28, 27,
        36, 44,  6, 55, 20,
         3, 10, 43, 25, 39,
        41, 45, 15, 21,  8,
        18,  2, 61, 56, 14
    ];

    internal static void Hash256(ReadOnlySpan<byte> input, Span<byte> output) =>
        Hash(input, output[..32], 136, 0x06);

    internal static void Hash512(ReadOnlySpan<byte> input, Span<byte> output) =>
        Hash(input, output[..64], 72, 0x06);

    internal static void Shake256(ReadOnlySpan<byte> input, Span<byte> output) =>
        Hash(input, output, Shake256Rate, 0x1F);

    // TurboSHAKE256 uses Keccak-p[1600,12] with the last 12 Keccak-f rounds.
    internal static void TurboShake256(ReadOnlySpan<byte> input, Span<byte> output) =>
        Hash(input, output, Shake256Rate, 0x1F, firstRound: 12);

    internal static void Absorb(Span<ulong> state, ReadOnlySpan<byte> input, int rate, byte domain,
        int firstRound = 0)
    {
        state.Clear();
        while (input.Length >= rate)
        {
            for (int i = 0; i < rate / sizeof(ulong); i++)
                state[i] ^= BinaryPrimitives.ReadUInt64LittleEndian(input[(i * sizeof(ulong))..]);

            Permute(state, firstRound);
            input = input[rate..];
        }

        for (int i = 0; i < input.Length; i++)
            state[i / sizeof(ulong)] ^= (ulong)input[i] << (8 * (i % sizeof(ulong)));

        state[input.Length / sizeof(ulong)] ^= (ulong)domain << (8 * (input.Length % sizeof(ulong)));
        state[rate / sizeof(ulong) - 1] ^= 1UL << 63;
    }

    internal static void SqueezeBlock(Span<ulong> state, Span<byte> output, int firstRound = 0)
    {
        Permute(state, firstRound);
        int lanes = output.Length / sizeof(ulong);
        for (int i = 0; i < lanes; i++)
            BinaryPrimitives.WriteUInt64LittleEndian(output[(i * sizeof(ulong))..], state[i]);

        for (int i = 0; i < output.Length % sizeof(ulong); i++)
            output[lanes * sizeof(ulong) + i] = (byte)(state[lanes] >> (8 * i));
    }

    private static void Hash(ReadOnlySpan<byte> input, Span<byte> output, int rate, byte domain, int firstRound = 0)
    {
        Span<ulong> state = stackalloc ulong[25];
        Absorb(state, input, rate, domain, firstRound);
        while (!output.IsEmpty)
        {
            int count = Math.Min(output.Length, rate);
            SqueezeBlock(state, output[..count], firstRound);
            output = output[count..];
        }

        CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(state));
    }

    private static void Permute(Span<ulong> state, int firstRound)
    {
        Span<ulong> columns = stackalloc ulong[5];
        Span<ulong> rotated = stackalloc ulong[25];
        foreach (ulong roundConstant in RoundConstants[firstRound..])
        {
            for (int x = 0; x < 5; x++)
                columns[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];

            for (int x = 0; x < 5; x++)
            {
                ulong parity = columns[(x + 4) % 5] ^ BitOperations.RotateLeft(columns[(x + 1) % 5], 1);
                for (int y = 0; y < 5; y++)
                {
                    int lane = x + 5 * y;
                    rotated[y + 5 * ((2 * x + 3 * y) % 5)] =
                        BitOperations.RotateLeft(state[lane] ^ parity, Rotations[lane]);
                }
            }

            for (int y = 0; y < 25; y += 5)
                for (int x = 0; x < 5; x++)
                    state[y + x] = rotated[y + x] ^ (~rotated[y + (x + 1) % 5] & rotated[y + (x + 2) % 5]);

            state[0] ^= roundConstant;
        }

        CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(columns));
        CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(rotated));
    }
}
