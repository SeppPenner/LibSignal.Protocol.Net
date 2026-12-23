// SPDX-License-Identifier: AGPL-3.0-only
// Port of the seeded random byte and string generation used by rust/message-backup/src/scramble.rs
// and rust/message-backup/src/scramble/randomize.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Numerics;
using System.Text;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;

namespace LibSignal.MessageBackup;

internal sealed class ScrambleRandom
{
    private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    private readonly ChaChaEngine engine = new(12);
    private readonly byte[] block = new byte[64];
    private static readonly byte[] ZeroBlock = new byte[64];
    private int used = 64;

    internal ScrambleRandom()
    {
        ulong state = 0;
        var seed = new byte[32];
        for (int offset = 0; offset < seed.Length; offset += 4)
        {
            state = unchecked(state * 6364136223846793005UL + 11634580027462260723UL);
            uint xorshifted = (uint)(((state >> 18) ^ state) >> 27);
            uint word = BitOperations.RotateRight(xorshifted, (int)(state >> 59));
            BinaryPrimitives.WriteUInt32LittleEndian(seed.AsSpan(offset), word);
        }
        engine.Init(true, new ParametersWithIV(new KeyParameter(seed), new byte[8]));
    }

    internal uint UInt32()
    {
        if (used == block.Length)
        {
            engine.ProcessBytes(ZeroBlock, 0, ZeroBlock.Length, block, 0);
            used = 0;
        }
        uint word = BinaryPrimitives.ReadUInt32LittleEndian(block.AsSpan(used));
        used += 4;
        return word;
    }

    internal ulong UInt64() => UInt32() | ((ulong)UInt32() << 32);

    internal byte[] Bytes(int length)
    {
        var result = new byte[length];
        Span<byte> word = stackalloc byte[4];
        for (int offset = 0; offset < length; offset += 4)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(word, UInt32());
            word[..Math.Min(4, length - offset)].CopyTo(result.AsSpan(offset));
        }
        return result;
    }

    internal byte[] Uuid()
    {
        var bytes = new byte[16];
        for (int index = 0; index < bytes.Length; index++)
            bytes[index] = (byte)UInt32();
        bytes[6] = (byte)((bytes[6] & 0x0f) | 0x40);
        bytes[8] = (byte)((bytes[8] & 0x3f) | 0x80);
        return bytes;
    }

    internal string Text(string input) => string.Create(Encoding.UTF8.GetByteCount(input), this,
        static (output, random) =>
        {
            for (int index = 0; index < output.Length; index++)
                output[index] = random.Alphanumeric();
        });

    internal string Url(string input)
    {
        int schemeLength = input.StartsWith("https://", StringComparison.Ordinal) ? 8
            : input.StartsWith("http://", StringComparison.Ordinal) ? 7 : 0;
        var output = new StringBuilder(input[..schemeLength]);
        foreach (byte value in Encoding.UTF8.GetBytes(input[schemeLength..]))
            output.Append(value == '/' ? '/' : Alphanumeric());
        return output.ToString();
    }

    private char Alphanumeric()
    {
        uint index;
        do
        {
            index = UInt32() >> 26;
        } while (index >= Alphabet.Length);
        return Alphabet[(int)index];
    }
}
