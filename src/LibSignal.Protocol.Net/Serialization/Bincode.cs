// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/zkgroup/src/common/serialization.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.IO;
using LibSignal.Crypto.Ristretto;

namespace LibSignal.Serialization;

// libsignal uses fixed-width little-endian integers and rejects trailing bytes.
internal static class Bincode
{
    internal static byte[] Serialize(Action<BinaryWriter> write)
    {
        using var buffer = new MemoryStream();
        using var writer = new BinaryWriter(buffer);
        write(writer);
        return buffer.ToArray();
    }

    internal static void Write(this BinaryWriter writer, Scalar value)
    {
        Span<byte> bytes = stackalloc byte[Scalar.EncodedSize];
        value.WriteBytes(bytes);
        writer.Write(bytes);
    }

    internal static void Write(this BinaryWriter writer, RistrettoPoint value)
    {
        Span<byte> bytes = stackalloc byte[RistrettoPoint.EncodedSize];
        value.Encode(bytes);
        writer.Write(bytes);
    }

    internal static void WriteVector(this BinaryWriter writer, ReadOnlySpan<byte> bytes)
    {
        writer.Write((ulong)bytes.Length);
        writer.Write(bytes);
    }
}

internal ref struct BincodeReader(ReadOnlySpan<byte> input)
{
    private ReadOnlySpan<byte> remaining = input;

    internal ReadOnlySpan<byte> Take(int size)
    {
        if ((uint)size > (uint)remaining.Length)
            throw new FormatException("Incomplete bincode value.");
        var result = remaining[..size];
        remaining = remaining[size..];
        return result;
    }

    internal byte Byte() => Take(1)[0];

    internal void Version(byte expected)
    {
        if (Byte() != expected)
            throw new FormatException($"Expected version byte {expected}.");
    }

    internal uint UInt32() => BinaryPrimitives.ReadUInt32LittleEndian(Take(4));
    internal ulong UInt64() => BinaryPrimitives.ReadUInt64LittleEndian(Take(8));

    internal int Length(int elementSize)
    {
        ulong length = UInt64();
        if (length > (ulong)(remaining.Length / elementSize))
            throw new FormatException("Incomplete bincode sequence.");
        return (int)length;
    }

    internal byte[] ByteVector() => Take(Length(1)).ToArray();

    internal Scalar Scalar() => LibSignal.Crypto.Ristretto.Scalar.TryFromCanonicalBytes(Take(LibSignal.Crypto.Ristretto.Scalar.EncodedSize), out var scalar)
        ? scalar : throw new FormatException("Noncanonical scalar.");

    internal RistrettoPoint Point() => RistrettoPoint.TryDecode(Take(RistrettoPoint.EncodedSize), out var point)
        ? point : throw new FormatException("Invalid Ristretto point.");

    internal void Finish()
    {
        if (!remaining.IsEmpty)
            throw new FormatException("Trailing bytes after bincode value.");
    }
}
