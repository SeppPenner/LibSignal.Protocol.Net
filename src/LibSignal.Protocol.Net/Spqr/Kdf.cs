// Copyright 2025 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of src/kdf.rs (spqr v1.7.1).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace LibSignal.Spqr;

internal static class Kdf
{
    internal static byte[] Derive(ReadOnlySpan<byte> salt, ReadOnlySpan<byte> input, ReadOnlySpan<byte> info, int length)
    {
        var output = new byte[length];
        Derive(salt, input, info, output);
        return output;
    }

    internal static void Derive(ReadOnlySpan<byte> salt, ReadOnlySpan<byte> input, ReadOnlySpan<byte> info,
        Span<byte> output) => HKDF.DeriveKey(HashAlgorithmName.SHA256, input, output, salt, info);

    internal static byte[] WithEpoch(ReadOnlySpan<byte> label, ulong epoch, ReadOnlySpan<byte> data = default)
    {
        var output = new byte[label.Length + sizeof(ulong) + data.Length];
        label.CopyTo(output);
        BinaryPrimitives.WriteUInt64BigEndian(output.AsSpan(label.Length), epoch);
        data.CopyTo(output.AsSpan(label.Length + sizeof(ulong)));
        return output;
    }

    internal static byte[] DeriveSckaSecret(ReadOnlySpan<byte> secret, ulong epoch) =>
        Derive(ReadOnlySpan<byte>.Empty, secret, WithEpoch("Signal_PQCKA_V1_MLKEM768:SCKA Key"u8, epoch), 32);
}
