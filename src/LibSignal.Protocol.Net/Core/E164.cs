// Copyright 2024 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/core/src/e164.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Globalization;

namespace LibSignal.Core;

/// <summary>A Signal phone number represented by a nonzero unsigned 64-bit integer.</summary>
public sealed record E164
{
    /// <summary>Creates a phone number from its digits.</summary>
    public E164(ulong value)
    {
        ArgumentOutOfRangeException.ThrowIfZero(value);
        Value = value;
    }

    /// <summary>Gets the numeric phone number.</summary>
    public ulong Value { get; }

    /// <summary>Parses a phone number with an optional leading plus sign.</summary>
    public static E164 Parse(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        ReadOnlySpan<char> digits = value.AsSpan();
        if (digits.StartsWith("+", StringComparison.Ordinal))
            digits = digits[1..];
        if (digits.StartsWith("+", StringComparison.Ordinal))
            digits = digits[1..];
        if (digits.IsEmpty || digits.ContainsAnyExceptInRange('0', '9'))
            throw new FormatException("Invalid phone number.");
        return new E164(ulong.Parse(digits, NumberStyles.None, CultureInfo.InvariantCulture));
    }

    /// <summary>Reads an eight-byte big-endian number, returning null for invalid input.</summary>
    public static E164? FromBigEndianBytes(ReadOnlySpan<byte> bytes) =>
        bytes.Length == sizeof(ulong) && BinaryPrimitives.ReadUInt64BigEndian(bytes) is ulong value && value != 0
            ? new E164(value)
            : null;

    /// <summary>Returns the eight-byte big-endian representation.</summary>
    public byte[] ToBigEndianBytes()
    {
        byte[] bytes = new byte[sizeof(ulong)];
        BinaryPrimitives.WriteUInt64BigEndian(bytes, Value);
        return bytes;
    }

    /// <inheritdoc/>
    public override string ToString() => "+" + Value.ToString(CultureInfo.InvariantCulture);
}
