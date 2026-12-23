// Copyright 2024 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/timestamp.rs (libsignal v0.110.0).

#nullable enable

using System;

namespace LibSignal.Protocol;

/// <summary>A timestamp measured in milliseconds since the Unix epoch.</summary>
/// <param name="EpochMilliseconds">The number of milliseconds since the Unix epoch.</param>
public readonly record struct Timestamp(ulong EpochMilliseconds) : IComparable<Timestamp>
{
    /// <summary>Converts a date and time to a nonnegative Unix timestamp.</summary>
    public static Timestamp FromDateTimeOffset(DateTimeOffset value) => new(checked((ulong)value.ToUnixTimeMilliseconds()));

    /// <summary>Converts a representable Unix timestamp to UTC.</summary>
    public DateTimeOffset ToDateTimeOffset() => DateTimeOffset.FromUnixTimeMilliseconds(checked((long)EpochMilliseconds));

    /// <summary>Returns a timestamp offset forward by the given milliseconds.</summary>
    public Timestamp AddMilliseconds(ulong milliseconds) => new(checked(EpochMilliseconds + milliseconds));

    /// <summary>Returns a timestamp offset backward by the given milliseconds.</summary>
    public Timestamp SubtractMilliseconds(ulong milliseconds) => new(checked(EpochMilliseconds - milliseconds));

    /// <inheritdoc/>
    public int CompareTo(Timestamp other) => EpochMilliseconds.CompareTo(other.EpochMilliseconds);
}
