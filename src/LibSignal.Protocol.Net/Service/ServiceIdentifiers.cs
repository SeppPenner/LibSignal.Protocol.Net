// SPDX-License-Identifier: AGPL-3.0-only
// Port of core/util-jvm/src/main/java/org/signal/core/models/ServiceId.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using LibSignal.Core;

namespace LibSignal.Service;

/// <summary>Decodes service identifiers from the Android service layer's current and legacy fields.</summary>
public static class ServiceIdentifiers
{
    /// <summary>Parses an ACI or PNI, preferring valid binary data and accepting fixed-width identifiers.</summary>
    public static ServiceId? Parse(string? text, ReadOnlySpan<byte> binary = default) =>
        ParseBinary(binary) ?? (text is null ? null : ServiceId.Parse(text));

    /// <summary>Parses an account-specific field in either binary or text format.</summary>
    public static Aci? ParseAci(string? text, ReadOnlySpan<byte> binary = default) =>
        ParseBinary(binary)?.AsAci() ?? (text is null ? null : Aci.Parse(text));

    /// <summary>Parses a phone-number-specific field, accepting legacy bare UUIDs.</summary>
    public static Pni? ParsePni(string? text, ReadOnlySpan<byte> binary = default)
    {
        if (binary.Length == 16)
            return new Pni(new Guid(binary, bigEndian: true));
        return Pni.ParseBinary(binary) ?? (text is null ? null : Pni.Parse(text) ??
            (Aci.Parse(text) is { } legacy ? new Pni(legacy.Uuid) : null));
    }

    /// <summary>Parses a phone-number service identifier whose text representation requires the PNI prefix.</summary>
    public static Pni? ParsePrefixedPni(string? text) => text is null ? null : Pni.Parse(text);

    private static ServiceId? ParseBinary(ReadOnlySpan<byte> binary) => binary.Length == 17
        ? ServiceId.ParseFixedWidthBinary(binary) : ServiceId.ParseBinary(binary);
}
