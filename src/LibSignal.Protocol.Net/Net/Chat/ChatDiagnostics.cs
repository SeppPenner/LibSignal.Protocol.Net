// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/logging.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Globalization;
using System.Text;
using LibSignal.Core;

namespace LibSignal.Net;

/// <summary>Formats chat identifiers and explicitly public byte strings for diagnostics.</summary>
public static class ChatDiagnostics
{
    private static readonly UTF8Encoding Utf8 = new(false, true);

    /// <summary>Masks a UUID except for its last three lowercase hexadecimal digits.</summary>
    public static string RedactUuid(Guid value) => "********-****-****-****-*********" + value.ToString("N")[^3..];

    /// <summary>Masks a service ID while preserving its type.</summary>
    public static string RedactServiceId(ServiceId value) =>
        (value.Kind == ServiceIdKind.Pni ? "PNI:" : "") + RedactUuid(value.Uuid);

    /// <summary>Masks a phone number except for its last two digits, or masks the entire number if it is short.</summary>
    public static string RedactPhoneNumber(E164 value)
    {
        ArgumentNullException.ThrowIfNull(value);
        string number = value.ToString();
        return number.Length < 7 ? "[short E164]" : "E164: [REDACTED]" + number[^2..];
    }

    /// <summary>Masks all but the last three characters of a hexadecimal string.</summary>
    public static string RedactHex(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return value.Length <= 3 ? value : FormattableString.Invariant($"[REDACTED_HEX: {value.Length - 3} skipped]{value[^3..]}");
    }

    /// <summary>Hex-encodes bytes and masks all but the last three hexadecimal characters.</summary>
    public static string RedactBytesAsHex(ReadOnlySpan<byte> value) => RedactHex(Convert.ToHexStringLower(value));

    /// <summary>Masks all but the last two data characters and the trailing padding of a base64 string.</summary>
    public static string RedactBase64(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        int skipped = value.AsSpan().TrimEnd('=').Length - 2;
        return skipped <= 0 ? value : FormattableString.Invariant($"[REDACTED_BASE64: {skipped} skipped]{value[skipped..]}");
    }

    /// <summary>Quotes public bytes as UTF-8 text or lowercase hexadecimal. Use only with non-sensitive data.</summary>
    public static string FormatPublicBytes(ReadOnlySpan<byte> value)
    {
        string decoded;
        try
        {
            decoded = Utf8.GetString(value);
        }
        catch (DecoderFallbackException)
        {
            return "\"" + Convert.ToHexStringLower(value) + "\"";
        }
        var result = new StringBuilder(decoded.Length + 2).Append('"');
        foreach (Rune rune in decoded.EnumerateRunes())
        {
            switch (rune.Value)
            {
                case 0: result.Append("\\0"); break;
                case '\t': result.Append("\\t"); break;
                case '\r': result.Append("\\r"); break;
                case '\n': result.Append("\\n"); break;
                case '"': result.Append("\\\""); break;
                case '\\': result.Append("\\\\"); break;
                default:
                    if (Rune.IsControl(rune) || Rune.GetUnicodeCategory(rune) is UnicodeCategory.Format or
                        UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator or UnicodeCategory.OtherNotAssigned)
                        result.Append("\\u{").Append(rune.Value.ToString("x", CultureInfo.InvariantCulture)).Append('}');
                    else
                        result.Append(rune.ToString());
                    break;
            }
        }
        return result.Append('"').ToString();
    }
}
