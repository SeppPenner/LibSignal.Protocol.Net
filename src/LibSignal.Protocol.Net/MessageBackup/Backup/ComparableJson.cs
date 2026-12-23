// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup/serialize.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Globalization;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace LibSignal.MessageBackup.Backup;

internal static partial class ComparableJson
{
    private static readonly JsonSerializerOptions Options = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        WriteIndented = true,
        NewLine = "\n",
        Converters = { new FloatConverter() },
    };

    internal static string Serialize(object model) => NormalizeEscapes(JsonSerializer.Serialize(model, Options));

    internal static string NormalizeEscapes(string json) => JsonEscapes().Replace(json,
        static match =>
        {
            if (!match.Groups[1].Success)
                return match.Value;
            char character = (char)int.Parse(match.Groups[1].ValueSpan, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            return character is < ' ' or '"' or '\\' ? match.Value.ToLowerInvariant() : character.ToString();
        });

    // Match escaped backslashes so a literal "\u" in user data stays escaped.
    [GeneratedRegex(@"\\\\|\\u([0-9a-fA-F]{4})", RegexOptions.CultureInvariant)]
    private static partial Regex JsonEscapes();

    private sealed class FloatConverter : JsonConverter<float>
    {
        /// <inheritdoc/>
        public override float Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
            reader.GetSingle();

        /// <inheritdoc/>
        public override void Write(Utf8JsonWriter writer, float value, JsonSerializerOptions options)
        {
            string text = value.ToString("R", CultureInfo.InvariantCulture);
            int exponent = text.IndexOf('E');
            if (exponent >= 0)
            {
                int power = int.Parse(text.AsSpan(exponent + 1), CultureInfo.InvariantCulture);
                text = $"{text[..exponent]}e{power}";
            }
            else if (!text.Contains('.', StringComparison.Ordinal))
            {
                text += ".0";
            }
            writer.WriteRawValue(text);
        }
    }
}
