// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using System.Text.Json;
using Google.Protobuf;
using LibSignal.MessageBackup.Proto;

namespace LibSignal.MessageBackup;

/// <summary>Converts between a stream of backup protobuf records and their protobuf JSON array.</summary>
public static class BackupProtoJson
{
    /// <summary>
    /// Parses a JSON array containing a backup header followed by frames and writes their
    /// length-delimited protobuf encodings. Leaves the destination stream open.
    /// </summary>
    public static void Read(string json, Stream destination)
    {
        ArgumentNullException.ThrowIfNull(json);
        ArgumentNullException.ThrowIfNull(destination);
        using var document = JsonDocument.Parse(json);
        if (document.RootElement.ValueKind != JsonValueKind.Array)
            throw new JsonException("expected an input array");

        var records = document.RootElement.EnumerateArray();
        if (!records.MoveNext())
            throw new JsonException("input array was empty");

        var parser = JsonParser.Default;
        var header = parser.Parse<BackupInfo>(records.Current.GetRawText());
        header.WriteDelimitedTo(destination);
        while (records.MoveNext())
            parser.Parse<Frame>(records.Current.GetRawText()).WriteDelimitedTo(destination);
    }

    /// <summary>Writes the backup header and subsequent frames as a protobuf JSON array.</summary>
    /// <remarks>Leaves the source stream and the JSON writer open.</remarks>
    public static void Write(Stream source, Utf8JsonWriter writer)
    {
        ArgumentNullException.ThrowIfNull(writer);
        var header = BackupFrames.ReadHeader(source);
        writer.WriteStartArray();
        WriteMessage(writer, header);
        foreach (var frame in BackupFrames.ReadFrames(source))
            WriteMessage(writer, frame);
        writer.WriteEndArray();
    }

    private static void WriteMessage(Utf8JsonWriter writer, IMessage message) =>
        writer.WriteRawValue(JsonFormatter.Default.Format(message), skipInputValidation: true);
}
