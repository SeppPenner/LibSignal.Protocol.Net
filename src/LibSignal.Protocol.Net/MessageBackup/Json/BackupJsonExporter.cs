// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/json/exporter.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Google.Protobuf;
using Google.Protobuf.Reflection;
using LibSignal.MessageBackup.Backup;
using LibSignal.MessageBackup.Proto;

namespace LibSignal.MessageBackup.Json;

/// <summary>Holds the sanitized JSON and any error for a single exported backup frame.</summary>
/// <param name="Line">The JSON line, or null if the frame was filtered out or could not be rendered.</param>
/// <param name="Error">The validation or rendering error, if any.</param>
public sealed record BackupJsonFrameResult(string? Line, BackupException? Error);

/// <summary>Exports a stream of backup frames as sanitized newline-delimited protobuf JSON.</summary>
public sealed class BackupJsonExporter
{
    private static readonly JsonWriterOptions Compact = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };
    private BackupState? validator;

    /// <summary>Initializes an exporter from a serialized backup header without a length prefix.</summary>
    /// <param name="backupInfo">The serialized backup header.</param>
    /// <param name="validate">Whether to validate the original frames for takeout export.</param>
    public BackupJsonExporter(ReadOnlySpan<byte> backupInfo, bool validate = true)
    {
        var header = BackupFrames.Parse(BackupInfo.Parser, backupInfo.ToArray());
        if (validate)
            validator = new BackupState(header, BackupPurpose.TakeoutExport, keepComparable: false);
        BackupSanitizer.Sanitize(header);
        HeaderLine = Render(header);
    }

    /// <summary>Gets the JSON line for the sanitized backup header.</summary>
    public string HeaderLine { get; }

    /// <summary>Exports a batch of complete length-delimited frames.</summary>
    public IReadOnlyList<BackupJsonFrameResult> ExportFrames(ReadOnlySpan<byte> batch)
    {
        using var source = new MemoryStream(batch.ToArray(), writable: false);
        var results = new List<BackupJsonFrameResult>();
        foreach (var frame in BackupFrames.ReadFrames(source))
        {
            ulong index = (ulong)results.Count;
            BackupException? error = null;
            if (validator is not null)
            {
                try
                {
                    var unknown = UnknownBackupField.Collect(frame, index);
                    validator.Add(frame);
                    if (unknown.Count != 0)
                        error = new BackupException(BackupError.Parse, string.Join("; ", unknown)) { UnknownFields = unknown };
                }
                catch (BackupException invalid)
                {
                    error = invalid;
                }
            }

            BackupVisitor.Visit(frame, BackupSanitizer.Sanitize);
            if (frame.ItemCase == Frame.ItemOneofCase.None)
            {
                results.Add(new BackupJsonFrameResult(null, error));
                continue;
            }
            var invalidEnum = UnknownBackupField.Collect(frame, index).FirstOrDefault(field => field.EnumValue.HasValue);
            if (invalidEnum is not null)
            {
                string text = $"in frame {index}, failed to render JSON: Invalid variant {invalidEnum.EnumValue}";
                if (error is not null)
                    text += "; " + error.Message;
                results.Add(new BackupJsonFrameResult(null, new BackupException(BackupError.Parse, text)));
                continue;
            }
            results.Add(new BackupJsonFrameResult(Render(frame), error));
        }
        return results.AsReadOnly();
    }

    /// <summary>Completes optional validation and reports a whole-backup error, if present.</summary>
    public BackupException? Finish()
    {
        var current = validator;
        validator = null;
        try
        {
            current?.Complete();
            return null;
        }
        catch (BackupException error)
        {
            return error;
        }
    }

    private static string Render(IMessage message)
    {
        using var json = JsonDocument.Parse(JsonFormatter.Default.Format(message));
        using var buffer = new MemoryStream();
        using (var writer = new Utf8JsonWriter(buffer, Compact))
            WriteInDeclarationOrder(writer, json.RootElement, message.Descriptor);
        return ComparableJson.NormalizeEscapes(Encoding.UTF8.GetString(buffer.GetBuffer(), 0, (int)buffer.Length));
    }

    private static void WriteInDeclarationOrder(Utf8JsonWriter writer, JsonElement message, MessageDescriptor descriptor)
    {
        writer.WriteStartObject();
        // The upstream prost serializer emits ordinary fields first, then oneofs.
        foreach (var field in descriptor.Fields.InDeclarationOrder()
            .OrderBy(field => field.ContainingOneof is { IsSynthetic: false } oneof ? oneof.Index + 1 : 0))
        {
            if (!message.TryGetProperty(field.JsonName, out var value))
                continue;
            writer.WritePropertyName(field.JsonName);
            if (field.FieldType != FieldType.Message || field.IsMap)
                value.WriteTo(writer);
            else if (!field.IsRepeated)
                WriteInDeclarationOrder(writer, value, field.MessageType);
            else
            {
                writer.WriteStartArray();
                foreach (var child in value.EnumerateArray())
                    WriteInDeclarationOrder(writer, child, field.MessageType);
                writer.WriteEndArray();
            }
        }
        writer.WriteEndObject();
    }
}
