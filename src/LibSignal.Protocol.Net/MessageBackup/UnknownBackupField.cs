// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/unknown.rs, rust/message-backup/src/unknown/visit_static.rs,
// and rust/message-backup/src/lib.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Text.Json;
using Google.Protobuf;
using Google.Protobuf.Reflection;

namespace LibSignal.MessageBackup;

/// <summary>Reports an unrecognized protobuf field or enumeration value in a backup record.</summary>
/// <param name="FrameIndex">The zero-based index of the record, with zero denoting the header.</param>
/// <param name="Path">The protobuf field path, with an empty string denoting the root record.</param>
/// <param name="FieldNumber">The unknown field's tag number, if present.</param>
/// <param name="EnumValue">The unknown enumeration value, if present.</param>
public sealed record UnknownBackupField(ulong FrameIndex, string Path, int? FieldNumber, int? EnumValue)
{
    private static readonly ConcurrentDictionary<Type, FieldInfo> UnknownFields = new();

    /// <summary>Returns the unknown field diagnostic in the format used by libsignal.</summary>
    public override string ToString() => FieldNumber is int tag
        ? $"in frame {FrameIndex}, {Path} has unknown field with tag {tag}"
        : $"in frame {FrameIndex}, {Path} has unknown enum value {EnumValue}";

    /// <summary>Finds all unknown fields and enum values retained by a generated backup protobuf message.</summary>
    public static IReadOnlyList<UnknownBackupField> Collect(IMessage message, ulong frameIndex)
    {
        ArgumentNullException.ThrowIfNull(message);
        var found = new List<UnknownBackupField>();
        Collect(message, frameIndex, "", found);
        return found.AsReadOnly();
    }

    internal static bool HasOwnFields(IMessage message) => GetUnknownFields(message) is { } fields && fields.CalculateSize() != 0;

    internal static IReadOnlyList<UnknownBackupField> CollectOwnFields(IMessage message)
    {
        var found = new List<UnknownBackupField>();
        CollectOwnFields(message, 0, "", found);
        return found;
    }

    private static void Collect(IMessage message, ulong frameIndex, string path, List<UnknownBackupField> found)
    {
        foreach (var field in message.Descriptor.Fields.InDeclarationOrder())
        {
            if (field.ContainingOneof is { } oneof && oneof.Accessor.GetCaseFieldDescriptor(message) != field)
                continue;
            if (field.FieldType is not (FieldType.Message or FieldType.Enum))
                continue;

            var value = field.Accessor.GetValue(message);
            string fieldName = field.ContainingOneof is { IsSynthetic: false } group
                ? $"{group.Name}.{field.Name}" : field.Name;
            string fieldPath = path.Length == 0 ? fieldName : $"{path}.{fieldName}";
            if (field.IsMap)
            {
                var valueField = field.MessageType.FindFieldByNumber(2);
                foreach (DictionaryEntry item in (IDictionary)value)
                    CollectValue(valueField, item.Value, frameIndex, $"{fieldPath}[{FormatKey(item.Key)}]", found);
            }
            else if (field.IsRepeated)
            {
                int index = 0;
                foreach (object item in (IEnumerable)value)
                    CollectValue(field, item, frameIndex, $"{fieldPath}[{index++}]", found);
            }
            else
            {
                CollectValue(field, value, frameIndex, fieldPath, found);
            }
        }

        CollectOwnFields(message, frameIndex, path, found);
    }

    private static void CollectOwnFields(IMessage message, ulong frameIndex, string path, List<UnknownBackupField> found)
    {
        if (GetUnknownFields(message) is not { } unknown)
            return;

        using var wire = new MemoryStream(unknown.CalculateSize());
        using (var output = new CodedOutputStream(wire, leaveOpen: true))
            unknown.WriteTo(output);
        wire.Position = 0;
        using var input = new CodedInputStream(wire);
        while (input.ReadTag() is uint tag && tag != 0)
        {
            found.Add(new UnknownBackupField(frameIndex, path, WireFormat.GetTagFieldNumber(tag), null));
            input.SkipLastField();
        }
    }

    private static UnknownFieldSet? GetUnknownFields(IMessage message)
    {
        // Google.Protobuf exposes writing UnknownFieldSet but provides no public accessor
        // from IMessage. The pinned compiler stores it in this field on generated classes.
        var storage = UnknownFields.GetOrAdd(message.GetType(), static type =>
            type.GetField("_unknownFields", BindingFlags.Instance | BindingFlags.NonPublic)
            ?? throw new ArgumentException("Expected a generated protobuf message."));
        return (UnknownFieldSet?)storage.GetValue(message);
    }

    private static void CollectValue(FieldDescriptor field, object? value, ulong frameIndex, string path,
        List<UnknownBackupField> found)
    {
        if (value is IMessage child)
        {
            Collect(child, frameIndex, path, found);
        }
        else if (field.FieldType == FieldType.Enum && value is not null)
        {
            int number = Convert.ToInt32(value, CultureInfo.InvariantCulture);
            if (field.EnumType.FindValueByNumber(number) is null)
                found.Add(new UnknownBackupField(frameIndex, path, null, number));
        }
    }

    private static string FormatKey(object key) => key switch
    {
        string text => JsonSerializer.Serialize(text),
        bool value => value ? "true" : "false",
        _ => Convert.ToString(key, CultureInfo.InvariantCulture)!,
    };
}
