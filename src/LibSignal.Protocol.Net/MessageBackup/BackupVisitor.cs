// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/visit.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections;
using Google.Protobuf;
using Google.Protobuf.Reflection;

namespace LibSignal.MessageBackup;

/// <summary>Visits each present protobuf message in a backup record.</summary>
public static class BackupVisitor
{
    /// <summary>Visits the root message followed by each present nested message in declaration order.</summary>
    /// <remarks>When modifying a message, the visitor runs before its children are enumerated.</remarks>
    public static void Visit(IMessage root, Action<IMessage> visitor)
    {
        ArgumentNullException.ThrowIfNull(root);
        ArgumentNullException.ThrowIfNull(visitor);
        Walk(root, visitor);
    }

    private static void Walk(IMessage message, Action<IMessage> visitor)
    {
        visitor(message);
        foreach (var field in message.Descriptor.Fields.InDeclarationOrder())
        {
            if (field.FieldType != FieldType.Message)
                continue;
            if (field.IsMap)
            {
                foreach (object value in ((IDictionary)field.Accessor.GetValue(message)).Values)
                {
                    if (value is IMessage child)
                        Walk(child, visitor);
                }
            }
            else if (field.IsRepeated)
            {
                foreach (IMessage child in (IEnumerable)field.Accessor.GetValue(message))
                    Walk(child, visitor);
            }
            else if (field.Accessor.GetValue(message) is IMessage child)
            {
                Walk(child, visitor);
            }
        }
    }
}
