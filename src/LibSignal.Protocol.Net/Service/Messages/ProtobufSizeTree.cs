// SPDX-License-Identifier: AGPL-3.0-only
// Port of the oversized-content diagnostics in lib/libsignal-service/src/main/java/org/whispersystems/
// signalservice/api/SignalServiceMessageSender.java (Signal-Android v8.40.2).

#nullable enable

using System.Collections;
using System.Globalization;
using System.Linq;
using System.Text;
using Google.Protobuf;

namespace LibSignal.Service.Messages;

internal static class ProtobufSizeTree
{
    internal static string Describe(IMessage message, string name)
    {
        var result = new StringBuilder();
        AppendMessage(result, message, name, 0);
        return result.ToString();
    }

    private static void AppendMessage(StringBuilder result, IMessage message, string name, int depth)
    {
        AppendSize(result, name, message.CalculateSize(), depth);
        foreach (var field in message.Descriptor.Fields.InFieldNumberOrder())
        {
            if (field.HasPresence && !field.Accessor.HasValue(message))
                continue;
            object value = field.Accessor.GetValue(message);
            if (value is IList { Count: > 0 } list)
            {
                string count = list.Count.ToString(CultureInfo.InvariantCulture);
                AppendSize(result, $"{field.JsonName}[{count}]", list.Cast<object>().Sum(PayloadSize), depth + 1);
                for (int i = 0; i < list.Count; i++)
                    AppendValue(result, list[i], $"{field.JsonName}[{i.ToString(CultureInfo.InvariantCulture)}]", depth + 2);
            }
            else
            {
                AppendValue(result, value, field.JsonName, depth + 1);
            }
        }
    }

    private static void AppendValue(StringBuilder result, object? value, string name, int depth)
    {
        if (value is IMessage message)
            AppendMessage(result, message, name, depth);
        else if (value is string or ByteString)
            AppendSize(result, name, PayloadSize(value), depth);
    }

    private static int PayloadSize(object? value) => value switch
    {
        IMessage message => message.CalculateSize(),
        ByteString bytes => bytes.Length,
        string text => Encoding.UTF8.GetByteCount(text),
        _ => 0
    };

    private static void AppendSize(StringBuilder result, string name, int size, int depth)
    {
        if (depth != 0)
            result.Append('\n').Append(' ', depth * 2);
        result.Append(name).Append('(').Append(size.ToString(CultureInfo.InvariantCulture)).Append(')');
    }
}
