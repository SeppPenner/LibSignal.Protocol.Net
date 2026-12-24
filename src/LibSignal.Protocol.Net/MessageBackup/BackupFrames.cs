// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/parse.rs and rust/message-backup/src/lib.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using Google.Protobuf;
using LibSignal.MessageBackup.Proto;

namespace LibSignal.MessageBackup;

/// <summary>Reads and writes length-delimited protobuf messages in backup streams.</summary>
public static class BackupFrames
{
    private const int ReadChunkLength = 64 * 1024;

    /// <summary>Reads the first record as backup metadata. Leaves the source stream open.</summary>
    public static BackupInfo ReadHeader(Stream source)
    {
        ArgumentNullException.ThrowIfNull(source);
        var data = ReadRecord(source) ?? throw new BackupException(BackupError.NoFrames, "no frames found");
        return Parse(BackupInfo.Parser, data);
    }

    /// <summary>Reads subsequent frames from the stream's current position. Leaves the source stream open.</summary>
    public static IEnumerable<Frame> ReadFrames(Stream source)
    {
        ArgumentNullException.ThrowIfNull(source);
        while (ReadRecord(source) is { } data)
            yield return Parse(Frame.Parser, data);
    }

    /// <summary>Writes the metadata followed by each frame. Leaves the destination stream open.</summary>
    public static void Write(Stream destination, BackupInfo header, IEnumerable<Frame> frames)
    {
        ArgumentNullException.ThrowIfNull(destination);
        ArgumentNullException.ThrowIfNull(header);
        ArgumentNullException.ThrowIfNull(frames);
        header.WriteDelimitedTo(destination);
        foreach (var frame in frames)
            frame.WriteDelimitedTo(destination);
    }

    internal static byte[]? ReadRecord(Stream source, uint maximumLength = uint.MaxValue)
    {
        try
        {
            int next = source.ReadByte();
            if (next < 0)
                return null;

            uint length = 0;
            for (int index = 0; ; index++)
            {
                if (next < 0)
                    throw new BackupException(BackupError.Parse, "unexpected EOF");
                int payload = next & 0x7f;
                if (index == 4 && payload > 0x0f || index > 4 && payload != 0 || index == 9 && next >= 0x80)
                    throw new BackupException(BackupError.Parse, "incorrect varint");
                if (index < 5)
                    length |= (uint)payload << (7 * index);
                if (next < 0x80)
                    break;
                next = source.ReadByte();
            }

            if (length > maximumLength)
                throw new BackupException(BackupError.Parse, $"frame length {length} exceeds maximum of {maximumLength}");

            if (length <= ReadChunkLength)
            {
                var bytes = new byte[(int)length];
                source.ReadExactly(bytes);
                return bytes;
            }

            // Grow with available data so a false prefix cannot force a large allocation.
            using var record = new MemoryStream();
            var chunk = new byte[ReadChunkLength];
            uint remaining = length;
            while (remaining > 0)
            {
                int count = (int)Math.Min(remaining, chunk.Length);
                source.ReadExactly(chunk.AsSpan(0, count));
                record.Write(chunk, 0, count);
                remaining -= (uint)count;
            }
            return record.ToArray();
        }
        catch (EndOfStreamException error)
        {
            throw new BackupException(BackupError.Parse, "unexpected end of file", error);
        }
        catch (IOException error)
        {
            throw new BackupException(BackupError.Parse, error.Message, error);
        }
        catch (InvalidDataException error)
        {
            throw new BackupException(BackupError.Parse, error.Message, error);
        }
    }

    internal static T Parse<T>(MessageParser<T> parser, byte[] data) where T : IMessage<T>
    {
        try
        {
            return parser.ParseFrom(data);
        }
        catch (InvalidProtocolBufferException error)
        {
            throw new BackupException(BackupError.InvalidProtobuf, $"invalid protobuf: {error.Message}", error);
        }
    }
}
