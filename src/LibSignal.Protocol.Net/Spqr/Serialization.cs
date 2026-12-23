// Copyright 2025 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of src/lib.rs, src/serialize.rs and src/v1/chunked/states/serialize.rs (spqr v1.7.1).

#nullable enable

using System;
using System.Collections.Generic;
using Google.Protobuf;
using LibSignal.Spqr.Encoding;
using LibSignal.Spqr.Proto;

namespace LibSignal.Spqr;

internal static class Serialization
{
    private static readonly MessageParser<PqRatchetState> StateParser =
        PqRatchetState.Parser.WithDiscardUnknownFields(true);

    internal static PqRatchetState DecodeState(byte[] state)
    {
        try
        {
            return StateParser.ParseFrom(state);
        }
        catch (InvalidProtocolBufferException exception)
        {
            throw new SpqrException(Error.StateDecode, inner: exception);
        }
    }

    internal static T Required<T>(T? value) where T : class => value ?? throw new SpqrException(Error.StateDecode);

    internal static Direction DecodeDirection(Proto.Direction direction) => direction switch
    {
        Proto.Direction.A2B => Direction.A2B,
        Proto.Direction.B2A => Direction.B2A,
        _ => throw new SpqrException(Error.StateDecode)
    };

    internal static Version DecodeVersion(Proto.Version version) => version switch
    {
        Proto.Version.V0 => Version.V0,
        Proto.Version.V1 => Version.V1,
        _ => throw new SpqrException(Error.StateDecode)
    };

    internal static void WriteVarint(ulong value, List<byte> output)
    {
        while (value >= 0x80)
        {
            output.Add((byte)(value | 0x80));
            value >>= 7;
        }

        output.Add((byte)value);
    }

    internal static ulong ReadVarint(ReadOnlySpan<byte> input, ref int offset)
    {
        ulong result = 0;
        for (int i = 0; i < 10 && i < input.Length - offset; i++)
        {
            byte value = input[offset + i];
            if (i == 9 && value > 1)
                break;
            result |= (ulong)(value & 0x7F) << (7 * i);
            if ((value & 0x80) == 0)
            {
                offset += i + 1;
                return result;
            }
        }

        throw new SpqrException(Error.MsgDecode);
    }

    internal static (byte Version, ulong Epoch, uint Index, int PayloadOffset) ReadPreamble(byte[] input)
    {
        if (input.Length == 0)
            return (0, 0, 0, 0);

        int offset = 1;
        ulong epoch = ReadVarint(input, ref offset);
        if (epoch == 0)
            throw new SpqrException(Error.MsgDecode);
        ulong index = ReadVarint(input, ref offset);
        if (index > uint.MaxValue)
            throw new SpqrException(Error.MsgDecode);
        return (input[0], epoch, (uint)index, offset);
    }
}

internal enum Payload : byte
{
    None, Header, Ek, EkCt1Ack, Ct1Ack, Ct1, Ct2
}

internal readonly record struct RatchetMessage(ulong Epoch, Payload Payload, Encoding.Chunk? Chunk = null)
{
    internal byte[] Serialize(uint index)
    {
        var output = new List<byte>(40) { (byte)Version.V1 };
        Serialization.WriteVarint(Epoch, output);
        Serialization.WriteVarint(index, output);
        output.Add((byte)Payload);
        if (Chunk is { } chunk)
        {
            Serialization.WriteVarint(chunk.Index, output);
            output.AddRange(chunk.Data);
        }

        return output.ToArray();
    }

    internal static RatchetMessage Deserialize(ulong epoch, ReadOnlySpan<byte> input)
    {
        if (input.IsEmpty || input[0] > (byte)Payload.Ct2)
            throw new SpqrException(Error.MsgDecode);

        var payload = (Payload)input[0];
        if (payload is Payload.None or Payload.Ct1Ack)
            return new RatchetMessage(epoch, payload);

        int offset = 1;
        ulong index = Serialization.ReadVarint(input, ref offset);
        if (index > ushort.MaxValue || input.Length - offset < Encoding.Chunk.Size)
            throw new SpqrException(Error.MsgDecode);

        // Trailing bytes are reserved for future versions.
        return new RatchetMessage(epoch, payload, new Encoding.Chunk((ushort)index,
            input.Slice(offset, Encoding.Chunk.Size).ToArray()));
    }
}
