// Copyright 2025 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of src/chain.rs (spqr v1.7.1).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Linq;
using Google.Protobuf;
using ChainProto = LibSignal.Spqr.Proto.Chain;
using ChainParamsProto = LibSignal.Spqr.Proto.ChainParams;
using EpochProto = LibSignal.Spqr.Proto.Chain.Types.Epoch;
using DirectionProto = LibSignal.Spqr.Proto.Chain.Types.Epoch.Types.EpochDirection;

namespace LibSignal.Spqr;

internal sealed class Chain(Direction direction, ChainParamsProto parameters)
{
    private const uint MaxOutOfOrderKeysLimit = 1 << 24;
    private const int EpochsToKeepBeforeSendEpoch = 1;
    private readonly List<Link> links = [];
    private ulong currentEpoch;
    private ulong sendEpoch;
    private byte[] nextRoot = [];

    internal static ChainParamsProto EncodeParams(ChainParams parameters) => new()
    {
        MaxJump = parameters.MaxJump == ChainParams.DefaultMaxJump ? 0 : parameters.MaxJump,
        MaxOooKeys = parameters.MaxOutOfOrderKeys == ChainParams.DefaultMaxOutOfOrderKeys ? 0 : parameters.MaxOutOfOrderKeys
    };

    private static uint MaxJump(ChainParamsProto parameters) =>
        parameters.MaxJump == 0 ? ChainParams.DefaultMaxJump : parameters.MaxJump;

    private static uint MaxOutOfOrder(ChainParamsProto parameters) =>
        parameters.MaxOooKeys == 0 ? ChainParams.DefaultMaxOutOfOrderKeys : parameters.MaxOooKeys;

    private static void Validate(ChainParamsProto parameters)
    {
        if (MaxOutOfOrder(parameters) > MaxOutOfOrderKeysLimit)
            throw new SpqrException(Error.InvalidParams, detail: "max_ooo_keys too large");
    }

    private sealed record Link(EpochDirection Send, EpochDirection Recv);

    internal sealed class KeyHistory
    {
        private const int RecordSize = 36;
        private readonly List<(uint Index, byte[] Key)> entries = [];

        internal void Add(uint index, byte[] key) => entries.Add((index, key));

        internal void Clear() => entries.Clear();

        internal void Collect(uint current, uint maxOutOfOrder)
        {
            if (entries.Count < maxOutOfOrder * 11 / 10 + 1)
                return;

            uint horizon = current - Math.Min(current, maxOutOfOrder);
            int i = 0;
            while (i < entries.Count)
            {
                if (entries[i].Index < horizon)
                    Remove(i);
                else
                    i++;
            }
        }

        private void Remove(int index)
        {
            entries[index] = entries[^1];
            entries.RemoveAt(entries.Count - 1);
        }

        internal byte[] Get(uint at, uint current, uint maxOutOfOrder)
        {
            if ((ulong)at + maxOutOfOrder < current)
                throw new SpqrException(Error.KeyTrimmed, at);

            for (int i = 0; i < entries.Count; i++)
            {
                if (entries[i].Index == at)
                {
                    var key = entries[i].Key;
                    Remove(i);
                    return key;
                }
            }

            throw new SpqrException(Error.KeyAlreadyRequested, at);
        }

        internal ByteString ToProto()
        {
            var bytes = new byte[checked(entries.Count * RecordSize)];
            for (int i = 0; i < entries.Count; i++)
            {
                var (index, key) = entries[i];
                int offset = i * RecordSize;
                BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(offset), index);
                key.CopyTo(bytes, offset + sizeof(uint));
            }

            return ByteString.CopyFrom(bytes);
        }

        internal static KeyHistory FromProto(ByteString data)
        {
            if (data.Length % RecordSize != 0)
                throw new SpqrException(Error.StateDecode);

            var history = new KeyHistory();
            for (int i = 0; i < data.Length; i += RecordSize)
            {
                var record = data.Span.Slice(i, RecordSize);
                history.Add(BinaryPrimitives.ReadUInt32BigEndian(record), record[sizeof(uint)..].ToArray());
            }

            return history;
        }
    }

    internal sealed class EpochDirection(byte[] next, uint counter, KeyHistory previous)
    {
        internal uint Counter => counter;

        internal (uint Index, byte[] Key) NextKey()
        {
            if (next.Length != 32)
                throw new SpqrException(Error.StateDecode);
            if (counter == uint.MaxValue)
                throw new SpqrException(Error.KeyJump, counter, counter);

            const int HashSize = 32;
            var label = "Signal PQ Ratchet V1 Chain Next"u8;
            Span<byte> info = stackalloc byte[sizeof(uint) + label.Length];
            BinaryPrimitives.WriteUInt32BigEndian(info, ++counter);
            label.CopyTo(info[sizeof(uint)..]);
            Span<byte> output = stackalloc byte[2 * HashSize];
            Kdf.Derive(ReadOnlySpan<byte>.Empty, next, info, output);
            output[..HashSize].CopyTo(next);
            return (counter, output[HashSize..].ToArray());
        }

        internal byte[] GetKey(uint at, ChainParamsProto parameters)
        {
            uint maxOutOfOrder = MaxOutOfOrder(parameters);
            if (at < counter)
                return previous.Get(at, counter, maxOutOfOrder);
            if (at == counter)
                throw new SpqrException(Error.KeyAlreadyRequested, at);
            if (at - counter > MaxJump(parameters))
                throw new SpqrException(Error.KeyJump, counter, at);
            if (next.Length != 32)
                throw new SpqrException(Error.StateDecode);
            if (at - counter > maxOutOfOrder)
                previous.Clear();

            while (at - counter > 1)
            {
                var (index, key) = NextKey();
                if (at - counter <= maxOutOfOrder)
                    previous.Add(index, key);
            }

            previous.Collect(counter, maxOutOfOrder);
            return NextKey().Key;
        }

        internal void ClearNext() => next = [];

        internal DirectionProto ToProto() => new()
        {
            Ctr = counter,
            Next = ByteString.CopyFrom(next),
            Prev = previous.ToProto()
        };

        internal static EpochDirection FromProto(DirectionProto? proto)
        {
            if (proto is null || proto.Next.Length is not (0 or 32))
                throw new SpqrException(Error.StateDecode);
            return new EpochDirection(proto.Next.ToByteArray(), proto.Ctr, KeyHistory.FromProto(proto.Prev));
        }
    }

    internal static Chain Create(ReadOnlySpan<byte> initialKey, Direction direction, ChainParamsProto parameters)
    {
        Validate(parameters);
        var chain = new Chain(direction, parameters);
        chain.AddLink(Kdf.Derive(ReadOnlySpan<byte>.Empty, initialKey, "Signal PQ Ratchet V1 Chain  Start"u8, 96));
        return chain;
    }

    private void AddLink(byte[] material)
    {
        nextRoot = material[..32];
        var a = new EpochDirection(material[32..64], 0, new KeyHistory());
        var b = new EpochDirection(material[64..], 0, new KeyHistory());
        links.Add(direction == Direction.A2B ? new Link(a, b) : new Link(b, a));
    }

    internal void AddEpoch(EpochSecret secret)
    {
        if (currentEpoch == ulong.MaxValue)
            throw new SpqrException(Error.EpochOverflow);
        if (secret.Epoch != currentEpoch + 1)
            throw new SpqrException(Error.EpochOutOfRange, secret.Epoch);

        currentEpoch = secret.Epoch;
        AddLink(Kdf.Derive(nextRoot, secret.Secret, "Signal PQ Ratchet V1 Chain Add Epoch"u8, 96));
    }

    private int EpochIndex(ulong epoch)
    {
        if (epoch > currentEpoch || currentEpoch - epoch >= (ulong)links.Count)
            throw new SpqrException(Error.EpochOutOfRange, epoch);
        return links.Count - 1 - (int)(currentEpoch - epoch);
    }

    internal (uint Index, byte[] Key) SendKey(ulong epoch)
    {
        if (epoch < sendEpoch)
            throw new SpqrException(Error.SendKeyEpochDecreased, sendEpoch, epoch);

        int index = EpochIndex(epoch);
        if (sendEpoch != epoch)
        {
            sendEpoch = epoch;
            if (index > EpochsToKeepBeforeSendEpoch)
            {
                links.RemoveRange(0, index - EpochsToKeepBeforeSendEpoch);
                index = EpochsToKeepBeforeSendEpoch;
            }

            for (int i = 0; i < index; i++)
                links[i].Send.ClearNext();
        }

        return links[index].Send.NextKey();
    }

    internal byte[] RecvKey(ulong epoch, uint index)
    {
        int position = EpochIndex(epoch);
        if (epoch == 0 && index == 0)
        {
            ulong total = 0;
            foreach (var link in links)
                total += link.Recv.Counter;
            if (total >= MaxOutOfOrder(parameters))
                throw new SpqrException(Error.KeyTrimmed, 0);
            return [];
        }

        return links[position].Recv.GetKey(index, parameters);
    }

    internal ChainProto ToProto()
    {
        var proto = new ChainProto
        {
            Direction = (Proto.Direction)direction,
            CurrentEpoch = currentEpoch,
            NextRoot = ByteString.CopyFrom(nextRoot),
            SendEpoch = sendEpoch,
            Params = parameters
        };
        proto.Links.Add(links.Select(link => new EpochProto { Send = link.Send.ToProto(), Recv = link.Recv.ToProto() }));
        return proto;
    }

    internal static Chain FromProto(ChainProto proto)
    {
        var dir = Serialization.DecodeDirection(proto.Direction);
        var parameters = Serialization.Required(proto.Params);
        var chain = new Chain(dir, parameters)
        {
            currentEpoch = proto.CurrentEpoch,
            sendEpoch = proto.SendEpoch,
            nextRoot = proto.NextRoot.ToByteArray()
        };
        foreach (var link in proto.Links)
            chain.links.Add(new Link(EpochDirection.FromProto(link.Send), EpochDirection.FromProto(link.Recv)));
        Validate(parameters);
        return chain;
    }
}
