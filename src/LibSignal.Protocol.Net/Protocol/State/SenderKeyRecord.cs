// Copyright 2020-2023 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/sender_keys.rs (libsignal v0.110.0).

#nullable enable

using System;
using Google.Protobuf;
using LibSignal.Protocol.Proto.Storage;

namespace LibSignal.Protocol;

/// <summary>The sender key states for one sender and distribution UUID.</summary>
public sealed class SenderKeyRecord
{
    /// <summary>Creates an empty sender key record.</summary>
    public SenderKeyRecord() : this(new SenderKeyRecordStructure()) { }

    private SenderKeyRecord(SenderKeyRecordStructure structure) => Structure = structure;

    internal SenderKeyRecordStructure Structure { get; }

    /// <summary>Returns the libsignal sender key storage encoding.</summary>
    public byte[] Serialize() => Structure.ToByteArray();

    /// <summary>Reads a sender key record from libsignal storage format.</summary>
    public static SenderKeyRecord Deserialize(ReadOnlySpan<byte> bytes) =>
        new(SignalProtocolException.Parse(SenderKeyRecordStructure.Parser, bytes));

    internal SenderKeyRecord Clone() => new(Structure.Clone());
}
