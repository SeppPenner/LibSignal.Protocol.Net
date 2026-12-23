// Copyright 2020-2021 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/protocol.rs (libsignal v0.110.0).

#nullable enable

using System;
using Google.Protobuf;

namespace LibSignal.Protocol;

/// <summary>Identifies the ciphertext carried by a Signal envelope.</summary>
public enum CiphertextMessageType : byte
{
    /// <summary>A regular session message.</summary>
    Whisper = 2,
    /// <summary>A session establishment message.</summary>
    PreKey = 3,
    /// <summary>A group message encrypted with a sender key.</summary>
    SenderKey = 7,
    /// <summary>Unencrypted protocol content.</summary>
    Plaintext = 8,
}

/// <summary>A Signal message with its original serialized encoding.</summary>
public abstract class CiphertextMessage
{
    private protected CiphertextMessage(byte[] serialized) => Serialized = serialized;

    internal ReadOnlyMemory<byte> Serialized { get; }

    /// <summary>Gets the message type for a Signal envelope.</summary>
    public abstract CiphertextMessageType MessageType { get; }

    /// <summary>Returns the original serialized message bytes.</summary>
    public byte[] Serialize() => Serialized.ToArray();

    /// <summary>Parses an encoded message of the envelope's specified type.</summary>
    public static CiphertextMessage Deserialize(CiphertextMessageType type, ReadOnlySpan<byte> bytes) => type switch
    {
        CiphertextMessageType.Whisper => SignalMessage.Deserialize(bytes),
        CiphertextMessageType.PreKey => PreKeySignalMessage.Deserialize(bytes),
        CiphertextMessageType.SenderKey => SenderKeyMessage.Deserialize(bytes),
        CiphertextMessageType.Plaintext => PlaintextContent.Deserialize(bytes),
        _ => throw new SignalProtocolException(SignalProtocolError.InvalidArgument, $"Unknown message type {type}."),
    };
}

internal static class MessageEncoding
{
    internal const byte CurrentVersion = 4;
    internal const byte PreKyberVersion = 3;
    internal const byte SenderKeyVersion = 3;

    internal static byte[] Serialize(IMessage message, byte version, byte current, int trailerSize = 0)
    {
        int length = message.CalculateSize();
        byte[] output = new byte[checked(1 + length + trailerSize)];
        output[0] = (byte)(((version & 0xF) << 4) | current);
        message.WriteTo(output.AsSpan(1, length));
        return output;
    }

    internal static byte ReadVersion(ReadOnlySpan<byte> bytes, int minimumSize, byte minimumVersion, byte maximumVersion)
    {
        RequireSize(bytes, minimumSize);
        byte version = (byte)(bytes[0] >> 4);
        if (version < minimumVersion)
            throw new SignalProtocolException(SignalProtocolError.LegacyCiphertextVersion, $"Legacy ciphertext version {version}.");
        if (version > maximumVersion)
            throw new SignalProtocolException(SignalProtocolError.UnrecognizedCiphertextVersion, $"Unrecognized ciphertext version {version}.");
        return version;
    }

    internal static void RequireSize(ReadOnlySpan<byte> bytes, int minimumSize)
    {
        if (bytes.Length < minimumSize)
            throw new SignalProtocolException(SignalProtocolError.CiphertextMessageTooShort,
                $"Ciphertext length {bytes.Length} is too short.");
    }
}
