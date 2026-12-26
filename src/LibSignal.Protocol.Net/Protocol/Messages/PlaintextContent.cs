// Copyright 2020-2021 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/protocol.rs (libsignal v0.110.0).

#nullable enable

using System;
using Google.Protobuf;
using LibSignal.Core;
using ServiceProto = LibSignal.Protocol.Proto.Service;

namespace LibSignal.Protocol;

/// <summary>Plaintext protocol content used to report a decryption failure.</summary>
public sealed class PlaintextContent : CiphertextMessage
{
    private const byte Identifier = 0xC0;
    private const byte PaddingBoundary = 0x80;

    private PlaintextContent(byte[] serialized) : base(serialized) { }

    /// <inheritdoc/>
    public override CiphertextMessageType MessageType => CiphertextMessageType.Plaintext;

    /// <summary>Gets the encoded service content and padding boundary.</summary>
    public ReadOnlyMemory<byte> Body => Serialized[1..];

    /// <summary>Wraps a decryption error report in plaintext service content.</summary>
    public static PlaintextContent FromDecryptionError(DecryptionErrorMessage message)
    {
        var content = new ServiceProto.Content { DecryptionErrorMessage = ByteString.CopyFrom(message.Serialize()) };
        return new([Identifier, .. content.ToByteArray(), PaddingBoundary]);
    }

    /// <summary>Reads plaintext content after checking the format identifier.</summary>
    public static PlaintextContent Deserialize(ReadOnlySpan<byte> bytes)
    {
        MessageEncoding.RequireSize(bytes, 1);
        if (bytes[0] != Identifier)
            throw new SignalProtocolException(SignalProtocolError.UnrecognizedMessageVersion,
                $"Unrecognized plaintext format {bytes[0]}.");
        return new(bytes.ToArray());
    }

    /// <summary>Extracts a decryption error report from a padded plaintext content body.</summary>
    public static DecryptionErrorMessage ExtractDecryptionError(ReadOnlySpan<byte> body)
    {
        if (body.IsEmpty || body[^1] != PaddingBoundary)
            throw SignalProtocolException.InvalidProtobuf();
        var content = SignalProtocolException.Parse(ServiceProto.Content.Parser, body[..^1]);
        if (!content.HasDecryptionErrorMessage)
            throw new SignalProtocolException(SignalProtocolError.InvalidArgument,
                "Content does not contain DecryptionErrorMessage.");
        return DecryptionErrorMessage.Deserialize(content.DecryptionErrorMessage.Span);
    }
}

/// <summary>A report that an encrypted message failed to decrypt.</summary>
public sealed class DecryptionErrorMessage
{
    private readonly byte[] serialized;

    private DecryptionErrorMessage(PublicKey? ratchetKey, Timestamp timestamp, uint deviceId, byte[] bytes)
    {
        RatchetKey = ratchetKey;
        Timestamp = timestamp;
        DeviceId = deviceId;
        serialized = bytes;
    }

    /// <summary>Gets the original ratchet key for an individual message.</summary>
    public PublicKey? RatchetKey { get; }

    /// <summary>Gets the timestamp of the message that could not be decrypted.</summary>
    public Timestamp Timestamp { get; }

    /// <summary>Gets the original sender's device number.</summary>
    public uint DeviceId { get; }

    /// <summary>Returns the encoded decryption error report.</summary>
    public byte[] Serialize() => (byte[])serialized.Clone();

    /// <summary>Creates an error report for the given encrypted message.</summary>
    public static DecryptionErrorMessage ForOriginal(ReadOnlySpan<byte> bytes, CiphertextMessageType type,
        Timestamp timestamp, uint senderDeviceId)
    {
        PublicKey? ratchetKey = type switch
        {
            CiphertextMessageType.Whisper => SignalMessage.Deserialize(bytes).SenderRatchetKey,
            CiphertextMessageType.PreKey => PreKeySignalMessage.Deserialize(bytes).Message.SenderRatchetKey,
            CiphertextMessageType.SenderKey => null,
            _ => throw new SignalProtocolException(SignalProtocolError.InvalidArgument,
                "A decryption error requires an encrypted message."),
        };
        var message = new ServiceProto.DecryptionErrorMessage
        {
            Timestamp = timestamp.EpochMilliseconds,
            DeviceId = senderDeviceId,
        };
        if (ratchetKey is not null)
            message.RatchetKey = ByteString.CopyFrom(ratchetKey.Serialize());
        return new(ratchetKey, timestamp, senderDeviceId, message.ToByteArray());
    }

    /// <summary>Reads an encoded decryption error report.</summary>
    public static DecryptionErrorMessage Deserialize(ReadOnlySpan<byte> bytes)
    {
        var message = SignalProtocolException.Parse(ServiceProto.DecryptionErrorMessage.Parser, bytes);
        if (!message.HasTimestamp)
            throw SignalProtocolException.InvalidProtobuf();
        PublicKey? ratchetKey = message.HasRatchetKey ? SignalProtocolException.ReadPublicKey(message.RatchetKey.Span) : null;
        return new(ratchetKey, new Timestamp(message.Timestamp), message.DeviceId, bytes.ToArray());
    }
}
