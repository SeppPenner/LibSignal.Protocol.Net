// Copyright 2020-2022 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/sealed_sender.rs (libsignal v0.110.0).

#nullable enable

using System;
using Google.Protobuf;
using WireMessage = LibSignal.Protocol.Proto.SealedSender.UnidentifiedSenderMessage.Types.Message;
using ProtoType = LibSignal.Protocol.Proto.SealedSender.UnidentifiedSenderMessage.Types.Message.Types.Type;

namespace LibSignal.Protocol;

/// <summary>Hints how a recipient should handle a failure to decrypt the inner message.</summary>
public enum ContentHint : uint
{
    /// <summary>Shows an error immediately because a resend is unavailable.</summary>
    Default = 0,
    /// <summary>Allows the recipient to wait for a resend before showing an error.</summary>
    Resendable = 1,
    /// <summary>Suppresses the error for implicit content such as a receipt.</summary>
    Implicit = 2,
}

/// <summary>The authenticated inner content of a sealed sender envelope.</summary>
public sealed class UnidentifiedSenderMessageContent
{
    private readonly byte[] serialized;
    private readonly ByteString contents;
    private readonly ByteString? groupId;

    private UnidentifiedSenderMessageContent(CiphertextMessageType messageType, SenderCertificate sender,
        ByteString contents, ContentHint contentHint, ByteString? groupId, byte[] serialized)
    {
        MessageType = messageType;
        SenderCertificate = sender;
        this.contents = contents;
        ContentHint = contentHint;
        this.groupId = groupId;
        this.serialized = serialized;
    }

    /// <summary>Gets the type of the enclosed Signal message.</summary>
    public CiphertextMessageType MessageType { get; }

    /// <summary>Gets the certificate identifying the sender.</summary>
    public SenderCertificate SenderCertificate { get; }

    /// <summary>Gets the content hint, including any unrecognized numeric value.</summary>
    public ContentHint ContentHint { get; }

    /// <summary>Returns the enclosed Signal message bytes.</summary>
    public byte[] GetContents() => contents.ToByteArray();

    /// <summary>Returns the optional group ID.</summary>
    public byte[]? GetGroupId() => groupId?.ToByteArray();

    /// <summary>Returns the original serialized content.</summary>
    public byte[] Serialize() => (byte[])serialized.Clone();

    internal ReadOnlySpan<byte> SerializedBytes => serialized;
    internal ReadOnlySpan<byte> Contents => contents.Span;

    /// <summary>Wraps a serialized Signal message with its sender certificate and optional delivery metadata.</summary>
    public static UnidentifiedSenderMessageContent Create(CiphertextMessage message, SenderCertificate sender,
        ContentHint contentHint = ContentHint.Default, byte[]? groupId = null) =>
        Create(message.MessageType, sender, message.Serialized.Span, contentHint, groupId);

    /// <summary>Wraps the supplied content bytes using the specified Signal message type.</summary>
    public static UnidentifiedSenderMessageContent Create(CiphertextMessageType messageType, SenderCertificate sender,
        ReadOnlySpan<byte> contents, ContentHint contentHint = ContentHint.Default, byte[]? groupId = null)
    {
        var payload = new WireMessage
        {
            Type = messageType switch
            {
                CiphertextMessageType.PreKey => ProtoType.PrekeyMessage,
                CiphertextMessageType.Whisper => ProtoType.Message,
                CiphertextMessageType.SenderKey => ProtoType.SenderkeyMessage,
                CiphertextMessageType.Plaintext => ProtoType.PlaintextContent,
                _ => throw new SignalProtocolException(SignalProtocolError.InvalidArgument, $"Unknown message type {messageType}."),
            },
            SenderCertificate = sender.SerializedBytes,
            Content = ByteString.CopyFrom(contents),
        };
        if (contentHint != ContentHint.Default)
            payload.ContentHint = (WireMessage.Types.ContentHint)unchecked((int)contentHint);
        ByteString? group = groupId is null ? null : ByteString.CopyFrom(groupId);
        if (group is { IsEmpty: false })
            payload.GroupId = group;
        return new(messageType, sender, payload.Content, contentHint, group, payload.ToByteArray());
    }

    /// <summary>Reads sealed sender content, preserving the original wire encoding.</summary>
    public static UnidentifiedSenderMessageContent Deserialize(ReadOnlySpan<byte> data)
    {
        var payload = SignalProtocolException.Parse(WireMessage.Parser, data);
        if (!payload.HasType || !payload.HasSenderCertificate || !payload.HasContent)
            throw SignalProtocolException.InvalidProtobuf();
        CiphertextMessageType messageType = payload.Type switch
        {
            ProtoType.PrekeyMessage => CiphertextMessageType.PreKey,
            ProtoType.Message => CiphertextMessageType.Whisper,
            ProtoType.SenderkeyMessage => CiphertextMessageType.SenderKey,
            ProtoType.PlaintextContent => CiphertextMessageType.Plaintext,
            _ => throw SignalProtocolException.InvalidProtobuf(),
        };
        return new(messageType, SenderCertificate.Deserialize(payload.SenderCertificate.Span), payload.Content,
            payload.HasContentHint ? (ContentHint)unchecked((uint)payload.ContentHint) : ContentHint.Default,
            payload.HasGroupId ? payload.GroupId : null, data.ToArray());
    }
}
