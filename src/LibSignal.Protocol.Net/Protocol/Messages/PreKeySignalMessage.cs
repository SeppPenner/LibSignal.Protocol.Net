// Copyright 2020-2021 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/protocol.rs (libsignal v0.110.0).

#nullable enable

using System;
using Google.Protobuf;
using LibSignal.Core;
using Wire = LibSignal.Protocol.Proto.Wire;

namespace LibSignal.Protocol;

/// <summary>The KEM ciphertext and key identifier sent during session establishment.</summary>
public sealed class KyberPayload
{
    /// <summary>Creates a payload for the specified Kyber prekey.</summary>
    public KyberPayload(uint preKeyId, ReadOnlySpan<byte> ciphertext)
    {
        PreKeyId = preKeyId;
        Ciphertext = ciphertext.ToArray();
    }

    /// <summary>Gets the recipient's Kyber prekey identifier.</summary>
    public uint PreKeyId { get; }

    /// <summary>Gets the typed KEM ciphertext.</summary>
    public ReadOnlyMemory<byte> Ciphertext { get; }
}

/// <summary>A Signal session message with PQXDH establishment data.</summary>
public sealed class PreKeySignalMessage : CiphertextMessage
{
    private readonly Wire.PreKeySignalMessage message;

    private PreKeySignalMessage(byte version, Wire.PreKeySignalMessage message, PublicKey baseKey,
        IdentityKey identityKey, SignalMessage innerMessage, byte[] serialized) : base(serialized)
    {
        MessageVersion = version;
        this.message = message;
        BaseKey = baseKey;
        IdentityKey = identityKey;
        Message = innerMessage;
    }

    /// <inheritdoc/>
    public override CiphertextMessageType MessageType => CiphertextMessageType.PreKey;

    /// <summary>Gets the protocol version of the prekey message.</summary>
    public byte MessageVersion { get; }

    /// <summary>Gets the sender's registration identifier.</summary>
    public uint RegistrationId => message.RegistrationId;

    /// <summary>Gets the optional one-time prekey identifier.</summary>
    public uint? PreKeyId => message.HasPreKeyId ? message.PreKeyId : null;

    /// <summary>Gets the signed prekey identifier.</summary>
    public uint SignedPreKeyId => message.SignedPreKeyId;

    /// <summary>Gets the optional Kyber prekey identifier.</summary>
    public uint? KyberPreKeyId => message.HasKyberPreKeyId ? message.KyberPreKeyId : null;

    /// <summary>Gets the optional typed KEM ciphertext.</summary>
    public ReadOnlyMemory<byte>? KyberCiphertext => message.HasKyberCiphertext ? message.KyberCiphertext.Memory : null;

    /// <summary>Gets the sender's ephemeral base public key.</summary>
    public PublicKey BaseKey { get; }

    /// <summary>Gets the sender's public identity.</summary>
    public IdentityKey IdentityKey { get; }

    /// <summary>Gets the enclosed ratchet message.</summary>
    public SignalMessage Message { get; }

    /// <summary>Creates a prekey message for the specified session establishment data.</summary>
    public static PreKeySignalMessage Create(byte version, uint registrationId, uint? preKeyId, uint signedPreKeyId,
        KyberPayload? kyberPayload, PublicKey baseKey, IdentityKey identityKey, SignalMessage message)
    {
        var encoded = new Wire.PreKeySignalMessage
        {
            RegistrationId = registrationId,
            SignedPreKeyId = signedPreKeyId,
            BaseKey = ByteString.CopyFrom(baseKey.Serialize()),
            IdentityKey = ByteString.CopyFrom(identityKey.Serialize()),
            Message = ByteString.CopyFrom(message.Serialized.Span),
        };
        if (preKeyId is uint id)
            encoded.PreKeyId = id;
        if (kyberPayload is not null)
        {
            encoded.KyberPreKeyId = kyberPayload.PreKeyId;
            encoded.KyberCiphertext = ByteString.CopyFrom(kyberPayload.Ciphertext.Span);
        }
        byte[] bytes = MessageEncoding.Serialize(encoded, version, MessageEncoding.CurrentVersion);
        return new(version, encoded, baseKey, identityKey, message, bytes);
    }

    /// <summary>Deserializes a prekey message and checks its version and required fields.</summary>
    public static PreKeySignalMessage Deserialize(ReadOnlySpan<byte> bytes)
    {
        byte version = MessageEncoding.ReadVersion(bytes, 1, MessageEncoding.PreKyberVersion, MessageEncoding.CurrentVersion);
        var message = SignalProtocolException.Parse(Wire.PreKeySignalMessage.Parser, bytes[1..]);
        if (!message.HasBaseKey || !message.HasIdentityKey || !message.HasMessage || !message.HasSignedPreKeyId)
            throw SignalProtocolException.InvalidProtobuf();
        var baseKey = SignalProtocolException.ReadPublicKey(message.BaseKey.Span);
        if (message.HasKyberPreKeyId != message.HasKyberCiphertext)
            throw new SignalProtocolException(SignalProtocolError.InvalidMessage,
                "The prekey message must include both Kyber fields or neither.");
        if (!message.HasKyberPreKeyId && version > MessageEncoding.PreKyberVersion)
            throw new SignalProtocolException(SignalProtocolError.InvalidMessage,
                "The prekey message must include a Kyber prekey for this session version.");
        return new(version, message, baseKey, IdentityKey.Deserialize(message.IdentityKey.Span),
            SignalMessage.Deserialize(message.Message.Span), bytes.ToArray());
    }
}
