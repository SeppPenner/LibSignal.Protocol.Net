// Copyright 2020-2021 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/protocol.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using Google.Protobuf;
using LibSignal.Core;
using Wire = LibSignal.Protocol.Proto.Wire;

namespace LibSignal.Protocol;

/// <summary>An authenticated Double Ratchet message and its optional post-quantum ratchet payload.</summary>
public sealed class SignalMessage : CiphertextMessage
{
    private const int MacSize = 8;
    private readonly Wire.SignalMessage message;

    private SignalMessage(byte version, Wire.SignalMessage message, PublicKey ratchetKey, byte[] serialized)
        : base(serialized)
    {
        MessageVersion = version;
        this.message = message;
        SenderRatchetKey = ratchetKey;
    }

    /// <inheritdoc/>
    public override CiphertextMessageType MessageType => CiphertextMessageType.Whisper;

    /// <summary>Gets the message's session protocol version.</summary>
    public byte MessageVersion { get; }

    /// <summary>Gets the sender's ratchet key.</summary>
    public PublicKey SenderRatchetKey { get; }

    /// <summary>Gets the message number in the current chain.</summary>
    public uint Counter => message.Counter;

    /// <summary>Gets the message number from the previous sending chain.</summary>
    public uint PreviousCounter => message.PreviousCounter;

    /// <summary>Gets the message ciphertext.</summary>
    public ReadOnlyMemory<byte> Body => message.Ciphertext.Memory;

    /// <summary>Gets the optional serialized SPQR message.</summary>
    public ReadOnlyMemory<byte> PqRatchet => message.PqRatchet.Memory;

    /// <summary>Creates a message and authenticates its encoding with the session MAC key.</summary>
    public static SignalMessage Create(byte version, ReadOnlySpan<byte> macKey,
        (ProtocolAddress Sender, ProtocolAddress Recipient)? addresses, PublicKey senderRatchetKey,
        uint counter, uint previousCounter, ReadOnlySpan<byte> ciphertext, IdentityKey senderIdentity,
        IdentityKey receiverIdentity, ReadOnlySpan<byte> pqRatchet)
    {
        var message = new Wire.SignalMessage
        {
            RatchetKey = ByteString.CopyFrom(senderRatchetKey.Serialize()),
            Counter = counter,
            PreviousCounter = previousCounter,
            Ciphertext = ByteString.CopyFrom(ciphertext),
        };
        if (!pqRatchet.IsEmpty)
            message.PqRatchet = ByteString.CopyFrom(pqRatchet);
        if (addresses is { } pair && SerializeAddresses(pair.Sender, pair.Recipient) is byte[] encoded)
            message.Addresses = ByteString.CopyFrom(encoded);

        byte[] serialized = MessageEncoding.Serialize(message, version, MessageEncoding.CurrentVersion, MacSize);
        byte[] mac = ComputeMac(senderIdentity, receiverIdentity, macKey, serialized.AsSpan(0, serialized.Length - MacSize));
        mac.AsSpan(0, MacSize).CopyTo(serialized.AsSpan(serialized.Length - MacSize));
        return new(version, message, senderRatchetKey, serialized);
    }

    /// <summary>Parses a serialized message, retaining its original authentication bytes.</summary>
    public static SignalMessage Deserialize(ReadOnlySpan<byte> bytes)
    {
        byte version = MessageEncoding.ReadVersion(bytes, 1 + MacSize, MessageEncoding.PreKyberVersion,
            MessageEncoding.CurrentVersion);
        var message = SignalProtocolException.Parse(Wire.SignalMessage.Parser, bytes[1..^MacSize]);
        if (!message.HasRatchetKey)
            throw SignalProtocolException.InvalidProtobuf();
        PublicKey ratchetKey = SignalProtocolException.ReadPublicKey(message.RatchetKey.Span);
        if (!message.HasCounter || !message.HasCiphertext)
            throw SignalProtocolException.InvalidProtobuf();
        return new(version, message, ratchetKey, bytes.ToArray());
    }

    /// <summary>Verifies the MAC and, when included, the sender and recipient addresses.</summary>
    public bool VerifyMacWithAddresses(ProtocolAddress sender, ProtocolAddress recipient, IdentityKey senderIdentity,
        IdentityKey receiverIdentity, ReadOnlySpan<byte> macKey)
    {
        if (!VerifyMac(senderIdentity, receiverIdentity, macKey))
            return false;
        if (!message.HasAddresses)
            return true;
        return SerializeAddresses(sender, recipient) is byte[] expected &&
            CryptographicOperations.FixedTimeEquals(expected, message.Addresses.Span);
    }

    internal bool VerifyMac(IdentityKey sender, IdentityKey receiver, ReadOnlySpan<byte> macKey)
    {
        var bytes = Serialized.Span;
        byte[] mac = ComputeMac(sender, receiver, macKey, bytes[..^MacSize]);
        return CryptographicOperations.FixedTimeEquals(mac.AsSpan(0, MacSize), bytes[^MacSize..]);
    }

    private static byte[] ComputeMac(IdentityKey sender, IdentityKey receiver, ReadOnlySpan<byte> key, ReadOnlySpan<byte> bytes)
    {
        if (key.Length != 32)
            throw new SignalProtocolException(SignalProtocolError.InvalidMacKeyLength, $"Invalid MAC key length {key.Length}.");
        using var mac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key);
        mac.AppendData(sender.Serialize());
        mac.AppendData(receiver.Serialize());
        mac.AppendData(bytes);
        return mac.GetHashAndReset();
    }

    private static byte[]? SerializeAddresses(ProtocolAddress sender, ProtocolAddress recipient)
    {
        if (ServiceId.Parse(sender.Name) is not ServiceId senderId || ServiceId.Parse(recipient.Name) is not ServiceId recipientId)
            return null;
        return [.. senderId.ToFixedWidthBinary(), sender.DeviceId.Value,
            .. recipientId.ToFixedWidthBinary(), recipient.DeviceId.Value];
    }
}
