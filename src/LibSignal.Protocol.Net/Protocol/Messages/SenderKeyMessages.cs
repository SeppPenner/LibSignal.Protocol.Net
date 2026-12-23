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

/// <summary>A signed group message associated with a sender key distribution UUID.</summary>
public sealed class SenderKeyMessage : CiphertextMessage
{
    private const int SignatureSize = 64;
    private readonly Wire.SenderKeyMessage message;

    private SenderKeyMessage(byte version, Wire.SenderKeyMessage message, Guid distributionId, byte[] serialized)
        : base(serialized)
    {
        MessageVersion = version;
        this.message = message;
        DistributionId = distributionId;
    }

    /// <inheritdoc/>
    public override CiphertextMessageType MessageType => CiphertextMessageType.SenderKey;

    /// <summary>Gets the sender key message version.</summary>
    public byte MessageVersion { get; }

    /// <summary>Gets the distribution UUID.</summary>
    public Guid DistributionId { get; }

    /// <summary>Gets the sender chain identifier.</summary>
    public uint ChainId => message.ChainId;

    /// <summary>Gets the iteration of the sender chain.</summary>
    public uint Iteration => message.Iteration;

    /// <summary>Gets the encrypted group message body.</summary>
    public ReadOnlyMemory<byte> Ciphertext => message.Ciphertext.Memory;

    /// <summary>Creates and signs a group message.</summary>
    public static SenderKeyMessage Create(byte version, Guid distributionId, uint chainId, uint iteration,
        ReadOnlySpan<byte> ciphertext, PrivateKey signingKey, RandomNumberGenerator? random = null)
    {
        var message = new Wire.SenderKeyMessage
        {
            DistributionUuid = ByteString.CopyFrom(distributionId.ToByteArray(bigEndian: true)),
            ChainId = chainId,
            Iteration = iteration,
            Ciphertext = ByteString.CopyFrom(ciphertext),
        };
        byte[] bytes = MessageEncoding.Serialize(message, version, MessageEncoding.SenderKeyVersion, SignatureSize);
        signingKey.CalculateSignature(bytes.AsMemory(0, bytes.Length - SignatureSize), random)
            .CopyTo(bytes, bytes.Length - SignatureSize);
        return new(MessageEncoding.SenderKeyVersion, message, distributionId, bytes);
    }

    /// <summary>Verifies the signature with a distributed public signing key.</summary>
    public bool VerifySignature(PublicKey signingKey) =>
        signingKey.VerifySignature(Serialized[..^SignatureSize], Serialized.Span[^SignatureSize..]);

    /// <summary>Reads a serialized group message.</summary>
    public static SenderKeyMessage Deserialize(ReadOnlySpan<byte> bytes)
    {
        byte version = MessageEncoding.ReadVersion(bytes, 1 + SignatureSize,
            MessageEncoding.SenderKeyVersion, MessageEncoding.SenderKeyVersion);
        var message = SignalProtocolException.Parse(Wire.SenderKeyMessage.Parser, bytes[1..^SignatureSize]);
        if (message.DistributionUuid.Length != 16 || !message.HasChainId || !message.HasIteration || !message.HasCiphertext)
            throw SignalProtocolException.InvalidProtobuf();
        return new(version, message, new Guid(message.DistributionUuid.Span, bigEndian: true), bytes.ToArray());
    }
}

/// <summary>Distributes an initial sender chain and public signing key for group messages.</summary>
public sealed class SenderKeyDistributionMessage
{
    private readonly Wire.SenderKeyDistributionMessage message;
    private readonly byte[] serialized;

    private SenderKeyDistributionMessage(byte version, Wire.SenderKeyDistributionMessage message, Guid distributionId,
        PublicKey signingKey, byte[] bytes)
    {
        MessageVersion = version;
        this.message = message;
        DistributionId = distributionId;
        SigningKey = signingKey;
        serialized = bytes;
    }

    /// <summary>Gets the sender key message version.</summary>
    public byte MessageVersion { get; }

    /// <summary>Gets the distribution UUID.</summary>
    public Guid DistributionId { get; }

    /// <summary>Gets the sender chain identifier.</summary>
    public uint ChainId => message.ChainId;

    /// <summary>Gets the iteration from which the recipient can decrypt.</summary>
    public uint Iteration => message.Iteration;

    /// <summary>Gets the seed of the sender chain at that iteration.</summary>
    public ReadOnlyMemory<byte> ChainKey => message.ChainKey.Memory;

    /// <summary>Gets the public key for verifying group messages.</summary>
    public PublicKey SigningKey { get; }

    /// <summary>Returns the original bytes of the distribution message.</summary>
    public byte[] Serialize() => (byte[])serialized.Clone();

    /// <summary>Creates a distribution message.</summary>
    public static SenderKeyDistributionMessage Create(byte version, Guid distributionId, uint chainId, uint iteration,
        ReadOnlySpan<byte> chainKey, PublicKey signingKey)
    {
        var message = new Wire.SenderKeyDistributionMessage
        {
            DistributionUuid = ByteString.CopyFrom(distributionId.ToByteArray(bigEndian: true)),
            ChainId = chainId,
            Iteration = iteration,
            ChainKey = ByteString.CopyFrom(chainKey),
            SigningKey = ByteString.CopyFrom(signingKey.Serialize()),
        };
        return new(version, message, distributionId, signingKey,
            MessageEncoding.Serialize(message, version, MessageEncoding.SenderKeyVersion));
    }

    /// <summary>Reads a serialized distribution message.</summary>
    public static SenderKeyDistributionMessage Deserialize(ReadOnlySpan<byte> bytes)
    {
        byte version = MessageEncoding.ReadVersion(bytes, 65, MessageEncoding.SenderKeyVersion,
            MessageEncoding.SenderKeyVersion);
        var message = SignalProtocolException.Parse(Wire.SenderKeyDistributionMessage.Parser, bytes[1..]);
        if (message.DistributionUuid.Length != 16 || !message.HasChainId || !message.HasIteration ||
            message.ChainKey.Length != 32 || message.SigningKey.Length != 33)
            throw SignalProtocolException.InvalidProtobuf();
        return new(version, message, new Guid(message.DistributionUuid.Span, bigEndian: true),
            SignalProtocolException.ReadPublicKey(message.SigningKey.Span), bytes.ToArray());
    }
}
