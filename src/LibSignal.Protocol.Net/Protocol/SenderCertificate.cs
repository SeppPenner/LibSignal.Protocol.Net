// Copyright 2020-2022 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/sealed_sender.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using Google.Protobuf;
using LibSignal.Core;
using WireMessage = LibSignal.Protocol.Proto.SealedSender.SenderCertificate;
using Payload = LibSignal.Protocol.Proto.SealedSender.SenderCertificate.Types.Certificate;

namespace LibSignal.Protocol;

/// <summary>Certifies a sealed sender's identity key, device, identifiers and expiration.</summary>
public sealed class SenderCertificate
{
    private readonly ServerCertificate? embeddedSigner;
    private readonly uint signerId;
    private readonly byte[] serialized;
    private readonly ByteString certificate;
    private readonly ByteString signature;

    private SenderCertificate(ServerCertificate? embeddedSigner, uint signerId, PublicKey key, DeviceId deviceId,
        string senderUuid, string? senderE164, Timestamp expiration, ByteString certificate, ByteString signature,
        byte[] serialized)
    {
        this.embeddedSigner = embeddedSigner;
        this.signerId = signerId;
        Key = key;
        SenderDeviceId = deviceId;
        SenderUuid = senderUuid;
        SenderE164 = senderE164;
        Expiration = expiration;
        this.certificate = certificate;
        this.signature = signature;
        this.serialized = serialized;
    }

    /// <summary>Gets the certified sender identity key.</summary>
    public PublicKey Key { get; }

    /// <summary>Gets the sender's device identifier.</summary>
    public DeviceId SenderDeviceId { get; }

    /// <summary>Gets the sender's UUID string.</summary>
    public string SenderUuid { get; }

    /// <summary>Gets the sender's optional E.164 phone number.</summary>
    public string? SenderE164 { get; }

    /// <summary>Gets the last timestamp at which the certificate is valid.</summary>
    public Timestamp Expiration { get; }

    /// <summary>Gets the embedded server certificate or resolves its ID to a known server certificate.</summary>
    public ServerCertificate Signer => embeddedSigner ?? KnownServerCertificates.Resolve(signerId);

    /// <summary>Returns the original certificate envelope.</summary>
    public byte[] Serialize() => (byte[])serialized.Clone();

    internal ByteString SerializedBytes => ByteString.CopyFrom(serialized);

    /// <summary>Returns the original signed certificate bytes.</summary>
    public byte[] GetCertificate() => certificate.ToByteArray();

    /// <summary>Returns the server's signature.</summary>
    public byte[] GetSignature() => signature.ToByteArray();

    /// <summary>Issues a sender certificate using the given server signing key.</summary>
    public static SenderCertificate Create(string senderUuid, string? senderE164, PublicKey key, DeviceId senderDeviceId,
        Timestamp expiration, ServerCertificate signer, PrivateKey signerKey, RandomNumberGenerator? random = null)
    {
        if (senderDeviceId.Value == 0)
            throw new ArgumentOutOfRangeException(nameof(senderDeviceId));
        var payload = new Payload
        {
            UuidString = senderUuid,
            SenderDevice = senderDeviceId.Value,
            Expires = expiration.EpochMilliseconds,
            IdentityKey = ByteString.CopyFrom(key.Serialize()),
            Certificate_ = ByteString.CopyFrom(signer.Serialize()),
        };
        if (senderE164 is not null)
            payload.SenderE164 = senderE164;

        ByteString certificate = payload.ToByteString();
        var signature = ByteString.CopyFrom(signerKey.CalculateSignature(certificate.Memory, random));
        return new(signer, signer.KeyId, key, senderDeviceId, senderUuid, senderE164, expiration, certificate, signature,
            new WireMessage { Certificate = certificate, Signature = signature }.ToByteArray());
    }

    /// <summary>Reads a sender certificate, preserving its original wire encoding.</summary>
    public static SenderCertificate Deserialize(ReadOnlySpan<byte> data)
    {
        var envelope = SignalProtocolException.Parse(WireMessage.Parser, data);
        if (!envelope.HasCertificate || !envelope.HasSignature)
            throw SignalProtocolException.InvalidProtobuf();
        var payload = SignalProtocolException.Parse(Payload.Parser, envelope.Certificate.Span);
        if (!payload.HasSenderDevice || payload.SenderDevice is < 1 or > 127 || !payload.HasExpires)
            throw SignalProtocolException.InvalidProtobuf();

        ServerCertificate? signer = payload.SignerCase switch
        {
            Payload.SignerOneofCase.Certificate_ => ServerCertificate.Deserialize(payload.Certificate_.Span),
            Payload.SignerOneofCase.Id => null,
            _ => throw SignalProtocolException.InvalidProtobuf(),
        };
        string uuid = payload.SenderUuidCase switch
        {
            Payload.SenderUuidOneofCase.UuidString => payload.UuidString,
            Payload.SenderUuidOneofCase.UuidBytes when payload.UuidBytes.Length == 16 =>
                new Guid(payload.UuidBytes.Span, bigEndian: true).ToString("D"),
            _ => throw SignalProtocolException.InvalidProtobuf(),
        };
        if (!payload.HasIdentityKey)
            throw SignalProtocolException.InvalidProtobuf();
        var key = SignalProtocolException.ReadPublicKey(payload.IdentityKey.Span);
        return new(signer, payload.Id, key, new DeviceId((int)payload.SenderDevice), uuid,
            payload.HasSenderE164 ? payload.SenderE164 : null, new Timestamp(payload.Expires),
            envelope.Certificate, envelope.Signature, data.ToArray());
    }

    /// <summary>Verifies the certificate chain and checks expiration at the supplied time.</summary>
    public bool Validate(PublicKey trustRoot, Timestamp validationTime) => ValidateWithTrustRoots([trustRoot], validationTime);

    /// <summary>Checks every supplied root and verifies the certificate if any root authenticates the signer.</summary>
    public bool ValidateWithTrustRoots(IReadOnlyList<PublicKey> trustRoots, Timestamp validationTime)
    {
        var signer = Signer;
        bool anyValid = false;
        foreach (PublicKey root in trustRoots)
            anyValid |= signer.Validate(root);
        return anyValid && signer.PublicKey.VerifySignature(certificate.Memory, signature.Span) &&
            validationTime.EpochMilliseconds <= Expiration.EpochMilliseconds;
    }
}
