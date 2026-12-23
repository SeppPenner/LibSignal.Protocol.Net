// Copyright 2020-2022 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/sealed_sender.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using Google.Protobuf;
using LibSignal.Core;
using WireMessage = LibSignal.Protocol.Proto.SealedSender.ServerCertificate;

namespace LibSignal.Protocol;

/// <summary>Certifies a server's signing key under a sealed sender trust root.</summary>
public sealed class ServerCertificate
{
    private const uint RevokedTestCertificateId = 0xDEADC357;
    private readonly byte[] serialized;
    private readonly ByteString certificate;
    private readonly ByteString signature;

    private ServerCertificate(uint keyId, PublicKey publicKey, ByteString certificate, ByteString signature,
        byte[] serialized)
    {
        KeyId = keyId;
        PublicKey = publicKey;
        this.certificate = certificate;
        this.signature = signature;
        this.serialized = serialized;
    }

    /// <summary>Gets the server signing key identifier.</summary>
    public uint KeyId { get; }

    /// <summary>Gets the certified server signing key.</summary>
    public PublicKey PublicKey { get; }

    /// <summary>Returns the original certificate envelope.</summary>
    public byte[] Serialize() => (byte[])serialized.Clone();

    /// <summary>Returns the original signed certificate bytes.</summary>
    public byte[] GetCertificate() => certificate.ToByteArray();

    /// <summary>Returns the trust root signature.</summary>
    public byte[] GetSignature() => signature.ToByteArray();

    /// <summary>Issues a server certificate signed by the given trust root.</summary>
    public static ServerCertificate Create(uint keyId, PublicKey publicKey, PrivateKey trustRoot,
        RandomNumberGenerator? random = null)
    {
        var certificate = new WireMessage.Types.Certificate
        {
            Id = keyId,
            Key = ByteString.CopyFrom(publicKey.Serialize()),
        }.ToByteString();
        var signature = ByteString.CopyFrom(trustRoot.CalculateSignature(certificate.Memory, random));
        return new(keyId, publicKey, certificate, signature,
            new WireMessage { Certificate = certificate, Signature = signature }.ToByteArray());
    }

    /// <summary>Reads a server certificate, preserving its original wire encoding.</summary>
    public static ServerCertificate Deserialize(ReadOnlySpan<byte> data)
    {
        var envelope = SignalProtocolException.Parse(WireMessage.Parser, data);
        if (!envelope.HasCertificate || !envelope.HasSignature)
            throw SignalProtocolException.InvalidProtobuf();
        var payload = SignalProtocolException.Parse(WireMessage.Types.Certificate.Parser, envelope.Certificate.Span);
        if (!payload.HasKey)
            throw SignalProtocolException.InvalidProtobuf();
        PublicKey key = SignalProtocolException.ReadPublicKey(payload.Key.Span);
        if (!payload.HasId)
            throw SignalProtocolException.InvalidProtobuf();
        return new(payload.Id, key, envelope.Certificate, envelope.Signature, data.ToArray());
    }

    /// <summary>Checks revocation and verifies the certificate signature against the supplied trust root.</summary>
    public bool Validate(PublicKey trustRoot) =>
        KeyId != RevokedTestCertificateId && trustRoot.VerifySignature(certificate.Memory, signature.Span);
}
