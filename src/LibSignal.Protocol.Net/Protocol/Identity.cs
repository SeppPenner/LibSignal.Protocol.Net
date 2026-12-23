// Copyright 2020-2022 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/identity_key.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Protocol.Proto.Storage;

namespace LibSignal.Protocol;

/// <summary>The public identity key of a Signal user.</summary>
/// <param name="PublicKey">The underlying Curve25519 public key.</param>
public sealed record IdentityKey(PublicKey PublicKey)
{
    internal static readonly byte[] AlternateIdentityDomain = Convert.FromHexString(
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF");
    internal static readonly byte[] AlternateIdentityPurpose = "Signal_PNI_Signature"u8.ToArray();

    /// <summary>Returns the typed public key encoding of this identity.</summary>
    public byte[] Serialize() => PublicKey.Serialize();

    /// <summary>Reads an identity from a typed public key encoding.</summary>
    public static IdentityKey Deserialize(ReadOnlySpan<byte> value) => new(SignalProtocolException.ReadPublicKey(value));

    /// <summary>Verifies that this identity signed a claim linking it to another identity.</summary>
    public bool VerifyAlternateIdentity(IdentityKey other, ReadOnlySpan<byte> signature) =>
        PublicKey.VerifySignatureForMultipartMessage(
            [AlternateIdentityDomain, AlternateIdentityPurpose, other.Serialize()], signature);

    /// <summary>Checks that the identity keys and the parsed service IDs match.</summary>
    public bool IsSameAccount(ProtocolAddress address, IdentityKey other, ProtocolAddress otherAddress) =>
        Equals(other) && ServiceId.Parse(address.Name) is ServiceId id && id == ServiceId.Parse(otherAddress.Name);
}

/// <summary>The public and private keys of a Signal identity.</summary>
/// <param name="IdentityKey">The public identity.</param>
/// <param name="PrivateKey">The corresponding private key.</param>
public sealed record IdentityKeyPair(IdentityKey IdentityKey, PrivateKey PrivateKey)
{
    /// <summary>Gets the public key for this identity.</summary>
    public PublicKey PublicKey => IdentityKey.PublicKey;

    /// <summary>Creates an identity from a Curve25519 key pair.</summary>
    public static IdentityKeyPair FromKeyPair(KeyPair pair) => new(new IdentityKey(pair.PublicKey), pair.PrivateKey);

    /// <summary>Generates a new Signal identity.</summary>
    public static IdentityKeyPair Generate(RandomNumberGenerator? random = null) => FromKeyPair(KeyPair.Generate(random));

    /// <summary>Returns the stored identity key pair in libsignal protobuf format.</summary>
    public byte[] Serialize() => new IdentityKeyPairStructure
    {
        PublicKey = ByteString.CopyFrom(IdentityKey.Serialize()),
        PrivateKey = ByteString.CopyFrom(PrivateKey.Serialize()),
    }.ToByteArray();

    /// <summary>Reads a stored identity key pair in libsignal protobuf format.</summary>
    public static IdentityKeyPair Deserialize(ReadOnlySpan<byte> bytes)
    {
        var structure = SignalProtocolException.Parse(IdentityKeyPairStructure.Parser, bytes);
        return new(IdentityKey.Deserialize(structure.PublicKey.Span),
            SignalProtocolException.ReadPrivateKey(structure.PrivateKey.Span));
    }

    /// <summary>Signs a claim that the given alternate identity belongs to the same user.</summary>
    public byte[] SignAlternateIdentity(IdentityKey other, RandomNumberGenerator? random = null) =>
        PrivateKey.CalculateSignatureForMultipartMessage(
            [IdentityKey.AlternateIdentityDomain, IdentityKey.AlternateIdentityPurpose, other.Serialize()], random);
}
