// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/provisioning/src/lib.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using Google.Protobuf;
using LibSignal.Provisioning.Proto;

namespace LibSignal.Provisioning;

/// <summary>Identifies the operation for which a provisioning message is encrypted.</summary>
public enum ProvisioningType : byte
{
    /// <summary>Links a secondary device to an existing account.</summary>
    Link = 0,
    /// <summary>Transfers an account while re-registering on a new device.</summary>
    Rereg = 1,
}

/// <summary>Identifies a provisioning encryption or decryption error.</summary>
public enum ProvisioningError
{
    /// <summary>The envelope is not a valid protobuf.</summary>
    InvalidProtobuf,
    /// <summary>The public or encapsulated key is malformed.</summary>
    MalformedPublicKey,
    /// <summary>The envelope body is too short.</summary>
    MalformedBody,
    /// <summary>The envelope body version is unsupported.</summary>
    InvalidBodyVersion,
    /// <summary>The key agreement produced an all-zero result.</summary>
    NonContributoryKey,
    /// <summary>The public key has an unsupported type byte.</summary>
    InvalidPublicKeyVersion,
    /// <summary>The ciphertext authentication code is invalid.</summary>
    InvalidMac,
    /// <summary>The decrypted message has invalid padding.</summary>
    InvalidPadding,
    /// <summary>The HPKE encapsulated key or ciphertext is invalid.</summary>
    InvalidHpkeSealedMessage,
}

/// <summary>An error encrypting or decrypting a Signal provisioning envelope.</summary>
public sealed class ProvisioningException : CryptographicException
{
    internal ProvisioningException(ProvisioningError error, Exception? inner = null)
        : base($"Invalid provisioning data ({error}).", inner) => Error = error;

    /// <summary>Gets the underlying provisioning error.</summary>
    public ProvisioningError Error { get; }

    internal static ProvisionEnvelope ParseEnvelope(ReadOnlySpan<byte> envelope)
    {
        try
        {
            return ProvisionEnvelope.Parser.ParseFrom(envelope);
        }
        catch (InvalidProtocolBufferException error)
        {
            throw new ProvisioningException(ProvisioningError.InvalidProtobuf, error);
        }
    }
}
