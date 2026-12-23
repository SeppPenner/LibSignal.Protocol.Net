// Copyright 2020-2021 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/error.rs (libsignal v0.110.0).

#nullable enable

using System;
using Google.Protobuf;
using LibSignal.Core;

namespace LibSignal.Protocol;

/// <summary>Identifies a protocol failure.</summary>
public enum SignalProtocolError
{
    /// <summary>An argument is invalid.</summary>
    InvalidArgument,
    /// <summary>The operation is invalid in the current state.</summary>
    InvalidState,
    /// <summary>Protobuf data was invalid or missing a required protocol field.</summary>
    InvalidProtobufEncoding,
    /// <summary>The ciphertext is shorter than its minimum length.</summary>
    CiphertextMessageTooShort,
    /// <summary>The ciphertext version is obsolete.</summary>
    LegacyCiphertextVersion,
    /// <summary>The ciphertext version is unsupported.</summary>
    UnrecognizedCiphertextVersion,
    /// <summary>The message version is unsupported.</summary>
    UnrecognizedMessageVersion,
    /// <summary>The serialized key lacks its type byte.</summary>
    NoKeyTypeIdentifier,
    /// <summary>The curve key type byte is unsupported.</summary>
    BadKeyType,
    /// <summary>The curve key length is invalid.</summary>
    BadKeyLength,
    /// <summary>Key agreement produced an invalid shared secret.</summary>
    InvalidKeyAgreement,
    /// <summary>A signature failed verification.</summary>
    SignatureValidationFailed,
    /// <summary>The identity store did not trust an addressed identity.</summary>
    UntrustedIdentity,
    /// <summary>The one-time prekey identifier is invalid.</summary>
    InvalidPreKeyId,
    /// <summary>The signed prekey identifier is invalid.</summary>
    InvalidSignedPreKeyId,
    /// <summary>The Kyber prekey identifier is invalid.</summary>
    InvalidKyberPreKeyId,
    /// <summary>The authentication key length is invalid.</summary>
    InvalidMacKeyLength,
    /// <summary>No state was found for the sender key distribution.</summary>
    NoSenderKeyState,
    /// <summary>The address has an invalid device identifier.</summary>
    InvalidProtocolAddress,
    /// <summary>No session was found for the operation.</summary>
    SessionNotFound,
    /// <summary>Stored session data could not be used.</summary>
    InvalidSessionStructure,
    /// <summary>Stored sender key state could not be used.</summary>
    InvalidSenderKeySession,
    /// <summary>The session registration identifier is invalid.</summary>
    InvalidRegistrationId,
    /// <summary>The message counter was already consumed.</summary>
    DuplicatedMessage,
    /// <summary>The message could not be processed.</summary>
    InvalidMessage,
    /// <summary>An FFI binding failed.</summary>
    FfiBindingError,
    /// <summary>An application callback failed.</summary>
    ApplicationCallbackError,
    /// <summary>The KEM type byte is unsupported.</summary>
    BadKemKeyType,
    /// <summary>The KEM types differ.</summary>
    WrongKemKeyType,
    /// <summary>The KEM key length is invalid.</summary>
    BadKemKeyLength,
    /// <summary>The KEM public key failed validation.</summary>
    BadKemPublicKey,
    /// <summary>The KEM ciphertext length is invalid.</summary>
    BadKemCiphertextLength,
    /// <summary>The sealed sender envelope failed authentication or was invalid.</summary>
    InvalidSealedSenderMessage,
    /// <summary>The sealed sender version is unsupported.</summary>
    UnknownSealedSenderVersion,
    /// <summary>The sender and receiver are the same device.</summary>
    SealedSenderSelfSend,
    /// <summary>The sender certificate refers to an unknown server certificate.</summary>
    UnknownSealedSenderServerCertificateId,
}

/// <summary>Reports a Signal protocol failure.</summary>
public sealed class SignalProtocolException : Exception
{
    /// <summary>Creates a protocol error with its diagnostic message and optional cause.</summary>
    public SignalProtocolException(SignalProtocolError error, string message, Exception? innerException = null)
        : base(message, innerException) => Error = error;

    /// <summary>Gets the protocol error code.</summary>
    public SignalProtocolError Error { get; }

    internal static SignalProtocolException FromCurve(CurveException exception) => new(exception.Error switch
    {
        CurveError.NoKeyTypeIdentifier => SignalProtocolError.NoKeyTypeIdentifier,
        CurveError.BadKeyType => SignalProtocolError.BadKeyType,
        CurveError.BadKeyLength => SignalProtocolError.BadKeyLength,
        CurveError.InvalidKeyAgreement => SignalProtocolError.InvalidKeyAgreement,
        _ => throw new ArgumentOutOfRangeException(nameof(exception)),
    }, exception.Message, exception);

    internal static SignalProtocolException InvalidProtobuf(Exception? inner = null) =>
        new(SignalProtocolError.InvalidProtobufEncoding, "Invalid protobuf encoding.", inner);

    internal static T Parse<T>(MessageParser<T> parser, ReadOnlySpan<byte> bytes) where T : IMessage<T>
    {
        try
        {
            return parser.ParseFrom(bytes);
        }
        catch (InvalidProtocolBufferException exception)
        {
            throw InvalidProtobuf(exception);
        }
    }

    internal static PublicKey ReadPublicKey(ReadOnlySpan<byte> value)
    {
        try
        {
            return PublicKey.Deserialize(value);
        }
        catch (CurveException exception)
        {
            throw FromCurve(exception);
        }
    }

    internal static PrivateKey ReadPrivateKey(ReadOnlySpan<byte> value)
    {
        try
        {
            return PrivateKey.Deserialize(value);
        }
        catch (CurveException exception)
        {
            throw FromCurve(exception);
        }
    }
}
