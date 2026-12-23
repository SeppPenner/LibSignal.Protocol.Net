// Copyright 2025 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of src/lib.rs, src/chain.rs, src/encoding.rs, src/encoding/polynomial.rs, src/authenticator.rs and src/serialize.rs (spqr v1.7.1).

#nullable enable

using System;
using System.Security.Cryptography;

namespace LibSignal.Spqr;

/// <summary>The supported SPQR protocol versions.</summary>
public enum Version : byte
{
    /// <summary>SPQR is disabled.</summary>
    V0,
    /// <summary>The chunked ML-KEM-768 ratchet.</summary>
    V1
}

/// <summary>The local party's sending direction.</summary>
public enum Direction : byte
{
    /// <summary>The initiator sends to the responder.</summary>
    A2B,
    /// <summary>The responder sends to the initiator.</summary>
    B2A
}

/// <summary>Operations on SPQR directions.</summary>
public static class DirectionExtensions
{
    /// <summary>Returns the opposite sending direction.</summary>
    public static Direction Switch(this Direction direction) => direction switch
    {
        Direction.A2B => Direction.B2A,
        Direction.B2A => Direction.A2B,
        _ => throw new ArgumentOutOfRangeException(nameof(direction))
    };
}

/// <summary>Limits for SPQR message key derivation and retention.</summary>
/// <param name="MaxJump">Maximum receive counter jump. Zero uses the default of 25,000.</param>
/// <param name="MaxOutOfOrderKeys">Out-of-order receive key window. Zero uses the default of 2,000.</param>
public readonly record struct ChainParams(uint MaxJump = 0, uint MaxOutOfOrderKeys = 0)
{
    internal const uint DefaultMaxJump = 25_000;
    internal const uint DefaultMaxOutOfOrderKeys = 2_000;

    /// <summary>Gets the default limits.</summary>
    public static ChainParams Default => new(DefaultMaxJump, DefaultMaxOutOfOrderKeys);
}

/// <summary>Parameters for creating a ratchet state.</summary>
/// <param name="Direction">The local party's sending direction.</param>
/// <param name="Version">The preferred version.</param>
/// <param name="MinVersion">The minimum acceptable version.</param>
/// <param name="AuthKey">The shared authentication key.</param>
/// <param name="ChainParams">The limits for message key derivation and retention.</param>
public sealed record Params(Direction Direction, Version Version, Version MinVersion, byte[] AuthKey,
    ChainParams ChainParams = default);

/// <summary>A shared secret for a ratchet epoch.</summary>
/// <param name="Epoch">The epoch number.</param>
/// <param name="Secret">The shared secret for this epoch.</param>
public sealed record EpochSecret(ulong Epoch, byte[] Secret);

/// <summary>A shared secret emitted for a sending or receiving chain.</summary>
public sealed class SecretOutput
{
    private SecretOutput(byte[]? sendSecret, byte[]? recvSecret)
    {
        SendSecret = sendSecret;
        RecvSecret = recvSecret;
    }

    /// <summary>Gets the output for a transition that emitted no secret.</summary>
    public static SecretOutput None { get; } = new(null, null);
    /// <summary>Creates a sending chain output.</summary>
    public static SecretOutput Send(byte[] secret) => new(secret, null);
    /// <summary>Creates a receiving chain output.</summary>
    public static SecretOutput Recv(byte[] secret) => new(null, secret);
    /// <summary>Gets the secret to mix into the sending chain, if any.</summary>
    public byte[]? SendSecret { get; }
    /// <summary>Gets the secret to mix into the receiving chain, if any.</summary>
    public byte[]? RecvSecret { get; }
    /// <summary>Gets the emitted secret, if any.</summary>
    public byte[]? Secret => SendSecret ?? RecvSecret;
    /// <summary>Indicates whether this output contains a secret.</summary>
    public bool HasSecret => Secret is not null;
}

/// <summary>The version and current negotiation status of a ratchet.</summary>
/// <param name="Version">The ratchet's current version.</param>
/// <param name="MinVersion">The minimum acceptable version while negotiation is open.</param>
public readonly record struct CurrentVersion(Version Version, Version? MinVersion)
{
    /// <summary>Indicates whether the state contains pending version negotiation parameters.</summary>
    public bool IsNegotiating => MinVersion.HasValue;
}

/// <summary>The result of sending a ratchet message.</summary>
/// <param name="State">The updated serialized state.</param>
/// <param name="Message">The serialized ratchet message.</param>
/// <param name="Key">The message key, if available.</param>
public sealed record SendResult(byte[] State, byte[] Message, byte[]? Key);

/// <summary>The result of receiving a ratchet message.</summary>
/// <param name="State">The updated serialized state.</param>
/// <param name="Key">The message key, if available.</param>
public sealed record RecvResult(byte[] State, byte[]? Key);

/// <summary>Supplies randomness for SPQR operations.</summary>
public interface ISpqrRandom
{
    /// <summary>Fills the destination with fresh cryptographically secure random bytes.</summary>
    void Fill(Span<byte> destination);
}

internal sealed class SystemSpqrRandom : ISpqrRandom
{
    internal static readonly SystemSpqrRandom Instance = new();

    /// <inheritdoc/>
    public void Fill(Span<byte> destination) => RandomNumberGenerator.Fill(destination);
}

/// <summary>Identifies an SPQR operation failure.</summary>
public enum Error
{
    /// <summary>The stored state is malformed.</summary>
    StateDecode,
    /// <summary>The operation is unavailable.</summary>
    NotImplemented,
    /// <summary>The wire message is malformed.</summary>
    MsgDecode,
    /// <summary>Message authentication failed.</summary>
    MacVerifyFailed,
    /// <summary>The epoch is outside the available range.</summary>
    EpochOutOfRange,
    /// <summary>Chunk encoding or decoding failed.</summary>
    EncodingDecoding,
    /// <summary>Serialization failed.</summary>
    Serialization,
    /// <summary>The peer used a different version after negotiation.</summary>
    VersionMismatch,
    /// <summary>The peer's version is below the minimum.</summary>
    MinimumVersion,
    /// <summary>The requested key is too far ahead of the current counter.</summary>
    KeyJump,
    /// <summary>The requested out-of-order key has expired.</summary>
    KeyTrimmed,
    /// <summary>The requested key was already used.</summary>
    KeyAlreadyRequested,
    /// <summary>The peer sent invalid ratchet data.</summary>
    ErroneousDataReceived,
    /// <summary>The requested sending epoch precedes the active sending epoch.</summary>
    SendKeyEpochDecreased,
    /// <summary>The supplied parameters are invalid.</summary>
    InvalidParams,
    /// <summary>The state has no available key chain.</summary>
    ChainNotAvailable,
    /// <summary>The epoch cannot be incremented.</summary>
    EpochOverflow
}

/// <summary>Identifies the cause of an authenticator failure.</summary>
public enum AuthenticatorError
{
    /// <summary>The ciphertext MAC is invalid.</summary>
    InvalidCtMac,
    /// <summary>The header MAC is invalid.</summary>
    InvalidHdrMac,
    /// <summary>An erased previous root key is present.</summary>
    AuthenticatorRootKeyPresent,
    /// <summary>A required previous root key is missing.</summary>
    AuthenticatorRootKeyMissing,
    /// <summary>An erased previous MAC key is present.</summary>
    AuthenticatorMacKeyPresent,
    /// <summary>A required previous MAC key is missing.</summary>
    AuthenticatorMacKeyMissing
}

/// <summary>Identifies the cause of a chunk encoding failure.</summary>
public enum EncodingError
{
    /// <summary>The polynomial encoder or decoder failed.</summary>
    PolynomialError,
    /// <summary>The chunk index could not be decoded.</summary>
    ChunkIndexDecodingError,
    /// <summary>The chunk contents could not be decoded.</summary>
    ChunkDataDecodingError
}

/// <summary>Identifies the cause of a polynomial encoding failure.</summary>
public enum PolynomialError
{
    /// <summary>The message must contain an even number of bytes.</summary>
    MessageLengthEven,
    /// <summary>The message exceeds the encoder's capacity.</summary>
    MessageLengthTooLong,
    /// <summary>The encoded polynomial state is invalid.</summary>
    SerializationInvalid
}

/// <summary>Identifies the cause of a serialization failure.</summary>
public enum SerializationError
{
    /// <summary>The serialized data could not be read.</summary>
    Deserialization,
    /// <summary>A serialized encoder or decoder is malformed.</summary>
    EncodingDecoding
}

/// <summary>An error from an SPQR operation.</summary>
public sealed class SpqrException : CryptographicException
{
    internal SpqrException(Error kind, ulong? value = null, ulong? otherValue = null,
        string? detail = null, Exception? inner = null)
        : base(detail ?? (otherValue.HasValue ? $"{kind} ({value}, {otherValue})"
            : value.HasValue ? $"{kind} ({value})" : kind.ToString()), inner)
    {
        Kind = kind;
        Value = value;
        OtherValue = otherValue;
    }

    /// <summary>Gets the error kind.</summary>
    public Error Kind { get; }
    /// <summary>Gets the offending epoch or index, or the first value in a range.</summary>
    public ulong? Value { get; }
    /// <summary>Gets the second value in a range, when supplied.</summary>
    public ulong? OtherValue { get; }
    /// <summary>Gets the cause of an encoding failure, when supplied.</summary>
    public EncodingError? EncodingCause { get; private init; }
    /// <summary>Gets the cause of a polynomial failure, when supplied.</summary>
    public PolynomialError? PolynomialCause { get; private init; }

    internal static SpqrException Polynomial(PolynomialError error) =>
        new(Error.EncodingDecoding, detail: error.ToString())
        {
            EncodingCause = EncodingError.PolynomialError,
            PolynomialCause = error
        };
}
