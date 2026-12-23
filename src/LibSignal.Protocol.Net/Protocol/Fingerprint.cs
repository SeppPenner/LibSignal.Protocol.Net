// Copyright 2020 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/fingerprint.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Google.Protobuf;
using LibSignal.Protocol.Proto.Fingerprint;

namespace LibSignal.Protocol;

/// <summary>Identifies a failure to compute or read a safety number.</summary>
public enum FingerprintError
{
    /// <summary>The compared scannable fingerprints have different versions.</summary>
    VersionMismatch,
    /// <summary>The fingerprint encoding is malformed.</summary>
    ParsingError,
    /// <summary>The iteration count is outside the supported range.</summary>
    InvalidIterationCount,
}

/// <summary>Reports a fingerprint error.</summary>
public sealed class FingerprintException : Exception
{
    internal FingerprintException(FingerprintError error, string message, Exception? inner = null) : base(message, inner) =>
        Error = error;

    /// <summary>Gets the fingerprint error code.</summary>
    public FingerprintError Error { get; }
}

/// <summary>A displayable and scannable Signal safety number.</summary>
public sealed class Fingerprint
{
    private Fingerprint(string display, ScannableFingerprint scannable)
    {
        Display = display;
        Scannable = scannable;
    }

    /// <summary>Gets the 60-digit safety number, ordered consistently for both users.</summary>
    public string Display { get; }

    /// <summary>Gets the fingerprint for scanning and comparison.</summary>
    public ScannableFingerprint Scannable { get; }

    /// <summary>Derives a fingerprint from a pair of identity keys and stable identifiers.</summary>
    public static Fingerprint Create(uint version, uint iterations, ReadOnlySpan<byte> localId, IdentityKey localKey,
        ReadOnlySpan<byte> remoteId, IdentityKey remoteKey)
    {
        if (iterations is <= 1 or > 1_000_000)
            throw new FingerprintException(FingerprintError.InvalidIterationCount, $"Invalid iteration count {iterations}.");
        byte[] local = Compute(iterations, localId, localKey);
        byte[] remote = Compute(iterations, remoteId, remoteKey);
        string localText = Format(local);
        string remoteText = Format(remote);
        return new(string.CompareOrdinal(localText, remoteText) < 0 ? localText + remoteText : remoteText + localText,
            new ScannableFingerprint(version, ByteString.CopyFrom(local.AsSpan(0, 32)),
                ByteString.CopyFrom(remote.AsSpan(0, 32))));
    }

    private static byte[] Compute(uint iterations, ReadOnlySpan<byte> id, IdentityKey key)
    {
        byte[] publicKey = key.Serialize();
        using var sha512 = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
        sha512.AppendData([0, 0]);
        sha512.AppendData(publicKey);
        sha512.AppendData(id);
        sha512.AppendData(publicKey);
        byte[] current = sha512.GetHashAndReset();
        for (uint iteration = 1; iteration < iterations; iteration++)
        {
            sha512.AppendData(current);
            sha512.AppendData(publicKey);
            sha512.GetHashAndReset(current);
        }
        return current;
    }

    private static string Format(ReadOnlySpan<byte> bytes)
    {
        var result = new StringBuilder(30);
        for (int i = 0; i < 30; i += 5)
        {
            ulong value = 0;
            foreach (byte digit in bytes.Slice(i, 5))
                value = (value << 8) | digit;
            result.Append((value % 100_000).ToString("D5", CultureInfo.InvariantCulture));
        }
        return result.ToString();
    }
}

/// <summary>The versioned protobuf form of a Signal safety number.</summary>
public sealed class ScannableFingerprint
{
    private readonly uint version;
    private readonly ByteString local;
    private readonly ByteString remote;

    internal ScannableFingerprint(uint version, ByteString local, ByteString remote)
    {
        this.version = version;
        this.local = local;
        this.remote = remote;
    }

    /// <summary>Returns the scannable fingerprint in libsignal protobuf format.</summary>
    public byte[] Serialize() => new CombinedFingerprints
    {
        Version = version,
        LocalFingerprint = new LogicalFingerprint { Content = local },
        RemoteFingerprint = new LogicalFingerprint { Content = remote },
    }.ToByteArray();

    /// <summary>Reads an encoded fingerprint.</summary>
    public static ScannableFingerprint Deserialize(ReadOnlySpan<byte> bytes)
    {
        var message = Parse(bytes);
        if (!message.HasVersion)
            throw Invalid("Missing fingerprint version.");
        var (local, remote) = GetContents(message);
        return new(message.Version, local, remote);
    }

    /// <summary>Compares a peer's encoded fingerprint with the local and remote roles reversed.</summary>
    public bool Compare(ReadOnlySpan<byte> bytes)
    {
        var message = Parse(bytes);
        if (version != message.Version)
            throw new FingerprintException(FingerprintError.VersionMismatch,
                $"Fingerprint version mismatch. Peer uses {message.Version}, local version is {version}.");
        var (theirLocal, theirRemote) = GetContents(message);
        bool receiverMatches = CryptographicOperations.FixedTimeEquals(remote.Span, theirLocal.Span);
        bool senderMatches = CryptographicOperations.FixedTimeEquals(local.Span, theirRemote.Span);
        return receiverMatches && senderMatches;
    }

    private static CombinedFingerprints Parse(ReadOnlySpan<byte> bytes)
    {
        try
        {
            return CombinedFingerprints.Parser.ParseFrom(bytes);
        }
        catch (InvalidProtocolBufferException exception)
        {
            throw Invalid("Failed to decode fingerprint protobuf.", exception);
        }
    }

    private static (ByteString Local, ByteString Remote) GetContents(CombinedFingerprints message)
    {
        if (message.LocalFingerprint is not { HasContent: true } local ||
            message.RemoteFingerprint is not { HasContent: true } remote)
            throw Invalid("Missing local or remote fingerprint.");
        return (local.Content, remote.Content);
    }

    private static FingerprintException Invalid(string message, Exception? inner = null) =>
        new(FingerprintError.ParsingError, message, inner);
}
