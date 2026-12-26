// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/svrb/src/lib.rs and rust/svrb/src/errors.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Security.Cryptography;
using Google.Protobuf;
using LibSignal.Crypto.Ristretto;
using LibSignal.Svrb.Proto;
using Status = LibSignal.Svrb.Proto.Response4.Types.Status;

namespace LibSignal.Svrb;

/// <summary>Identifies a secure backup recovery failure.</summary>
public enum SvrbError
{
    /// <summary>A persisted backup or query response is malformed.</summary>
    BadData,
    /// <summary>A server returned an unexpected message or unknown status.</summary>
    BadResponse,
    /// <summary>The request and response server counts differ.</summary>
    NumServers,
    /// <summary>The servers do not share an available authorization version.</summary>
    NoUsableVersion,
    /// <summary>A server returned an unsuccessful status.</summary>
    BadResponseStatus,
    /// <summary>Restore failed after at least one attempt was consumed.</summary>
    RestoreFailed,
    /// <summary>Saved data for the previous backup chain could not be decoded.</summary>
    InvalidPreviousBackup,
    /// <summary>Backup metadata does not contain a valid restore plan.</summary>
    InvalidMetadata,
}

/// <summary>An error from the secure backup recovery protocol.</summary>
public sealed class SvrbException : CryptographicException
{
    internal SvrbException(SvrbError error, uint? triesRemaining = null, Status? status = null, Exception? inner = null,
        string? detail = null)
        : base(detail is null ? $"Secure backup recovery failed ({error})." : $"Secure backup recovery failed ({error}). {detail}", inner)
    {
        Error = error;
        TriesRemaining = triesRemaining;
        ResponseStatus = status;
    }

    /// <summary>Gets the protocol error.</summary>
    public SvrbError Error { get; }
    /// <summary>Gets the minimum remaining attempts reported when a restore failed.</summary>
    public uint? TriesRemaining { get; }
    /// <summary>Gets the unsuccessful server status, when available.</summary>
    public Status? ResponseStatus { get; }
}

/// <summary>A 32-byte evaluated secret and the remaining number of attempts.</summary>
/// <param name="Value">The evaluated secret.</param>
/// <param name="TriesRemaining">The minimum remaining attempt count.</param>
public sealed record EvaluationResult(ReadOnlyMemory<byte> Value, uint TriesRemaining)
{
    /// <summary>Serializes the count in big-endian order followed by the secret.</summary>
    public byte[] Serialize()
    {
        ArgumentOutOfRangeException.ThrowIfNotEqual(Value.Length, 32, nameof(Value));
        byte[] output = new byte[36];
        BinaryPrimitives.WriteUInt32BigEndian(output, TriesRemaining);
        Value.Span.CopyTo(output.AsSpan(4));
        return output;
    }
}

/// <summary>Encodes secure backup recovery requests and checks responses shared by multiple servers.</summary>
public static class SvrbProtocol
{
    /// <summary>Creates the query message to send to each server.</summary>
    public static byte[] QueryRequest() => new Request4 { Query = new Request4.Types.Query() }.ToByteArray();

    /// <summary>Creates the removal message to send to each server.</summary>
    public static byte[] RemoveRequest() => new Request4 { Remove = new Request4.Types.Remove() }.ToByteArray();

    /// <summary>Returns the minimum number of attempts remaining across all successful query responses.</summary>
    public static uint FinishQuery(IReadOnlyList<ReadOnlyMemory<byte>> responses)
    {
        ArgumentOutOfRangeException.ThrowIfZero(responses.Count);
        uint minimum = uint.MaxValue;
        foreach (ReadOnlyMemory<byte> bytes in responses)
        {
            Response4.Types.Query query = Parse(bytes, SvrbError.BadData).Query ??
                throw new SvrbException(SvrbError.BadData);
            CheckStatus(query.Status);
            minimum = Math.Min(minimum, query.TriesRemaining);
        }
        return minimum;
    }

    internal static Response4 Parse(ReadOnlyMemory<byte> response, SvrbError error = SvrbError.BadResponse)
    {
        try
        {
            return Response4.Parser.ParseFrom(response.Span);
        }
        catch (InvalidProtocolBufferException inner)
        {
            throw new SvrbException(error, inner: inner);
        }
    }

    internal static void CheckStatus(Status status)
    {
        if (status != Status.Ok)
            throw Enum.IsDefined(status) ? new SvrbException(SvrbError.BadResponseStatus, status: status)
                : new SvrbException(SvrbError.BadResponse);
    }

    internal static Scalar RandomScalar()
    {
        Span<byte> random = stackalloc byte[64];
        RandomNumberGenerator.Fill(random);
        Scalar result = Scalar.FromBytesModOrderWide(random);
        CryptographicOperations.ZeroMemory(random);
        return result;
    }

    internal static Scalar[] ShareScalar(int count, Scalar scalar)
    {
        var shares = new Scalar[count];
        for (int i = 0; i < count - 1; i++)
        {
            shares[i] = RandomScalar();
            scalar -= shares[i];
        }
        shares[^1] = scalar;
        return shares;
    }

    internal static byte[][] ShareBytes(int count, ReadOnlySpan<byte> secret)
    {
        var shares = new byte[count][];
        byte[] remaining = secret.ToArray();
        for (int i = 0; i < count - 1; i++)
        {
            shares[i] = RandomNumberGenerator.GetBytes(secret.Length);
            Xor(shares[i], remaining);
        }
        shares[^1] = remaining;
        return shares;
    }

    internal static void Xor(ReadOnlySpan<byte> source, Span<byte> target)
    {
        for (int i = 0; i < target.Length; i++)
            target[i] ^= source[i];
    }

    internal static byte[] PasswordInput(ReadOnlySpan<byte> password)
    {
        byte[] output = new byte[64];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, password, output, default, "Signal_SVR_InputFromPassword_20240823"u8);
        return output;
    }

    internal static byte[] AuthSecret(ReadOnlySpan<byte> input, RistrettoPoint point)
    {
        Span<byte> secret = stackalloc byte[96];
        input.CopyTo(secret);
        point.Encode(secret[64..]);
        return Derive32("Signal_SVR_MasterAuthorizationKey_20240823"u8, secret);
    }

    internal static byte[] EncryptionKey(ReadOnlySpan<byte> shares, ReadOnlySpan<byte> auth)
    {
        Span<byte> secret = stackalloc byte[64];
        shares.CopyTo(secret);
        auth.CopyTo(secret[32..]);
        return Derive32("Signal_SVR_EncryptionKey_20240823"u8, secret);
    }

    private static byte[] Derive32(ReadOnlySpan<byte> info, Span<byte> input)
    {
        byte[] output = new byte[32];
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, input, output, default, info);
            return output;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
        }
    }

    internal static Scalar AuthorizationScalar(ReadOnlySpan<byte> auth, ulong serverId)
    {
        Span<byte> secret = stackalloc byte[40];
        Span<byte> prk = stackalloc byte[64];
        auth.CopyTo(secret);
        BinaryPrimitives.WriteUInt64BigEndian(secret[32..], serverId);
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, prk, default, "Signal_SVR_ServerAuthorizationKey_20240823"u8);
            Span<byte> digest = stackalloc byte[64];
            SHA512.HashData(prk, digest);
            Scalar result = Scalar.FromBytesModOrderWide(digest);
            CryptographicOperations.ZeroMemory(digest);
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            CryptographicOperations.ZeroMemory(prk);
        }
    }
}
