// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/frame.rs, rust/message-backup/src/frame/forward_secrecy.rs,
// and rust/message-backup/src/export.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using Google.Protobuf;
using LibSignal.Svrb.Proto;

namespace LibSignal.MessageBackup;

/// <summary>Reads and writes authenticated Signal message backup containers.</summary>
public static class BackupContainer
{
    private static ReadOnlySpan<byte> Magic => "SBACKUP\x01"u8;
    private const int IvLength = 16;
    private const int HmacLength = 32;
    private const int MaximumMetadataLength = 16 * 1024;

    /// <summary>
    /// Authenticates a complete container and opens its uncompressed frame stream. Dispose the
    /// returned stream when done. The input may be released as soon as this method returns.
    /// </summary>
    public static Stream Open(ReadOnlySpan<byte> container, MessageBackupKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (container.Length < Magic.Length)
            throw UnexpectedEof();

        if (container.StartsWith(Magic))
        {
            container = container[Magic.Length..];
            // Metadata is read before authentication. Bound the copied prefix independently
            // of the size of the ciphertext.
            int prefixLength = Math.Min(container.Length, MaximumMetadataLength + 10);
            using var prefix = new MemoryStream(container[..prefixLength].ToArray(), writable: false);
            byte[] metadata = BackupFrames.ReadRecord(prefix, MaximumMetadataLength) ?? throw UnexpectedEof();
            MetadataPb parsed = BackupFrames.Parse(MetadataPb.Parser, metadata);
            LogMetadataFields(parsed, "unencrypted metadata");
            VerifyMetadata(parsed, logUnknown: true);
            container = container[(int)prefix.Position..];
        }
        else if (container.Length < Magic.Length + HmacLength)
        {
            throw UnexpectedEof();
        }

        if (container.Length < HmacLength)
            throw UnexpectedEof();

        // Use the same private snapshot for HMAC verification and decryption.
        var authenticated = container[..^HmacLength].ToArray();
        var expected = container[^HmacLength..];
        Span<byte> actual = stackalloc byte[HmacLength];
        HMACSHA256.HashData(key.HmacKeyBytes, authenticated, actual);
        if (!CryptographicOperations.FixedTimeEquals(expected, actual))
            throw new BackupException(BackupError.InvalidHmac,
                $"HMAC doesn't match: expected {Convert.ToHexStringLower(expected)}, found {Convert.ToHexStringLower(actual)}");

        if (authenticated.Length < IvLength)
            throw UnexpectedEof();
        var ciphertext = authenticated.AsSpan(IvLength);
        if (ciphertext.Length == 0 || ciphertext.Length % IvLength != 0)
            throw new BackupException(BackupError.Parse, "truncated AES-CBC ciphertext");

        byte[] compressed;
        using var aes = Aes.Create();
        aes.SetKey(key.AesKeyBytes);
        try
        {
            compressed = aes.DecryptCbc(ciphertext, authenticated.AsSpan(0, IvLength), PaddingMode.PKCS7);
        }
        catch (CryptographicException error)
        {
            throw new BackupException(BackupError.Parse, "invalid PKCS#7 padding", error);
        }

        return new GZipStream(new MemoryStream(compressed, writable: false), CompressionMode.Decompress);
    }

    /// <summary>
    /// Compresses and encrypts a length-delimited frame stream using the upstream export helper's
    /// bucketed padding. Supply <paramref name="metadata"/> to write the forward secrecy header.
    /// Leaves the frame stream open.
    /// </summary>
    public static byte[] Encrypt(Stream frames, MessageBackupKey key, MetadataPb? metadata = null) =>
        Encrypt(frames, key, RandomNumberGenerator.GetBytes(IvLength), metadata);

    internal static byte[] Encrypt(Stream frames, MessageBackupKey key, ReadOnlySpan<byte> iv, MetadataPb? metadata)
    {
        ArgumentNullException.ThrowIfNull(frames);
        ArgumentNullException.ThrowIfNull(key);
        if (metadata is not null)
            VerifyMetadata(metadata);

        using var compressed = new MemoryStream();
        using (var gzip = new GZipStream(compressed, CompressionLevel.Optimal, leaveOpen: true))
            frames.CopyTo(gzip);
        compressed.SetLength(BackupSizing.BucketedLength(checked((uint)compressed.Length)));

        using var output = new MemoryStream();
        if (metadata is not null)
        {
            output.Write(Magic);
            metadata.WriteDelimitedTo(output);
        }
        int authenticatedStart = (int)output.Position;
        output.Write(iv);
        using var aes = Aes.Create();
        aes.SetKey(key.AesKeyBytes);
        byte[] encrypted = aes.EncryptCbc(compressed.GetBuffer().AsSpan(0, (int)compressed.Length), iv, PaddingMode.PKCS7);
        output.Write(encrypted);
        Span<byte> hmac = stackalloc byte[HmacLength];
        HMACSHA256.HashData(key.HmacKeyBytes, output.GetBuffer().AsSpan(authenticatedStart, IvLength + encrypted.Length), hmac);
        output.Write(hmac);
        return output.ToArray();
    }

    private static void VerifyMetadata(MetadataPb metadata, bool logUnknown = false)
    {
        if (metadata.Pair.Count == 0)
            throw MissingMetadata("pair");
        if (metadata.Pair.Count > 2)
            throw new BackupException(BackupError.TooManyForwardSecrecyPairs,
                $"unencrypted metadata contains {metadata.Pair.Count} forward secrecy pairs");

        foreach (var pair in metadata.Pair)
        {
            if (logUnknown)
                LogMetadataFields(pair, "unencrypted metadata 'pair'");
            if (pair.Ct.IsEmpty)
                throw MissingMetadata("pair.ct");
            CheckMetadataLength("pair.ct", pair.Ct.Length, 48);
            if (pair.PwSalt.IsEmpty)
                throw MissingMetadata("pair.pw_salt");
            CheckMetadataLength("pair.pw_salt", pair.PwSalt.Length, 32);
        }
        CheckMetadataLength("iv", metadata.Iv.Length, 12);
    }

    private static void LogMetadataFields(IMessage message, string context)
    {
        foreach (var field in UnknownBackupField.CollectOwnFields(message))
            Trace.TraceWarning("{0}: {1}", context, field);
    }

    private static void CheckMetadataLength(string field, int actual, int expected)
    {
        if (actual != expected)
            throw new BackupException(BackupError.InvalidMetadataFieldLength,
                $"unencrypted metadata field '{field}' was {actual} bytes long (expected {expected})");
    }

    private static BackupException MissingMetadata(string field) =>
        new(BackupError.MissingMetadataField, $"missing field '{field}' in unencrypted metadata");

    private static BackupException UnexpectedEof() =>
        new(BackupError.Parse, "unexpected end of file");
}
