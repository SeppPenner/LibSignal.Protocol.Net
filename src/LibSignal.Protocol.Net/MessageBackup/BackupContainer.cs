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
    private const int BufferLength = 64 * 1024;

    /// <summary>
    /// Authenticates a complete container and opens its uncompressed frame stream. Dispose the
    /// returned stream when done. The input may be released as soon as this method returns.
    /// </summary>
    public static Stream Open(ReadOnlySpan<byte> container, MessageBackupKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        return OpenSnapshot(new MemoryStream(container.ToArray(), writable: true), key);
    }

    /// <summary>
    /// Authenticates a container from the stream's current position to EOF and opens its
    /// uncompressed frames. Copies encrypted bytes to a temporary file with bounded reads,
    /// leaves <paramref name="container"/> open, and deletes the snapshot when the result is disposed.
    /// </summary>
    public static Stream Open(Stream container, MessageBackupKey key)
    {
        ArgumentNullException.ThrowIfNull(container);
        ArgumentNullException.ThrowIfNull(key);
        var snapshot = CreateTemporarySnapshot();
        try
        {
            var buffer = new byte[BufferLength];
            int count;
            while ((count = container.Read(buffer.AsSpan())) > 0)
                snapshot.Write(buffer.AsSpan(0, count));
            snapshot.Position = 0;
        }
        catch
        {
            snapshot.Dispose();
            throw;
        }
        return OpenSnapshot(snapshot, key);
    }

    internal static FileStream CreateTemporarySnapshot()
    {
        var options = new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.ReadWrite,
            Share = FileShare.None,
            Options = FileOptions.DeleteOnClose,
        };
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;

        return new FileStream(Path.Combine(Path.GetTempPath(), Path.GetRandomFileName()), options);
    }

    // Takes ownership of a private, writable snapshot positioned at the start of the container.
    internal static Stream OpenSnapshot(Stream snapshot, MessageBackupKey key)
    {
        try
        {
            return OpenAuthenticated(snapshot, key);
        }
        catch (EndOfStreamException error)
        {
            snapshot.Dispose();
            throw new BackupException(BackupError.Parse, "unexpected end of file", error);
        }
        catch
        {
            snapshot.Dispose();
            throw;
        }
    }

    private static Stream OpenAuthenticated(Stream snapshot, MessageBackupKey key)
    {
        Span<byte> prefix = stackalloc byte[Magic.Length];
        snapshot.ReadExactly(prefix);
        if (prefix.SequenceEqual(Magic))
        {
            byte[] metadata = BackupFrames.ReadRecord(snapshot, MaximumMetadataLength) ?? throw UnexpectedEof();
            MetadataPb parsed = BackupFrames.Parse(MetadataPb.Parser, metadata);
            LogMetadataFields(parsed, "unencrypted metadata");
            VerifyMetadata(parsed, logUnknown: true);
        }
        else
        {
            if (snapshot.Length < Magic.Length + HmacLength)
                throw UnexpectedEof();
            snapshot.Position = 0;
        }

        long start = snapshot.Position;
        long end = snapshot.Length - HmacLength;
        if (end < start)
            throw UnexpectedEof();
        using var mac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key.HmacKeyBytes);
        var buffer = new byte[BufferLength];
        while (snapshot.Position < end)
        {
            int count = (int)Math.Min(end - snapshot.Position, buffer.Length);
            snapshot.ReadExactly(buffer.AsSpan(0, count));
            mac.AppendData(buffer.AsSpan(0, count));
        }

        Span<byte> expected = stackalloc byte[HmacLength];
        snapshot.ReadExactly(expected);
        Span<byte> actual = stackalloc byte[HmacLength];
        mac.GetHashAndReset(actual);
        if (!CryptographicOperations.FixedTimeEquals(expected, actual))
            throw new BackupException(BackupError.InvalidHmac,
                $"HMAC doesn't match: expected {Convert.ToHexStringLower(expected)}, found {Convert.ToHexStringLower(actual)}");

        long bodyLength = end - start;
        if (bodyLength < IvLength)
            throw UnexpectedEof();
        long ciphertextLength = bodyLength - IvLength;
        if (ciphertextLength == 0 || ciphertextLength % IvLength != 0)
            throw new BackupException(BackupError.Parse, "truncated AES-CBC ciphertext");

        using var aes = Aes.Create();
        aes.SetKey(key.AesKeyBytes);
        // Check the final block on the authenticated snapshot before exposing any frames.
        Span<byte> tail = stackalloc byte[2 * IvLength];
        Span<byte> lastBlock = stackalloc byte[IvLength];
        snapshot.Position = end - tail.Length;
        snapshot.ReadExactly(tail);
        try
        {
            aes.DecryptCbc(tail[IvLength..], tail[..IvLength], lastBlock, PaddingMode.PKCS7);
        }
        catch (CryptographicException error)
        {
            throw new BackupException(BackupError.Parse, "invalid PKCS#7 padding", error);
        }

        snapshot.SetLength(end);
        snapshot.Position = start;
        var iv = new byte[IvLength];
        snapshot.ReadExactly(iv);
        aes.IV = iv;
        var decryption = aes.CreateDecryptor();
        var decrypted = new CryptoStream(snapshot, decryption, CryptoStreamMode.Read);
        return new SingleGzipMemberStream(new BufferedStream(decrypted), decryption);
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
