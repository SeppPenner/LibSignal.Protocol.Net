// Copyright 2014-2017 Open Whisper Systems.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/crypto/AttachmentCipherInputStream.kt,
// BetterCipherInputStream.kt and IncrementalMacAdditionalValidationsInputStream.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using LibSignal.Protocol;

namespace LibSignal.Service.Crypto;

/// <summary>Opens Signal attachment, sticker and backup media ciphertexts for decryption.</summary>
public static class AttachmentCipherInputStream
{
    private const int IvSize = AttachmentCipherOutputStream.IvSize;
    private const int MacSize = AttachmentCipherOutputStream.MacSize;
    private const int KeySize = AttachmentCipherOutputStream.KeySize;

    /// <summary>Supplies an expected encrypted digest, plaintext hash, or both.</summary>
    public sealed class IntegrityCheck
    {
        /// <summary>Creates a check for at least one SHA-256 digest.</summary>
        public IntegrityCheck(ReadOnlySpan<byte> encryptedDigest = default, ReadOnlySpan<byte> plaintextHash = default)
        {
            if (encryptedDigest.IsEmpty && plaintextHash.IsEmpty)
                throw new ArgumentException("At least one SHA-256 digest is required.");
            if (encryptedDigest.Length is not (0 or MacSize) || plaintextHash.Length is not (0 or MacSize))
                throw new ArgumentException("Expected 32-byte SHA-256 digests.");
            EncryptedDigest = encryptedDigest.ToArray();
            PlaintextHash = plaintextHash.ToArray();
        }

        /// <summary>The digest of the complete transmitted attachment, if supplied.</summary>
        public ReadOnlyMemory<byte> EncryptedDigest { get; }

        /// <summary>The digest of the attachment before padding, if supplied.</summary>
        public ReadOnlyMemory<byte> PlaintextHash { get; }
    }

    /// <summary>Opens an encrypted attachment file, optionally authenticating incrementally as it is read.</summary>
    public static Stream CreateForAttachment(string path, long plaintextLength, ReadOnlySpan<byte> key,
        IntegrityCheck integrity, ReadOnlySpan<byte> incrementalDigest = default, int incrementalMacChunkSize = 0)
    {
        var file = File.OpenRead(path);
        return CreateForAttachment(file, file.Length, plaintextLength, key, integrity, incrementalDigest, incrementalMacChunkSize);
    }

    /// <summary>
    /// Takes ownership of an attachment stream at its IV. Read to the end to validate final
    /// authentication, remove bucket padding and check any supplied plaintext hash.
    /// </summary>
    public static Stream CreateForAttachment(Stream encrypted, long streamLength, long plaintextLength, ReadOnlySpan<byte> key,
        IntegrityCheck integrity, ReadOnlySpan<byte> incrementalDigest = default, int incrementalMacChunkSize = 0)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(integrity);
            ArgumentOutOfRangeException.ThrowIfNegative(plaintextLength);
        }
        catch
        {
            encrypted.Dispose();
            throw;
        }
        return new PlaintextRange(OpenLayer(encrypted, streamLength, key, integrity.EncryptedDigest.Span,
            incrementalDigest, incrementalMacChunkSize), plaintextLength, integrity.PlaintextHash.Span);
    }

    /// <summary>Authenticates both layers of an archived attachment and trims both layers to their known lengths.</summary>
    public static Stream CreateForArchivedMedia(Stream encrypted, long streamLength, ReadOnlySpan<byte> outerKey,
        long originalCiphertextLength, long plaintextLength, ReadOnlySpan<byte> innerKey, ReadOnlySpan<byte> plaintextHash,
        ReadOnlySpan<byte> incrementalDigest = default, int incrementalMacChunkSize = 0)
    {
        IntegrityCheck integrity;
        try
        {
            ValidateCiphertextLength(originalCiphertextLength);
            integrity = new IntegrityCheck(plaintextHash: plaintextHash);
        }
        catch
        {
            encrypted.Dispose();
            throw;
        }
        var outer = new PlaintextRange(OpenLayer(encrypted, streamLength, outerKey), originalCiphertextLength, default);
        return CreateForAttachment(outer, originalCiphertextLength, plaintextLength, innerKey, integrity,
            incrementalDigest, incrementalMacChunkSize);
    }

    /// <summary>Authenticates both layers of a backup thumbnail and keeps the inner zero padding.</summary>
    public static Stream CreateForArchivedThumbnail(Stream encrypted, long streamLength, ReadOnlySpan<byte> outerKey,
        ReadOnlySpan<byte> innerKey)
    {
        using Stream outer = OpenLayer(encrypted, streamLength, outerKey);
        Stream inner = CreateSnapshot(streamLength);
        try
        {
            outer.CopyTo(inner);
            inner.Position = 0;
            return OpenLayer(inner, inner.Length, innerKey);
        }
        catch
        {
            inner.Dispose();
            throw;
        }
    }

    /// <summary>Derives the sticker attachment key and authenticates a sticker resource.</summary>
    public static Stream CreateForStickerData(ReadOnlySpan<byte> encrypted, ReadOnlySpan<byte> packKey)
    {
        Span<byte> key = stackalloc byte[KeySize];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, packKey, key, default, "Sticker Pack"u8);
        try
        {
            return OpenLayer(new MemoryStream(encrypted.ToArray(), writable: false), encrypted.Length, key);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static Stream OpenLayer(Stream encrypted, long streamLength, ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> encryptedDigest = default, ReadOnlySpan<byte> incrementalDigest = default, int chunkSize = 0)
    {
        Stream authenticated = encrypted;
        try
        {
            ArgumentOutOfRangeException.ThrowIfNotEqual(key.Length, KeySize, nameof(key));
            ValidateCiphertextLength(streamLength);
            if (!incrementalDigest.IsEmpty && chunkSize > 0)
            {
                authenticated = new VerifiedCiphertext(encrypted, streamLength, key[32..], encryptedDigest, incrementalDigest, chunkSize);
            }
            else
            {
                using var verifying = new VerifiedCiphertext(encrypted, streamLength, key[32..], encryptedDigest, default, 0);
                authenticated = CreateSnapshot(streamLength);
                verifying.CopyTo(authenticated);
                authenticated.Position = 0;
            }

            Span<byte> iv = stackalloc byte[IvSize];
            authenticated.ReadExactly(iv);
            using var aes = Aes.Create();
            aes.Key = key[..32].ToArray();
            aes.IV = iv.ToArray();
            return new CryptoStream(authenticated, aes.CreateDecryptor(), CryptoStreamMode.Read);
        }
        catch
        {
            authenticated.Dispose();
            throw;
        }
    }

    private static Stream CreateSnapshot(long length)
    {
        if (length <= 4 * 1024 * 1024)
            return new MemoryStream((int)length);
        var path = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        return new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 64 * 1024,
            FileOptions.DeleteOnClose | FileOptions.SequentialScan);
    }

    private static void ValidateCiphertextLength(long length)
    {
        if (length < IvSize * 2 + MacSize || length % IvSize != 0)
            throw new InvalidDataException("Invalid attachment ciphertext length.");
    }

    private abstract class AttachmentReadStream(Stream source) : Stream
    {
        protected Stream Source { get; } = source;

        protected bool Disposed { get; private set; }

        public override bool CanRead => !Disposed;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override int Read(byte[] buffer, int offset, int count)
        {
            ValidateBufferArguments(buffer, offset, count);
            return Read(buffer.AsSpan(offset, count));
        }

        public abstract override int Read(Span<byte> buffer);

        protected override void Dispose(bool disposing)
        {
            if (disposing && !Disposed)
            {
                Disposed = true;
                Source.Dispose();
            }
            base.Dispose(disposing);
        }
    }

    private sealed class VerifiedCiphertext : AttachmentReadStream
    {
        private readonly IncrementalHash mac;
        private readonly IncrementalHash? digest;
        private readonly byte[] expectedDigest;
        private readonly ValidatingMac? incremental;
        private readonly byte[] chunk;
        private readonly byte[] trailer = new byte[MacSize];
        private long remaining;
        private int trailerCount;
        private int offset;
        private int available;
        private bool failed;

        internal VerifiedCiphertext(Stream source, long length, ReadOnlySpan<byte> macKey, ReadOnlySpan<byte> encryptedDigest,
            ReadOnlySpan<byte> incrementalDigest, int chunkSize) : base(source)
        {
            remaining = length;
            if (chunkSize > 0)
            {
                long entries = length / chunkSize + 1;
                if (incrementalDigest.Length % MacSize != 0 || incrementalDigest.Length / MacSize != entries)
                    throw new CryptographicException("Invalid attachment incremental MAC length.");
                var macs = new List<byte[]>((int)entries);
                for (int i = 0; i < incrementalDigest.Length; i += MacSize)
                    macs.Add(incrementalDigest.Slice(i, MacSize).ToArray());
                chunk = new byte[(int)Math.Min(length, chunkSize)];
                incremental = new ValidatingMac(macKey, chunkSize, macs);
            }
            else
            {
                chunk = new byte[64 * 1024];
            }
            expectedDigest = encryptedDigest.ToArray();
            if (!encryptedDigest.IsEmpty)
                digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            mac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, macKey);
        }

        public override int Read(Span<byte> buffer)
        {
            ObjectDisposedException.ThrowIf(Disposed, this);
            if (failed)
                throw new CryptographicException("Attachment authentication has already failed.");
            if (buffer.IsEmpty)
                return 0;

            while (offset == available && remaining > 0)
            {
                try
                {
                    ReadChunk();
                }
                catch
                {
                    failed = true;
                    throw;
                }
            }

            int count = Math.Min(available - offset, buffer.Length);
            chunk.AsSpan(offset, count).CopyTo(buffer);
            offset += count;
            return count;
        }

        private void ReadChunk()
        {
            Span<byte> bytes = chunk.AsSpan(0, (int)Math.Min(remaining, chunk.Length));
            Source.ReadExactly(bytes);
            int bodyCount = (int)Math.Min(bytes.Length, Math.Max(0, remaining - MacSize));
            mac.AppendData(bytes[..bodyCount]);
            digest?.AppendData(bytes);
            incremental?.Update(bytes);
            bytes[bodyCount..].CopyTo(trailer.AsSpan(trailerCount));
            trailerCount += bytes.Length - bodyCount;
            remaining -= bytes.Length;

            if (remaining == 0)
            {
                incremental?.Finish();
                if (!CryptographicOperations.FixedTimeEquals(mac.GetHashAndReset(), trailer))
                    throw new CryptographicException("Attachment MAC does not match.");
                if (digest is not null && !CryptographicOperations.FixedTimeEquals(digest.GetHashAndReset(), expectedDigest))
                    throw new CryptographicException("Encrypted attachment digest does not match.");
            }
            offset = 0;
            available = bodyCount;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && !Disposed)
            {
                mac.Dispose();
                digest?.Dispose();
                incremental?.Dispose();
            }
            base.Dispose(disposing);
        }
    }

    private sealed class PlaintextRange : AttachmentReadStream
    {
        private readonly IncrementalHash? digest;
        private readonly byte[] expectedHash;
        private long remaining;
        private bool finished;
        private bool failed;

        internal PlaintextRange(Stream source, long length, ReadOnlySpan<byte> expectedHash) : base(source)
        {
            remaining = length;
            this.expectedHash = expectedHash.ToArray();
            if (!expectedHash.IsEmpty)
                digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        }

        public override int Read(Span<byte> buffer)
        {
            ObjectDisposedException.ThrowIf(Disposed, this);
            if (failed)
                throw new CryptographicException("Attachment decryption has already failed.");
            if (buffer.IsEmpty || finished)
                return 0;

            try
            {
                int count = 0;
                if (remaining > 0)
                {
                    count = Source.Read(buffer[..(int)Math.Min(buffer.Length, remaining)]);
                    if (count == 0)
                        throw new EndOfStreamException("Attachment is shorter than its declared plaintext length.");
                    digest?.AppendData(buffer[..count]);
                    remaining -= count;
                }
                if (remaining == 0)
                {
                    Source.CopyTo(Stream.Null);
                    if (digest is not null && !CryptographicOperations.FixedTimeEquals(digest.GetHashAndReset(), expectedHash))
                        throw new CryptographicException("Attachment plaintext hash does not match.");
                    finished = true;
                }
                return count;
            }
            catch
            {
                failed = true;
                throw;
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && !Disposed)
                digest?.Dispose();
            base.Dispose(disposing);
        }
    }
}
