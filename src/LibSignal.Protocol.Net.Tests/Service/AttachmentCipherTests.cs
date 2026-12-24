// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/test/java/org/whispersystems/signalservice/api/crypto/AttachmentCipherTest.kt,
// AttachmentCipherTestHelper.kt and AttachmentCipherStreamUtilTest.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.IO;
using System.Security.Cryptography;
using LibSignal.Service.Crypto;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Exercises the regular, incremental, archived and sticker attachment formats.</summary>
[TestClass]
public sealed class AttachmentCipherTests
{
    private static readonly byte[] Key = Data(64, 459);
    private static readonly byte[] OuterKey = Data(64, 311);
    private static readonly byte[] Iv = Data(16, 522);
    private const int Mebibyte = 1024 * 1024;

    /// <summary>Checks baseline CBC, SHA-256 and HMAC formats using independent one-shot primitives.</summary>
    [TestMethod]
    [DataRow(0, 0)]
    [DataRow(1, 0)]
    [DataRow(15, 16)]
    [DataRow(16, 64)]
    [DataRow(17, 7)]
    [DataRow(65543, 1024)]
    public void CiphertextAndDigests(int length, int chunkSize)
    {
        byte[] plaintext = Data(length, 28);
        Encrypted encrypted = Encrypt(plaintext, Key, chunkSize, pad: false);
        using var aes = Aes.Create();
        aes.Key = Key[..32];
        byte[] payload = [.. Iv, .. aes.EncryptCbc(plaintext, Iv, PaddingMode.PKCS7)];
        byte[] expected = [.. payload, .. HMACSHA256.HashData(Key.AsSpan(32), payload)];
        CollectionAssert.AreEqual(expected, encrypted.Bytes);
        CollectionAssert.AreEqual(SHA256.HashData(expected), encrypted.Digest);
        Assert.AreEqual(AttachmentCipherStreamUtil.GetCiphertextLength(length), encrypted.Bytes.LongLength);
        using var input = new MemoryStream(plaintext);
        CollectionAssert.AreEqual(encrypted.Digest, AttachmentCipherStreamUtil.ComputeCiphertextSha256(Key, Iv, input));

        if (chunkSize > 0)
        {
            using var macs = new MemoryStream();
            for (int end = chunkSize; end <= expected.Length; end += chunkSize)
                macs.Write(HMACSHA256.HashData(Key.AsSpan(32), expected.AsSpan(0, end)));
            macs.Write(HMACSHA256.HashData(Key.AsSpan(32), expected));
            CollectionAssert.AreEqual(macs.ToArray(), encrypted.Incremental);
        }
    }

    /// <summary>Checks the emitted ciphertext length for every upstream plaintext length.</summary>
    [TestMethod]
    public void CiphertextLengthSweep()
    {
        for (int length = 0; length <= 1024; length++)
        {
            using var output = new MemoryStream();
            using (var cipher = new AttachmentCipherOutputStream(output, Key, Iv, leaveOpen: true))
                cipher.Write(new byte[length]);
            Assert.AreEqual(AttachmentCipherStreamUtil.GetCiphertextLength(length), output.Length, $"Plaintext length {length}");
        }
    }

    /// <summary>Exercises the upstream randomized receive sizes with deterministic lengths and stream input.</summary>
    [TestMethod]
    [DataRow("attachment", 0)]
    [DataRow("attachment", 64 * 1024)]
    [DataRow("discard", 0)]
    [DataRow("archive", 0)]
    [DataRow("archive", 64 * 1024)]
    [DataRow("thumbnail", 0)]
    public void LargeMediaBoundaries(string mode, int chunkSize)
    {
        var sizes = new Random(451);
        for (int i = 0; i < 100; i++)
        {
            byte[] plaintext = Data(Mebibyte + sizes.Next(1, 64 * 1024), i);
            if (mode == "archive")
            {
                CheckArchivedAttachment(plaintext, chunkSize);
            }
            else if (mode == "thumbnail")
            {
                CheckArchivedThumbnail(plaintext);
            }
            else
            {
                Encrypted encrypted = Encrypt(plaintext, Key, chunkSize);
                var integrity = new AttachmentCipherInputStream.IntegrityCheck(encrypted.Digest, SHA256.HashData(plaintext));
                using var stream = Open(encrypted, plaintext.Length, Key, integrity, chunkSize);
                if (mode == "discard")
                {
                    stream.CopyTo(Stream.Null);
                    Assert.AreEqual(-1, stream.ReadByte());
                }
                else
                {
                    Assert.IsTrue(Read(stream).AsSpan().SequenceEqual(plaintext), $"Plaintext length {plaintext.Length}");
                }
            }
        }
    }

    /// <summary>Checks that flush does not finalize the cipher and that byte and span writes compose.</summary>
    [TestMethod]
    [DataRow(Mebibyte, Mebibyte, 1, false)]
    [DataRow(Mebibyte, Mebibyte, 3, false)]
    [DataRow(0, Mebibyte, 0, true)]
    [DataRow(512, 512, 0, true)]
    [DataRow(0, 256, 1, true)]
    public void OutputWriteSchedules(int firstLength, int secondLength, int flushes, bool byteWrites)
    {
        byte[] first = Data(firstLength, 70);
        byte[] second = Data(secondLength, 71);
        using var output = new MemoryStream();
        var cipher = new AttachmentCipherOutputStream(output, Key, Iv, leaveOpen: true);
        using (cipher)
        {
            cipher.Write(first);
            if (byteWrites)
            {
                for (int i = 0; i < second.Length; i++)
                {
                    cipher.WriteByte(second[i]);
                    if (flushes > 0 && i % 64 == 0)
                        cipher.Flush();
                }
            }
            else
            {
                for (int i = 0; i < flushes; i++)
                    cipher.Flush();
                cipher.Write(second);
            }
        }
        var encrypted = new Encrypted(output.ToArray(), cipher.TransmittedDigest!.Value.ToArray(), []);
        using var plaintext = Open(encrypted, firstLength + secondLength, Key, new(encrypted.Digest), 0);
        byte[] expected = [.. first, .. second];
        Assert.IsTrue(Read(plaintext).AsSpan().SequenceEqual(expected));
    }

    /// <summary>Round-trips padded attachments with each integrity mode and variable read sizes.</summary>
    [TestMethod]
    [DataRow(0, true, false)]
    [DataRow(0, false, true)]
    [DataRow(0, true, true)]
    [DataRow(1024, true, false)]
    [DataRow(1024, false, true)]
    [DataRow(1024, true, true)]
    public void RegularAttachment(int chunkSize, bool checkEncryptedDigest, bool checkPlaintextHash)
    {
        foreach (int length in new[] { 0, 1, 16, 541, 1023, 1024, 1025, 65_543, Mebibyte })
        {
            byte[] plaintext = Data(length, 29);
            Encrypted encrypted = Encrypt(plaintext, Key, chunkSize);
            var integrity = new AttachmentCipherInputStream.IntegrityCheck(
                checkEncryptedDigest ? encrypted.Digest : default, checkPlaintextHash ? SHA256.HashData(plaintext) : default);
            using var stream = Open(encrypted, plaintext.Length, Key, integrity, chunkSize);
            Assert.IsTrue(Read(stream).AsSpan().SequenceEqual(plaintext), $"Plaintext length {length}");
        }
    }

    /// <summary>Rejects mismatching keys, MACs, digests and plaintext hashes in both receive modes.</summary>
    [TestMethod]
    [DataRow(0, 0)]
    [DataRow(0, 1)]
    [DataRow(0, 2)]
    [DataRow(0, 3)]
    [DataRow(1024, 0)]
    [DataRow(1024, 1)]
    [DataRow(1024, 2)]
    [DataRow(1024, 3)]
    [DataRow(1024, 4)]
    public void AuthenticationFailures(int chunkSize, int damagedPart)
    {
        byte[] plaintext = Data(3100, 71);
        Encrypted encrypted = Encrypt(plaintext, Key, chunkSize);
        byte[] key = (byte[])Key.Clone();
        byte[] hash = SHA256.HashData(plaintext);
        byte[] toDamage = damagedPart switch
        {
            0 => key,
            1 => encrypted.Bytes,
            2 => encrypted.Digest,
            3 => hash,
            _ => encrypted.Incremental
        };
        toDamage[^1] ^= 0x80;
        var integrity = new AttachmentCipherInputStream.IntegrityCheck(encrypted.Digest, hash);
        Assert.ThrowsExactly<CryptographicException>(() =>
        {
            using var stream = Open(encrypted, plaintext.Length, key, integrity, chunkSize);
            stream.CopyTo(Stream.Null);
        });
    }

    /// <summary>Allows a verified prefix to be read before checking the final chunks.</summary>
    [TestMethod]
    public void IncrementalReadAuthenticatesBeforeReturningPrefix()
    {
        byte[] plaintext = Data(4000, 84);
        Encrypted encrypted = Encrypt(plaintext, Key, 1024);
        encrypted.Incremental[^1] ^= 1;
        var integrity = new AttachmentCipherInputStream.IntegrityCheck(encrypted.Digest);
        using var stream = Open(encrypted, plaintext.Length, Key, integrity, 1024);
        Span<byte> prefix = stackalloc byte[128];
        stream.ReadExactly(prefix);
        Assert.IsTrue(prefix.SequenceEqual(plaintext.AsSpan(0, prefix.Length)));
        Assert.ThrowsExactly<CryptographicException>(() => stream.CopyTo(Stream.Null));
    }

    /// <summary>Authenticates both backup media layers and strips their padding.</summary>
    [TestMethod]
    [DataRow(0, 0)]
    [DataRow(2399, 0)]
    [DataRow(2399, 1024)]
    [DataRow(Mebibyte, 0)]
    [DataRow(Mebibyte, 64 * 1024)]
    public void ArchivedAttachment(int length, int chunkSize) => CheckArchivedAttachment(Data(length, 41), chunkSize);

    private static void CheckArchivedAttachment(byte[] plaintext, int chunkSize)
    {
        Encrypted inner = Encrypt(plaintext, Key, chunkSize);
        Encrypted outer = Encrypt(inner.Bytes, OuterKey, 0);
        using var stream = AttachmentCipherInputStream.CreateForArchivedMedia(new MemoryStream(outer.Bytes), outer.Bytes.Length,
            OuterKey, inner.Bytes.Length, plaintext.Length, Key, SHA256.HashData(plaintext), inner.Incremental, chunkSize);
        Assert.IsTrue(Read(stream).AsSpan().SequenceEqual(plaintext), $"Plaintext length {plaintext.Length}");
    }

    /// <summary>Authenticates both thumbnail layers and retains the inner padding.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(65_777)]
    public void ArchivedThumbnail(int length) => CheckArchivedThumbnail(Data(length, 41));

    private static void CheckArchivedThumbnail(byte[] plaintext)
    {
        Encrypted inner = Encrypt(plaintext, Key, 0);
        Encrypted outer = Encrypt(inner.Bytes, OuterKey, 0, pad: false);
        using var stream = AttachmentCipherInputStream.CreateForArchivedThumbnail(new MemoryStream(outer.Bytes),
            outer.Bytes.Length, OuterKey, Key);
        byte[] padded = Read(stream);
        Assert.AreEqual(PaddingInputStream.GetPaddedSize(plaintext.Length), padded.LongLength);
        Assert.IsTrue(padded.AsSpan(0, plaintext.Length).SequenceEqual(plaintext));
        Assert.AreEqual(-1, padded.AsSpan(plaintext.Length).IndexOfAnyExcept((byte)0));
    }

    /// <summary>Rejects corruption at either archive layer for media and thumbnails.</summary>
    [TestMethod]
    [DataRow(false, true, 0)]
    [DataRow(false, false, 0)]
    [DataRow(false, true, 1024)]
    [DataRow(false, false, 1024)]
    [DataRow(true, true, 0)]
    [DataRow(true, false, 0)]
    public void ArchivedMacFailure(bool thumbnail, bool damageInner, int chunkSize)
    {
        byte[] plaintext = Data(70_000, 41);
        Encrypted inner = Encrypt(plaintext, Key, chunkSize);
        if (damageInner)
            inner.Bytes[^1] ^= 1;
        Encrypted outer = Encrypt(inner.Bytes, OuterKey, 0, pad: !thumbnail);
        if (!damageInner)
            outer.Bytes[^1] ^= 1;
        Assert.ThrowsExactly<CryptographicException>(() =>
        {
            using var input = new MemoryStream(outer.Bytes);
            using var stream = thumbnail
                ? AttachmentCipherInputStream.CreateForArchivedThumbnail(input, outer.Bytes.Length, OuterKey, Key)
                : AttachmentCipherInputStream.CreateForArchivedMedia(input, outer.Bytes.Length, OuterKey, inner.Bytes.Length,
                    plaintext.Length, Key, SHA256.HashData(plaintext), inner.Incremental, chunkSize);
            stream.CopyTo(Stream.Null);
        });
    }

    /// <summary>Rejects incorrect backup keys in either layer with both attachment receive modes.</summary>
    [TestMethod]
    [DataRow(true, 0)]
    [DataRow(false, 0)]
    [DataRow(true, 1024)]
    [DataRow(false, 1024)]
    public void WrongArchiveKey(bool innerKey, int chunkSize)
    {
        byte[] plaintext = Data(65_777, 41);
        Encrypted inner = Encrypt(plaintext, Key, chunkSize);
        Encrypted outer = Encrypt(inner.Bytes, OuterKey, 0);
        byte[] bad = Data(64, 551);
        Assert.ThrowsExactly<CryptographicException>(() =>
        {
            using var input = new MemoryStream(outer.Bytes);
            using var stream = AttachmentCipherInputStream.CreateForArchivedMedia(input, outer.Bytes.Length,
                innerKey ? OuterKey : bad, inner.Bytes.Length, plaintext.Length, innerKey ? bad : Key,
                SHA256.HashData(plaintext), inner.Incremental, chunkSize);
            stream.CopyTo(Stream.Null);
        });
    }

    /// <summary>Decrypts stickers using the derived pack key and rejects tampering.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(4097)]
    public void Sticker(int length)
    {
        byte[] plaintext = Data(length, 41);
        byte[] packKey = Data(32, 99);
        byte[] key = HKDF.DeriveKey(HashAlgorithmName.SHA256, packKey, 64, null, "Sticker Pack"u8.ToArray());
        Encrypted encrypted = Encrypt(plaintext, key, 0, pad: false);
        using var stream = AttachmentCipherInputStream.CreateForStickerData(encrypted.Bytes, packKey);
        CollectionAssert.AreEqual(plaintext, Read(stream));
        byte[] wrongPackKey = Data(32, 101);
        Assert.ThrowsExactly<CryptographicException>(() => AttachmentCipherInputStream.CreateForStickerData(encrypted.Bytes, wrongPackKey));
        encrypted.Bytes[^1] ^= 1;
        Assert.ThrowsExactly<CryptographicException>(() => AttachmentCipherInputStream.CreateForStickerData(encrypted.Bytes, packKey));
    }

    private static Stream Open(Encrypted encrypted, int plaintextLength, byte[] key,
        AttachmentCipherInputStream.IntegrityCheck integrity, int chunkSize) =>
        AttachmentCipherInputStream.CreateForAttachment(new MemoryStream(encrypted.Bytes), encrypted.Bytes.Length,
            plaintextLength, key, integrity, encrypted.Incremental, chunkSize);

    private static byte[] Read(Stream source)
    {
        using var output = new MemoryStream();
        source.CopyTo(output, 37);
        return output.ToArray();
    }

    private static byte[] Data(int length, int seed)
    {
        var data = new byte[length];
        new Random(seed).NextBytes(data);
        return data;
    }

    private static Encrypted Encrypt(byte[] plaintext, byte[] key, int chunkSize, bool pad = true)
    {
        using var data = new MemoryStream(plaintext);
        using Stream source = pad ? new PaddingInputStream(data, plaintext.Length) : data;
        using var ciphertext = new MemoryStream();
        using var incremental = new MemoryStream();
        var cipher = new AttachmentCipherOutputStream(ciphertext, key, Iv, leaveOpen: true,
            incrementalDigestOutput: chunkSize == 0 ? null : incremental, incrementalMacChunkSize: chunkSize);
        using (cipher)
        {
            int first = source.ReadByte();
            if (first >= 0)
                cipher.WriteByte((byte)first);
            cipher.Flush();
            source.CopyTo(cipher, 127);
            cipher.Flush();
            cipher.Flush();
        }
        return new(ciphertext.ToArray(), cipher.TransmittedDigest!.Value.ToArray(), incremental.ToArray());
    }

    private sealed record Encrypted(byte[] Bytes, byte[] Digest, byte[] Incremental);
}
