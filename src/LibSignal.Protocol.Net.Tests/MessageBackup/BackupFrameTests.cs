// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/{frame,parse}.rs and rust/message-backup/src/frame/{aes_read,block_stream,cbc,mac_read,unpad}.rs
// (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.MessageBackup.Tests;

/// <summary>Checks backup framing, encrypted container boundaries and short reads.</summary>
[TestClass]
public sealed class BackupFrameTests
{
    /// <summary>Rejects truncated and malformed container prefixes before opening the payload.</summary>
    [TestMethod]
    [DataRow("", BackupError.Parse, "unexpected end of file")]
    [DataRow("31323334", BackupError.Parse, "unexpected end of file")]
    [DataRow("3132333435363738", BackupError.Parse, "unexpected end of file")]
    [DataRow("534241434b555001", BackupError.Parse, "unexpected end of file")]
    [DataRow("534241434b55500101", BackupError.Parse, "unexpected end of file")]
    [DataRow("534241434b5550010100", BackupError.InvalidProtobuf, "invalid protobuf")]
    [DataRow("534241434b555001ffffffff0f", BackupError.Parse, "exceeds maximum")]
    [DataRow("534241434b55500180", BackupError.Parse, "unexpected EOF")]
    [DataRow("534241434b555001808080808080808080808001", BackupError.Parse, "incorrect varint")]
    public void InvalidContainerPrefix(string encoded, BackupError expected, string message)
    {
        byte[] container = Convert.FromHexString(encoded);
        var error = Assert.ThrowsExactly<BackupException>(() => BackupContainer.Open(container, BackupFixtures.Key(legacy: false)));
        Assert.AreEqual(expected, error.Error);
        StringAssert.Contains(error.Message, message);
    }

    /// <summary>Rejects an invalid HMAC on compressed backups with and without length padding.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void ContainerHmacMismatch(bool pad)
    {
        var key = BackupFixtures.Key(legacy: true);
        byte[] contents = "a backup payload"u8.ToArray();
        byte[] container = MakeContainer(contents, key, pad);
        using (Stream opened = BackupContainer.Open(container, key))
        {
            using var restored = new MemoryStream();
            opened.CopyTo(restored);
            CollectionAssert.AreEqual(contents, restored.ToArray());
        }
        container[^1] ^= 1;
        Assert.AreEqual(BackupError.InvalidHmac,
            Assert.ThrowsExactly<BackupException>(() => BackupContainer.Open(container, key)).Error);
    }

    /// <summary>Reads different plaintext sizes from the authenticated AES and gzip container.</summary>
    [TestMethod]
    [DataRow(0, false)]
    [DataRow(26, false)]
    [DataRow(256, false)]
    [DataRow(1024, true)]
    public void ContainerPayloadRoundTrip(int size, bool pad)
    {
        byte[] expected = Enumerable.Range(0, size).Select(index => (byte)index).ToArray();
        var key = BackupFixtures.Key(legacy: true);
        using Stream opened = BackupContainer.Open(MakeContainer(expected, key, pad), key);
        using var output = new MemoryStream();
        opened.CopyTo(output, 17);
        CollectionAssert.AreEqual(expected, output.ToArray());
        Assert.AreEqual(-1, opened.ReadByte());
    }

    /// <summary>Reads the authenticated snapshot in several buffer sizes after releasing the input bytes.</summary>
    [TestMethod]
    [DataRow(1)]
    [DataRow(16)]
    [DataRow(32)]
    public async Task ContainerSnapshotReadBoundaries(int readSize)
    {
        byte[] expected = "Supercalifragilisticexpialidocious"u8.ToArray();
        var key = BackupFixtures.Key(legacy: true);
        byte[] container = MakeContainer(expected, key, pad: true);
        using Stream opened = BackupContainer.Open(container, key);
        Array.Clear(container);
        byte[] restored = new byte[expected.Length + readSize];
        int offset = 0;
        int count;
        while ((count = await opened.ReadAsync(restored.AsMemory(offset, readSize))) != 0)
            offset += count;
        Assert.AreEqual(expected.Length, offset);
        CollectionAssert.AreEqual(expected, restored[..offset]);
        Assert.AreEqual(0, await opened.ReadAsync(restored.AsMemory(0, readSize)));
    }

    /// <summary>Checks the ciphertext block length and PKCS#7 padding after successful authentication.</summary>
    [TestMethod]
    [DataRow(0, "truncated AES-CBC ciphertext")]
    [DataRow(10, "truncated AES-CBC ciphertext")]
    [DataRow(15, "truncated AES-CBC ciphertext")]
    [DataRow(16, "invalid PKCS#7 padding")]
    [DataRow(33, "truncated AES-CBC ciphertext")]
    public void AuthenticatedContainerRejectsBadBlocks(int length, string message)
    {
        var key = BackupFixtures.Key(legacy: true);
        byte[] ciphertext = new byte[length];
        if (length == 16)
        {
            using var aes = Aes.Create();
            aes.SetKey(key.AesKeyBytes);
            ciphertext = aes.EncryptCbc(new byte[16], new byte[16], PaddingMode.None);
        }
        byte[] container = AssembleContainer(ciphertext, key);
        var error = Assert.ThrowsExactly<BackupException>(() => BackupContainer.Open(container, key));
        Assert.AreEqual(BackupError.Parse, error.Error);
        StringAssert.Contains(error.Message, message);
    }

    /// <summary>Checks EOF, truncated prefixes and maximum-length enforcement before reading a frame body.</summary>
    [TestMethod]
    [DataRow("80", 3u, "unexpected EOF")]
    [DataRow("8080808080808080808000", 3u, "incorrect varint")]
    [DataRow("04", 3u, "frame length 4 exceeds maximum of 3")]
    [DataRow("030101", 3u, "unexpected end of file")]
    public void BadRecordBoundaries(string bytes, uint maximum, string expected)
    {
        using var stream = new ShortReads(Convert.FromHexString(bytes));
        var error = Assert.ThrowsExactly<BackupException>(() => BackupFrames.ReadRecord(stream, maximum));
        Assert.AreEqual(BackupError.Parse, error.Error);
        Assert.AreEqual(expected, error.Message);
    }

    /// <summary>Keeps record boundaries over short reads, including multibyte lengths and a clean EOF.</summary>
    [TestMethod]
    public void ReadsConsecutiveUpstreamRecords()
    {
        byte[] last = new byte[256];
        Array.Fill(last, (byte)0xab);
        using var input = new ShortReads([5, .. "12345"u8, 7, .. "abcdefg"u8, 0x80, 2, .. last]);
        CollectionAssert.AreEqual("12345"u8.ToArray(), BackupFrames.ReadRecord(input));
        CollectionAssert.AreEqual("abcdefg"u8.ToArray(), BackupFrames.ReadRecord(input));
        CollectionAssert.AreEqual(last, BackupFrames.ReadRecord(input));
        Assert.IsNull(BackupFrames.ReadRecord(input));
    }

    /// <summary>Enforces the frame limit before reading the payload and accepts a frame at the limit.</summary>
    [TestMethod]
    public void ReadRecordMaximumLength()
    {
        using var input = new ShortReads([5, .. "hello"u8]);
        var error = Assert.ThrowsExactly<BackupException>(() => BackupFrames.ReadRecord(input, 4));
        Assert.AreEqual("frame length 5 exceeds maximum of 4", error.Message);
        Assert.AreEqual(1L, input.Position);
        input.Position = 0;
        CollectionAssert.AreEqual("hello"u8.ToArray(), BackupFrames.ReadRecord(input, 5));
    }

    /// <summary>Reads one byte at a time and propagates an I/O failure during a frame read.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void FrameShortReadsAndIoError(bool fails)
    {
        using var stream = new ShortReads([3, 0x98, 3, 1, 0], fails ? 2 : null);
        if (fails)
        {
            var error = Assert.ThrowsExactly<BackupException>(() => BackupFrames.ReadRecord(stream));
            Assert.AreEqual(BackupError.Parse, error.Error);
            Assert.IsInstanceOfType<IOException>(error.InnerException);
            Assert.AreEqual("source failed", error.Message);
        }
        else
        {
            CollectionAssert.AreEqual(new byte[] { 0x98, 3, 1 }, BackupFrames.ReadRecord(stream));
            CollectionAssert.AreEqual(Array.Empty<byte>(), BackupFrames.ReadRecord(stream));
            Assert.IsNull(BackupFrames.ReadRecord(stream));
        }
    }

    private static byte[] MakeContainer(byte[] contents, MessageBackupKey key, bool pad)
    {
        using var compressed = new MemoryStream();
        using (var gzip = new GZipStream(compressed, CompressionLevel.Optimal, leaveOpen: true))
            gzip.Write(contents);
        if (pad)
            compressed.SetLength(compressed.Length + 32);
        using var aes = Aes.Create();
        aes.SetKey(key.AesKeyBytes);
        return AssembleContainer(aes.EncryptCbc(compressed.ToArray(), new byte[16], PaddingMode.PKCS7), key);
    }

    private static byte[] AssembleContainer(byte[] ciphertext, MessageBackupKey key)
    {
        byte[] body = [.. new byte[16], .. ciphertext];
        return [.. body, .. HMACSHA256.HashData(key.HmacKeyBytes, body)];
    }

    private sealed class ShortReads(byte[] data, int? failAt = null) : MemoryStream(data)
    {
        /// <inheritdoc/>
        public override int ReadByte()
        {
            CheckFailure();
            return base.ReadByte();
        }

        /// <inheritdoc/>
        public override int Read(Span<byte> buffer)
        {
            Assert.IsFalse(buffer.IsEmpty);
            CheckFailure();
            return base.Read(buffer[..Math.Min(buffer.Length, 1)]);
        }

        /// <inheritdoc/>
        public override int Read(byte[] buffer, int offset, int count)
        {
            Assert.IsGreaterThan(0, count);
            CheckFailure();
            return base.Read(buffer, offset, Math.Min(count, 1));
        }

        private void CheckFailure()
        {
            if (Position == failAt)
                throw new IOException("source failed");
        }
    }
}
