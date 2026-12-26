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
using Google.Protobuf;
using LibSignal.Svrb.Proto;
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
    [DataRow("534241434b555001808080808001", BackupError.Parse, "incorrect varint")]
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

    /// <summary>Checks the upstream raw containers with invalid authentication or authenticated incomplete ciphertext.</summary>
    [TestMethod]
    public void UpstreamRawContainerErrors()
    {
        var key = UpstreamKey();
        byte[] badHmac = [.. "abcdefghijklmnop"u8, .. new byte[32]];
        var authentication = Assert.ThrowsExactly<BackupException>(() => BackupContainer.Open(badHmac, key));
        Assert.AreEqual(BackupError.InvalidHmac, authentication.Error);

        byte[] validTag = Convert.FromHexString("9cc04bb3286dfb4f3f2ba292c9ef192bbec3d8b244aa65e69341a935f61f4fda");
        byte[] incomplete = [.. "abcdefghijklmnopqrstuvwxyz"u8, .. validTag];
        var ciphertext = Assert.ThrowsExactly<BackupException>(() => BackupContainer.Open(incomplete, key));
        Assert.AreEqual(BackupError.Parse, ciphertext.Error);
        Assert.AreEqual("truncated AES-CBC ciphertext", ciphertext.Message);
    }

    /// <summary>Reads both upstream container layouts with and without padding after the gzip member.</summary>
    [TestMethod]
    [DataRow(false, false)]
    [DataRow(false, true)]
    [DataRow(true, false)]
    [DataRow(true, true)]
    public void UpstreamContainerRoundTrip(bool modern, bool pad)
    {
        var key = UpstreamKey();
        byte[] contents = "this was a triumph"u8.ToArray();
        using var wire = new MemoryStream();
        if (modern)
        {
            var metadata = new MetadataPb
            {
                Iv = ByteString.CopyFrom(new byte[12]),
                Pair = { Pair(1, 2), Pair(3, 4) },
            };
            wire.Write("SBACKUP\x01"u8);
            metadata.WriteDelimitedTo(wire);
        }
        wire.Write(MakeContainer(contents, key, pad, paddingLength: 55));
        using Stream opened = BackupContainer.Open(wire.ToArray(), key);
        using var result = new MemoryStream();
        opened.CopyTo(result);
        CollectionAssert.AreEqual(contents, result.ToArray());

        static MetadataPb.Types.Pair Pair(byte ct, byte salt) => new()
        {
            Ct = ByteString.CopyFrom(Enumerable.Repeat(ct, 48).ToArray()),
            PwSalt = ByteString.CopyFrom(Enumerable.Repeat(salt, 32).ToArray()),
        };
    }

    /// <summary>Removes the complete terminal PKCS#7 block from an aligned compressed payload.</summary>
    [TestMethod]
    public void ContainerWithFullPaddingBlock()
    {
        byte[] expected = "this was a triumph"u8.ToArray();
        using var compressed = new MemoryStream();
        using (var gzip = new GZipStream(compressed, CompressionLevel.Optimal, leaveOpen: true))
            gzip.Write(expected);
        compressed.SetLength((compressed.Length + 15) / 16 * 16);
        var key = UpstreamKey();
        using var aes = Aes.Create();
        aes.SetKey(key.AesKeyBytes);
        byte[] ciphertext = aes.EncryptCbc(compressed.ToArray(), new byte[16], PaddingMode.PKCS7);
        Assert.AreEqual(compressed.Length + 16, ciphertext.LongLength);

        using Stream opened = BackupContainer.Open(AssembleContainer(ciphertext, key), key);
        using var output = new MemoryStream();
        opened.CopyTo(output);
        CollectionAssert.AreEqual(expected, output.ToArray());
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

    /// <summary>Keeps authenticated input stable when the caller replaces the original buffer.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void CallerCannotSwapAuthenticatedContents(bool pad)
    {
        var key = UpstreamKey();
        byte[] expected = "this was a triumph"u8.ToArray();
        byte[] first = MakeContainer(expected, key, pad, paddingLength: 55);
        byte[] replacement = MakeContainer("THIS WAS A TRIUMPH"u8.ToArray(), key, pad, paddingLength: 55);
        using Stream opened = BackupContainer.Open(first, key);
        Assert.HasCount(first.Length, replacement);
        replacement.CopyTo(first, 0);
        using var output = new MemoryStream();
        opened.CopyTo(output);
        CollectionAssert.AreEqual(expected, output.ToArray());
    }

    /// <summary>Reads different plaintext sizes from the authenticated AES and gzip container.</summary>
    [TestMethod]
    [DataRow(0, false)]
    [DataRow(26, false)]
    [DataRow(256, false)]
    [DataRow(1024, true)]
    public void ContainerPayloadRoundTrip(int size, bool pad)
    {
        byte[] expected = size switch
        {
            26 => "abcdefghijklmnopqrstuvwxyz"u8.ToArray(),
            256 => Enumerable.Repeat((byte)0xab, 256).ToArray(),
            _ => Enumerable.Range(0, size).Select(index => (byte)index).ToArray(),
        };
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

    /// <summary>Requires a complete first gzip member and ignores a following member.</summary>
    [TestMethod]
    [DataRow("truncated")]
    [DataRow("corrupt")]
    [DataRow("second member")]
    public void GzipMember(string scenario)
    {
        using var frames = BackupParityTests.Frames(BackupAccountPermutationTests.MakeAccount());
        var key = BackupFixtures.Key(legacy: true);
        byte[] first = Compress(frames.ToArray());
        byte[] gzip = scenario switch
        {
            "truncated" => first[..^8],
            "second member" => [.. first, .. Compress([1, 0])],
            _ => first,
        };
        if (scenario == "corrupt")
            gzip[^8] ^= 1;
        using var aes = Aes.Create();
        aes.SetKey(key.AesKeyBytes);
        byte[] container = AssembleContainer(aes.EncryptCbc(gzip, new byte[16], PaddingMode.PKCS7), key);
        var result = MessageBackup.Validate(container, key, BackupPurpose.RemoteBackup);
        Assert.AreEqual(scenario == "second member", result.IsValid, result.Error?.Message);
        if (scenario == "truncated")
            StringAssert.Contains(result.Error!.Message, "unexpected end of file");
    }

    /// <summary>Reads a file with bounded I/O and allocations and authenticates before exposing frames.</summary>
    [TestMethod]
    public void StreamContainerUsesBoundedStorage()
    {
        using var frames = BackupParityTests.Frames(BackupAccountPermutationTests.MakeAccount());
        var key = BackupFixtures.Key(legacy: true);
        byte[] container = MakeContainer(frames.ToArray(), key, pad: true, paddingLength: 8 * 1024 * 1024);
        using var input = new BoundedFile(Path.Combine(Path.GetTempPath(), Path.GetRandomFileName()));
        input.Write(container);
        input.Position = 0;

        long start = GC.GetAllocatedBytesForCurrentThread();
        var result = MessageBackup.Validate(input, key, BackupPurpose.RemoteBackup);
        long allocated = GC.GetAllocatedBytesForCurrentThread() - start;
        Assert.IsTrue(result.IsValid, result.Error?.Message);
        Assert.IsLessThan(2 * 1024 * 1024L, allocated);

        input.Position = 0;
        using var opened = BackupContainer.Open(input, key);
        input.Position = input.Length - 1;
        input.WriteByte((byte)(container[^1] ^ 1));
        input.Position = 0;
        Assert.AreEqual(BackupError.InvalidHmac, MessageBackup.Validate(input, key, BackupPurpose.RemoteBackup).Error?.Error);
        using var recovered = new MemoryStream();
        opened.CopyTo(recovered);
        CollectionAssert.AreEqual(frames.ToArray(), recovered.ToArray());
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
    [DataRow("8080808010", 3u, "incorrect varint")]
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

    /// <summary>Reads the upstream records without asking the source to read an empty span.</summary>
    [TestMethod]
    public void ReadingLengthNeverUsesEmptyBuffer()
    {
        using var input = new ShortReads([9, .. "123456789"u8, 7, .. "abcdefg"u8]);
        CollectionAssert.AreEqual("123456789"u8.ToArray(), BackupFrames.ReadRecord(input));
        CollectionAssert.AreEqual("abcdefg"u8.ToArray(), BackupFrames.ReadRecord(input));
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

    private static MessageBackupKey UpstreamKey() => new(
        Convert.FromHexString("20e6ab57b87e051f3e695e953cf8a261dd307e4f92ae2921673f1d397e07887b"),
        Convert.FromHexString("602af6ecfc09d695a8d58da9f18225e967979c5e03543ca0224a03cca3d9735e"));

    internal static byte[] MakeContainer(byte[] contents, MessageBackupKey key, bool pad, int paddingLength = 32)
    {
        using var compressed = new MemoryStream();
        using (var gzip = new GZipStream(compressed, CompressionLevel.Optimal, leaveOpen: true))
            gzip.Write(contents);
        if (pad)
            compressed.SetLength(compressed.Length + paddingLength);
        using var aes = Aes.Create();
        aes.SetKey(key.AesKeyBytes);
        return AssembleContainer(aes.EncryptCbc(compressed.ToArray(), new byte[16], PaddingMode.PKCS7), key);
    }

    private static byte[] Compress(byte[] contents)
    {
        using var output = new MemoryStream();
        using (var gzip = new GZipStream(output, CompressionLevel.Optimal, leaveOpen: true))
            gzip.Write(contents);
        return output.ToArray();
    }

    private static byte[] AssembleContainer(byte[] ciphertext, MessageBackupKey key)
    {
        byte[] body = [.. new byte[16], .. ciphertext];
        return [.. body, .. HMACSHA256.HashData(key.HmacKeyBytes, body)];
    }

    private sealed class BoundedFile(string path)
        : FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 4096, FileOptions.DeleteOnClose)
    {
        public override int Read(byte[] buffer, int offset, int count)
        {
            Assert.IsLessThanOrEqualTo(64 * 1024, count);
            return base.Read(buffer, offset, count);
        }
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
