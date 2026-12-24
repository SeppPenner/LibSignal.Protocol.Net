// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/test/java/org/whispersystems/signalservice/api/crypto/DigestValidatingInputStreamTest.kt,
// MacValidatingInputStreamTest.kt and SkippingOutputStreamTest.java (Signal-Android v8.40.2).

#nullable enable

using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using LibSignal.Service.Crypto;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Exercises the upstream stream digest, appended MAC, and prefix skipping cases.</summary>
[TestClass]
public sealed class ValidatingStreamTests
{
    /// <summary>Checks streams with correct and incorrect digests, including alternate hash algorithms.</summary>
    [TestMethod]
    [DataRow(31, 1, true, false)]
    [DataRow(31, 8, true, false)]
    [DataRow(0, 8, true, false)]
    [DataRow(31, 1, false, false)]
    [DataRow(31, 8, false, false)]
    [DataRow(31, 9, true, true)]
    public void Digest(int length, int block, bool valid, bool useMd5)
    {
        var bytes = new byte[length];
        new Random(521).NextBytes(bytes);
        byte[] expected = useMd5 ? MD5.HashData(bytes) : SHA256.HashData(bytes);
        if (!valid)
            expected[^1] ^= 0x80;
        using var stream = new DigestValidatingInputStream(new MemoryStream(bytes), expected,
            useMd5 ? HashAlgorithmName.MD5 : HashAlgorithmName.SHA256);
        CheckRead(stream, bytes, block, valid);
    }

    /// <summary>Validates the original digest fixtures with their byte, bulk and alternate hash reads.</summary>
    [TestMethod]
    [DataRow("Hello, World!", 1, true, false)]
    [DataRow("Hello, World! This is a longer message to test buffer reading.", 8192, true, false)]
    [DataRow("", 1, true, false)]
    [DataRow("Testing MD5 hash validation", 8192, true, true)]
    [DataRow("Test multiple validation calls", 8192, true, false)]
    [DataRow("Hello, World!", 1, false, false)]
    [DataRow("Hello, World! This is a test message.", 8192, false, false)]
    public void DigestFixtures(string text, int block, bool valid, bool useMd5)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(text);
        byte[] expected = useMd5 ? MD5.HashData(bytes) : valid ? SHA256.HashData(bytes) : new byte[32];
        using var stream = new DigestValidatingInputStream(new MemoryStream(bytes), expected,
            useMd5 ? HashAlgorithmName.MD5 : HashAlgorithmName.SHA256);
        CheckRead(stream, bytes, block, valid);
    }

    /// <summary>Reads in ten-byte blocks into a buffer with a moving destination offset.</summary>
    [TestMethod]
    public void DigestIncreasingOffsets()
    {
        byte[] bytes = "This is test data for offset and length reading."u8.ToArray();
        using var stream = new DigestValidatingInputStream(new MemoryStream(bytes), SHA256.HashData(bytes));
        var buffer = new byte[1024];
        int total = 0;
        int count;
        while ((count = stream.Read(buffer, total, 10)) != 0)
            total += count;
        CollectionAssert.AreEqual(bytes, buffer[..total]);
        Assert.IsTrue(stream.ValidationAttempted);
    }

    /// <summary>Checks rolling trailer handling across variable fragment widths.</summary>
    [TestMethod]
    [DataRow(0, 1)]
    [DataRow(13, 1)]
    [DataRow(32, 32)]
    [DataRow(55, 17)]
    [DataRow(75, 4)]
    [DataRow(1000, 1000)]
    public void Mac(int length, int block)
    {
        byte[] bytes = new byte[length];
        new Random(888).NextBytes(bytes);
        byte[] key = Convert.FromHexString("F203A0ACAD48AB49ACACCE");
        byte[] tagged = [.. bytes, .. HMACSHA256.HashData(key, bytes)];
        using var stream = new MacValidatingInputStream(new MemoryStream(tagged), key);
        CheckRead(stream, tagged, block, true);
    }

    /// <summary>Checks small MAC payload lengths across trailer buffer boundaries.</summary>
    [TestMethod]
    public void MacSizeSweep()
    {
        for (int length = 1; length <= 100; length++)
            Mac(length, 32);
    }

    /// <summary>Validates one hundred seeded payloads in the upstream 256 KiB to 2 MiB range.</summary>
    [TestMethod]
    public void MacLargePayloadSweep()
    {
        var random = new Random(0x6439);
        byte[] key = new byte[32];
        for (int i = 0; i < 100; i++)
        {
            byte[] data = new byte[random.Next(256 * 1024, 2 * 1024 * 1024)];
            random.NextBytes(data);
            random.NextBytes(key);
            CheckMac(data, key, 8192);
        }
    }

    /// <summary>Preserves the original payload and its MAC across byte and buffered reads.</summary>
    [TestMethod]
    [DataRow("Hello, World!", 1)]
    [DataRow("Hello, World!", 8192)]
    [DataRow("Test multiple reads after EOF", 8192)]
    [DataRow("", 8192)]
    public void MacFixtures(string text, int block) => CheckMac(Encoding.UTF8.GetBytes(text), new byte[32], block);

    /// <summary>Reads a payload and trailer that are both exactly 32 bytes long.</summary>
    [TestMethod]
    public void MacPayloadMatchesTagLength()
    {
        byte[] bytes = new byte[32];
        for (byte i = 0; i < bytes.Length; i++)
            bytes[i] = i;
        CheckMac(bytes, new byte[32], 8192);
    }

    /// <summary>Distinguishes a truncated MAC from a complete MAC computed with a different key.</summary>
    [TestMethod]
    public void MacFailureDetails()
    {
        byte[] data = "Hello, World!"u8.ToArray();
        byte[] key = new byte[32];
        byte[] wrongKey = new byte[32];
        Array.Fill(wrongKey, (byte)24);
        byte[] tagged = [.. data, .. HMACSHA256.HashData(key, data)];
        using var invalid = new MacValidatingInputStream(new MemoryStream(tagged), wrongKey);
        using var output = new MemoryStream();
        Assert.AreEqual("MAC validation failed!", Assert.ThrowsExactly<CryptographicException>(() => invalid.CopyTo(output)).Message);

        byte[] truncated = new byte[31];
        Array.Fill(truncated, (byte)5);
        using var missing = new MacValidatingInputStream(new MemoryStream(truncated), key);
        Assert.AreEqual("Stream ended before MAC could be read. Expected 32 bytes, got 31",
            Assert.ThrowsExactly<CryptographicException>(() => missing.CopyTo(output)).Message);
    }

    /// <summary>Rejects a missing or incorrect trailer at the end of the stream.</summary>
    [TestMethod]
    [DataRow(31)]
    [DataRow(32)]
    [DataRow(64)]
    public void InvalidMac(int length)
    {
        byte[] bytes = new byte[length];
        using var stream = new MacValidatingInputStream(new MemoryStream(bytes), "key"u8);
        CheckRead(stream, bytes, 5, false);
    }

    /// <summary>Skips a prefix across single-byte, ranged and repeated writes.</summary>
    [TestMethod]
    [DataRow(0, 0, 0, 1, 1, "00")]
    [DataRow(1, 0, 0, 1, 2, "01")]
    [DataRow(0, 1, 0, 5, 1, "0102030405")]
    [DataRow(3, 1, 0, 5, 1, "0405")]
    [DataRow(10, 1, 0, 5, 1, "")]
    [DataRow(0, 2, 1, 3, 1, "020304")]
    [DataRow(1, 2, 3, 2, 1, "05")]
    [DataRow(10, 2, 3, 2, 1, "")]
    [DataRow(3, 2, 3, 2, 2, "05")]
    public void SkippingWrites(int skip, int mode, int offset, int count, int repeats, string expected)
    {
        byte[] bytes = [1, 2, 3, 4, 5];
        using var partial = new MemoryStream();
        using (var stream = new SkippingOutputStream(partial, skip, leaveOpen: true))
        {
            for (int i = 0; i < repeats; i++)
            {
                if (mode == 0)
                    stream.WriteByte((byte)i);
                else if (mode == 1)
                    stream.Write(bytes);
                else
                    stream.Write(bytes, offset, count);
            }
        }
        CollectionAssert.AreEqual(Convert.FromHexString(expected), partial.ToArray());
    }

    private static void CheckMac(byte[] bytes, byte[] key, int block)
    {
        byte[] tagged = [.. bytes, .. HMACSHA256.HashData(key, bytes)];
        using var stream = new MacValidatingInputStream(new MemoryStream(tagged), key);
        CheckRead(stream, tagged, block, true);
    }

    private static void CheckRead(ValidatingInputStream input, byte[] bytes, int block, bool valid)
    {
        using var output = new MemoryStream();
        var buffer = new byte[block + 2];
        Assert.AreEqual(0, input.Read(buffer, 1, 0));
        Assert.IsFalse(input.ValidationAttempted);
        while (output.Length < bytes.Length)
        {
            int count = block == 1 ? input.ReadByte() : input.Read(buffer, 1, block);
            if (block == 1)
            {
                Assert.IsGreaterThanOrEqualTo(0, count);
                output.WriteByte((byte)count);
            }
            else
            {
                Assert.IsGreaterThan(0, count);
                output.Write(buffer, 1, count);
            }
        }
        Assert.IsFalse(input.ValidationAttempted);
        Assert.IsTrue(bytes.AsSpan().SequenceEqual(output.GetBuffer().AsSpan(0, (int)output.Length)));
        if (valid)
        {
            Assert.AreEqual(-1, input.ReadByte());
            Assert.AreEqual(-1, input.ReadByte());
            Assert.AreEqual(-1, input.ReadByte());
            Assert.AreEqual(0, input.Read(buffer, 1, block));
        }
        else if (block == 1)
        {
            Assert.ThrowsExactly<CryptographicException>(() => input.ReadByte());
        }
        else
        {
            Assert.ThrowsExactly<CryptographicException>(() => input.Read(buffer, 1, block));
        }
        Assert.IsTrue(input.ValidationAttempted);
    }
}
