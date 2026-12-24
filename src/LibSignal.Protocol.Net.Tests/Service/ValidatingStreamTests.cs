// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/test/java/org/whispersystems/signalservice/api/crypto/DigestValidatingInputStreamTest.kt,
// MacValidatingInputStreamTest.kt and SkippingOutputStreamTest.java (Signal-Android v8.40.2).

#nullable enable

using System;
using System.IO;
using System.Security.Cryptography;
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

    /// <summary>Checks every upstream small MAC payload length across trailer buffer boundaries.</summary>
    [TestMethod]
    public void MacSizeSweep()
    {
        for (int length = 1; length <= 100; length++)
            Mac(length, 32);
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
    [DataRow(0, 0, 1)]
    [DataRow(1, 0, 2)]
    [DataRow(0, 1, 1)]
    [DataRow(2, 1, 1)]
    [DataRow(5, 1, 1)]
    [DataRow(0, 2, 1)]
    [DataRow(2, 2, 1)]
    [DataRow(5, 2, 1)]
    [DataRow(4, 2, 2)]
    public void SkippingWrites(int skip, int mode, int repeats)
    {
        byte[] bytes = [1, 2, 3, 4];
        using var full = new MemoryStream();
        using var partial = new MemoryStream();
        using (var stream = new SkippingOutputStream(partial, skip, leaveOpen: true))
        {
            for (int i = 0; i < repeats; i++)
            {
                if (mode == 0)
                {
                    stream.WriteByte(bytes[i]);
                    full.WriteByte(bytes[i]);
                }
                else if (mode == 1)
                {
                    stream.Write(bytes);
                    full.Write(bytes);
                }
                else
                {
                    stream.Write(bytes, 1, 3);
                    full.Write(bytes, 1, 3);
                }
            }
        }
        CollectionAssert.AreEqual(full.ToArray().AsSpan(Math.Min(skip, (int)full.Length)).ToArray(), partial.ToArray());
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
        CollectionAssert.AreEqual(bytes, output.ToArray());
        if (valid)
        {
            Assert.AreEqual(-1, input.ReadByte());
            Assert.AreEqual(0, input.Read(buffer, 1, block));
        }
        else
        {
            Assert.ThrowsExactly<CryptographicException>(() => input.Read(buffer, 1, block));
        }
        Assert.IsTrue(input.ValidationAttempted);
    }
}
