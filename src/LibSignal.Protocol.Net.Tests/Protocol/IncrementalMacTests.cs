// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/incremental_mac.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Protocol;

/// <summary>Verifies cumulative HMAC production, validation and chunk sizing.</summary>
[TestClass]
public sealed class IncrementalMacTests
{
    private static readonly byte[] Key = Convert.FromHexString("a83481457efecc69ad1342e21d9c0297f71debbf5c9304b4c1b2e433c1a78f98");

    /// <summary>Rejects a zero chunk size.</summary>
    [TestMethod]
    public void ChunkSizeZero() => Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new IncrementalMac(Key, 0));

    /// <summary>Checks authenticating prefixes, partial chunks and exact chunk boundaries.</summary>
    [TestMethod]
    public void ProduceAndValidate()
    {
        var random = new Random(46825);
        for (int length = 0; length <= 100; length++)
        {
            var bytes = new byte[length];
            random.NextBytes(bytes);
            using var generator = new IncrementalMac(Key, 32);
            List<byte[]> digests = [];
            for (int offset = 0; offset < length;)
            {
                int count = Math.Min(length - offset, random.Next(1, 65));
                digests.AddRange(generator.Update(bytes.AsSpan(offset, count)));
                offset += count;
            }
            digests.Add(generator.Finish());
            for (int i = 0; i < digests.Count; i++)
                CollectionAssert.AreEqual(HMACSHA256.HashData(Key.AsSpan(), bytes.AsSpan(0, Math.Min((i + 1) * 32, length))), digests[i]);
            using var validator = new ValidatingMac(Key, 32, digests);
            int first = Math.Min(length, 16);
            Assert.AreEqual(0, validator.Update(bytes.AsSpan(0, first)));
            Assert.AreEqual(length / 32 * 32, validator.Update(bytes.AsSpan(first)));
            Assert.AreEqual(length % 32, validator.Finish());
        }
    }

    /// <summary>Rejects invalid or missing MACs in chunks and at the final boundary.</summary>
    [TestMethod]
    public void ValidatingSimpleTest()
    {
        byte[] bytes = "this is a simple test input string"u8.ToArray();
        byte[] first = HMACSHA256.HashData(Key.AsSpan(), bytes.AsSpan(0, 32));
        byte[] last = HMACSHA256.HashData(Key, bytes);
        using var badChunk = new ValidatingMac(Key, 32, [last, last]);
        using var badFinal = new ValidatingMac(Key, 32, [first, first]);
        using var missingFinal = new ValidatingMac(Key, 32, [first]);
        using var missingFirst = new ValidatingMac(Key, 32, [last]);
        Assert.ThrowsExactly<CryptographicException>(() => badChunk.Update(bytes));
        Assert.ThrowsExactly<CryptographicException>(() => missingFirst.Update(bytes));
        Assert.AreEqual(32, badFinal.Update(bytes));
        Assert.AreEqual(32, missingFinal.Update(bytes));
        Assert.ThrowsExactly<CryptographicException>(() => badFinal.Finish());
        Assert.ThrowsExactly<CryptographicException>(() => missingFinal.Finish());
    }

    /// <summary>Verifies the SHA-256 and SHA-512 chunk sizing examples.</summary>
    [TestMethod]
    [DataRow(32, 10u, 64)]
    [DataRow(32, 20u, 80)]
    [DataRow(32, 100u, 400)]
    [DataRow(32, 200u, 800)]
    [DataRow(32, 256u, 1024)]
    [DataRow(32, 512u, 2048)]
    [DataRow(64, 10u, 80)]
    [DataRow(64, 20u, 160)]
    [DataRow(64, 100u, 800)]
    [DataRow(64, 200u, 1600)]
    [DataRow(64, 256u, 2048)]
    [DataRow(64, 512u, 2048)]
    public void ChunkSizeExamples(int digestSize, uint mebibytes, int expectedKibibytes) =>
        Assert.AreEqual(expectedKibibytes * 1024, IncrementalMac.CalculateChunkSize(mebibytes * 1024UL * 1024, digestSize));

    /// <summary>Rounds non-divisible SHA-256 and SHA-512 chunk sizes up to the next byte.</summary>
    [TestMethod]
    [DataRow(32, 16_777_217UL)]
    [DataRow(64, 8_388_609UL)]
    public void ChunkSizeRoundsUp(int digestSize, ulong size) =>
        Assert.AreEqual(65_537, IncrementalMac.CalculateChunkSize(size, digestSize));
}
