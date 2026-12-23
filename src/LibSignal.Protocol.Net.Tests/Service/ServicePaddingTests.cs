// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/test/java/org/whispersystems/signalservice/internal/crypto/PaddingInputStreamTest.kt
// and api/push/PushTransportDetailsTest.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.IO;
using LibSignal.Service.Crypto;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Verifies attachment and message padding at the upstream boundaries.</summary>
[TestClass]
public sealed class ServicePaddingTests
{
    /// <summary>Retains the full input followed exclusively by zero padding.</summary>
    [TestMethod]
    public void NumerousAttachmentSizes()
    {
        for (int length = 0; length <= 2048; length++)
        {
            var plaintext = new byte[length];
            Array.Fill(plaintext, (byte)42);
            using var padded = new PaddingInputStream(new MemoryStream(plaintext), plaintext.Length);
            using var output = new MemoryStream();
            padded.CopyTo(output, 31);
            byte[] data = output.ToArray();
            Assert.AreEqual(PaddingInputStream.GetPaddedSize(length), data.LongLength);
            Assert.IsTrue(data.AsSpan(0, length).SequenceEqual(plaintext));
            Assert.AreEqual(-1, data.AsSpan(length).IndexOfAnyExcept((byte)0));
        }
    }

    /// <summary>Retains full 64-bit sizes in padding calculations.</summary>
    [TestMethod]
    [DataRow((long)int.MaxValue - 1)]
    [DataRow((long)int.MaxValue)]
    [DataRow((long)int.MaxValue + 1)]
    [DataRow(3L * 1024 * 1024 * 1024)]
    [DataRow(100L * 1024 * 1024 * 1024)]
    public void LargeAttachments(long size) => Assert.IsGreaterThanOrEqualTo(size, PaddingInputStream.GetPaddedSize(size));

    /// <summary>Finds the maximum plaintext fitting a large ciphertext budget.</summary>
    [TestMethod]
    public void LargeBudget()
    {
        const long budget = 100L * 1024 * 1024 * 1024;
        long length = PaddingInputStream.GetMaxUnpaddedSize(budget);
        Assert.IsGreaterThan((long)int.MaxValue, length);
        Assert.IsLessThanOrEqualTo(budget, PaddingInputStream.GetPaddedSize(length));
    }

    /// <summary>Checks the complete set of upstream message padding boundaries.</summary>
    [TestMethod]
    [DataRow(0, 79)]
    [DataRow(79, 159)]
    [DataRow(159, 239)]
    public void MessagePadding(int start, int end)
    {
        for (int length = start; length < end; length++)
        {
            var plaintext = new byte[length];
            byte[] padded = PushTransportDetails.GetPaddedMessageBody(plaintext);
            Assert.AreEqual(end, padded.Length);
            CollectionAssert.AreEqual(plaintext, PushTransportDetails.GetStrippedPaddingMessageBody(padded));
        }
    }
}
