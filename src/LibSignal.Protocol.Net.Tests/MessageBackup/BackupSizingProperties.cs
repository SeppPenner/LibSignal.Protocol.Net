// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/padding.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.MessageBackup.Tests;

/// <summary>Checks the upstream DEFLATE block interval and padding properties.</summary>
[TestClass]
public sealed class BackupSizingProperties
{
    private const ulong LargeBackup = 10 * 1024 * 1024;
    private const ulong SampleBlock = 37_837;

    /// <summary>Checks estimated and unestimated intervals over the upstream threshold and monotonic progression.</summary>
    [TestMethod]
    public void BlockIntervals()
    {
        ulong previous = 0;
        for (ulong position = 0; position < 64 * 1024 * 1024; position += 97_003)
        {
            ulong interval = BackupSizing.FlushInterval(position);
            Assert.IsTrue(interval >= previous && interval is >= BackupSizing.MinimumIntervalBytes and <= BackupSizing.MaximumIntervalBytes);
            previous = interval;
        }
        const ulong estimate = 1 << 20;
        Assert.AreEqual(26_754UL, BackupSizing.FlushInterval(0, estimate));
        Assert.AreEqual(26_754UL, BackupSizing.FlushInterval(estimate / 2, estimate));
        Assert.AreEqual(26_754UL, BackupSizing.FlushInterval(estimate - 1, estimate));
        foreach (ulong position in new[] { estimate, 4 * estimate, 64 * estimate })
            Assert.AreEqual(BackupSizing.FlushInterval(0, position), BackupSizing.FlushInterval(position, estimate));
        foreach (ulong total in new[] { 1UL << 20, 1UL << 22, 1UL << 24 })
            Assert.AreEqual(Math.Sqrt(2), (double)BackupSizing.FlushInterval(total) / BackupSizing.FlushInterval(0, total), 0.001);
        Assert.AreEqual(BackupSizing.FlushInterval(estimate), BackupSizing.FlushInterval(estimate, 0));
    }

    /// <summary>Checks the sampler scale using a deterministic zero standard-normal sample.</summary>
    [TestMethod]
    [DataRow(0UL, 4096UL)]
    [DataRow(BackupSizing.MinimumIntervalBytes, 4096UL)]
    [DataRow(151348UL, 75674UL)]
    [DataRow(BackupSizing.MaximumIntervalBytes, 262144UL)]
    public void PaddingScale(ulong maxInterval, ulong expectedSigma)
    {
        ulong padding = BackupSizing.PaddingSize(maxInterval, LargeBackup, randomness => randomness.Fill(0xff));
        Assert.AreEqual(3 * expectedSigma, padding);
    }

    /// <summary>Draws the upstream sample count and checks the expected padding mean and standard deviation.</summary>
    [TestMethod]
    public void PaddingDistribution()
    {
        var random = new Random(0xF1A5);
        const int count = 100_000;
        const double sigma = SampleBlock / 2.0;
        double mean = 0;
        double squares = 0;
        for (int i = 1; i <= count; i++)
        {
            double sample = BackupSizing.PaddingSize(SampleBlock, LargeBackup, random.NextBytes);
            double difference = sample - mean;
            mean += difference / i;
            squares += difference * (sample - mean);
        }
        Assert.AreEqual(3 * sigma, mean, 0.01 * 3 * sigma);
        Assert.AreEqual(sigma, Math.Sqrt(squares / (count - 1)), 0.02 * sigma);
    }

    /// <summary>Samples nonzero padding and enforces the minimum backup size across the upstream cases.</summary>
    [TestMethod]
    public void PaddingIsPositiveAndMinimumSizeIsEnforced()
    {
        var random = new Random(0x5150);
        for (int i = 0; i < 100_000; i++)
            Assert.IsTrue(BackupSizing.PaddingSize(BackupSizing.MinimumIntervalBytes, LargeBackup, random.NextBytes) >= 1);
        random = new Random(0xD15C);
        foreach (ulong compressed in new[] { 0UL, 1000UL, BackupSizing.MinimumBackupBytes / 2, BackupSizing.MinimumBackupBytes - 1 })
            for (int i = 0; i < 1000; i++)
                Assert.IsTrue(compressed + BackupSizing.PaddingSize(BackupSizing.MinimumIntervalBytes, compressed, random.NextBytes)
                    >= BackupSizing.MinimumBackupBytes);
    }

    /// <summary>Uses the upstream seeded sample and checks that padding spreads backup sizes.</summary>
    [TestMethod]
    public void PaddingSpreadsSizes()
    {
        var random = new Random(0xBA5E);
        var sizes = new HashSet<ulong>();
        for (int i = 0; i < 25; i++)
            sizes.Add(LargeBackup + BackupSizing.PaddingSize(SampleBlock, LargeBackup, random.NextBytes));
        Assert.IsTrue(sizes.Count > 20);
        Assert.DoesNotContain(LargeBackup, sizes);
    }
}
