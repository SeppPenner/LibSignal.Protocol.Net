// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/keytrans/src/{log,implicit,guide}.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Numerics;
using Google.Protobuf;
using LibSignal.KeyTrans;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.KeyTrans;

/// <summary>Checks the upstream log vectors and bounded search tree cases.</summary>
[TestClass]
public sealed class TreeProofTests
{
    /// <summary>Evaluates the upstream sparse batch inclusion proof.</summary>
    [TestMethod]
    public void BatchInclusion()
    {
        ulong[] positions = [0, 1, 2, 4, 8, 16];
        var leaves = new SortedDictionary<ulong, byte[]>();
        for (byte i = 0; i < positions.Length; i++)
        {
            byte[] leaf = new byte[32];
            leaf[0] = i;
            leaves.Add(positions[i], leaf);
        }

        var proof = new ByteString[7];
        for (byte i = 0; i < proof.Length; i++)
        {
            byte[] leaf = new byte[32];
            leaf[0] = (byte)(6 + i);
            proof[i] = ByteString.CopyFrom(leaf);
        }
        byte[] root = MerkleProof.Inclusion(18, leaves, proof);
        Assert.AreEqual("435b929d1b8da2cb7f35119903c1f72d3f048e30b0dd0081a97b41f8da37f58f",
            Convert.ToHexStringLower(root));
    }

    /// <summary>Checks the upstream log consistency proof and both mismatched-root cases.</summary>
    [TestMethod]
    public void VerifyConsistency()
    {
        byte[] from = Convert.FromHexString("47cffc2f3d88213d58d25ec12a2284cc94dd7736a5a2f99b5e49543f6d324409");
        byte[] to = Convert.FromHexString("7b830576af52cb15e47f51bf0859c7918858881a2ae1945889e15e89f0b6b654");
        string[] hashes =
        [
            "817b7723f0c429cc053f1690cdd9ef6357cf544c90b2b898f2b17647379a55f0",
            "a3d4fac233766d3f546ce7d21683bcfd442db3da1fd8f672b04223cd7e26e1d4",
            "02632c875f214195b9c116a13a105b7a5a891d3bf19d77e1c807380d918623d5",
            "cb0c07deb12feceeca301453fdc65fb15a1bada91dc69f5b045a3fb647a216ba",
            "f23e0ed32b4481c6619e6175105f6a555f55a7b6d98d4f297f4a292bfeedebb1",
            "7343774893f3b7b4dac9d1a5cb4e88d5c57b71dba95aa377f88da043af030df2",
            "bc593d72ffdfda9b8cbbc758e10a8bd07e8aed332f8c9168cbf834e8d1d80012",
            "32ef158c2def8c641f5c5392b6d248508b7d0fc1ea5ccda1deaf866d38e93ca4",
            "74e16d5b930d68f3228396f35717df5a2f6b58382c8d82a14d1c1f5190900f14",
            "db84e6de2d857cf6753b7321f5c3e6c7e66aaf8ec2c7b94b7959c462a4fc8162",
            "6263b4af228c862edcc8b63ca33d4e67d1d278000e1f7c3eb8cd56039b9613b3",
        ];
        ByteString[] proof = hashes.Select(hex => ByteString.CopyFrom(Convert.FromHexString(hex))).ToArray();
        MerkleProof.VerifyConsistency(1078, 2000, proof, from, to);
        Assert.ThrowsExactly<KeyTransparencyException>(() => MerkleProof.VerifyConsistency(1078, 2000, proof, from, from));
        Assert.ThrowsExactly<KeyTransparencyException>(() => MerkleProof.VerifyConsistency(1078, 2000, proof, to, to));
    }

    /// <summary>Checks bounded monitoring paths at small and maximum tree sizes.</summary>
    [TestMethod]
    public void MonitoringPaths()
    {
        CollectionAssert.AreEqual(new ulong[] { 11, 15 }, new ImplicitTree(0, 20).MonitoringPath(10).ToArray());
        CollectionAssert.AreEqual(new ulong[] { 3 }, new ImplicitTree(2, 4).MonitoringPath(2).ToArray());
        Assert.IsEmpty(new ImplicitTree(0, 1).FullMonitoringPath(0));
        Assert.IsEmpty(new ImplicitTree(0, LeftBalancedTree.MaxSize).FullMonitoringPath(LeftBalancedTree.MaxSize - 1));
        Assert.ThrowsExactly<KeyTransparencyException>(() => new ImplicitTree(0, 1).FullMonitoringPath(1));
        Assert.ThrowsExactly<KeyTransparencyException>(() => new ImplicitTree(1, 1));
        Assert.ThrowsExactly<KeyTransparencyException>(() => new ImplicitTree(0, LeftBalancedTree.MaxSize + 1));
        Assert.IsNull(ImplicitTree.NextMonitor([ulong.MaxValue]));
    }

    /// <summary>Searches the upstream version and most-recent cases within the requested log bounds.</summary>
    [TestMethod]
    [DataRow(700UL, 399UL, 0U, 100UL)]
    [DataRow(700UL, 399UL, 1U, 399UL)]
    [DataRow(700UL, 701UL, null, 100UL)]
    [DataRow(700UL, 399UL, null, 399UL)]
    [DataRow(700UL, 699UL, null, 699UL)]
    [DataRow(701UL, 700UL, null, 700UL)]
    public void GuidesProofSearch(ulong end, ulong target, uint? desiredVersion, ulong expected)
    {
        const ulong start = 100;
        var requested = new List<ulong>();
        var tree = new ImplicitTree(start, end);
        var (step, position) = tree.Guide(desiredVersion, id =>
        {
            Assert.IsTrue(start <= id && id < end);
            requested.Add(id);
            return id < target ? 0u : 1u;
        });
        Assert.AreEqual(expected, position);
        Assert.AreEqual(expected, requested[step]);
    }

    /// <summary>Checks the bounded path for the upstream roots, interior leaves and invalid nodes.</summary>
    [TestMethod]
    [DataRow(0UL, 0UL, 1UL, new ulong[0])]
    [DataRow(15UL, 0UL, 20UL, new ulong[0])]
    [DataRow(10UL, 0UL, 20UL, new ulong[] { 11, 15 })]
    [DataRow(19UL, 0UL, 20UL, new ulong[0])]
    [DataRow(2UL, 2UL, 4UL, new ulong[] { 3 })]
    [DataRow(LeftBalancedTree.MaxSize - 1, 0UL, LeftBalancedTree.MaxSize, new ulong[0])]
    [DataRow(1UL, 2UL, 4UL, null)]
    [DataRow(4UL, 2UL, 4UL, null)]
    [DataRow(ulong.MaxValue, 0UL, 20UL, null)]
    public void BoundedMonitoringPath(ulong node, ulong start, ulong size, ulong[]? expected)
    {
        var tree = new ImplicitTree(start, size);
        if (expected is null)
            Assert.ThrowsExactly<KeyTransparencyException>(() => tree.MonitoringPath(node).ToArray());
        else
            CollectionAssert.AreEqual(expected, tree.MonitoringPath(node).ToArray());
    }

    /// <summary>Rejects nodes outside every upstream small-tree monitoring range.</summary>
    [TestMethod]
    public void MonitoringRejectsOutOfRangeNodes()
    {
        for (ulong size = 1; size < 40; size++)
        {
            for (ulong start = 0; start < size; start++)
            {
                var tree = new ImplicitTree(start, size);
                for (ulong node = 0; node < 60; node++)
                {
                    if (node < start || node >= size)
                        Assert.ThrowsExactly<KeyTransparencyException>(() => tree.MonitoringPath(node).ToArray());
                }
            }
        }
    }

    /// <summary>Checks the upstream overflow and empty-input boundaries for the next monitor size.</summary>
    [TestMethod]
    [DataRow(null, null)]
    [DataRow((1UL << 63) - 1, null)]
    [DataRow(ulong.MaxValue, null)]
    [DataRow(ulong.MaxValue - 1, null)]
    [DataRow(1UL << 63, (1UL << 63) + 2)]
    [DataRow((1UL << 63) - 2, 1UL << 63)]
    public void NextMonitorLargeEntries(ulong? node, ulong? expected) =>
        Assert.AreEqual(expected, ImplicitTree.NextMonitor(node is { } entry ? [entry] : []));

    /// <summary>Exercises the upstream root, frontier, monitoring path and next monitor properties with seeded inputs.</summary>
    [TestMethod]
    [DataRow(0x5150)]
    [DataRow(0x2026)]
    [DataRow(0xCA1)]
    public void ImplicitTreeProperties(int seed)
    {
        var random = new Random(seed);
        for (int i = 0; i < 512; i++)
        {
            ulong n = (ulong)random.NextInt64(1, i % 2 == 0 ? 64 : (long)LeftBalancedTree.MaxSize + 1);
            ulong start = (ulong)random.NextInt64((long)n);
            var tree = new ImplicitTree(start, n);
            ulong root = tree.Root;
            ulong halfWidth = (1UL << LeftBalancedTree.Level(root)) - 1;
            string context = $"Seed {seed}, sample {i}, start {start}, size {n}";
            Assert.IsTrue(start <= root && root < n, context);
            Assert.IsTrue(root - halfWidth <= start && root + halfWidth >= n - 1, context);

            List<ulong> frontier = tree.Frontier();
            int height = BitOperations.Log2(n);
            Assert.IsTrue(frontier.Count <= height + 1, context);
            Assert.AreEqual(n - 1, frontier[^1], context);
            Assert.IsTrue(frontier.All(node => start <= node && node < n), context);

            ulong entry = (i % 3) switch
            {
                0 => start,
                1 => n - 1,
                _ => (ulong)random.NextInt64((long)start, (long)n),
            };
            Assert.IsTrue(tree.FullMonitoringPath(entry).Count <= 2 * height + 2, context);
            ulong after = n + (ulong)random.Next(63);
            Assert.ThrowsExactly<KeyTransparencyException>(() => tree.FullMonitoringPath(after), context);
            if (start > 0)
                Assert.ThrowsExactly<KeyTransparencyException>(() => tree.FullMonitoringPath(start - 1), context);

            ulong[] entries = Enumerable.Range(0, random.Next(1, 8))
                .Select(_ => (ulong)random.NextInt64(random.Next(2) == 0 ? 64 : (long)LeftBalancedTree.MaxSize)).ToArray();
            ulong min = entries.Min();
            ulong? next = ImplicitTree.NextMonitor(entries);
            Assert.IsTrue(next > min && next <= 2 * min + 2, context);
        }
    }

    /// <summary>Runs the upstream encode-to-curve termination test over seeded public inputs.</summary>
    [TestMethod]
    public void VrfEncodingTerminates()
    {
        var random = new Random(0x7507);
        Span<byte> data = stackalloc byte[34];
        for (int i = 0; i < 256; i++)
        {
            random.NextBytes(data);
            _ = VrfPublicKey.HashToCurve(data[..32], data[32..]);
        }
    }
}
