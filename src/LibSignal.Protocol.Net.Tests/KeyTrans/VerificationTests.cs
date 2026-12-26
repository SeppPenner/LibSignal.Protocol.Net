// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/keytrans/src/verify.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Linq;
using Google.Protobuf;
using LibSignal.KeyTrans;
using LibSignal.KeyTrans.Proto;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace LibSignal.Protocol.Net.Tests.KeyTrans;

/// <summary>Checks signed tree heads and state transitions for key transparency monitoring.</summary>
[TestClass]
public sealed class VerificationTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1775843959);
    private static readonly byte[] VrfKey = Convert.FromHexString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    private static readonly ByteString Index = ByteString.CopyFrom(new byte[32]);
    private static readonly ByteString SearchKey = ByteString.CopyFrom([1]);
    private static readonly ByteString Root = ByteString.CopyFrom(Enumerable.Repeat((byte)2, 32).ToArray());

    /// <summary>Requires one or more valid auditor keys when configuring the verifier.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(3)]
    public void AuditorKeyCount(int count)
    {
        ReadOnlyMemory<byte>[] keys = Enumerable.Range(1, count)
            .Select(i => (ReadOnlyMemory<byte>)Key((byte)i).GeneratePublicKey().GetEncoded()).ToArray();
        if (count == 0)
            Assert.AreEqual("auditorKeys", Assert.ThrowsExactly<ArgumentException>(() => Verifier(keys)).ParamName);
        else
            Assert.IsNotNull(Verifier(keys));
    }

    /// <summary>Matches configured auditor identities and validates operator signatures.</summary>
    [TestMethod]
    [DataRow("valid", null)]
    [DataRow("missing", "Missing server signature for a configured auditor.")]
    [DataRow("wrong key", "The tree head signature did not verify.")]
    [DataRow("unknown auditor", "Missing server signature for a configured auditor.")]
    [DataRow("extra signature", null)]
    public void OperatorSignature(string scenario, string? error)
    {
        MonitorResponse response = SignedResponse(4, Now, Now);
        TreeHead head = response.TreeHead.TreeHead;
        Signature correct = head.Signatures[0];
        var unknown = correct.Clone();
        unknown.AuditorPublicKey = ByteString.CopyFrom(Enumerable.Repeat((byte)4, 32).ToArray());
        switch (scenario)
        {
            case "missing":
                head.Signatures.Clear();
                break;
            case "wrong key":
                correct.Signature_ = Sign(3, SignedHeader(head.TreeSize, head.Timestamp));
                break;
            case "unknown auditor":
                head.Signatures[0] = unknown;
                break;
            case "extra signature":
                head.Signatures.Insert(0, unknown);
                break;
        }
        AssertHeadResult(response, error);
    }

    /// <summary>Matches configured auditor keys when replies are reordered or include additional records.</summary>
    [TestMethod]
    [DataRow(new byte[] { 5, 6, 7 }, new byte[] { 7, 5, 6 }, null)]
    [DataRow(new byte[] { 5, 6, 7 }, new byte[] { 7, 8, 5, 6 }, null)]
    [DataRow(new byte[] { 5 }, new byte[0], "Missing server signature for a configured auditor.")]
    [DataRow(new byte[] { 5 }, new byte[] { 5 }, "Missing signed head for a configured auditor.")]
    public void MatchAuditorReplies(byte[] configured, byte[] returned, string? error)
    {
        ReadOnlyMemory<byte>[] keys = configured.Select(id => (ReadOnlyMemory<byte>)Key(id).GeneratePublicKey().GetEncoded()).ToArray();
        MonitorResponse response = SignedResponse(4, Now, Now);
        response.TreeHead.TreeHead.Signatures.Clear();
        response.TreeHead.FullAuditorTreeHeads.Clear();
        foreach (byte id in returned)
            AddAuditor(response.TreeHead, id, Now.ToUnixTimeMilliseconds());
        if (error == "Missing signed head for a configured auditor.")
            response.TreeHead.FullAuditorTreeHeads.Clear();
        AssertHeadResult(response, error, verifier: Verifier(keys));
    }

    /// <summary>Checks clock skew immediately inside and outside the operator and auditor windows.</summary>
    [TestMethod]
    [DataRow(false, 0, true)]
    [DataRow(false, 86399, true)]
    [DataRow(false, -86399, true)]
    [DataRow(false, 86401, false)]
    [DataRow(false, -86401, false)]
    [DataRow(true, 0, true)]
    [DataRow(true, 86399, true)]
    [DataRow(true, -604799, true)]
    [DataRow(true, 86401, false)]
    [DataRow(true, -604801, false)]
    public void TreeHeadClockWindow(bool auditor, int seconds, bool valid)
    {
        DateTimeOffset adjusted = Now.AddSeconds(seconds);
        MonitorResponse response = SignedResponse(4, auditor ? Now : adjusted, auditor ? adjusted : Now);
        AssertHeadResult(response, valid ? null : "The tree head timestamp is outside the expected range.");
    }

    /// <summary>Checks baseline metadata before consistency proof verification.</summary>
    [TestMethod]
    [DataRow("absent", false, null)]
    [DataRow("absent", true, "Unexpected consistency proof.")]
    [DataRow("current", false, null)]
    [DataRow("current", true, "Unexpected consistency proof.")]
    [DataRow("larger", false, "The tree head precedes the stored baseline.")]
    [DataRow("larger", true, "The tree head precedes the stored baseline.")]
    [DataRow("smaller", false, "The consistency proof has an unexpected length.")]
    [DataRow("smaller", true, "The consistency proof has an unexpected length.")]
    [DataRow("newer", false, "The tree head conflicts with a previous head at the same size.")]
    [DataRow("newer", true, "Unexpected consistency proof.")]
    [DataRow("older", false, "The tree head conflicts with a previous head at the same size.")]
    [DataRow("older", true, "Unexpected consistency proof.")]
    [DataRow("smaller newer", false, "The tree head precedes the stored baseline.")]
    [DataRow("smaller newer", true, "The tree head precedes the stored baseline.")]
    [DataRow("different root", false, "The tree head conflicts with a previous head at the same size.")]
    [DataRow("different root", true, "Unexpected consistency proof.")]
    public void BaselineMetadata(string scenario, bool hasProof, string? error)
    {
        MonitorResponse response = SignedResponse(42, Now, Now);
        TreeHead previous = response.TreeHead.TreeHead.Clone();
        if (scenario == "larger")
            previous.TreeSize = 43;
        if (scenario.StartsWith("smaller", StringComparison.Ordinal))
            previous.TreeSize = 41;
        if (scenario.EndsWith("newer", StringComparison.Ordinal))
            previous.Timestamp += 42;
        if (scenario == "older")
            previous.Timestamp -= 42;
        var baseline = scenario == "absent" ? null : new VerifiedTreeHead(previous, scenario == "different root" ? Index : Root);
        if (hasProof)
            response.TreeHead.Last.Add(Index);
        AssertHeadResult(response, error, baseline);
    }

    /// <summary>Checks the stored and requested positions before evaluating monitoring proof steps.</summary>
    [TestMethod]
    [DataRow(10UL, 10UL, 10UL, "The initial position is outside the tree.")]
    [DataRow(0UL, 2UL, 2UL, "Monitored entry is outside the search range.")]
    [DataRow(2UL, 0UL, 3UL, "Monitored entry is outside the search range.")]
    [DataRow(0UL, 0UL, 2UL, "The monitoring proof has the wrong number of steps.")]
    [DataRow(0UL, 1UL, 2UL, "An empty monitoring proof must contain the tree root.")]
    [DataRow(2UL, 2UL, 3UL, "An empty monitoring proof must contain the tree root.")]
    public void MonitorPositions(ulong start, ulong entry, ulong size, string error)
    {
        var response = new MonitorResponse { TreeHead = new FullTreeHead { TreeHead = new TreeHead { TreeSize = size } } };
        response.Proofs.Add(new MonitorProof());
        AssertMonitorError(response, State(start, new() { [start] = 1 }), entry, error);
    }

    /// <summary>Rejects a monitor proof step without its required prefix.</summary>
    [TestMethod]
    public void MonitorStepRequiresPrefix()
    {
        var response = new MonitorResponse { TreeHead = new FullTreeHead { TreeHead = new TreeHead { TreeSize = 2 } } };
        response.Proofs.Add(new MonitorProof { Steps = { new ProofStep() } });
        AssertMonitorError(response, State(0, new() { [0] = 1 }), 0, "The proof step has no prefix proof.");
    }

    /// <summary>Advances monitoring pointers through proven ancestors and preserves unchanged positions.</summary>
    [TestMethod]
    [DataRow(10UL, 10UL, 1U, new ulong[] { 11, 15 }, new uint[] { 1, 2 }, 15UL, 2U)]
    [DataRow(10UL, 10UL, 1U, new ulong[0], new uint[0], 10UL, 1U)]
    [DataRow(0UL, 0UL, 1U, new ulong[0], new uint[0], 0UL, 1U)]
    [DataRow(0UL, 6UL, 1U, new ulong[] { 7, 15 }, new uint[] { 2, 3 }, 15UL, 3U)]
    [DataRow(0UL, 6UL, 1U, new ulong[] { 7, 16 }, new uint[] { 2, 3 }, 7UL, 2U)]
    public void AdvanceMonitoring(ulong start, ulong pointer, uint version, ulong[] positions, uint[] versions,
        ulong expectedPointer, uint expectedVersion)
    {
        var counters = positions.Zip(versions).ToDictionary(pair => pair.First, pair => pair.Second);
        var updated = KeyTransparency.UpdateMonitoring(State(start, new() { [pointer] = version }), 16, counters);
        CollectionAssert.AreEqual(new[] { new KeyValuePair<ulong, uint>(expectedPointer, expectedVersion) }, updated.Pointers.ToArray());
    }

    /// <summary>Rejects invalid stored positions and regressing versions.</summary>
    [TestMethod]
    [DataRow(10UL, 10UL, 10UL, new ulong[0], new uint[0], "The initial position is outside the tree.")]
    [DataRow(0UL, 100UL, 4UL, new ulong[0], new uint[0], "Monitored entry is outside the search range.")]
    [DataRow(10UL, 10UL, 16UL, new ulong[] { 11 }, new uint[] { 0 }, "A monitoring proof has a lower key version than previously verified.")]
    [DataRow(0UL, 6UL, 16UL, new ulong[] { 7, 15 }, new uint[] { 2, 0 }, "A monitoring proof has a lower key version than previously verified.")]
    public void RejectMonitoringUpdate(ulong start, ulong pointer, ulong size, ulong[] positions, uint[] versions, string error)
    {
        var counters = positions.Zip(versions).ToDictionary(pair => pair.First, pair => pair.Second);
        var state = State(start, new() { [pointer] = 1 });
        Assert.AreEqual(error, Assert.ThrowsExactly<KeyTransparencyException>(() => KeyTransparency.UpdateMonitoring(state, size, counters)).Message);
    }

    /// <summary>Checks that converging monitoring pointers report the same version.</summary>
    [TestMethod]
    [DataRow(2U, true)]
    [DataRow(3U, false)]
    public void MergeMonitoringPointers(uint candidate, bool valid)
    {
        var state = State(10, new() { [10] = 1, [11] = 2 });
        var counters = new Dictionary<ulong, uint> { [11] = candidate };
        if (valid)
        {
            var updated = KeyTransparency.UpdateMonitoring(state, 16, counters);
            CollectionAssert.AreEqual(new[] { new KeyValuePair<ulong, uint>(11, 2) }, updated.Pointers.ToArray());
        }
        else
        {
            var exception = Assert.ThrowsExactly<KeyTransparencyException>(() => KeyTransparency.UpdateMonitoring(state, 16, counters));
            Assert.AreEqual("Monitoring proofs disagree on a key version.", exception.Message);
        }
    }

    /// <summary>Keeps distinct pointer mappings and distinguishes absent tree entries from reported counters.</summary>
    [TestMethod]
    public void ReadCountersAndRetainDistinctPointers()
    {
        var state = State(0, new() { [0] = 1, [42] = 3 });
        var updated = KeyTransparency.UpdateMonitoring(state, 64, new() { [1] = 2, [3] = 4 });
        CollectionAssert.AreEquivalent(new[] { new KeyValuePair<ulong, uint>(3, 4), new(42, 3) }, updated.Pointers.ToArray());
    }

    /// <summary>Observes the latest version even when the change appears only on the frontier.</summary>
    [TestMethod]
    public void FrontierReportsLatestVersion()
    {
        var state = State(0, new() { [10] = 0 });
        var updated = KeyTransparency.UpdateMonitoring(state, 20, new() { [11] = 0, [15] = 0, [19] = 1 });
        Assert.AreEqual(1U, updated.GreatestVersion);
        Assert.AreEqual(15UL, updated.LatestLogPosition);
    }

    /// <summary>Applies the positions and versions extracted from the upstream recorded monitor response.</summary>
    [TestMethod]
    public void AdvanceRecordedMonitoring()
    {
        var state = State(35, new() { [16777215] = 2 });
        var counters = new Dictionary<ulong, uint>
        {
            [70627367] = 2, [3621503] = 2, [3621455] = 2, [8388607] = 2, [70627372] = 2,
            [3624959] = 2, [70627327] = 2, [3407871] = 1, [16777215] = 2, [67108863] = 2,
            [70627371] = 2, [70516735] = 2, [3621471] = 2, [3621447] = 1, [3621439] = 1,
            [3621453] = 1, [3621375] = 1, [3621454] = 2, [3620863] = 1, [3145727] = 0,
            [3621887] = 2, [3670015] = 2, [3621631] = 2, [69206015] = 2, [3629055] = 2,
            [3637247] = 2, [33554431] = 2, [70615039] = 2, [3622911] = 2, [70254591] = 2,
            [3538943] = 1, [3604479] = 1, [4194303] = 2, [70627359] = 2, [3621451] = 1,
            [2097151] = 0, [70582271] = 2, [70623231] = 2,
        };
        var updated = KeyTransparency.UpdateMonitoring(state, 70627373, counters);
        CollectionAssert.AreEqual(new[] { new KeyValuePair<ulong, uint>(67108863, 2) }, updated.Pointers.ToArray());
    }

    private static KeyMonitoringState State(ulong position, Dictionary<ulong, uint> pointers) =>
        new(Index, position, pointers, true, SearchKey, pointers.Values.Max());

    private static KeyTransparency Verifier(params ReadOnlyMemory<byte>[] auditors) =>
        new(Key(1).GeneratePublicKey().GetEncoded(), VrfKey, auditors);

    internal static KeyTransparency FixtureVerifier() => Verifier(Key(5).GeneratePublicKey().GetEncoded());

    private static VerifiedTreeHead Distinguished(MonitorResponse response) => new(response.TreeHead.TreeHead, Root);

    private static void AssertMonitorError(MonitorResponse response, KeyMonitoringState state, ulong entry, string error)
    {
        var request = new MonitorRequest { Keys = { new MonitorKey { SearchKey = SearchKey, CommitmentIndex = Index, EntryPosition = entry } } };
        var pointers = new Dictionary<ByteString, KeyMonitoringState> { [SearchKey] = state };
        var exception = Assert.ThrowsExactly<KeyTransparencyException>(() =>
            FixtureVerifier().VerifyMonitor(request, response, pointers, Distinguished(response), Now));
        Assert.AreEqual(error, exception.Message);
    }

    private static void AssertHeadResult(MonitorResponse response, string? error, VerifiedTreeHead? baseline = null,
        KeyTransparency? verifier = null)
    {
        verifier ??= FixtureVerifier();
        var empty = new Dictionary<ByteString, KeyMonitoringState>();
        var distinguished = Distinguished(response);
        if (error is null)
        {
            var result = verifier.VerifyMonitor(new MonitorRequest(), response, empty, distinguished, Now, baseline);
            Assert.AreEqual(Root, result.TreeHead.Root);
        }
        else
        {
            var exception = Assert.ThrowsExactly<KeyTransparencyException>(() =>
                verifier.VerifyMonitor(new MonitorRequest(), response, empty, distinguished, Now, baseline));
            Assert.AreEqual(error, exception.Message);
        }
    }

    internal static MonitorResponse SignedResponse(ulong size, DateTimeOffset serverTime, DateTimeOffset auditorTime)
    {
        long serverTimestamp = serverTime.ToUnixTimeMilliseconds();
        var response = new MonitorResponse
        {
            Inclusion = { Root },
            TreeHead = new FullTreeHead
            {
                TreeHead = new TreeHead { TreeSize = size, Timestamp = serverTimestamp },
            },
        };
        AddAuditor(response.TreeHead, 5, auditorTime.ToUnixTimeMilliseconds());
        return response;
    }

    private static void AddAuditor(FullTreeHead full, byte id, long timestamp)
    {
        TreeHead head = full.TreeHead;
        ByteString auditorKey = ByteString.CopyFrom(Key(id).GeneratePublicKey().GetEncoded());
        head.Signatures.Add(new Signature
        {
            AuditorPublicKey = auditorKey,
            Signature_ = Sign(1, SignedHeader(head.TreeSize, head.Timestamp, id)),
        });
        full.FullAuditorTreeHeads.Add(new FullAuditorTreeHead
        {
            PublicKey = auditorKey,
            TreeHead = new AuditorTreeHead
            {
                TreeSize = head.TreeSize,
                Timestamp = timestamp,
                Signature = Sign(id, SignedHeader(head.TreeSize, timestamp, id)),
            },
        });
    }

    private static byte[] SignedHeader(ulong size, long timestamp, byte auditor = 5)
    {
        byte[] header = new byte[153];
        header[2] = 3;
        header[4] = header[38] = header[72] = 32;
        Key(1).GeneratePublicKey().GetEncoded().CopyTo(header, 5);
        VrfKey.CopyTo(header, 39);
        Key(auditor).GeneratePublicKey().GetEncoded().CopyTo(header, 73);
        BinaryPrimitives.WriteUInt64BigEndian(header.AsSpan(105), size);
        BinaryPrimitives.WriteInt64BigEndian(header.AsSpan(113), timestamp);
        Root.Span.CopyTo(header.AsSpan(121));
        return header;
    }

    private static Ed25519PrivateKeyParameters Key(byte seed) => new(Enumerable.Repeat(seed, 32).ToArray());

    private static ByteString Sign(byte seed, byte[] bytes)
    {
        var signer = new Ed25519Signer();
        signer.Init(true, Key(seed));
        signer.BlockUpdate(bytes, 0, bytes.Length);
        return ByteString.CopyFrom(signer.GenerateSignature());
    }
}
