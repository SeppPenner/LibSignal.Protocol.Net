// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/keytrans/src/{vrf,verify,commitments,implicit,lib}.rs and rust/net/chat/src/api/keytrans.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using Google.Protobuf;
using LibSignal.KeyTrans;
using LibSignal.KeyTrans.Proto;
using LibSignal.Net;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.KeyTrans;

/// <summary>Checks key transparency proofs against the upstream vectors and recorded staging response.</summary>
[TestClass]
public sealed class KeyTransparencyTests
{
    private static readonly DateTimeOffset ValidAt = DateTimeOffset.FromUnixTimeSeconds(1775843959);

    /// <summary>Verifies the three RFC 9381 vectors and rejects changes to every proof byte.</summary>
    [TestMethod]
    [DataRow("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
        "8657106690b5526245a92b003bb079ccd1a92130477671f6fc01ad16f26f723f26f8a57ccaed74ee1b190bed1f479d9727d2d0f9b005a6e456a35d4fb0daab1268a1b0db10836d9826a528ca76567805",
        "90cf1df3b703cce59e2a35b925d411164068269d7b2d29f3301c03dd757876ff")]
    [DataRow("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
        "f3141cd382dc42909d19ec5110469e4feae18300e94f304590abdced48aed5933bf0864a62558b3ed7f2fea45c92a465301b3bbf5e3e54ddf2d935be3b67926da3ef39226bbc355bdc9850112c8f4b02",
        "eb4440665d3891d668e7e0fcaf587f1b4bd7fbfe99d0eb2211ccec90496310eb")]
    [DataRow("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
        "9bc0f79119cc5604bf02d23b4caede71393cedfbb191434dd016d30177ccbf8096bb474e53895c362d8628ee9f9ea3c0e52c7a5c691b6c18c9979866568add7a2d41b00b05081ed0f58ee5e31b3a970e",
        "645427e5d00c62a23fb703732fa5d892940935942101e456ecca7bb217c61c45")]
    public void RfcVrfProof(string key, string alpha, string proof, string beta)
    {
        var verifier = new VrfPublicKey(Convert.FromHexString(key));
        byte[] input = Convert.FromHexString(alpha);
        byte[] pi = Convert.FromHexString(proof);
        CollectionAssert.AreEqual(Convert.FromHexString(beta), verifier.VerifyProof(input, pi));
        Assert.ThrowsExactly<KeyTransparencyException>(() => verifier.VerifyProof("a"u8, pi));
        for (int i = 0; i < pi.Length; i++)
        {
            pi[i] ^= 1;
            Assert.ThrowsExactly<KeyTransparencyException>(() => verifier.VerifyProof(input, pi), $"Proof byte {i}");
            pi[i] ^= 1;
        }
    }

    /// <summary>Checks canonical Edwards point decoding against the upstream boundary cases.</summary>
    [TestMethod]
    [DataRow("1200000000000000000000000000000000000000000000000000000000000080", true)]
    [DataRow("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", false)]
    [DataRow("0000000000000000000000000000000000000000000000000000000000000000", true)]
    [DataRow("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", false)]
    [DataRow("0100000000000000000000000000000000000000000000000000000000000080", false)]
    [DataRow("0200000000000000000000000000000000000000000000000000000000000000", false)]
    public void DecodeVrfPoint(string hex, bool valid) =>
        Assert.AreEqual(valid, VrfPublicKey.Decode(Convert.FromHexString(hex)).HasValue);

    /// <summary>Accepts a canonical public key and rejects its noncanonical encoding.</summary>
    [TestMethod]
    public void CanonicalVrfPublicKey()
    {
        byte[] canonical = Convert.FromHexString("1200000000000000000000000000000000000000000000000000000000000080");
        CollectionAssert.AreEqual(canonical, new VrfPublicKey(canonical).Serialize());
        byte[] aboveField = Convert.FromHexString("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        Assert.ThrowsExactly<ArgumentException>(() => new VrfPublicKey(aboveField));
    }

    /// <summary>Compares encode-to-curve results with the RFC 9381 point encodings.</summary>
    [TestMethod]
    [DataRow("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
        "91bbed02a99461df1ad4c6564a5f5d829d0b90cfc7903e7a5797bd658abf3318")]
    [DataRow("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
        "5b659fc3d4e9263fd9a4ed1d022d75eaacc20df5e09f9ea937502396598dc551")]
    [DataRow("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
        "bf4339376f5542811de615e3313d2b36f6f53c0acfebb482159711201192576a")]
    public void RfcVrfCurvePoint(string key, string alpha, string expected)
    {
        Span<byte> encoded = stackalloc byte[32];
        VrfPublicKey.Encode(VrfPublicKey.HashToCurve(Convert.FromHexString(key), Convert.FromHexString(alpha)), encoded);
        Assert.AreEqual(expected, Convert.ToHexStringLower(encoded));
    }

    /// <summary>Checks the four upstream commitment vectors.</summary>
    [TestMethod]
    [DataRow("", "", "edc3f59798cd87f2f48ec8836e2b6ef425cde9ab121ffdefc93d769db7cebabf")]
    [DataRow("foo", "bar", "25df431e884358826fe66f96d65702580104240abd63fa741d9ea3f32914bbf5")]
    [DataRow("foo1", "bar", "6c31a163a7660d1467fc1c997bd78b0a70b8921ca76b7eb0c6ca077f1e5e121e")]
    [DataRow("foo", "bar1", "5de6c6c9ed4bf48122f6c851c80e6eacbf885947f02f974cdc794b14c8e975f1")]
    public void Commitment(string key, string value, string expected) =>
        Assert.AreEqual(expected, Convert.ToHexStringLower(MerkleProof.Commit(
            System.Text.Encoding.ASCII.GetBytes(key), System.Text.Encoding.ASCII.GetBytes(value), new byte[16])));

    /// <summary>Verifies the staging capture for all three identifiers and preserves existing monitoring state.</summary>
    [TestMethod]
    [DataRow("ACI")]
    [DataRow("E164")]
    [DataRow("username")]
    public void RecordedSearch(string field)
    {
        var (response, stored, distinguished) = Fixture();
        var (state, condensed) = field switch
        {
            "ACI" => (stored.Aci, response.Aci),
            "E164" => (stored.E164, response.E164),
            _ => (stored.UsernameHash, response.UsernameHash),
        };
        var head = VerifiedTreeHead.FromStored(stored.LastTreeHead);
        var verified = SignalEnvironment.Staging.KeyTransparency.VerifySearch(state.SearchKey, condensed, response.TreeHead,
            ValidAt, head, distinguished, KeyMonitoringState.FromStored(state), forceMonitor: true);
        string expected = field == "ACI"
            ? "0005cdcbb178067f0ddfd258bb21d006e0aa9c7ab132d9fb5e8b027de07d947f9d0c"
            : "0090c979fdeab44a08b6da69dedeab9b29";
        Assert.AreEqual(expected, Convert.ToHexStringLower(verified.Value.Span));
        Assert.IsNotNull(verified.Monitoring);
        Assert.AreEqual(state.Index, verified.Monitoring.Index);
        Assert.AreEqual(state.Pos, verified.Monitoring.Position);
    }

    /// <summary>Rejects tampering and stale tree heads in recorded data.</summary>
    [TestMethod]
    [DataRow("opening")]
    [DataRow("counter")]
    [DataRow("inclusion")]
    [DataRow("auditor")]
    [DataRow("signature")]
    [DataRow("timestamp")]
    [DataRow("treeSize")]
    [DataRow("position")]
    public void RejectModifiedSearch(string field)
    {
        var (response, stored, distinguished) = Fixture();
        DateTimeOffset now = ValidAt;
        switch (field)
        {
            case "opening":
                response.Aci.Opening = ByteString.CopyFrom(new byte[16]);
                break;
            case "counter":
                response.Aci.Search.Steps[0].Prefix.Counter++;
                break;
            case "inclusion":
                response.Aci.Search.Inclusion.RemoveAt(0);
                break;
            case "auditor":
                response.TreeHead.FullAuditorTreeHeads.RemoveAt(0);
                break;
            case "signature":
                response.TreeHead.TreeHead.Signatures[0].Signature_ = ByteString.CopyFrom(new byte[64]);
                break;
            case "timestamp":
                now = now.AddDays(8);
                break;
            case "treeSize":
                response.TreeHead.TreeHead.TreeSize = ulong.MaxValue;
                break;
            case "position":
                response.Aci.Search.Pos = response.TreeHead.TreeHead.TreeSize;
                break;
        }
        Assert.ThrowsExactly<KeyTransparencyException>(() => SignalEnvironment.Staging.KeyTransparency.VerifySearch(
            stored.Aci.SearchKey, response.Aci, response.TreeHead, now, VerifiedTreeHead.FromStored(stored.LastTreeHead),
            distinguished, KeyMonitoringState.FromStored(stored.Aci)));
    }

    /// <summary>Verifies monitor responses with no covered leaves using the signed head and the recorded root.</summary>
    [TestMethod]
    public void MonitorEmpty()
    {
        var (response, stored, distinguished) = Fixture();
        var previous = VerifiedTreeHead.FromStored(stored.LastTreeHead);
        var verified = SignalEnvironment.Staging.KeyTransparency.VerifySearch(stored.Aci.SearchKey, response.Aci,
            response.TreeHead, ValidAt, previous, distinguished);
        var monitor = new MonitorResponse { TreeHead = response.TreeHead, Inclusion = { verified.TreeHead.Root } };
        var lookup = new Dictionary<ByteString, KeyMonitoringState>();
        var result = SignalEnvironment.Staging.KeyTransparency.VerifyMonitor(new MonitorRequest(), monitor, lookup,
            distinguished, ValidAt, previous);
        Assert.AreEqual(verified.TreeHead.Root, result.TreeHead.Root);
        Assert.IsEmpty(result.Monitoring);
        monitor.Inclusion[0] = ByteString.CopyFrom(new byte[32]);
        Assert.ThrowsExactly<KeyTransparencyException>(() => SignalEnvironment.Staging.KeyTransparency.VerifyMonitor(
            new MonitorRequest(), monitor, lookup, distinguished, ValidAt, previous));
    }

    /// <summary>Rejects empty, out-of-bounds, and malformed stored monitoring state.</summary>
    [TestMethod]
    [DataRow("initial")]
    [DataRow("empty")]
    [DataRow("pointer")]
    [DataRow("index")]
    public void RejectBadStoredState(string field)
    {
        var (_, stored, _) = Fixture();
        switch (field)
        {
            case "initial": stored.Aci.Pos = LeftBalancedTree.MaxSize; break;
            case "empty": stored.Aci.Ptrs.Clear(); break;
            case "pointer": stored.Aci.Ptrs[stored.Aci.Pos - 1] = 0; break;
            case "index": stored.Aci.Index = ByteString.Empty; break;
        }
        Assert.ThrowsExactly<KeyTransparencyException>(() => KeyMonitoringState.FromStored(stored.Aci));
    }

    /// <summary>Checks every upstream monitoring index, position and pointer boundary in the stored representation.</summary>
    [TestMethod]
    [DataRow(32, 0UL, 0UL, true)]
    [DataRow(0, 0UL, 0UL, false)]
    [DataRow(31, 0UL, 0UL, false)]
    [DataRow(33, 0UL, 0UL, false)]
    [DataRow(32, LeftBalancedTree.MaxSize - 1, LeftBalancedTree.MaxSize - 1, true)]
    [DataRow(32, LeftBalancedTree.MaxSize, LeftBalancedTree.MaxSize, false)]
    [DataRow(32, 0UL, ulong.MaxValue, false)]
    [DataRow(32, 5UL, 5UL, true)]
    [DataRow(32, 5UL, 4UL, false)]
    [DataRow(32, 0UL, LeftBalancedTree.MaxSize, false)]
    public void StoredMonitoringBoundaries(int indexLength, ulong position, ulong pointer, bool valid)
    {
        var stored = new StoredMonitoringData
        {
            Index = ByteString.CopyFrom(new byte[indexLength]),
            Pos = position,
            Owned = true,
            MaxObservedVersion = 1,
        };
        if (pointer != ulong.MaxValue)
            stored.Ptrs[pointer] = 1;
        if (valid)
            Assert.AreEqual(stored, KeyMonitoringState.FromStored(stored).ToStored());
        else
            Assert.ThrowsExactly<KeyTransparencyException>(() => KeyMonitoringState.FromStored(stored));
    }

    /// <summary>Restores account data with a valid stored root and rejects each invalid root length.</summary>
    [TestMethod]
    [DataRow(32, true)]
    [DataRow(0, false)]
    [DataRow(31, false)]
    [DataRow(33, false)]
    public void StoredAccountRootLength(int size, bool valid)
    {
        var (_, stored, _) = Fixture();
        stored.LastTreeHead.Root = ByteString.CopyFrom(new byte[size]);
        if (valid)
        {
            KeyTransparencyAccount account = KeyTransparencyAccount.FromStored(stored);
            Assert.AreEqual(stored.LastTreeHead.Root, account.ToStored(ValidAt).LastTreeHead.Root);
        }
        else
        {
            Assert.ThrowsExactly<KeyTransparencyException>(() => KeyTransparencyAccount.FromStored(stored));
        }
    }

    internal static (SearchResponse Search, StoredAccountData Account, VerifiedTreeHead Distinguished) Fixture() =>
        (SearchResponse.Parser.ParseFrom(Read("chat_search_response")),
            StoredAccountData.Parser.ParseFrom(Read("stored_account_data_681")),
            VerifiedTreeHead.FromStored(new StoredTreeHead
            {
                TreeHead = TreeHead.Parser.ParseFrom(Read("distinguished_tree_677_head")),
                Root = ByteString.CopyFrom(Read("distinguished_tree_677_root")),
            }));

    private static byte[] Read(string name)
    {
        using Stream stream = typeof(KeyTransparencyTests).Assembly.GetManifestResourceStream($"KeyTrans.{name}.dat")!;
        byte[] buffer = new byte[stream.Length];
        stream.ReadExactly(buffer);
        return buffer;
    }
}
