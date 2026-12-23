// Copyright 2025 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of src/lib.rs and src/v1/chunked/states/serialize.rs (spqr v1.7.1).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using Google.Protobuf;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Ratchet = LibSignal.Spqr.SparsePostQuantumRatchet;

namespace LibSignal.Spqr.Tests;

/// <summary>Exercises the SPQR public API and wire framing.</summary>
[TestClass]
public sealed class RatchetTests
{
    private static readonly byte[] AuthKey = Enumerable.Repeat((byte)41, 32).ToArray();

    internal static byte[] Initial(Direction direction, Version minimum = Version.V1, Version version = Version.V1) =>
        Ratchet.InitialState(new Params(direction, version, minimum, AuthKey));

    internal static void EqualKeys(byte[]? expected, byte[]? actual)
    {
        if (expected is null)
            Assert.IsNull(actual);
        else
            CollectionAssert.AreEqual(expected, actual);
    }

    private static void Deliver(ref byte[] state, SendResult sent)
    {
        var received = Ratchet.Recv(state, sent.Message);
        EqualKeys(sent.Key, received.Key);
        state = received.State;
    }

    private static SendResult Send(ref byte[] state, ISpqrRandom rng)
    {
        var result = Ratchet.Send(state, rng);
        state = result.State;
        return result;
    }

    private static void Exchange(ref byte[] a, ref byte[] b, ISpqrRandom rng, int rounds)
    {
        for (int i = 0; i < rounds; i++)
        {
            Deliver(ref b, Send(ref a, rng));
            Deliver(ref a, Send(ref b, rng));
        }
    }

    /// <summary>Random sends and losses agree on each delivered key in both protocol versions.</summary>
    [TestMethod]
    [DataRow(Version.V0)]
    [DataRow(Version.V1)]
    public void RatchetWithLoss(Version version)
    {
        foreach (int seed in TestRandom.Seeds(3))
        {
            var rng = new TestRandom(seed);
            byte[] a = Initial(Direction.A2B, version, version);
            byte[] b = Initial(Direction.B2A, version, version);
            Exchange(ref a, ref b, rng, 1);
            for (int i = 0; i < 1000; i++)
            {
                bool sendA = rng.NextDouble() < 0.5;
                bool sendB = rng.NextDouble() < 0.5;
                bool recvA = rng.NextDouble() < 0.7;
                bool recvB = rng.NextDouble() < 0.7;
                if (sendA)
                {
                    var sent = Send(ref a, rng);
                    if (recvB)
                        Deliver(ref b, sent);
                }

                if (sendB)
                {
                    var sent = Send(ref b, rng);
                    if (recvA)
                        Deliver(ref a, sent);
                }
            }
        }
    }

    /// <summary>A stale message reports the wire epoch in the error.</summary>
    [TestMethod]
    public void StaleMessageReportsItsEpoch()
    {
        var rng = new TestRandom(739);
        byte[] a = Initial(Direction.A2B);
        byte[] b = Initial(Direction.B2A);
        var first = Send(ref a, rng);
        Deliver(ref b, first);
        Assert.AreEqual(1UL, Serialization.ReadPreamble(first.Message).Epoch);
        Exchange(ref a, ref b, rng, 200);
        Assert.IsGreaterThan(3UL, Serialization.ReadPreamble(Ratchet.Send(a, rng).Message).Epoch);
        var error = Assert.ThrowsExactly<SpqrException>(() => Ratchet.Recv(b, first.Message));
        Assert.AreEqual(Error.EpochOutOfRange, error.Kind);
        Assert.AreEqual(1UL, error.Value);
    }

    /// <summary>An empty state is the canonical disabled state.</summary>
    [TestMethod]
    public void EmptyConstructorForState()
    {
        CollectionAssert.AreEqual(Array.Empty<byte>(), Ratchet.EmptyState());
        Assert.AreEqual(new CurrentVersion(Version.V0, null), Ratchet.CurrentVersion([]));
    }

    /// <summary>Initial V0-compatible sends use empty keys and can be delivered out of order.</summary>
    [TestMethod]
    public void EmptyKeyUntilVersionNegotiation()
    {
        var rng = new TestRandom(872);
        byte[] a = Initial(Direction.A2B, Version.V0);
        byte[] b = Initial(Direction.B2A, Version.V0);
        var fromA = new List<SendResult>();
        var fromB = new List<SendResult>();
        for (int i = 0; i < 3; i++)
        {
            fromA.Add(Send(ref a, rng));
            fromB.Add(Send(ref b, rng));
            Assert.IsNull(fromA[i].Key);
            Assert.IsNull(fromB[i].Key);
        }

        Deliver(ref a, fromB[1]);
        Deliver(ref b, fromA[0]);
        for (int i = 3; i < 5; i++)
        {
            fromA.Add(Send(ref a, rng));
            fromB.Add(Send(ref b, rng));
            Assert.HasCount(32, fromA[i].Key!);
            Assert.HasCount(32, fromB[i].Key!);
        }
        foreach (int i in new[] { 2, 3, 1, 4 })
            Deliver(ref b, fromA[i]);
        foreach (int i in new[] { 0, 2, 3, 4 })
            Deliver(ref a, fromB[i]);
    }

    /// <summary>A V1 minimum produces keys immediately in either direction.</summary>
    [TestMethod]
    [DataRow(Direction.A2B)]
    [DataRow(Direction.B2A)]
    public void MinVersionV1AlwaysCreatesKeys(Direction direction)
    {
        var rng = new TestRandom(996);
        byte[] sender = Initial(direction);
        byte[] receiver = Initial(direction.Switch(), Version.V0);
        var first = Send(ref sender, rng);
        var unnegotiated = Send(ref receiver, rng);
        Assert.IsNull(unnegotiated.Key);
        Deliver(ref receiver, first);
        Assert.HasCount(32, Send(ref receiver, rng).Key!);
        var second = Send(ref sender, rng);
        Assert.HasCount(32, first.Key!);
        Assert.HasCount(32, second.Key!);
        Deliver(ref receiver, second);
    }

    /// <summary>A V0 peer can negotiate down an optional ratchet in either direction.</summary>
    [TestMethod]
    [DataRow(Direction.A2B)]
    [DataRow(Direction.B2A)]
    public void NegotiateToV0(Direction direction)
    {
        var rng = new TestRandom(1076);
        byte[] v1 = Initial(direction, Version.V0);
        byte[] v0 = Initial(direction.Switch(), Version.V0, Version.V0);
        Assert.AreEqual(new CurrentVersion(Version.V1, Version.V0), Ratchet.CurrentVersion(v1));
        Assert.AreEqual(new CurrentVersion(Version.V0, null), Ratchet.CurrentVersion(v0));
        if (direction == Direction.A2B)
            Deliver(ref v0, Send(ref v1, rng));
        var disabled = Send(ref v0, rng);
        Assert.HasCount(0, disabled.Message);
        Deliver(ref v1, disabled);
        if (direction == Direction.B2A)
            Deliver(ref v0, Send(ref v1, rng));
        Assert.HasCount(0, v1);
        Assert.AreEqual(new CurrentVersion(Version.V0, null), Ratchet.CurrentVersion(v1));
        Exchange(ref v1, ref v0, rng, 3);
    }

    /// <summary>A V1 minimum refuses V0 negotiation in either direction.</summary>
    [TestMethod]
    [DataRow(Direction.A2B)]
    [DataRow(Direction.B2A)]
    public void NegotiationRefused(Direction direction)
    {
        var rng = new TestRandom(1185);
        byte[] v1 = Initial(direction);
        byte[] v0 = Initial(direction.Switch(), Version.V0, Version.V0);
        Assert.AreEqual(new CurrentVersion(Version.V1, Version.V1), Ratchet.CurrentVersion(v1));
        Assert.AreEqual(new CurrentVersion(Version.V0, null), Ratchet.CurrentVersion(v0));
        if (direction == Direction.A2B)
        {
            var sent = Send(ref v1, rng);
            Assert.HasCount(32, sent.Key!);
            v0 = Ratchet.Recv(v0, sent.Message).State;
        }
        var disabled = Send(ref v0, rng);
        Assert.AreEqual(Error.MinimumVersion,
            Assert.ThrowsExactly<SpqrException>(() => Ratchet.Recv(v1, disabled.Message)).Kind);
    }

    /// <summary>A lockstep exchange traverses all states over successive epochs.</summary>
    [TestMethod]
    public void LockstepRun()
    {
        byte[] a = Initial(Direction.A2B);
        byte[] b = Initial(Direction.B2A);
        Exchange(ref a, ref b, new TestRandom(1271), 180);
        Assert.IsGreaterThan(2UL, Serialization.DecodeState(a).Chain.CurrentEpoch);
        Assert.IsGreaterThan(2UL, Serialization.DecodeState(b).Chain.CurrentEpoch);
    }

    internal static byte[] Fixture(string name)
    {
        using var input = typeof(RatchetTests).Assembly.GetManifestResourceStream("Spqr." + name)!;
        using var buffer = new MemoryStream();
        input.CopyTo(buffer);
        return buffer.ToArray();
    }

    /// <summary>Both original prost states serialize identically and continue across the endian repair.</summary>
    [TestMethod]
    public void RegressionTestLibcruxIssue1275FromGeneratedStates()
    {
        byte[] a = Fixture("issue1275_a_state.in");
        byte[] b = Fixture("issue1275_b_state.in");
        foreach (var state in new[] { a, b })
        {
            var proto = Serialization.DecodeState(state);
            proto.V1 = V1.Chunked.ChunkedState.FromProto(proto.V1).ToProto();
            proto.Chain = Chain.FromProto(proto.Chain).ToProto();
            CollectionAssert.AreEqual(state, proto.ToByteArray());
        }
        Exchange(ref a, ref b, new TestRandom(1275), 20);
        Assert.AreEqual(2UL, V1.Chunked.ChunkedState.FromProto(Serialization.DecodeState(a).V1).Epoch);
        Assert.AreEqual(2UL, V1.Chunked.ChunkedState.FromProto(Serialization.DecodeState(b).V1).Epoch);
    }

    /// <summary>A completed negotiation rejects an unsupported higher version.</summary>
    [TestMethod]
    public void DisallowDowngradeDueToUnsupportedVersion()
    {
        var sent = Ratchet.Send(Initial(Direction.A2B), new TestRandom(1372));
        byte[] b = Initial(Direction.B2A, Version.V0);
        Deliver(ref b, sent);
        Assert.AreEqual(Error.VersionMismatch,
            Assert.ThrowsExactly<SpqrException>(() => Ratchet.Recv(b, [0xFF, 1, 1])).Kind);
    }

    /// <summary>Higher versions use the epoch zero chain while negotiation is open.</summary>
    [TestMethod]
    public void HighVersionToV1UsesChainKeys()
    {
        var rng = new TestRandom(1404);
        byte[] a = Initial(Direction.A2B);
        byte[] b = Initial(Direction.B2A);
        var first = Send(ref a, rng);
        var second = Send(ref a, rng);
        var received = Ratchet.Recv(b, [0x99, 3, 2]);
        EqualKeys(second.Key, received.Key);
        EqualKeys(first.Key, Ratchet.Recv(received.State, [0x99, 1, 1]).Key);
        Assert.AreEqual(new CurrentVersion(Version.V1, Version.V1), Ratchet.CurrentVersion(received.State));
    }

    /// <summary>V1 refuses empty messages before, during, and after negotiation.</summary>
    [TestMethod]
    public void EmptyRecvFailsMinV1()
    {
        var rng = new TestRandom(1442);
        byte[][] state = [Initial(Direction.A2B), Initial(Direction.B2A)];
        for (int i = 0; i < 3; i++)
        {
            foreach (byte[] party in state)
                Assert.AreEqual(Error.MinimumVersion, Assert.ThrowsExactly<SpqrException>(() => Ratchet.Recv(party, [])).Kind);
            if (i < 2)
                Deliver(ref state[1 - i], Send(ref state[i], rng));
        }
    }

    /// <summary>A higher version can initially send an index zero message without a key.</summary>
    [TestMethod]
    public void NewerVersionWithZeroIndexGivesNoKey()
    {
        byte[] message = Ratchet.Send(Initial(Direction.A2B, Version.V0), new TestRandom(1506)).Message;
        message[0] = 2;
        Assert.IsNull(Ratchet.Recv(Initial(Direction.B2A, Version.V0), message).Key);
    }

    /// <summary>A higher version raises the minimum for future messages.</summary>
    [TestMethod]
    public void DisallowDowngradeAfterUpgrade()
    {
        byte[] message = Ratchet.Send(Initial(Direction.A2B, Version.V0), new TestRandom(1506)).Message;
        message[0] = 2;
        byte[] state = Ratchet.Recv(Initial(Direction.B2A, Version.V0), message).State;
        Assert.AreEqual(Error.MinimumVersion, Assert.ThrowsExactly<SpqrException>(() => Ratchet.Recv(state, [])).Kind);
    }

    /// <summary>The known two-byte varint encodes and decodes at the correct offset.</summary>
    [TestMethod]
    public void VarintKnownAnswer()
    {
        var bytes = new List<byte>();
        Serialization.WriteVarint(0x012C, bytes);
        CollectionAssert.AreEqual(new byte[] { 0xAC, 2 }, bytes);
        int offset = 1;
        Assert.AreEqual(0x012CUL, Serialization.ReadVarint([0xFF, 0xAC, 2, 0xFF], ref offset));
        Assert.AreEqual(3, offset);
    }

    /// <summary>Varint zero and the maximum value decode, and overflow preserves the offset.</summary>
    [TestMethod]
    public void VarintZeroAndOverflow()
    {
        int offset = 0;
        Assert.AreEqual(0UL, Serialization.ReadVarint([0], ref offset));
        Assert.AreEqual(1, offset);
        byte[] bytes = Enumerable.Repeat(byte.MaxValue, 10).ToArray();
        bytes[^1] = 1;
        offset = 0;
        Assert.AreEqual(ulong.MaxValue, Serialization.ReadVarint(bytes, ref offset));
        bytes[^1] = 2;
        offset = 0;
        Assert.AreEqual(Error.MsgDecode, Assert.ThrowsExactly<SpqrException>(() => Serialization.ReadVarint(bytes, ref offset)).Kind);
        Assert.AreEqual(0, offset);
    }

    /// <summary>Random varints round trip and consume their complete encoding.</summary>
    [TestMethod]
    public void RoundTripVarint()
    {
        var rng = new TestRandom(259);
        Span<byte> data = stackalloc byte[8];
        var bytes = new List<byte>(10);
        for (int i = 0; i < 10_000; i++)
        {
            rng.Fill(data);
            ulong value = BinaryPrimitives.ReadUInt64BigEndian(data);
            bytes.Clear();
            Serialization.WriteVarint(value, bytes);
            int offset = 0;
            Assert.AreEqual(value, Serialization.ReadVarint(bytes.ToArray(), ref offset));
            Assert.AreEqual(bytes.Count, offset);
        }
    }

    /// <summary>Incoming framing honors field limits and allows trailing extension bytes.</summary>
    [TestMethod]
    public void MessageFraming()
    {
        byte[] state = Initial(Direction.B2A);
        foreach (byte[] bytes in new byte[][] { [1], [1, 0, 0], [1, 1, 0], [1, 1, 0, 7],
            [1, 1, 0, 1, 0], [1, 1, 0x80, 0x80, 0x80, 0x80, 0x10, 0] })
            Assert.AreEqual(Error.MsgDecode, Assert.ThrowsExactly<SpqrException>(() => Ratchet.Recv(state, bytes)).Kind);

        var sent = Ratchet.Send(Initial(Direction.A2B), new TestRandom(1));
        var extended = sent.Message.Concat(new byte[] { 0xFF }).ToArray();
        var original = Ratchet.Recv(state, sent.Message);
        var extension = Ratchet.Recv(state, extended);
        CollectionAssert.AreEqual(original.State, extension.State);
        EqualKeys(original.Key, extension.Key);
    }
}
