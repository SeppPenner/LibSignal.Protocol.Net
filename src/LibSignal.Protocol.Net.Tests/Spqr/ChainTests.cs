// Copyright 2025 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of src/chain.rs (spqr v1.7.1).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using Google.Protobuf;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using DirectionProto = LibSignal.Spqr.Proto.Chain.Types.Epoch.Types.EpochDirection;

namespace LibSignal.Spqr.Tests;

/// <summary>Exercises the SPQR symmetric chains and their key history.</summary>
[TestClass]
public sealed class ChainTests
{
    private static Chain Create(Direction direction = Direction.A2B, ChainParams parameters = default) =>
        Chain.Create("1"u8, direction, Chain.EncodeParams(parameters));

    private static SpqrException Fails(Error expected, Action action)
    {
        var exception = Assert.ThrowsExactly<SpqrException>(action);
        Assert.AreEqual(expected, exception.Kind);
        return exception;
    }

    /// <summary>Send and receive chains derive identical keys in each epoch.</summary>
    [TestMethod]
    public void DirectionsMatch()
    {
        var a = Create();
        var b = Create(Direction.B2A);
        for (ulong epoch = 0; epoch < 2; epoch++)
        {
            if (epoch != 0)
            {
                a.AddEpoch(new EpochSecret(epoch, [2]));
                b.AddEpoch(new EpochSecret(epoch, [2]));
            }

            var first = a.SendKey(epoch);
            Assert.AreEqual(1U, first.Index);
            CollectionAssert.AreEqual(first.Key, b.RecvKey(epoch, 1));
            for (int i = 2; i < 10; i++)
                a.SendKey(epoch);
            var tenth = a.SendKey(epoch);
            Assert.AreEqual(10U, tenth.Index);
            CollectionAssert.AreEqual(tenth.Key, b.RecvKey(epoch, 10));
        }
    }

    /// <summary>Epoch addition rejects duplicates, skipped epochs, and overflow.</summary>
    [TestMethod]
    public void AddEpochRejectsWrongEpoch()
    {
        var chain = Create();
        foreach (ulong epoch in new ulong[] { 0, 2 })
            Fails(Error.EpochOutOfRange, () => chain.AddEpoch(new EpochSecret(epoch, [2])));
        var proto = chain.ToProto();
        proto.CurrentEpoch = ulong.MaxValue;
        Fails(Error.EpochOverflow, () => Chain.FromProto(proto).AddEpoch(new EpochSecret(0, [2])));
    }

    /// <summary>Stored next keys and history entries must have complete encodings.</summary>
    [TestMethod]
    [DataRow(31, 0)]
    [DataRow(32, 37)]
    public void RejectsMalformedSerializedEpoch(int nextLength, int previousLength)
    {
        var proto = new DirectionProto
        {
            Next = ByteString.CopyFrom(new byte[nextLength]), Prev = ByteString.CopyFrom(new byte[previousLength])
        };
        Fails(Error.StateDecode, () => Chain.EpochDirection.FromProto(proto));
    }

    /// <summary>A received message key is consumed only once.</summary>
    [TestMethod]
    public void PreviouslyReturnedKey()
    {
        var chain = Create();
        chain.RecvKey(0, 2);
        Assert.AreEqual(2UL, Fails(Error.KeyAlreadyRequested, () => chain.RecvKey(0, 2)).Value);
    }

    /// <summary>The chain evicts keys outside the out-of-order window.</summary>
    [TestMethod]
    public void VeryOldKeysAreTrimmed()
    {
        var chain = Create(parameters: new ChainParams(10, 10));
        chain.RecvKey(0, 10);
        chain.RecvKey(0, 12);
        Assert.AreEqual(1UL, Fails(Error.KeyTrimmed, () => chain.RecvKey(0, 1)).Value);
    }

    /// <summary>All keys inside the retention window can arrive in shuffled order.</summary>
    [TestMethod]
    public void OutOfOrderKeys()
    {
        var a = Create();
        var b = Create(Direction.B2A);
        var sent = Enumerable.Range(0, (int)ChainParams.DefaultMaxOutOfOrderKeys).Select(_ => a.SendKey(0)).ToArray();
        new Random(616).Shuffle(sent.AsSpan());
        foreach (var (index, key) in sent)
            CollectionAssert.AreEqual(key, b.RecvKey(0, index));
    }

    /// <summary>Moving the send epoch erases older send material and forbids going back.</summary>
    [TestMethod]
    public void ClearOldSendKeys()
    {
        var chain = Create();
        chain.SendKey(0);
        chain.SendKey(0);
        chain.AddEpoch(new EpochSecret(1, [2]));
        chain.SendKey(1);
        Assert.IsTrue(chain.ToProto().Links[0].Send.Next.IsEmpty);
        var error = Fails(Error.SendKeyEpochDecreased, () => chain.SendKey(0));
        Assert.AreEqual(1UL, error.Value);
        Assert.AreEqual(0UL, error.OtherValue);
    }

    /// <summary>Random history operations follow a reference model and consume keys at most once.</summary>
    [TestMethod]
    public void KeyHistoryProperty()
    {
        const uint window = 3;
        foreach (int seed in TestRandom.Seeds(24))
        {
            var rng = new Random(seed);
            for (int trial = 0; trial < 16; trial++)
            {
                var history = new Chain.KeyHistory();
                var stored = new HashSet<uint>();
                uint counter = 0;
                for (int step = rng.Next(25); step > 0; step--)
                {
                    switch (rng.Next(5))
                    {
                        case 0:
                            history.Add(counter, new byte[32]);
                            stored.Add(counter++);
                            break;
                        case 1:
                            counter++;
                            break;
                        case 2 when stored.Count > 0:
                            uint present = stored.ElementAt(rng.Next(stored.Count));
                            Assert.HasCount(32, history.Get(present, counter, window), $"Seed {seed}");
                            stored.Remove(present);
                            break;
                        case 3 when counter > 0:
                            uint requested = (uint)rng.Next((int)counter);
                            if (!stored.Contains(requested))
                                Fails(requested + window < counter ? Error.KeyTrimmed : Error.KeyAlreadyRequested,
                                    () => history.Get(requested, counter, window));
                            break;
                        case 4:
                            history.Collect(counter, window);
                            history = Chain.KeyHistory.FromProto(history.ToProto());
                            break;
                    }

                    stored.RemoveWhere(index => index + window < counter);
                }
            }
        }
    }

    /// <summary>Random receive counter actions agree with a sequential key generator.</summary>
    [TestMethod]
    public void EpochDirectionProperty()
    {
        const uint window = 3;
        const uint maxJump = 5;
        var parameters = Chain.EncodeParams(new ChainParams(maxJump, window));
        foreach (int seed in TestRandom.Seeds(24))
        {
            var rng = new Random(seed);
            for (int trial = 0; trial < 16; trial++)
            {
                var actual = new Chain.EpochDirection(new byte[32], 0, new Chain.KeyHistory());
                var reference = new Chain.EpochDirection(new byte[32], 0, new Chain.KeyHistory());
                var stored = new Dictionary<uint, byte[]>();
                for (int step = rng.Next(25); step > 0; step--)
                {
                    uint counter = reference.Counter;
                    switch (rng.Next(5))
                    {
                        case 0:
                            var next = reference.NextKey();
                            Equal(next.Key, actual.NextKey().Key, seed);
                            break;
                        case 1:
                            uint at = counter + (uint)rng.Next(1, (int)maxJump + 1);
                            while (reference.Counter + 1 < at)
                            {
                                var skipped = reference.NextKey();
                                stored.Add(skipped.Index, skipped.Key);
                            }

                            Equal(reference.NextKey().Key, actual.GetKey(at, parameters), seed);
                            break;
                        case 2 when stored.Count > 0:
                            uint present = stored.Keys.ElementAt(rng.Next(stored.Count));
                            Equal(stored[present], actual.GetKey(present, parameters), seed);
                            stored.Remove(present);
                            break;
                        case 3:
                            uint requested = (uint)rng.Next((int)counter + 1);
                            if (!stored.ContainsKey(requested))
                                Fails(requested + window < counter ? Error.KeyTrimmed : Error.KeyAlreadyRequested,
                                    () => actual.GetKey(requested, parameters));
                            break;
                        case 4:
                            Fails(Error.KeyJump, () => actual.GetKey(counter + maxJump + 1, parameters));
                            actual = Chain.EpochDirection.FromProto(actual.ToProto());
                            break;
                    }

                    foreach (uint index in stored.Keys.Where(index => index + window < reference.Counter).ToArray())
                        stored.Remove(index);
                }
            }
        }
    }

    private static void Equal(byte[] expected, byte[] actual, int seed) =>
        CollectionAssert.AreEqual(expected, actual, $"Seed {seed}");

    /// <summary>A receive direction with an erased next key cannot advance.</summary>
    [TestMethod]
    public void KeyRejectsEmptyNext()
    {
        var direction = new Chain.EpochDirection([], 5, new Chain.KeyHistory());
        Fails(Error.StateDecode, () => direction.GetKey(10, Chain.EncodeParams(default)));
    }

    /// <summary>Receiving the highest valid counter does not wrap.</summary>
    [TestMethod]
    public void KeyNoOverflowNearUIntMax()
    {
        var direction = new Chain.EpochDirection(new byte[32], uint.MaxValue - 1000, new Chain.KeyHistory());
        Assert.HasCount(32, direction.GetKey(uint.MaxValue, Chain.EncodeParams(default)));
        Assert.AreEqual(uint.MaxValue, direction.Counter);
        Fails(Error.KeyAlreadyRequested, () => direction.GetKey(uint.MaxValue, Chain.EncodeParams(default)));
    }

    /// <summary>Serialized limits beyond the supported window are invalid.</summary>
    [TestMethod]
    public void FromProtoRejectsOutOfRangeParams()
    {
        var proto = Create().ToProto();
        proto.Params.MaxOooKeys = uint.MaxValue;
        Fails(Error.InvalidParams, () => Chain.FromProto(proto));
    }

    /// <summary>Collecting a large stored history at a low counter saturates the trim horizon.</summary>
    [TestMethod]
    public void CollectDoesNotUnderflowBelowWindow()
    {
        var proto = Create().ToProto();
        proto.Links[0].Recv.Prev = ByteString.CopyFrom(new byte[2201 * 36]);
        Assert.HasCount(32, Chain.FromProto(proto).RecvKey(0, 100));
    }

    /// <summary>Advancing the sending epoch removes epoch zero and its special index zero.</summary>
    [TestMethod]
    public void EpochZeroIndexZeroUnavailableAfterEpochDropped()
    {
        var chain = EpochTwo();
        Assert.HasCount(0, chain.RecvKey(0, 0));
        chain.SendKey(1);
        Assert.HasCount(0, chain.RecvKey(0, 0));
        chain.SendKey(2);
        Fails(Error.EpochOutOfRange, () => chain.RecvKey(0, 0));
        Fails(Error.EpochOutOfRange, () => chain.RecvKey(0, 1));
        Assert.HasCount(32, chain.RecvKey(1, 1));
    }

    /// <summary>The epoch zero key expires based on total receive counters across epochs.</summary>
    [TestMethod]
    public void EpochZeroIndexZeroUnavailableAfterKeysFromTwoEpochs()
    {
        var chain = EpochTwo();
        uint halfWindow = ChainParams.DefaultMaxOutOfOrderKeys / 2 + 1;
        Assert.HasCount(32, chain.RecvKey(0, halfWindow));
        Assert.HasCount(0, chain.RecvKey(0, 0));
        Assert.HasCount(32, chain.RecvKey(1, halfWindow));
        Fails(Error.KeyTrimmed, () => chain.RecvKey(0, 0));
    }

    private static Chain EpochTwo()
    {
        var chain = Create();
        Assert.HasCount(0, chain.RecvKey(0, 0));
        Assert.HasCount(0, chain.RecvKey(0, 0));
        chain.AddEpoch(new EpochSecret(1, [1]));
        chain.AddEpoch(new EpochSecret(2, [2]));
        Assert.HasCount(0, chain.RecvKey(0, 0));
        return chain;
    }
}
