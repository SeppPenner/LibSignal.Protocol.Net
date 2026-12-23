// Copyright 2025 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of src/test/generic_dr.rs (spqr v1.7.1).

#nullable enable

using System;
using System.Linq;
using LibSignal.Spqr.V1.Unchunked;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Ratchet = LibSignal.Spqr.SparsePostQuantumRatchet;

namespace LibSignal.Spqr.Tests;

internal sealed class GenericDoubleRatchet<T>(Chain chain, IScka<T> scka)
{
    internal (SckaMessage<T> Message, uint Index, byte[] Key) Send(ISpqrRandom rng)
    {
        var (output, message) = scka.Send(rng);
        if (output.Key is { } key)
            chain.AddEpoch(key);
        var (index, messageKey) = chain.SendKey(output.Epoch);
        return (message, index, messageKey);
    }

    internal byte[] Recv(SckaMessage<T> message, uint index)
    {
        var output = scka.Recv(message);
        if (output.Key is { } key)
            chain.AddEpoch(key);
        return chain.RecvKey(message.Epoch, index);
    }
}

/// <summary>Exercises the combined SPQR and classical ratchet test harness.</summary>
[TestClass]
public sealed class HybridRatchetTests
{
    private sealed class Party(Direction direction)
    {
        private byte[] pq = RatchetTests.Initial(direction);
        private readonly GenericDoubleRatchet<byte[]> ec = new(
            Chain.Create(Enumerable.Repeat((byte)43, 32).ToArray(), direction, Chain.EncodeParams(default)),
            new RistrettoScka(direction));

        internal void Send(Party other, TestRandom rng, bool deliver)
        {
            var sent = Ratchet.Send(pq, rng);
            pq = sent.State;
            var (message, index, ecKey) = ec.Send(rng);
            if (!deliver)
                return;
            var expected = Mix(sent.Key, ecKey);
            CollectionAssert.AreEqual(expected, other.Recv(sent.Message, message, index));
        }

        private byte[] Recv(byte[] pqMessage, SckaMessage<byte[]> ecMessage, uint ecIndex)
        {
            var received = Ratchet.Recv(pq, pqMessage);
            pq = received.State;
            return Mix(received.Key, ec.Recv(ecMessage, ecIndex));
        }

        private static byte[] Mix(byte[]? pqKey, byte[] ecKey) =>
            Kdf.Derive(ReadOnlySpan<byte>.Empty, SendCt.Join(pqKey ?? [], ecKey), "hybrid ratchet merge"u8, 32);
    }

    /// <summary>The merged key agrees after initialization and random sends and losses in both directions.</summary>
    [TestMethod]
    public void HybridRatchet()
    {
        var rng = new TestRandom(152);
        var a = new Party(Direction.A2B);
        var b = new Party(Direction.B2A);
        a.Send(b, rng, true);
        b.Send(a, rng, true);
        for (int i = 0; i < 1000; i++)
        {
            bool sendA = rng.NextDouble() < 0.5;
            bool sendB = rng.NextDouble() < 0.5;
            bool recvA = rng.NextDouble() < 0.7;
            bool recvB = rng.NextDouble() < 0.7;
            if (sendA)
                a.Send(b, rng, recvB);
            if (sendB)
                b.Send(a, rng, recvA);
        }
    }
}
