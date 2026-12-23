// Copyright 2025 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of src/lib.rs and src/v1/chunked/states/serialize.rs (spqr v1.7.1).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Security.Cryptography;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Ratchet = LibSignal.Spqr.SparsePostQuantumRatchet;

namespace LibSignal.Spqr.Tests;

/// <summary>Compares serialized states, wire messages, and keys with the upstream Rust crate.</summary>
[TestClass]
public sealed class RustCompatibilityTests
{
    private sealed class FixtureRandom : ISpqrRandom
    {
        private uint word = 0x51A1;

        /// <inheritdoc/>
        public void Fill(Span<byte> destination)
        {
            for (int i = 0; i < destination.Length; i++)
            {
                word = unchecked(word * 1664525 + 1013904223);
                destination[i] = (byte)(word >> 24);
            }
        }
    }

    /// <summary>Deterministic exchanges produce the same bytes across several epochs and delivery schedules.</summary>
    [TestMethod]
    [DataRow(false, "D9CF3F36AFB2116971A1DA1E4A6EF52381B021F6B9415E91C8B260AF0E78F74A")]
    [DataRow(true, "F3EA9A1C6D556D5BA70C6711497C918C68B52ECD421E220E5865088221EDB168")]
    public void RustTranscript(bool loss, string expected) =>
        Assert.AreEqual(expected, Transcript(RatchetTests.Initial(Direction.A2B),
            RatchetTests.Initial(Direction.B2A), 180, loss));

    /// <summary>Continuing the original issue 1275 states matches the Rust transcript byte for byte.</summary>
    [TestMethod]
    public void RustLegacyTranscript() =>
        Assert.AreEqual("E41CFB68FB4ACFD299DD7D3CE9789579E8333C176239CA21FE1A3B7E91D928C7",
            Transcript(RatchetTests.Fixture("issue1275_a_state.in"), RatchetTests.Fixture("issue1275_b_state.in"),
                20, false));

    private static string Transcript(byte[] a, byte[] b, int rounds, bool loss)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var rng = new FixtureRandom();
        Append(hash, a);
        Append(hash, b);
        SendResult? delayedA = null;
        SendResult? delayedB = null;
        for (int i = 0; i < rounds; i++)
        {
            Step(hash, rng, ref a, ref b, ref delayedA, i, loss);
            Step(hash, rng, ref b, ref a, ref delayedB, i, loss);
        }

        return Convert.ToHexString(hash.GetHashAndReset());
    }

    private static void Step(IncrementalHash hash, FixtureRandom rng, ref byte[] sender, ref byte[] receiver,
        ref SendResult? delayed, int round, bool loss)
    {
        var sent = Ratchet.Send(sender, rng);
        sender = sent.State;
        Append(hash, sender);
        Append(hash, sent.Message);
        Append(hash, sent.Key);
        if (loss && round % 7 == 1)
            return;
        if (loss && round % 7 == 2)
        {
            delayed = sent;
            return;
        }

        receiver = Deliver(hash, receiver, sent);
        if (delayed is { } queued)
        {
            receiver = Deliver(hash, receiver, queued);
            delayed = null;
        }
    }

    private static byte[] Deliver(IncrementalHash hash, byte[] receiver, SendResult sent)
    {
        var result = Ratchet.Recv(receiver, sent.Message);
        RatchetTests.EqualKeys(sent.Key, result.Key);
        Append(hash, result.State);
        Append(hash, result.Key);
        return result.State;
    }

    private static void Append(IncrementalHash hash, ReadOnlySpan<byte> data)
    {
        Span<byte> length = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(length, (uint)data.Length);
        hash.AppendData(length);
        hash.AppendData(data);
    }
}
