// Copyright 2025 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of src/v1.rs, src/test/messaging_scka.rs and src/test/x25519_scka/states.rs (spqr v1.7.1).

#nullable enable

using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Spqr.Tests;

/// <summary>Exercises the SPQR and Ristretto SCKA harnesses under the Rust messaging scenarios.</summary>
[TestClass]
public sealed class MessagingTests
{
    private static Orchestrator<RatchetMessage> Spqr(int seed) =>
        new(new V1Scka(Direction.A2B), new V1Scka(Direction.B2A), new TestRandom(seed));

    private static Orchestrator<byte[]> Ristretto(int seed) =>
        new(new RistrettoScka(Direction.A2B), new RistrettoScka(Direction.B2A), new TestRandom(seed));

    /// <summary>Random balanced traffic agrees on keys with in-order and out-of-order delivery.</summary>
    [TestMethod]
    [DataRow(25, false, DisplayName = "V1 random balanced")]
    [DataRow(53, true, DisplayName = "V1 random balanced out of order")]
    [DataRow(203, false, DisplayName = "Messaging SCKA random balanced")]
    [DataRow(210, true, DisplayName = "Messaging SCKA random balanced out of order")]
    public void SpqrRandomBalanced(int seed, bool outOfOrder) => Spqr(seed).RunBalanced(10_000, outOfOrder);

    /// <summary>Random balanced Ristretto traffic agrees on keys in either delivery mode.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void RistrettoRandomBalanced(bool outOfOrder) =>
        Ristretto(outOfOrder ? 404 : 371).RunBalanced(10_000, outOfOrder);

    /// <summary>Bursts, losses, and out-of-order delivery preserve agreement.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void Chaos(bool ristretto)
    {
        if (ristretto)
            Ristretto(379).RunChaos(10_000);
        else
            Spqr(33).RunChaos(10_000);
    }

    /// <summary>Balanced and asymmetric random messaging produce measurable healing on both sides.</summary>
    [TestMethod]
    [DataRow(17, 0.50, false, DisplayName = "V1 balanced healing")]
    [DataRow(61, 0.33, false, DisplayName = "V1 slow Alex healing")]
    [DataRow(218, 0.50, false, DisplayName = "Messaging SCKA balanced healing")]
    [DataRow(363, 0.50, true, DisplayName = "Ristretto balanced healing")]
    [DataRow(412, 0.33, true, DisplayName = "Ristretto slow Alex healing")]
    public void RandomHealing(int seed, double ratio, bool ristretto)
    {
        var behavior = new BasicMessagingBehavior(0.5 * ratio, 0.5 * (1 - ratio), 0.9);
        CheckHealing(ristretto
            ? Ristretto(seed).RunHealing(behavior, 10_000)
            : Spqr(seed).RunHealing(behavior, 10_000));
    }

    /// <summary>Alternating 50-message windows produce matching secrets and healing.</summary>
    [TestMethod]
    public void PingPongHealing() =>
        CheckHealing(Spqr(226).RunHealing(new PingPongMessagingBehavior(50, 0), 10_000));

    /// <summary>Peers continue to heal while each goes offline independently.</summary>
    [TestMethod]
    [DataRow(41, false, DisplayName = "V1 online/offline healing")]
    [DataRow(240, false, DisplayName = "Messaging SCKA online/offline healing")]
    [DataRow(387, true, DisplayName = "Ristretto online/offline healing")]
    public void OnlineOfflineHealing(int seed, bool ristretto)
    {
        var behavior = new OnlineOfflineMessagingBehavior([0.04, 0.04], [0.05, 0.05]);
        CheckHealing(ristretto
            ? Ristretto(seed).RunHealing(behavior, 10_000)
            : Spqr(seed).RunHealing(behavior, 100_000));
    }

    private static void CheckHealing(HealingStats[] stats)
    {
        Assert.HasCount(2, stats);
        foreach (var party in stats)
        {
            Assert.IsGreaterThanOrEqualTo(0.0, party.Average);
            Assert.IsGreaterThanOrEqualTo(party.Median, party.P95);
        }
    }
}
