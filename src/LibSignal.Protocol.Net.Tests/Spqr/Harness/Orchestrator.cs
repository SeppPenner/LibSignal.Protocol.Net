// Copyright 2025 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of src/test/orchestrator.rs (spqr v1.7.1).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Spqr.Tests;

internal sealed class Orchestrator<T>(IScka<T> a, IScka<T> b, TestRandom rng)
{
    private readonly MessagingScka<T>[] parties = [new(a), new(b)];
    private readonly List<SckaMessage<T>>[] inbox = [[], []];
    private readonly List<EpochSecret>[] histories = [[], []];
    private readonly int[] sent = new int[2];
    private readonly int[] received = new int[2];

    private void Observe(int party, EpochSecret? key)
    {
        if (key is null)
            return;
        int offset = histories[party].Count;
        histories[party].Add(key);
        if (offset >= histories[1 - party].Count)
            return;
        var peerKey = histories[1 - party][offset];
        Assert.AreEqual(peerKey.Epoch, key.Epoch);
        CollectionAssert.AreEqual(peerKey.Secret, key.Secret);
    }

    private void Send(int party)
    {
        var (key, message) = parties[party].Send(rng);
        inbox[1 - party].Add(message);
        sent[party]++;
        Observe(party, key);
    }

    private void Receive(int party, int index)
    {
        var queue = inbox[party];
        if (index >= queue.Count)
            return;
        var message = queue[index];
        queue.RemoveAt(index);
        received[party]++;
        Observe(party, parties[party].Recv(message));
    }

    private void ReceiveAll(int party)
    {
        foreach (var message in inbox[party])
        {
            received[party]++;
            Observe(party, parties[party].Recv(message));
        }
        inbox[party].Clear();
    }

    private uint NextWord() => (uint)rng.NextInt64(1L << 32);

    internal void RunBalanced(int ticks, bool outOfOrder)
    {
        for (int i = 0; i < ticks; i++)
        {
            uint random = NextWord();
            int party = (random & 1) == 0 ? 0 : 1;
            if (outOfOrder)
            {
                if ((random & 4) == 0)
                {
                    if (inbox[party].Count > 0)
                        Receive(party, (int)((random >> 8) % inbox[party].Count));
                }
                else if ((random & 0xF8) == 0)
                    ReceiveAll(party);
                else
                    Receive(party, 0);
                if ((random & 2) != 0)
                    Send(party);
            }
            else
            {
                if ((random & 6) != 0)
                    ReceiveAll(party);
                if ((random & 8) != 0)
                    Send(party);
            }
        }

        AssertProgress();
    }

    internal void RunChaos(int ticks)
    {
        for (int i = 0; i < ticks; i++)
        {
            int party = rng.NextDouble() < (i % 100 < 50 ? 0.25 : 0.75) ? 0 : 1;
            var queue = inbox[party];
            if (rng.NextDouble() < 0.7 && queue.Count > 0)
                Receive(party, rng.Next(queue.Count));
            uint count = NextWord() % 10;
            for (uint j = 0; j < count; j++)
            {
                Send(party);
                if (rng.NextDouble() < 0.1 && queue.Count > 0)
                    queue.RemoveAt(0);
            }
            while (queue.Count > 20)
                Receive(party, rng.Next(queue.Count));
        }

        AssertProgress();
    }

    private sealed record Compromise(int Party, int Sent, int Received, ulong Active, ulong[] Exposed);

    private sealed class EpochInterval
    {
        internal readonly int[] Start = [int.MaxValue, int.MaxValue];
        internal readonly int[] End = [0, 0];
    }

    internal readonly record struct HealingStats(double Average, int Median, int P95);

    internal HealingStats[] RunHealing(IMessagingBehavior behavior, int ticks)
    {
        var pattern = new Random(43);
        var compromises = new List<Compromise>();
        var intervals = new Dictionary<ulong, EpochInterval>();

        EpochInterval Interval(ulong epoch)
        {
            if (!intervals.TryGetValue(epoch, out var item))
                intervals.Add(epoch, item = new EpochInterval());
            return item;
        }

        for (int i = 0; i < ticks; i++)
        {
            foreach (var command in behavior.NextCommands(pattern))
            {
                int party = command.Party;
                ulong before = parties[party].LastEmittedEpoch;
                bool compromise = command.Operation == Operation.Send || inbox[party].Count > 0;
                switch (command.Operation)
                {
                    case Operation.Send:
                        Send(party);
                        break;
                    case Operation.Receive:
                        Receive(party, 0);
                        break;
                    case Operation.ReceiveAll:
                        ReceiveAll(party);
                        break;
                }

                ulong after = parties[party].LastEmittedEpoch;
                if (after > before)
                {
                    Interval(after).Start[party] = sent[party];
                    var previous = Interval(after - 1);
                    previous.End[party] = sent[party];
                    if (after == 1)
                        previous.Start[party] = 0;
                }

                if (compromise)
                    compromises.Add(new Compromise(party, sent[party], received[party], after,
                        parties[party].VulnerableEpochs().ToArray()));
            }
        }

        var histogram = new SortedDictionary<int, int>[] { [], [] };
        foreach (var compromise in compromises)
        {
            int party = compromise.Party;
            int peer = 1 - party;
            if (!intervals.TryGetValue(compromise.Active, out var active)
                || active.End[party] < compromise.Sent || active.End[peer] < compromise.Received)
                continue;

            int exposed = active.End[party] - compromise.Sent + active.End[peer] - compromise.Received;
            foreach (ulong epoch in compromise.Exposed)
                if (intervals.TryGetValue(epoch, out var item)
                    && item.End[0] >= item.Start[0] && item.End[1] >= item.Start[1])
                    exposed += item.End[0] - item.Start[0] + item.End[1] - item.Start[1];
            histogram[party][exposed] = histogram[party].GetValueOrDefault(exposed) + 1;
        }

        AssertProgress();
        return histogram.Select(Stats).ToArray();
    }

    private static HealingStats Stats(SortedDictionary<int, int> histogram)
    {
        Assert.IsNotEmpty(histogram);
        int total = histogram.Values.Sum();
        double average = histogram.Sum(item => (double)item.Key * item.Value) / total;
        return new HealingStats(average, Percentile(0.5), Percentile(0.95));

        int Percentile(double percentile)
        {
            int rank = (int)Math.Ceiling(total * percentile);
            foreach (var (exposure, count) in histogram)
            {
                rank -= count;
                if (rank <= 0)
                    return exposure;
            }
            throw new InvalidOperationException();
        }
    }

    private void AssertProgress()
    {
        Assert.IsGreaterThan(0, Math.Min(histories[0].Count, histories[1].Count));
    }
}
