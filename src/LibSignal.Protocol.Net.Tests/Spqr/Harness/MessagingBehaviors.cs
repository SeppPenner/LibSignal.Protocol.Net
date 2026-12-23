// Copyright 2025 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of src/test/messaging_behavior.rs, src/test/basic_messaging_behavior.rs, src/test/pingpong_messaging_behavior.rs and src/test/onlineoffline.rs (spqr v1.7.1).

#nullable enable

using System;
using System.Collections.Generic;

namespace LibSignal.Spqr.Tests;

internal enum Operation { Receive, ReceiveAll, Send }

internal readonly record struct Command(int Party, Operation Operation);

internal interface IMessagingBehavior
{
    IEnumerable<Command> NextCommands(Random rng);
}

internal sealed class BasicMessagingBehavior(double aSends, double bSends, double receiveAll) : IMessagingBehavior
{
    /// <inheritdoc/>
    public IEnumerable<Command> NextCommands(Random rng)
    {
        bool sendA = rng.NextDouble() < aSends;
        bool sendB = rng.NextDouble() < bSends;
        if (rng.NextDouble() < receiveAll)
        {
            yield return new Command(0, Operation.ReceiveAll);
            yield return new Command(1, Operation.ReceiveAll);
        }
        if (sendA)
            yield return new Command(0, Operation.Send);
        if (sendB)
            yield return new Command(1, Operation.Send);
    }
}

internal sealed class OnlineOfflineMessagingBehavior(double[] goOffline, double[] comeOnline) : IMessagingBehavior
{
    private readonly bool[] online = [true, true];

    /// <inheritdoc/>
    public IEnumerable<Command> NextCommands(Random rng)
    {
        int party = rng.Next(2);
        online[party] = online[party] ? rng.NextDouble() >= goOffline[party] : rng.NextDouble() < comeOnline[party];
        if (online[party])
        {
            yield return new Command(party, Operation.ReceiveAll);
            if (rng.NextDouble() < 0.5)
                yield return new Command(party, Operation.Send);
        }
    }
}

internal sealed class PingPongMessagingBehavior(int windowSize, int windowVariance) : IMessagingBehavior
{
    private int party = 1;
    private int remaining;

    /// <inheritdoc/>
    public IEnumerable<Command> NextCommands(Random rng)
    {
        if (remaining == 0)
        {
            party = 1 - party;
            remaining = windowSize;
            for (int i = 0; i < windowVariance; i++)
                remaining += rng.Next(2);
            yield return new Command(party, Operation.ReceiveAll);
        }
        else
        {
            remaining--;
            yield return new Command(party, Operation.Send);
        }
    }
}
