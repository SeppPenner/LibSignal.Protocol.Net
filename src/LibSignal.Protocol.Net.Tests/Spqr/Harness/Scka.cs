// Copyright 2025 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of src/test/scka.rs, src/test/v1_impls.rs and src/test/messaging_scka.rs (spqr v1.7.1).

#nullable enable

using System.Collections.Generic;
using System.Linq;
using LibSignal.Spqr.V1.Chunked;

namespace LibSignal.Spqr.Tests;

internal readonly record struct SckaMessage<T>(ulong Epoch, T Payload);
internal readonly record struct SckaOutput(ulong Epoch, EpochSecret? Key);

internal interface IScka<T>
{
    (SckaOutput Output, SckaMessage<T> Message) Send(ISpqrRandom rng);
    SckaOutput Recv(SckaMessage<T> message);
    ulong? VulnerableEpoch { get; }
}

internal sealed class V1Scka(Direction direction) : IScka<RatchetMessage>
{
    private ChunkedState state = ChunkedState.Initial(direction, "1"u8);

    /// <inheritdoc/>
    public ulong? VulnerableEpoch => state.IsVulnerable ? state.Epoch : null;

    /// <inheritdoc/>
    public (SckaOutput Output, SckaMessage<RatchetMessage> Message) Send(ISpqrRandom rng)
    {
        var (next, message, key) = state.Send(rng);
        state = next;
        return (new SckaOutput(message.Epoch - 1, key), new SckaMessage<RatchetMessage>(message.Epoch, message));
    }

    /// <inheritdoc/>
    public SckaOutput Recv(SckaMessage<RatchetMessage> message)
    {
        var (next, key) = state.Recv(message.Payload);
        state = next;
        return new SckaOutput(message.Epoch - 1, key);
    }
}

internal sealed class MessagingScka<T>(IScka<T> scka)
{
    private readonly SortedDictionary<ulong, EpochSecret> sendOutputs = [];
    private readonly SortedDictionary<ulong, EpochSecret> recvOutputs = [];

    internal ulong LastEmittedEpoch { get; private set; }

    internal IEnumerable<ulong> VulnerableEpochs()
    {
        if (scka.VulnerableEpoch is ulong epoch)
            yield return epoch;
        foreach (var value in sendOutputs.Keys)
            yield return value;
        foreach (var value in recvOutputs.Keys)
            yield return value;
    }

    internal (EpochSecret? Key, SckaMessage<T> Message) Send(ISpqrRandom rng)
    {
        var (output, message) = scka.Send(rng);
        return (Emit(output, sendOutputs, recvOutputs), message);
    }

    internal EpochSecret? Recv(SckaMessage<T> message) => Emit(scka.Recv(message), recvOutputs, sendOutputs);

    private EpochSecret? Emit(SckaOutput output, SortedDictionary<ulong, EpochSecret> sameDirection,
        SortedDictionary<ulong, EpochSecret> oppositeDirection)
    {
        ulong earliest = sameDirection.Count == 0 ? 0 : sameDirection.First().Key;
        if (output.Key is { } key)
            sameDirection[key.Epoch] = key;
        if (oppositeDirection.Count == 0)
            return null;

        var (epoch, secret) = oppositeDirection.First();
        if (epoch > output.Epoch || (earliest != 0 && epoch >= earliest)
            || (LastEmittedEpoch != 0 && epoch != LastEmittedEpoch + 1))
            return null;

        oppositeDirection.Remove(epoch);
        LastEmittedEpoch = epoch;
        return secret;
    }
}
