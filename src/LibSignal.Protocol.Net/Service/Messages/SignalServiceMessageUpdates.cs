// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/messages/SignalServiceDataMessage.kt
// and api/SignalServiceMessageSender.java (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using LibSignal.Core;
using Wire = LibSignal.Service.Proto.DataMessage;

namespace LibSignal.Service.Messages;

/// <summary>Starts a poll with the provided question and candidate answers.</summary>
/// <param name="Question">The poll question.</param>
/// <param name="AllowsMultiple">Whether a voter may pick more than one option.</param>
/// <param name="Options">The options in the order presented to voters.</param>
public sealed record SignalServicePollCreate(string Question, bool AllowsMultiple, IReadOnlyList<string> Options)
{
    internal static SignalServicePollCreate FromProto(Wire.Types.PollCreate value) =>
        new(value.Question, value.AllowMultiple, value.Options.ToArray());

    internal Wire.Types.PollCreate ToProto()
    {
        var value = new Wire.Types.PollCreate { Question = Question, AllowMultiple = AllowsMultiple };
        value.Options.Add(Options);
        return value;
    }
}

/// <summary>A vote on a poll performed by the message author.</summary>
/// <param name="TargetAuthor">The ACI of the poll creator.</param>
/// <param name="TargetSentTimestamp">The poll's sent timestamp.</param>
/// <param name="OptionIndexes">The selected zero-based option indices.</param>
/// <param name="VoteCount">The sequence number for the vote.</param>
public sealed record SignalServicePollVote(Aci TargetAuthor, ulong TargetSentTimestamp, IReadOnlyList<uint> OptionIndexes, uint VoteCount)
{
    internal static SignalServicePollVote FromProto(Wire.Types.PollVote value)
    {
        if (!value.HasTargetSentTimestamp || !value.HasVoteCount)
            throw new InvalidDataException("A vote requires a target and vote count.");
        return new(MessageConversions.RequireAci("", value.TargetAuthorAciBinary), value.TargetSentTimestamp,
            value.OptionIndexes.ToArray(), value.VoteCount);
    }

    internal Wire.Types.PollVote ToProto()
    {
        var value = new Wire.Types.PollVote
        {
            TargetAuthorAciBinary = MessageConversions.EncodeAci(TargetAuthor),
            TargetSentTimestamp = TargetSentTimestamp,
            VoteCount = VoteCount
        };
        value.OptionIndexes.Add(OptionIndexes);
        return value;
    }
}

/// <summary>Refers to a previously sent message by author and sent timestamp.</summary>
/// <param name="Author">The original author's ACI.</param>
/// <param name="SentTimestamp">The original message's sent timestamp.</param>
public sealed record SignalServiceMessageReference(Aci Author, ulong SentTimestamp);

/// <summary>Pins a message for a specified duration or indefinitely.</summary>
/// <param name="Target">The message being pinned.</param>
/// <param name="DurationInSeconds">The explicit duration, when present.</param>
/// <param name="Forever">The indefinite pin variant, when present.</param>
public sealed record SignalServicePinnedMessage(SignalServiceMessageReference Target, uint? DurationInSeconds, bool? Forever)
{
    internal static SignalServicePinnedMessage FromProto(Wire.Types.PinMessage value) =>
        new(new(MessageConversions.RequireAci("", value.TargetAuthorAciBinary), value.TargetSentTimestamp),
            value.HasPinDurationSeconds ? value.PinDurationSeconds : null,
            value.HasPinDurationForever ? value.PinDurationForever : null);

    internal Wire.Types.PinMessage ToProto()
    {
        if (DurationInSeconds.HasValue && Forever.HasValue)
            throw new InvalidOperationException("The pin duration must use a single variant.");
        var value = new Wire.Types.PinMessage
        {
            TargetAuthorAciBinary = MessageConversions.EncodeAci(Target.Author),
            TargetSentTimestamp = Target.SentTimestamp
        };
        if (DurationInSeconds is { } duration) value.PinDurationSeconds = duration;
        if (Forever is { } forever) value.PinDurationForever = forever;
        return value;
    }
}

/// <summary>An announcement or refresh of the current group call.</summary>
/// <param name="EraId">The optional identifier for this call era.</param>
public sealed record SignalServiceGroupCallUpdate(string? EraId)
{
    internal static SignalServiceGroupCallUpdate FromProto(Wire.Types.GroupCallUpdate value) =>
        new(value.HasEraId ? value.EraId : null);

    internal Wire.Types.GroupCallUpdate ToProto() =>
        EraId is null ? new() : new() { EraId = EraId };
}
