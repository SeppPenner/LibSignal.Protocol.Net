// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup/chat/poll.rs (libsignal v0.110.0).

#nullable enable

using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using LibSignal.MessageBackup.Proto;
using static LibSignal.MessageBackup.Backup.RecordRules;
using static LibSignal.MessageBackup.Backup.RecipientRules;
using Kind = LibSignal.MessageBackup.Proto.Recipient.DestinationOneofCase;

namespace LibSignal.MessageBackup.Backup;

internal sealed class PollRules(RecipientRules recipients, MessageRules messages)
{
    internal object Parse(Poll input)
    {
        CheckLength(input.Question, 200, "poll question");
        if (input.Options.Count < 2)
            throw Error($"{input.Options.Count} option(s) is too few for a poll");
        var options = input.Options.Select(Option).ToArray();
        if (!input.AllowMultiple)
            UniqueVoters(input.Options.SelectMany(option => option.Votes).Select(vote => vote.VoterId));
        return new
        {
            Poll = new
            {
                question = input.Question,
                allow_multiple = input.AllowMultiple,
                options,
                has_ended = input.HasEnded,
                reactions = messages.Reactions(input.Reactions, "invalid reaction: "),
                _limit_construction_to_module = (object?)null,
            },
        };
    }

    internal static object Terminate(PollTerminateUpdate input)
    {
        CheckLength(input.Question, 200, "poll question");
        return new
        {
            target_sent_timestamp = Timestamp(input.TargetSentTimestamp, "PollTerminateUpdate.targetSentTimestamp"),
            question = input.Question,
        };
    }

    private object Option(Poll.Types.PollOption input)
    {
        CheckLength(input.Option, 100, "poll option");
        UniqueVoters(input.Votes.Select(vote => vote.VoterId));
        var votes = input.Votes.Select(vote =>
        {
            var voter = recipients.Find(vote.VoterId) ?? throw Error("voter id is not present");
            if (voter.Kind is not (Kind.Self or Kind.Contact))
                throw Error("voter id is not self nor contact");
            return (Voter: voter, Vote: vote.VoteCount);
        }).ToArray();
        return new
        {
            option = input.Option,
            votes = Sort(votes, vote => vote.Voter).Select(vote =>
                new { voter = vote.Voter.Comparable, vote_count = vote.Vote, _limit_construction_to_module = (object?)null }),
        };
    }

    internal static void CheckLength(string text, int limit, string field)
    {
        int size = new StringInfo(text).LengthInTextElements;
        if (size == 0 || size > limit)
            throw Error($"{field} size ({size}) is out of bounds");
    }

    private static void UniqueVoters(IEnumerable<ulong> ids)
    {
        string duplicates = string.Join(", ", ids.GroupBy(id => id).Where(group => group.Count() > 1).Select(group => Id(group.Key)));
        if (duplicates.Length != 0)
            throw Error($"multiple vote records from voters: [{duplicates}]");
    }
}
