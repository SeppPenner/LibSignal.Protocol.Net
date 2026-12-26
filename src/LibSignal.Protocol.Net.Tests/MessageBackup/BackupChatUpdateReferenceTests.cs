// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup/chat/update_message.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Text.Json;
using LibSignal.MessageBackup.Backup;
using LibSignal.MessageBackup.Proto;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.MessageBackup.Tests;

public sealed partial class BackupUpdatePayloadTests
{
    private const ulong ReferenceSelfId = 1111111111;

    /// <summary>Checks the original individual and group call wrappers and missing starter error.</summary>
    [TestMethod]
    [DataRow("individual")]
    [DataRow("group")]
    [DataRow("group without starter")]
    [DataRow("invalid starter")]
    public void OriginalCallChatUpdate(string kind)
    {
        var recipients = new RecipientRules();
        recipients.Add(new Recipient { Id = ReferenceSelfId, Self = new Self() });
        var rules = new UpdateRules(recipients);
        if (kind == "individual")
        {
            var individual = new IndividualCall
            {
                CallId = 33333, State = IndividualCall.Types.State.Accepted, Type = IndividualCall.Types.Type.VideoCall,
                Direction = IndividualCall.Types.Direction.Outgoing, StartedCallTimestamp = ReferenceTimestamp, Read = true,
            };
            var result = JsonSerializer.SerializeToElement(rules.Parse(new() { IndividualCall = individual }))
                .GetProperty("Update").GetProperty("IndividualCall");
            Assert.AreEqual(33333UL, result.GetProperty("id").GetUInt64());
            Assert.AreEqual("Video", result.GetProperty("call_type").GetString());
            Assert.AreEqual("Accepted", result.GetProperty("state").GetString());
            Assert.IsTrue(result.GetProperty("outgoing").GetBoolean());
            Assert.IsTrue(result.GetProperty("read").GetBoolean());
            Assert.AreEqual(ReferenceTimestamp, result.GetProperty("started_at").GetUInt64());
            return;
        }

        var group = new GroupCall
        {
            State = GroupCall.Types.State.Accepted, RingerRecipientId = ReferenceSelfId, StartedCallTimestamp = ReferenceTimestamp,
            EndedCallTimestamp = ReferenceTimestamp + 1000, Read = true,
        };
        if (kind == "group without starter")
            group.ClearStartedCallRecipientId();
        var update = new ChatUpdateMessage { GroupCall = group };
        if (kind == "invalid starter")
        {
            group.StartedCallRecipientId = ulong.MaxValue;
            var error = Assert.ThrowsExactly<BackupException>(() => rules.Parse(update));
            Assert.AreEqual(BackupError.BackupValidation, error.Error);
            Assert.AreEqual("call error: call starter RecipientId(18446744073709551615) not found,", error.Message);
            return;
        }

        var parsed = JsonSerializer.SerializeToElement(rules.Parse(update)).GetProperty("Update").GetProperty("GroupCall");
        Assert.AreEqual(JsonValueKind.Null, parsed.GetProperty("id").ValueKind);
        Assert.AreEqual(JsonValueKind.Null, parsed.GetProperty("started_call_recipient").ValueKind);
        Assert.AreEqual(JsonSerializer.Serialize(recipients.Find(ReferenceSelfId)!.Comparable), parsed.GetProperty("ringer_recipient").GetRawText());
        Assert.AreEqual("Accepted", parsed.GetProperty("state").GetString());
        Assert.AreEqual(ReferenceTimestamp, parsed.GetProperty("started_at").GetUInt64());
        Assert.AreEqual(ReferenceTimestamp + 1000, parsed.GetProperty("ended_at").GetUInt64());
        Assert.IsTrue(parsed.GetProperty("read").GetBoolean());
    }

    /// <summary>Distinguishes an empty update without unknown fields from a recognized update.</summary>
    [TestMethod]
    public void OriginalEmptyChatUpdate()
    {
        var rules = new UpdateRules(Recipients());
        var error = Assert.ThrowsExactly<BackupException>(() => rules.Parse(new ChatUpdateMessage()));
        Assert.AreEqual(BackupError.BackupValidation, error.Error);
        Assert.AreEqual("ChatUpdateMessage.update is a oneof but is empty with no unknown fields", error.Message);
    }

    /// <summary>Checks the full projection of the original populated pin and contemporary poll termination.</summary>
    [TestMethod]
    public void OriginalPinAndPollChatUpdates()
    {
        var recipients = new RecipientRules();
        recipients.Add(new Recipient { Id = ReferenceSelfId, Self = new Self() });
        var rules = new UpdateRules(recipients);
        var pin = new ChatUpdateMessage { PinMessage = new() { AuthorId = ReferenceSelfId, TargetSentTimestamp = ReferenceTimestamp } };
        var pinned = JsonSerializer.SerializeToElement(rules.Parse(pin)).GetProperty("Update").GetProperty("PinMessage");
        Assert.AreEqual(ReferenceTimestamp, pinned.GetProperty("target_sent_timestamp").GetUInt64());
        Assert.AreEqual(JsonSerializer.Serialize(recipients.Find(ReferenceSelfId)!.Comparable), pinned.GetProperty("author").GetRawText());

        ulong now = checked((ulong)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
        var poll = new ChatUpdateMessage { PollTerminate = new() { TargetSentTimestamp = now, Question = "To be or not to be" } };
        var terminated = JsonSerializer.SerializeToElement(rules.Parse(poll)).GetProperty("Update").GetProperty("PollTerminate");
        Assert.AreEqual(now, terminated.GetProperty("target_sent_timestamp").GetUInt64());
        Assert.AreEqual("To be or not to be", terminated.GetProperty("question").GetString());
    }
}
