// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup/chat.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using Google.Protobuf;
using LibSignal.MessageBackup.Backup;
using LibSignal.MessageBackup.Proto;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.MessageBackup.Tests;

public sealed partial class BackupUpdatePayloadTests
{
    private const ulong ReferenceChatId = 22222;
    private const ulong ReferenceContactId = 123456789;
    private const ulong ReferencePhoneContactId = 164;
    private const ulong ReferencePniContactId = 6000000;
    private const ulong ReferenceGroupId = 7000000;
    private const ulong ReferenceCallLinkId = 0xCA77;
    private const ulong ReferenceReleaseNotesId = 9000;
    private const ulong ReferenceDeletedId = 0xDE1E7ED;
    private const uint ReferencePinnedOrder = 183324;

    /// <summary>Retains the reference recipient and every default chat field.</summary>
    [TestMethod]
    public void OriginalValidChat()
    {
        var recipients = ReferenceRecipients();
        var rules = new ChatRules(recipients, ReferenceTimestamp, BackupPurpose.RemoteBackup, keepItems: true);
        rules.Add(new Chat { Id = ReferenceChatId, RecipientId = ReferenceContactId }, null);
        var parsed = JsonSerializer.SerializeToElement(rules.ComparableChats.Single());

        Assert.AreEqual(JsonSerializer.Serialize(recipients.Find(ReferenceContactId)!.Comparable), parsed.GetProperty("recipient").GetRawText());
        Assert.AreEqual(0, parsed.GetProperty("items").GetArrayLength());
        Assert.AreEqual(0u, parsed.GetProperty("expiration_timer_version").GetUInt32());
        foreach (string field in new[] { "expiration_timer", "mute_until", "style", "pinned_order", "notify_for_calls_if_muted",
                     "notify_for_mentions_if_muted", "notify_for_replies_if_muted", "show_unread_reminders" })
            Assert.AreEqual(JsonValueKind.Null, parsed.GetProperty(field).ValueKind, field);
        foreach (string field in new[] { "archived", "marked_unread", "dont_notify_for_mentions_if_muted" })
            Assert.IsFalse(parsed.GetProperty(field).GetBoolean(), field);
    }

    /// <summary>Preserves all 81 combinations of absent, true and false notification settings.</summary>
    [TestMethod]
    public void OriginalChatNotificationSettings()
    {
        bool?[] values = [null, true, false];
        var recipients = ReferenceRecipients();
        foreach (bool? calls in values)
        foreach (bool? mentions in values)
        foreach (bool? replies in values)
        foreach (bool? reminders in values)
        {
            var rules = new ChatRules(recipients, ReferenceTimestamp, BackupPurpose.RemoteBackup, keepItems: true);
            var chat = new Chat { Id = ReferenceChatId, RecipientId = ReferenceGroupId };
            if (calls.HasValue) chat.NotifyForCallsIfMuted = calls.Value;
            if (mentions.HasValue) chat.NotifyForMentionsIfMuted = mentions.Value;
            if (replies.HasValue) chat.NotifyForRepliesIfMuted = replies.Value;
            if (reminders.HasValue) chat.ShowUnreadReminders = reminders.Value;
            rules.Add(chat, null);
            var parsed = JsonSerializer.SerializeToElement(rules.ComparableChats.Single());

            Assert.AreEqual(calls, ReadOptionalBoolean(parsed.GetProperty("notify_for_calls_if_muted")));
            Assert.AreEqual(mentions, ReadOptionalBoolean(parsed.GetProperty("notify_for_mentions_if_muted")));
            Assert.AreEqual(replies, ReadOptionalBoolean(parsed.GetProperty("notify_for_replies_if_muted")));
            Assert.AreEqual(reminders, ReadOptionalBoolean(parsed.GetProperty("show_unread_reminders")));
        }
    }

    /// <summary>Enumerates the original chat frame mutations and expected outcomes.</summary>
    public static IEnumerable<(string Scenario, Action<Chat> Modify, string? Error)> ReferenceChatCases()
    {
        yield return ("timer and version", chat => { chat.ExpirationTimerMs = 123456; chat.ExpireTimerVersion = 3; }, null);
        yield return ("only timer", chat => chat.ExpirationTimerMs = 123456, "has an expirationTimerMs but no expireTimerVersion");
        yield return ("only version", chat => chat.ExpireTimerVersion = 3, null);
        yield return ("mute", chat => chat.MuteUntilMs = ReferenceTimestamp, null);
        yield return ("invalid mute", chat => chat.MuteUntilMs = TooLate, "Timestamp 8640000000000001 for 'Chat.muteUntilMs' was too far");
        yield return ("duplicate pin", chat => chat.PinnedOrder = ReferencePinnedOrder, "PinOrder(183324) already appeared");
        yield return ("call link", chat => chat.RecipientId = ReferenceCallLinkId, "recipient RecipientId(51831), a CallLink");
        yield return ("deleted contact", chat => chat.RecipientId = ReferenceDeletedId, "recipient RecipientId(232908781), a DeletedContact");
        yield return ("unknown recipient", chat => chat.RecipientId = 0, "no record for RecipientId(0)");
        yield return ("mentions in contact", chat => chat.NotifyForMentionsIfMuted = true, "is not a group but sets notifyForMentionsIfMuted");
        yield return ("replies in contact", chat => chat.NotifyForRepliesIfMuted = true, "is not a group but sets notifyForRepliesIfMuted");
        yield return ("matching mention settings", chat =>
        {
            chat.RecipientId = ReferenceGroupId;
            chat.DontNotifyForMentionsIfMuted = true;
            chat.NotifyForMentionsIfMuted = false;
        }, null);
        yield return ("conflicting mentions", chat =>
        {
            chat.RecipientId = ReferenceGroupId;
            chat.DontNotifyForMentionsIfMuted = true;
            chat.NotifyForMentionsIfMuted = true;
        }, "conflicting dontNotifyForMentionsIfMuted and notifyForMentionsIfMuted");
        yield return ("legacy group setting", chat => { chat.RecipientId = ReferenceGroupId; chat.DontNotifyForMentionsIfMuted = true; }, null);
        yield return ("legacy contact setting", chat => chat.DontNotifyForMentionsIfMuted = true, null);
    }

    /// <summary>Drives each chat frame through real lookup, notification and expiration rules.</summary>
    [TestMethod]
    [DynamicData(nameof(ReferenceChatCases))]
    public void OriginalChatFrame(string scenario, Action<Chat> modify, string? error)
    {
        var rules = new ChatRules(ReferenceRecipients(), ReferenceTimestamp, BackupPurpose.RemoteBackup, keepItems: true);
        rules.Add(new Chat { Id = 1, RecipientId = ReferenceSelfId, PinnedOrder = ReferencePinnedOrder }, null);
        var chat = new Chat { Id = ReferenceChatId, RecipientId = ReferenceContactId };
        modify(chat);
        if (error is not null)
        {
            var failure = Assert.ThrowsExactly<BackupException>(() => rules.Add(chat, null), scenario);
            Assert.AreEqual(BackupError.BackupValidation, failure.Error);
            StringAssert.Contains(failure.Message, error);
            return;
        }
        rules.Add(chat, null);
        Assert.HasCount(2, rules.ComparableChats);
    }

    /// <summary>Checks the full original incoming item projection, including pin expiry and payload.</summary>
    [TestMethod]
    public void OriginalValidChatItem()
    {
        var item = ReferenceChatItem();
        var result = StoreReferenceItem(item);
        Assert.AreEqual(GroupUpdateAciString, result.GetProperty("author").GetProperty("Contact").GetProperty("aci").GetString());
        var incoming = result.GetProperty("direction").GetProperty("Incoming");
        Assert.AreEqual(ReferenceTimestamp, incoming.GetProperty("sent").GetUInt64());
        Assert.AreEqual(ReferenceTimestamp, incoming.GetProperty("received").GetUInt64());
        Assert.IsFalse(incoming.GetProperty("read").GetBoolean());
        Assert.IsFalse(incoming.GetProperty("sealed_sender").GetBoolean());
        Assert.AreEqual(0, result.GetProperty("revisions").GetArrayLength());
        Assert.AreEqual(ReferenceTimestamp, result.GetProperty("expire_start").GetUInt64());
        Assert.AreEqual(86400000UL, result.GetProperty("expires_in").GetUInt64());
        Assert.AreEqual(ReferenceTimestamp, result.GetProperty("sent_at").GetUInt64());
        Assert.IsFalse(result.GetProperty("sms").GetBoolean());
        Assert.AreEqual(0UL, result.GetProperty("total_chat_item_order_index").GetUInt64());
        var pin = result.GetProperty("pin_details");
        Assert.AreEqual(ReferenceTimestamp, pin.GetProperty("pinned_at").GetUInt64());
        Assert.AreEqual(ReferenceTimestamp + 1, pin.GetProperty("expires").GetProperty("At").GetUInt64());

        var message = result.GetProperty("message").GetProperty("Standard");
        AssertText(message.GetProperty("text"), "test message text");
        AssertReactions(message, 1);
        AssertQuote(message.GetProperty("quote"));
        AssertAttachment(message.GetProperty("attachments")[0], "NONE");
        AssertMinimalPointer(message.GetProperty("long_text"), true);
        Assert.AreEqual(0, message.GetProperty("link_previews").GetArrayLength());
    }

    /// <summary>Enumerates the upstream item errors, revisions, direction and send-status mutations.</summary>
    public static IEnumerable<(string Scenario, Action<ChatItem> Modify, string? Error)> ReferenceChatItemCases()
    {
        yield return ("unknown author", item => item.AuthorId = 0xffff, "no record for chat item author RecipientId(65535)");
        yield return ("group author", item => item.AuthorId = ReferenceGroupId, "chat item author RecipientId(7000000) is a Group");
        yield return ("deleted author", item => item.AuthorId = ReferenceDeletedId, "chat item author RecipientId(232908781) is a DeletedContact");
        yield return ("PNI-only author", item => item.AuthorId = ReferencePniContactId, "with no ACI or e164");
        yield return ("missing direction", item => item.ClearDirectionalDetails(), "ChatItem.directionalDetails is a oneof but is empty with no unknown fields");
        yield return ("outgoing", SetReferenceOutgoing, null);
        yield return ("missing delivery status", item =>
        {
            SetReferenceOutgoing(item);
            item.AuthorId = ReferenceContactId;
            item.Outgoing.SendStatus[0].ClearDeliveryStatus();
        }, "send status is missing");
        yield return ("unknown failure allowed", item =>
        {
            SetReferenceOutgoing(item);
            item.Outgoing.SendStatus[0].Failed = new();
        }, null);
        yield return ("unknown send recipient", item => SetReferenceInvalidSend(item, 0xffff), "send status has unknown recipient RecipientId(65535)");
        yield return ("group send recipient", item => SetReferenceInvalidSend(item, ReferenceGroupId), "send status recipient RecipientId(7000000) is a Group");
        yield return ("deleted send recipient", item => SetReferenceInvalidSend(item, ReferenceDeletedId),
            "send status recipient RecipientId(232908781) is a DeletedContact");
        yield return ("directionless message", item => item.Directionless = new(), "directionless ChatItem wasn't an update message");
        yield return ("directionless update", item => { item.Directionless = new(); SetReferenceJoinedUpdate(item); }, null);
        yield return ("update with direction", SetReferenceJoinedUpdate, "update message wasn't directionless");
        yield return ("revision", item => item.Revisions.Add(ReferenceChatItem()), null);
        yield return ("wrong revision type", item =>
        {
            var revision = ReferenceChatItem();
            revision.RemoteDeletedMessage = new();
            item.Revisions.Add(revision);
        }, "revisions of Standard message contained RemoteDeleted message");
        yield return ("invalid parent type", item =>
        {
            item.RemoteDeletedMessage = new();
            item.Revisions.Add(ReferenceChatItem());
        }, "ChatItem that isn't a StandardMessage or DirectStoryReplyMessage has revisions");
        yield return ("wrong revision author", item =>
        {
            var revision = ReferenceChatItem();
            revision.AuthorId = 0;
            item.Revisions.Add(revision);
        }, "revisions of message from author RecipientId(123456789) contained message from author RecipientId(0)");
        yield return ("wrong revision direction", item =>
        {
            var revision = ReferenceChatItem();
            revision.Directionless = new();
            SetReferenceJoinedUpdate(revision);
            item.Revisions.Add(revision);
        }, "revisions of Incoming message contained Directionless message");
        yield return ("nested revision", item =>
        {
            var revision = ReferenceChatItem();
            revision.Revisions.Add(ReferenceChatItem());
            item.Revisions.Add(revision);
        }, "nested revisions");
        yield return ("story revision", item =>
        {
            item.DirectStoryReplyMessage = ReferenceStoryReply();
            var revision = ReferenceChatItem();
            revision.DirectStoryReplyMessage = ReferenceStoryReply();
            item.Revisions.Add(revision);
        }, null);
        yield return ("standard reply to story", item =>
        {
            item.DirectStoryReplyMessage = ReferenceStoryReply();
            item.Revisions.Add(ReferenceChatItem());
        }, "revisions of DirectStoryReply message contained Standard message");
        yield return ("invalid sent time", item => item.DateSent = TooLate, "Timestamp 8640000000000001 for 'ChatItem.dateSent' was too far");
        yield return ("invalid start time", item => item.ExpireStartDate = TooLate, "Timestamp 8640000000000001 for 'ChatItem.expireStartDate' was too far");
        yield return ("invalid server sent time", item => item.Incoming.DateServerSent = TooLate,
            "Timestamp 8640000000000001 for 'DirectionalDetails.dateServerSent' was too far");
        yield return ("invalid receive time", item => item.Incoming.DateReceived = TooLate,
            "Timestamp 8640000000000001 for 'DirectionalDetails.dateReceived' was too far");
        yield return ("invalid send status time", item =>
        {
            SetReferenceOutgoing(item);
            item.Outgoing.SendStatus[0].Timestamp = TooLate;
        }, "send status for recipient RecipientId(1111111111): Timestamp 8640000000000001 for 'SendStatus.timestamp' was too far");
    }

    /// <summary>Validates each mutation of the original fully populated chat item.</summary>
    [TestMethod]
    [DynamicData(nameof(ReferenceChatItemCases))]
    public void OriginalChatItemFrame(string scenario, Action<ChatItem> modify, string? error)
    {
        var item = ReferenceChatItem();
        modify(item);
        if (error is not null)
        {
            AssertReferenceItemFailure(item, error);
            return;
        }
        var result = StoreReferenceItem(item);
        Assert.AreEqual(item.Revisions.Count, result.GetProperty("revisions").GetArrayLength(), scenario);
        if (scenario == "unknown failure allowed")
        {
            var status = result.GetProperty("direction").GetProperty("Outgoing").GetProperty("recipients")[0].GetProperty("status");
            Assert.AreEqual("Unknown", status.GetProperty("Failed").GetString());
        }
    }

    /// <summary>Tests the original signed time offsets and purpose-specific expiration threshold.</summary>
    [TestMethod]
    [DataRow(BackupPurpose.DeviceTransfer, 3600, null)]
    [DataRow(BackupPurpose.RemoteBackup, 86400, null)]
    [DataRow(BackupPurpose.TakeoutExport, 86400, "expiration timers are not allowed for takeout-export")]
    [DataRow(BackupPurpose.RemoteBackup, 3600, "expires 3600s after backup creation")]
    [DataRow(BackupPurpose.DeviceTransfer, -3600, "expired 3600s before backup creation")]
    [DataRow(BackupPurpose.RemoteBackup, -3600, "expired 3600s before backup creation")]
    public void OriginalExpiringChatItem(BackupPurpose purpose, int relativeSeconds, string? error)
    {
        const ulong fiveHours = 5 * 60 * 60 * 1000;
        var item = ReferenceChatItem();
        item.ExpiresInMs = (ulong)(5 * 60 * 60 + relativeSeconds) * 1000;
        ulong backupTime = ReferenceTimestamp + fiveHours;
        if (error is not null)
            AssertReferenceItemFailure(item, "expiration too soon: " + error, purpose: purpose, backupTime: backupTime);
        else
            Assert.AreEqual(item.ExpiresInMs, StoreReferenceItem(item, purpose: purpose, backupTime: backupTime).GetProperty("expires_in").GetUInt64());
    }

    /// <summary>Checks an unread message with each of the original unstarted timer durations.</summary>
    [TestMethod]
    [DataRow(BackupPurpose.RemoteBackup, 12, "expiration duration too short: 43200s")]
    [DataRow(BackupPurpose.DeviceTransfer, 12, null)]
    [DataRow(BackupPurpose.RemoteBackup, 25, null)]
    [DataRow(BackupPurpose.DeviceTransfer, 25, null)]
    [DataRow(BackupPurpose.TakeoutExport, 12, "expiration timers are not allowed for takeout-export")]
    public void OriginalTimerNotStarted(BackupPurpose purpose, int hours, string? error)
    {
        var item = ReferenceChatItem();
        item.ClearExpireStartDate();
        item.ExpiresInMs = (ulong)hours * 60 * 60 * 1000;
        if (error is not null)
        {
            AssertReferenceItemFailure(item, "expiration too soon: " + error, purpose: purpose);
            return;
        }
        var result = StoreReferenceItem(item, purpose: purpose);
        Assert.AreEqual(JsonValueKind.Null, result.GetProperty("expire_start").ValueKind);
        Assert.AreEqual(item.ExpiresInMs, result.GetProperty("expires_in").GetUInt64());
    }

    /// <summary>Requires a duration for an observed start and exercises all four missing-start read and send states.</summary>
    [TestMethod]
    public void OriginalExpirationStartAndDuration()
    {
        var item = ReferenceChatItem();
        item.ClearExpiresInMs();
        AssertReferenceItemFailure(item, "item has expiration start date but no duration");

        item = ReferenceChatItem();
        item.ClearExpireStartDate();
        Assert.AreEqual(86400000UL, StoreReferenceItem(item).GetProperty("expires_in").GetUInt64());
        const string missingStart = "item has been read/sent but expiration timer has not started";
        item.Incoming.Read = true;
        AssertReferenceItemFailure(item, missingStart);
        SetReferenceOutgoing(item);
        Assert.AreEqual(86400000UL, StoreReferenceItem(item).GetProperty("expires_in").GetUInt64());
        item.Outgoing.SendStatus[0].Sent = new();
        AssertReferenceItemFailure(item, missingStart);
    }

    /// <summary>Allows a view-once message with reactions in export only after its attachment has been removed.</summary>
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public void OriginalTakeoutViewOnce(bool attachment)
    {
        var item = ReferenceChatItem();
        var reactions = item.StandardMessage.Reactions.ToArray();
        var originalAttachment = item.StandardMessage.Attachments.Single();
        item.ClearExpireStartDate();
        item.ClearExpiresInMs();
        item.ViewOnceMessage = new() { Reactions = { reactions }, Attachment = attachment ? originalAttachment : null };
        if (attachment)
        {
            AssertReferenceItemFailure(item, "expiration too soon: expiration timers are not allowed for takeout-export", purpose: BackupPurpose.TakeoutExport);
            return;
        }
        var result = StoreReferenceItem(item, purpose: BackupPurpose.TakeoutExport).GetProperty("message").GetProperty("ViewOnce");
        Assert.AreEqual(JsonValueKind.Null, result.GetProperty("attachment").ValueKind);
        AssertReactions(result, 1);
    }

    /// <summary>Serializes pending and sealed-sender sent statuses identically in either input order.</summary>
    [TestMethod]
    public void OriginalOutgoingStatusOrder()
    {
        var item = ReferenceChatItem();
        SetReferenceOutgoing(item);
        item.Outgoing.SendStatus[0].Timestamp = ReferenceTimestamp;
        item.Outgoing.SendStatus.Add(new SendStatus
        {
            RecipientId = ReferenceContactId, Timestamp = ReferenceTimestamp, Sent = new() { SealedSender = true },
        });
        var first = StoreReferenceItem(item).GetProperty("direction").GetProperty("Outgoing");
        (item.Outgoing.SendStatus[0], item.Outgoing.SendStatus[1]) =
            (item.Outgoing.SendStatus[1], item.Outgoing.SendStatus[0]);
        var second = StoreReferenceItem(item).GetProperty("direction").GetProperty("Outgoing");
        Assert.AreEqual(first.GetRawText(), second.GetRawText());
        Assert.AreEqual(ReferenceTimestamp, first.GetProperty("received").GetUInt64());
        var statuses = first.GetProperty("recipients").EnumerateArray().ToArray();
        Assert.HasCount(2, statuses);
        var pending = statuses.Single(status => status.GetProperty("status").ValueKind == JsonValueKind.String);
        Assert.AreEqual("Pending", pending.GetProperty("status").GetString());
        Assert.AreEqual(JsonValueKind.Object, pending.GetProperty("recipient").GetProperty("Self_").ValueKind);
        var sent = statuses.Single(status => status.GetProperty("status").ValueKind == JsonValueKind.Object);
        Assert.IsTrue(sent.GetProperty("status").GetProperty("Sent").GetProperty("sealed_sender").GetBoolean());
        Assert.AreEqual(GroupUpdateAciString, sent.GetProperty("recipient").GetProperty("Contact").GetProperty("aci").GetString());
        foreach (var status in statuses)
            Assert.AreEqual(ReferenceTimestamp, status.GetProperty("last_status_update").GetUInt64());
    }

    /// <summary>Checks every original author, payload and chat destination combination.</summary>
    [TestMethod]
    [DataRow("message", ReferenceContactId, null)]
    [DataRow("message", ReferenceGroupId, null)]
    [DataRow("message", ReferencePhoneContactId, "message from contact found in a different 1:1 chat")]
    [DataRow("message", ReferenceSelfId, "message from contact found in Note to Self")]
    [DataRow("message", ReferenceReleaseNotesId, "message from contact found in Release Notes")]
    [DataRow("release note", ReferenceReleaseNotesId, null)]
    [DataRow("release note", ReferenceContactId, "message from release notes recipient found in Contact chat instead")]
    [DataRow("payment", ReferenceContactId, null)]
    [DataRow("payment", ReferenceGroupId, "payment notification found in Group chat")]
    [DataRow("story reply", ReferenceGroupId, "direct story reply found in Group chat")]
    [DataRow("poll", ReferenceReleaseNotesId, "unexpected poll destination ReleaseNotes")]
    [DataRow("poll termination", ReferenceReleaseNotesId, "unexpected poll terminate destination ReleaseNotes")]
    public void OriginalChatRecipient(string scenario, ulong destination, string? error)
    {
        var item = ReferenceChatItem();
        switch (scenario)
        {
            case "release note": item.AuthorId = ReferenceReleaseNotesId; break;
            case "payment": item.PaymentNotification = new() { AmountMob = "123", FeeMob = "0", Note = "note" }; break;
            case "story reply": item.DirectStoryReplyMessage = ReferenceStoryReply(); break;
            case "poll":
                item.AuthorId = ReferenceReleaseNotesId;
                var poll = new Poll { Question = "To be or not to be?", AllowMultiple = true };
                foreach (string option in new[] { "that", "is", "the", "question" })
                    poll.Options.Add(new Poll.Types.PollOption
                    {
                        Option = option, Votes = { new Poll.Types.PollOption.Types.PollVote { VoterId = ReferenceSelfId, VoteCount = 42 } },
                    });
                poll.Reactions.Add(item.StandardMessage.Reactions.Single());
                item.Poll = poll;
                break;
            case "poll termination":
                item.AuthorId = ReferenceSelfId;
                item.Directionless = new();
                item.UpdateMessage = new() { PollTerminate = new()
                    { Question = "To be or not to be", TargetSentTimestamp = checked((ulong)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()) } };
                break;
        }
        if (error is null)
            _ = StoreReferenceItem(item, destination);
        else
            AssertReferenceItemFailure(item, error, destination);
    }

    /// <summary>Checks private quote author and thread restrictions for regular, voice and revised items.</summary>
    [TestMethod]
    [DataRow("incoming", "none", ReferenceContactId, ReferenceSelfId, null)]
    [DataRow("incoming", "group", ReferenceContactId, ReferenceSelfId, null)]
    [DataRow("incoming", "unknown", ReferenceContactId, ReferenceSelfId, null)]
    [DataRow("incoming", "group", ReferenceContactId, ReferenceContactId, "author")]
    [DataRow("incoming", "unknown", ReferenceContactId, ReferencePhoneContactId, "author")]
    [DataRow("incoming", "none", ReferenceContactId, ReferencePhoneContactId, null)]
    [DataRow("outgoing", "group", ReferenceContactId, ReferenceContactId, null)]
    [DataRow("outgoing", "group", ReferenceContactId, ReferenceSelfId, "author")]
    [DataRow("outgoing", "group", ReferenceContactId, ReferencePhoneContactId, "author")]
    [DataRow("incoming", "group", ReferenceContactId, ReferenceDeletedId, "author")]
    [DataRow("outgoing", "group", ReferenceContactId, ReferenceDeletedId, "author")]
    [DataRow("incoming", "group", ReferenceGroupId, ReferenceSelfId, "Group")]
    [DataRow("incoming", "unknown", ReferenceGroupId, ReferenceSelfId, "Group")]
    [DataRow("incoming", "group", ReferenceGroupId, ReferenceContactId, "Group")]
    [DataRow("outgoing", "group", ReferenceSelfId, ReferenceSelfId, "Self_")]
    [DataRow("voice", "group", ReferenceGroupId, ReferenceSelfId, "Group")]
    [DataRow("voice", "group", ReferenceContactId, ReferenceSelfId, null)]
    [DataRow("revision", "group", ReferenceGroupId, ReferenceSelfId, "Group")]
    [DataRow("release note", "unknown", ReferenceReleaseNotesId, ReferenceSelfId, "ReleaseNotes")]
    [DataRow("phone contact", "group", ReferencePhoneContactId, ReferenceSelfId, null)]
    public void OriginalPrivateReply(string scenario, string privateReply, ulong destination, ulong quotedAuthor, string? error)
    {
        var item = ReferenceChatItem(voice: scenario == "voice");
        if (scenario == "outgoing") SetReferenceOutgoing(item);
        if (scenario == "release note") item.AuthorId = ReferenceReleaseNotesId;
        if (scenario == "phone contact") item.AuthorId = ReferencePhoneContactId;
        var target = item;
        if (scenario == "revision")
        {
            target = ReferenceChatItem();
            item.Revisions.Add(target);
        }
        var quote = target.StandardMessage.Quote;
        quote.AuthorId = quotedAuthor;
        if (privateReply == "group") quote.PrivateReplyGroupRecipientId = ReferenceGroupId;
        if (privateReply == "unknown") quote.UnknownPrivateReply = true;
        if (error is null)
            _ = StoreReferenceItem(item, destination);
        else
            AssertReferenceItemFailure(item, error == "author" ? "private reply quotes a message that wasn't authored by the recipient of the reply" :
                $"private reply quote found in {error} chat", destination);
    }

    private static bool? ReadOptionalBoolean(JsonElement value) =>
        value.ValueKind == JsonValueKind.Null ? null : value.GetBoolean();

    private static void SetReferenceOutgoing(ChatItem item)
    {
        item.AuthorId = ReferenceSelfId;
        item.Outgoing = new()
        {
            DateReceived = ReferenceTimestamp, SendStatus = { new SendStatus { RecipientId = ReferenceSelfId, Pending = new() } },
        };
    }

    private static void SetReferenceInvalidSend(ChatItem item, ulong recipient)
    {
        SetReferenceOutgoing(item);
        item.AuthorId = ReferenceContactId;
        item.Outgoing.SendStatus[0].RecipientId = recipient;
    }

    private static void SetReferenceJoinedUpdate(ChatItem item) =>
        item.UpdateMessage = new() { SimpleUpdate = new() { Type = SimpleChatUpdate.Types.Type.JoinedSignal } };

    private static DirectStoryReplyMessage ReferenceStoryReply()
    {
        var reaction = MakeReaction();
        reaction.AuthorId = ReferenceSelfId;
        return new DirectStoryReplyMessage { Reactions = { reaction }, TextReply = new() { Text = MakeText() } };
    }

    private static RecipientRules ReferenceRecipients()
    {
        var recipients = new RecipientRules();
        recipients.Add(new Recipient { Id = ReferenceSelfId, Self = new Self() });
        recipients.Add(new Recipient
        {
            Id = ReferenceContactId, Contact = new Contact { Aci = GroupUpdateAci, E164 = 16505550101, Registered = new() },
        });
        recipients.Add(new Recipient { Id = ReferencePhoneContactId, Contact = new Contact { E164 = 16505550101, Registered = new() } });
        recipients.Add(new Recipient
        {
            Id = ReferencePniContactId, Contact = new Contact
            {
                Pni = ByteString.CopyFrom(Enumerable.Repeat((byte)0xba, 16).ToArray()), Registered = new(),
            },
        });
        recipients.Add(new Recipient { Id = ReferenceGroupId, Group = BackupGroupDistributionTests.MakeGroup() });
        recipients.Add(new Recipient
        {
            Id = ReferenceCallLinkId, CallLink = new CallLink { RootKey = ByteString.CopyFrom(new byte[16]), ExpirationMs = ReferenceTimestamp },
        });
        recipients.Add(new Recipient { Id = ReferenceDeletedId, DeletedContact = new DeletedContact() });
        recipients.Add(new Recipient { Id = ReferenceReleaseNotesId, ReleaseNotes = new ReleaseNotes() });
        return recipients;
    }

    private static ChatItem ReferenceChatItem(bool voice = false)
    {
        var quote = MakeQuote();
        quote.AuthorId = ReferenceSelfId;
        var reaction = MakeReaction();
        reaction.AuthorId = ReferenceSelfId;
        var attachment = MakeAttachment();
        if (voice)
            attachment.Flag = MessageAttachment.Types.Flag.VoiceMessage;
        return new ChatItem
        {
            ChatId = ReferenceChatId,
            AuthorId = ReferenceContactId,
            DateSent = ReferenceTimestamp,
            Incoming = new() { DateReceived = ReferenceTimestamp, DateServerSent = ReferenceTimestamp },
            ExpireStartDate = ReferenceTimestamp,
            ExpiresInMs = 86400000,
            PinDetails = new() { PinnedAtTimestamp = ReferenceTimestamp, PinExpiresAtTimestamp = ReferenceTimestamp + 1 },
            StandardMessage = new()
            {
                Quote = quote, Text = voice ? null : MakeText(), LongText = voice ? null : new() { LocatorInfo = new() },
                Reactions = { reaction }, Attachments = { attachment },
            },
        };
    }

    private static ChatRules ReferenceChatRules(RecipientRules recipients, ulong destination = ReferenceContactId,
        BackupPurpose purpose = BackupPurpose.RemoteBackup, ulong backupTime = ReferenceTimestamp)
    {
        var rules = new ChatRules(recipients, backupTime, purpose, keepItems: true);
        rules.RememberSelf(new Recipient { Id = ReferenceSelfId, Self = new Self() });
        rules.Add(new Chat { Id = ReferenceChatId, RecipientId = destination }, null);
        return rules;
    }

    private static JsonElement StoreReferenceItem(ChatItem item, ulong destination = ReferenceContactId,
        BackupPurpose purpose = BackupPurpose.RemoteBackup, ulong backupTime = ReferenceTimestamp)
    {
        var rules = ReferenceChatRules(ReferenceRecipients(), destination, purpose, backupTime);
        rules.Add(item);
        return JsonSerializer.SerializeToElement(rules.ComparableChats.Single()).GetProperty("items")[0];
    }

    private static void AssertReferenceItemFailure(ChatItem item, string reason, ulong destination = ReferenceContactId,
        BackupPurpose purpose = BackupPurpose.RemoteBackup, ulong backupTime = ReferenceTimestamp)
    {
        var rules = ReferenceChatRules(ReferenceRecipients(), destination, purpose, backupTime);
        var error = Assert.ThrowsExactly<BackupException>(() => rules.Add(item));
        Assert.AreEqual(BackupError.BackupValidation, error.Error);
        StringAssert.Contains(error.Message, reason);
    }
}
