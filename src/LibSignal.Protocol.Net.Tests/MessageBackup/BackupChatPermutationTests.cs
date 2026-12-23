// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup/chat.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using LibSignal.MessageBackup.Backup;
using LibSignal.MessageBackup.Proto;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.MessageBackup.Tests;

/// <summary>Exercises the upstream chat frame, message and expiration validation permutations.</summary>
[TestClass]
public sealed class BackupChatPermutationTests
{
    private const ulong Received = 1_715_636_551_000;
    private const ulong BackupTime = Received + 5 * 60 * 60 * 1000;
    private const ulong FarFuture = 100_000_000_000_000_000;

    /// <summary>Enumerates malformed and valid chat frame changes from the upstream matrix.</summary>
    public static IEnumerable<(string Name, Action<Chat> Modify, string? Error)> ChatCases()
    {
        yield return ("expiration with version", chat => { chat.ExpirationTimerMs = 123456; chat.ExpireTimerVersion = 3; }, null);
        yield return ("expiration without version", chat => chat.ExpirationTimerMs = 123456, "has an expirationTimerMs but no expireTimerVersion");
        yield return ("only version", chat => chat.ExpireTimerVersion = 3, null);
        yield return ("mute until", chat => chat.MuteUntilMs = Received, null);
        yield return ("invalid mute until", chat => chat.MuteUntilMs = FarFuture, "'Chat.muteUntilMs' was too far");
        yield return ("duplicate pin", chat => chat.PinnedOrder = 1, "PinOrder(1) already appeared");
        yield return ("unknown recipient", chat => chat.RecipientId = 999, "no record for RecipientId(999)");
        yield return ("deleted contact chat", chat => chat.RecipientId = 3, "cannot have a chat with recipient RecipientId(3), a DeletedContact");
        yield return ("mention outside group", chat => chat.NotifyForMentionsIfMuted = true, "is not a group but sets notifyForMentionsIfMuted");
        yield return ("reply outside group", chat => chat.NotifyForRepliesIfMuted = true, "is not a group but sets notifyForRepliesIfMuted");
        yield return ("legacy mention outside group", chat => chat.DontNotifyForMentionsIfMuted = true, null);
    }

    /// <summary>Applies each chat frame change to a fresh backup context.</summary>
    [TestMethod]
    [DynamicData(nameof(ChatCases))]
    public void ChatFrame(string name, Action<Chat> modify, string? expected)
    {
        ChatRules rules = Context();
        rules.Add(new Chat { Id = 3, RecipientId = 1, PinnedOrder = 1 }, null);
        var chat = new Chat { Id = 2, RecipientId = 2 };
        modify(chat);
        Validate(() => rules.Add(chat, null), expected, name);
    }

    /// <summary>Enumerates malformed and valid chat item changes from the upstream matrix.</summary>
    public static IEnumerable<(string Name, Action<ChatItem> Modify, string? Error)> MessageCases()
    {
        yield return ("missing direction", item => item.ClearDirectionalDetails(), "ChatItem.directionalDetails is a oneof but is empty");
        yield return ("missing item", item => item.ClearItem(), "ChatItem.item is a oneof but is empty");
        yield return ("unknown author", item => item.AuthorId = 999, "no record for chat item author RecipientId(999)");
        yield return ("incoming from self", item => item.AuthorId = 1, "incoming message authored by self");
        yield return ("outgoing from contact", item => item.Outgoing = new(), "outgoing message authored by Contact RecipientId(2)");
        yield return ("unknown send status recipient", item => Outgoing(item, new SendStatus
        {
            RecipientId = 999, Pending = new(),
        }), "send status has unknown recipient RecipientId(999)");
        yield return ("deleted contact send status recipient", item => Outgoing(item, new SendStatus
        {
            RecipientId = 3, Pending = new(),
        }), "send status recipient RecipientId(3) is a DeletedContact");
        yield return ("missing send status type", item => Outgoing(item, new SendStatus { RecipientId = 2 }), "send status is missing");
        yield return ("failed send with unspecified reason", item => Outgoing(item, new SendStatus
        {
            RecipientId = 2, Timestamp = Received, Failed = new(),
        }), null);
        yield return ("directionless standard message", item => item.Directionless = new(), "directionless ChatItem wasn't an update message");
        yield return ("update has direction", item => item.UpdateMessage = Joined(), "update message wasn't directionless");
        yield return ("directionless update", item => { item.Directionless = new(); item.UpdateMessage = Joined(); }, null);
        yield return ("revision", item => item.Revisions.Add(Message()), null);
        yield return ("revision type mismatch", item =>
        {
            ChatItem revision = Message();
            revision.RemoteDeletedMessage = new();
            item.Revisions.Add(revision);
        }, "revisions of Standard message contained RemoteDeleted message");
        yield return ("revisions on a deleted message", item =>
        {
            item.RemoteDeletedMessage = new();
            item.Revisions.Add(Message());
        }, "ChatItem that isn't a StandardMessage or DirectStoryReplyMessage has revisions");
        yield return ("revision author mismatch", item =>
        {
            ChatItem revision = Message();
            revision.AuthorId = 0;
            item.Revisions.Add(revision);
        }, "revisions of message from author RecipientId(2) contained message from author RecipientId(0)");
        yield return ("revision direction mismatch", item =>
        {
            ChatItem revision = Message();
            revision.Directionless = new();
            revision.UpdateMessage = Joined();
            item.Revisions.Add(revision);
        }, "revisions of Incoming message contained Directionless message");
        yield return ("nested revision", item =>
        {
            ChatItem revision = Message();
            revision.Revisions.Add(Message());
            item.Revisions.Add(revision);
        }, "nested revisions");
        yield return ("invalid sent time", item => item.DateSent = FarFuture, "'ChatItem.dateSent' was too far");
        yield return ("invalid timer start", item => item.ExpireStartDate = FarFuture, "'ChatItem.expireStartDate' was too far");
        yield return ("invalid server sent time", item => item.Incoming.DateServerSent = FarFuture, "'DirectionalDetails.dateServerSent' was too far");
        yield return ("invalid received time", item => item.Incoming.DateReceived = FarFuture, "'DirectionalDetails.dateReceived' was too far");
        yield return ("invalid send status time", item => Outgoing(item, new SendStatus
        {
            RecipientId = 2, Timestamp = FarFuture, Sent = new(),
        }), "'SendStatus.timestamp' was too far");
        yield return ("expiration start without duration", item => item.ExpireStartDate = Received,
            "item has expiration start date but no duration");
        yield return ("read without timer start", item => { item.Incoming.Read = true; item.ExpiresInMs = 3600; },
            "item has been read/sent but expiration timer has not started");
    }

    /// <summary>Validates individual chat item error cases with real recipient and chat lookups.</summary>
    [TestMethod]
    [DynamicData(nameof(MessageCases))]
    public void ChatItemFrame(string name, Action<ChatItem> modify, string? expected)
    {
        var item = Message();
        modify(item);
        Validate(() => Context().Add(item), expected, name);
    }

    /// <summary>Tests expiration relative to backup creation for each upstream backup purpose.</summary>
    [TestMethod]
    [DataRow(BackupPurpose.DeviceTransfer, 3600, null)]
    [DataRow(BackupPurpose.RemoteBackup, 86400, null)]
    [DataRow(BackupPurpose.RemoteBackup, 3600, "expires 3600s after backup creation")]
    [DataRow(BackupPurpose.TakeoutExport, 86400, "expiration timers are not allowed for takeout-export")]
    [DataRow(BackupPurpose.DeviceTransfer, -3600, "expired 3600s before backup creation")]
    [DataRow(BackupPurpose.RemoteBackup, -3600, "expired 3600s before backup creation")]
    public void ExpiringMessage(BackupPurpose purpose, int seconds, string? expected)
    {
        ChatItem item = Message();
        item.ExpireStartDate = Received;
        item.ExpiresInMs = (ulong)(5 * 60 * 60 + seconds) * 1000;
        Validate(() => Context(purpose).Add(item), expected, purpose.ToString());
    }

    /// <summary>Validates the expiration duration of an unread message with no timer start.</summary>
    [TestMethod]
    [DataRow(BackupPurpose.DeviceTransfer, 12, null)]
    [DataRow(BackupPurpose.RemoteBackup, 12, "expiration duration too short: 43200s")]
    [DataRow(BackupPurpose.DeviceTransfer, 25, null)]
    [DataRow(BackupPurpose.RemoteBackup, 25, null)]
    [DataRow(BackupPurpose.TakeoutExport, 12, "expiration timers are not allowed for takeout-export")]
    public void ExpirationTimerNotStarted(BackupPurpose purpose, int hours, string? expected)
    {
        ChatItem item = Message();
        item.ExpiresInMs = (ulong)hours * 60 * 60 * 1000;
        Validate(() => Context(purpose).Add(item), expected, purpose.ToString());
    }

    private static ChatRules Context(BackupPurpose purpose = BackupPurpose.DeviceTransfer)
    {
        var recipients = new RecipientRules();
        recipients.Add(new Recipient { Id = 1, Self = new Self() });
        recipients.Add(new Recipient { Id = 2, Contact = new Contact { E164 = 18005550101, Registered = new() } });
        recipients.Add(new Recipient { Id = 3, DeletedContact = new DeletedContact() });
        var rules = new ChatRules(recipients, BackupTime, purpose, keepItems: false);
        rules.Add(new Chat { Id = 1, RecipientId = 2 }, null);
        return rules;
    }

    private static ChatItem Message() => new()
    {
        ChatId = 1, AuthorId = 2, DateSent = Received, Incoming = new() { DateReceived = Received },
        StandardMessage = new StandardMessage { Text = new Text { Body = "test" } },
    };

    private static ChatUpdateMessage Joined() => new() { SimpleUpdate = new SimpleChatUpdate { Type = SimpleChatUpdate.Types.Type.JoinedSignal } };

    private static void Outgoing(ChatItem item, SendStatus status)
    {
        item.AuthorId = 1;
        item.Outgoing = new() { DateReceived = Received };
        item.Outgoing.SendStatus.Add(status);
    }

    private static void Validate(Action action, string? expected, string context)
    {
        if (expected is null)
            action();
        else
        {
            var error = Assert.ThrowsExactly<BackupException>(action, context);
            Assert.AreEqual(BackupError.BackupValidation, error.Error, context);
            StringAssert.Contains(error.Message, expected, context);
        }
    }
}
