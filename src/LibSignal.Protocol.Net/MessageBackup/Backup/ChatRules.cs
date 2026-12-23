// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup.rs and rust/message-backup/src/backup/chat.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using LibSignal.MessageBackup.Proto;
using static LibSignal.MessageBackup.Backup.RecordRules;
using static LibSignal.MessageBackup.Backup.RecipientRules;
using Direction = LibSignal.MessageBackup.Proto.ChatItem.DirectionalDetailsOneofCase;
using Item = LibSignal.MessageBackup.Proto.ChatItem.ItemOneofCase;
using Kind = LibSignal.MessageBackup.Proto.Recipient.DestinationOneofCase;

namespace LibSignal.MessageBackup.Backup;

internal sealed class ChatRules(RecipientRules recipients, ulong backupTime, BackupPurpose purpose, bool keepItems)
{
    private static readonly IReadOnlyDictionary<ulong, object> EmptyColors = new Dictionary<ulong, object>();
    private const ulong OneDay = 86_400_000;

    private readonly Dictionary<ulong, ChatData> chats = new();
    private readonly Dictionary<uint, Entry> pinned = new();
    private readonly MessageRules messages = new(recipients);
    private readonly UpdateRules updates = new(recipients);
    private ulong chatItemCount;
    private Entry? self;

    private sealed record ChatData(Entry Recipient, object Comparable, List<object> Items);

    internal IEnumerable<object> ComparableChats => Sort(chats.Values, chat => chat.Recipient).Select(chat => chat.Comparable);
    internal IEnumerable<object> PinnedChats => pinned.Values.Select(recipient => recipient.Comparable);

    internal void RememberSelf(Recipient input)
    {
        if (input.DestinationCase == Kind.Self)
            self ??= recipients.Find(input.Id);
    }

    internal void Add(Chat chat, AccountDataRules? account)
    {
        string prefix = $"chat frame ChatId({chat.Id}) error: ";
        if (chat.Id == 0)
            throw Error(prefix + "0 is not a valid chat ID");
        var recipient = recipients.Find(chat.RecipientId) ?? throw Error(prefix + $"no record for {Id(chat.RecipientId)}");
        if (recipient.Kind is not (Kind.Group or Kind.Contact or Kind.Self or Kind.ReleaseNotes))
            throw Error(prefix + $"cannot have a chat with recipient {Id(chat.RecipientId)}, a {recipient.KindName}");

        if (recipient.Kind == Kind.Group)
        {
            if (chat.DontNotifyForMentionsIfMuted && chat.HasNotifyForMentionsIfMuted && chat.NotifyForMentionsIfMuted)
                throw Error(prefix + $"conflicting dontNotifyForMentionsIfMuted and notifyForMentionsIfMuted in chat with {Id(chat.RecipientId)}");
        }
        else
        {
            if (chat.HasNotifyForMentionsIfMuted)
                throw Error(prefix + $"chat with {Id(chat.RecipientId)} is not a group but sets notifyForMentionsIfMuted");
            if (chat.HasNotifyForRepliesIfMuted)
                throw Error(prefix + $"chat with {Id(chat.RecipientId)} is not a group but sets notifyForRepliesIfMuted");
        }
        if (chat.HasPinnedOrder && pinned.ContainsKey(chat.PinnedOrder))
            throw Error(prefix + $"PinOrder({chat.PinnedOrder}) already appeared");
        var style = chat.Style is { } value
            ? WithContext(prefix + "style error: ", () => ChatStyleRules.Style(value, account?.Colors ?? EmptyColors)) : null;
        object? muteUntil = chat.HasMuteUntilMs ? chat.MuteUntilMs >= long.MaxValue ? "Forever"
            : new { Timestamp = WithContext(prefix, () => Timestamp(chat.MuteUntilMs, "Chat.muteUntilMs")) } : null;
        if (chat.HasExpirationTimerMs && chat.ExpireTimerVersion == 0)
            throw Error(prefix + $"chat with {Id(chat.RecipientId)} has an expirationTimerMs but no expireTimerVersion");

        var items = new List<object>();
        var comparable = new
        {
            recipient = recipient.Comparable,
            items,
            expiration_timer = chat.HasExpirationTimerMs ? chat.ExpirationTimerMs : (ulong?)null,
            expiration_timer_version = chat.ExpireTimerVersion,
            mute_until = muteUntil,
            style,
            pinned_order = chat.HasPinnedOrder ? chat.PinnedOrder : (uint?)null,
            dont_notify_for_mentions_if_muted = chat.DontNotifyForMentionsIfMuted,
            notify_for_calls_if_muted = chat.HasNotifyForCallsIfMuted ? chat.NotifyForCallsIfMuted : (bool?)null,
            notify_for_mentions_if_muted = chat.HasNotifyForMentionsIfMuted ? chat.NotifyForMentionsIfMuted : (bool?)null,
            notify_for_replies_if_muted = chat.HasNotifyForRepliesIfMuted ? chat.NotifyForRepliesIfMuted : (bool?)null,
            show_unread_reminders = chat.HasShowUnreadReminders ? chat.ShowUnreadReminders : (bool?)null,
            marked_unread = chat.MarkedUnread,
            archived = chat.Archived,
        };
        if (!chats.TryAdd(chat.Id, new ChatData(recipient, comparable, items)))
            throw Error(prefix + "multiple records with the same ID");
        if (chat.HasPinnedOrder)
            pinned.Add(chat.PinnedOrder, recipient);
    }

    internal void Add(ChatItem item)
    {
        string prefix = $"chat frame ChatId({item.ChatId}) error: chat item {item.DateSent}: ";
        var parsed = WithContext(prefix, () => Parse(item, chatItemCount));
        if (!chats.TryGetValue(item.ChatId, out var chat))
            throw Error(prefix + "no record for chat");
        _ = WithContext(prefix, () => CheckDestination(parsed.Author, chat.Recipient, item));
        if (keepItems)
            chat.Items.Add(parsed.Comparable);
        chatItemCount++;
    }

    private (Entry Author, object Comparable) Parse(ChatItem item, ulong order)
    {
        var (direction, shouldExpire) = ReadDirection(item);
        string authorId = Id(item.AuthorId);
        var author = recipients.Find(item.AuthorId) ?? throw Error($"no record for chat item author {authorId}");
        if (author.Kind is not (Kind.Contact or Kind.Self or Kind.ReleaseNotes))
            throw Error($"chat item author {authorId} is a {author.KindName}");
        if (item.DirectionalDetailsCase == Direction.Incoming && author.Kind == Kind.Self)
            throw Error("incoming message authored by self");
        if (item.DirectionalDetailsCase == Direction.Outgoing && author.Kind != Kind.Self)
            throw Error($"outgoing message authored by {author.KindName} {authorId}");
        if (item.DirectionalDetailsCase == Direction.Incoming && author.Kind == Kind.Contact && author.Aci is null && author.E164 is null)
            throw Error($"incoming message authored by contact {authorId} with no ACI or e164");

        object message = item.ItemCase switch
        {
            Item.StandardMessage => messages.Standard(item.StandardMessage),
            Item.ContactMessage => messages.Contact(item.ContactMessage),
            Item.StickerMessage => messages.Sticker(item.StickerMessage),
            Item.RemoteDeletedMessage => "RemoteDeleted",
            Item.UpdateMessage => updates.Parse(item.UpdateMessage),
            Item.AdminDeletedMessage => messages.AdminDeleted(item.AdminDeletedMessage),
            Item.PaymentNotification => WithContext("payment: ", () => PaymentRules.Parse(item.PaymentNotification)),
            Item.GiftBadge => WithContext("gift badge: ", () => GiftBadgeRules.Parse(item.GiftBadge)),
            Item.ViewOnceMessage => WithContext("view-once message: ", () => messages.ViewOnce(item.ViewOnceMessage)),
            Item.DirectStoryReplyMessage => WithContext("direct story reply: ", () => messages.StoryReply(item.DirectStoryReplyMessage)),
            Item.Poll => WithContext("invalid poll ", () => new PollRules(recipients, messages).Parse(item.Poll)),
            Item.None => throw Error($"ChatItem.item is a oneof but is empty with {UnknownFieldsDescription(item)}"),
            _ => throw Error($"unrecognized chat item {(int)item.ItemCase}"),
        };
        if (item.DirectionalDetailsCase == Direction.Directionless && item.ItemCase != Item.UpdateMessage)
            throw Error("directionless ChatItem wasn't an update message");
        if (item.ItemCase == Item.UpdateMessage)
        {
            if (item.DirectionalDetailsCase != Direction.Directionless)
                throw Error("update message wasn't directionless");
            UpdateRules.Author(item.UpdateMessage, author);
        }
        if (purpose == BackupPurpose.TakeoutExport && item.ViewOnceMessage?.Attachment is not null)
            throw Error("expiration too soon: expiration timers are not allowed for takeout-export");

        string itemName = ItemName(item);
        if (item.Revisions.Count != 0 && itemName is not ("Standard" or "DirectStoryReply"))
            throw Error("ChatItem that isn't a StandardMessage or DirectStoryReplyMessage has revisions");
        var revisions = new List<object>();
        foreach (var revision in item.Revisions)
        {
            if (revision.AuthorId != item.AuthorId)
                throw Error($"revisions of message from author {authorId} contained message from author {Id(revision.AuthorId)}");
            var parsed = Parse(revision, 0);
            if (revision.DirectionalDetailsCase != item.DirectionalDetailsCase)
                throw Error($"revisions of {item.DirectionalDetailsCase} message contained {revision.DirectionalDetailsCase} message");
            string revisionName = ItemName(revision);
            if (revisionName != itemName)
                throw Error($"revisions of {itemName} message contained {revisionName} message");
            if (revision.Revisions.Count != 0)
                throw Error("nested revisions");
            revisions.Add(parsed.Comparable);
        }

        ulong sent = Timestamp(item.DateSent, "ChatItem.dateSent");
        ulong? expireStart = item.HasExpireStartDate ? Timestamp(item.ExpireStartDate, "ChatItem.expireStartDate") : null;
        ulong? expiresIn = item.HasExpiresInMs ? item.ExpiresInMs : null;
        CheckExpiration(expireStart, expiresIn, shouldExpire);
        var pin = item.PinDetails is { } details
            ? WithContext("invalid pin message ", () => UpdateRules.PinDetails(details)) : null;
        return (author, new
        {
            author = author.Comparable, message, revisions, direction, expire_start = expireStart,
            expires_in = expiresIn, sent_at = sent, sms = item.Sms, total_chat_item_order_index = order,
            pin_details = pin, _limit_construction_to_module = (object?)null,
        });
    }

    private (object Value, bool ShouldExpire) ReadDirection(ChatItem item)
    {
        switch (item.DirectionalDetailsCase)
        {
            case Direction.Incoming:
                var input = item.Incoming;
                ulong? sent = input.HasDateServerSent ? Timestamp(input.DateServerSent, "DirectionalDetails.dateServerSent") : null;
                var received = Timestamp(input.DateReceived, "DirectionalDetails.dateReceived");
                return (new { Incoming = new { sent, received, read = input.Read, sealed_sender = input.SealedSender } }, input.Read);
            case Direction.Outgoing:
                var statuses = item.Outgoing.SendStatus.Select(status => WithContext("outgoing message ", () => Send(status))).ToArray();
                var sorted = Sort(statuses, status => status.Recipient).ThenBy(status => status.Updated).Select(status => status.Comparable);
                return (new
                {
                    Outgoing = new
                    {
                        recipients = sorted,
                        received = Timestamp(item.Outgoing.DateReceived, "OutgoingMessageDetails.dateReceived"),
                    },
                }, statuses.All(status => status.Sent));
            case Direction.Directionless:
                return ("Directionless", false);
            default:
                throw Error($"ChatItem.directionalDetails is a oneof but is empty with {UnknownFieldsDescription(item)}");
        }
    }

    private (Entry Recipient, ulong Updated, bool Sent, object Comparable) Send(SendStatus input)
    {
        string id = Id(input.RecipientId);
        var recipient = recipients.Find(input.RecipientId) ?? throw Error($"send status has unknown recipient {id}");
        if (recipient.Kind is not (Kind.Contact or Kind.Self))
            throw Error($"send status recipient {id} is a {recipient.KindName}, not a contact or self");
        object status = input.DeliveryStatusCase switch
        {
            SendStatus.DeliveryStatusOneofCase.Pending => "Pending",
            SendStatus.DeliveryStatusOneofCase.Sent => new { Sent = new { sealed_sender = input.Sent.SealedSender } },
            SendStatus.DeliveryStatusOneofCase.Delivered => new { Delivered = new { sealed_sender = input.Delivered.SealedSender } },
            SendStatus.DeliveryStatusOneofCase.Read => new { Read = new { sealed_sender = input.Read.SealedSender } },
            SendStatus.DeliveryStatusOneofCase.Viewed => new { Viewed = new { sealed_sender = input.Viewed.SealedSender } },
            SendStatus.DeliveryStatusOneofCase.Skipped => "Skipped",
            SendStatus.DeliveryStatusOneofCase.Failed => new
            {
                Failed = EnumName(input.Failed.Reason) switch
                {
                    "NETWORK" => "Network",
                    "IDENTITY_KEY_MISMATCH" => "IdentityKeyMismatch",
                    _ => "Unknown",
                },
            },
            _ => throw Error("send status is missing"),
        };
        ulong updated = WithContext($"send status for recipient {id}: ", () => Timestamp(input.Timestamp, "SendStatus.timestamp"));
        bool sent = input.DeliveryStatusCase is not (SendStatus.DeliveryStatusOneofCase.Pending or SendStatus.DeliveryStatusOneofCase.Failed);
        return (recipient, updated, sent, new { recipient = recipient.Comparable, status, last_status_update = updated });
    }

    private void CheckExpiration(ulong? start, ulong? duration, bool shouldExpire)
    {
        if (duration is not ulong length)
        {
            if (start.HasValue)
                throw Error("item has expiration start date but no duration");
            return;
        }
        if (!start.HasValue && shouldExpire)
            throw Error("item has been read/sent but expiration timer has not started");
        if (purpose == BackupPurpose.TakeoutExport)
            throw Error("expiration too soon: expiration timers are not allowed for takeout-export");
        ulong minimum = purpose == BackupPurpose.RemoteBackup ? OneDay : 0;
        if (start is not ulong begins)
        {
            if (length < minimum)
                throw Error($"expiration too soon: expiration duration too short: {length / 1000}s");
            return;
        }
        ulong ends = length > ulong.MaxValue - begins ? ulong.MaxValue : begins + length;
        if (ends < backupTime + minimum)
        {
            string difference = ends >= backupTime
                ? $"expires {(ends - backupTime) / 1000}s after backup creation"
                : $"expired {(backupTime - ends) / 1000}s before backup creation";
            throw Error("expiration too soon: " + difference);
        }
    }

    private bool CheckDestination(Entry author, Entry recipient, ChatItem item)
    {
        if (author.Kind == Kind.Contact)
        {
            if (recipient.Kind == Kind.Contact && !ReferenceEquals(author, recipient))
                throw Error("message from contact found in a different 1:1 chat");
            if (recipient.Kind == Kind.Self)
                throw Error("message from contact found in Note to Self");
            if (recipient.Kind == Kind.ReleaseNotes)
                throw Error("message from contact found in Release Notes");
        }
        if (author.Kind == Kind.ReleaseNotes && recipient.Kind != Kind.ReleaseNotes)
            throw Error($"message from release notes recipient found in {recipient.KindName} chat instead");
        if (item.ItemCase == Item.UpdateMessage)
            UpdateRules.Destination(item.UpdateMessage, recipient);
        if (item.ItemCase == Item.PaymentNotification && (recipient.Kind != Kind.Contact || recipient.Aci is null))
            throw Error($"payment notification found in {recipient.KindName} chat");
        if (item.ItemCase == Item.DirectStoryReplyMessage && (recipient.Kind != Kind.Contact || recipient.Aci is null))
            throw Error($"direct story reply found in {recipient.KindName} chat");
        if (item.ItemCase == Item.Poll && recipient.Kind == Kind.ReleaseNotes)
            throw Error($"unexpected poll destination {recipient.KindName}");
        if (item.ItemCase == Item.AdminDeletedMessage && recipient.Kind != Kind.Group)
            throw Error($"admin deleted message in non-group chat: {recipient.KindName}");

        CheckPrivateReply(item.StandardMessage?.Quote, author, recipient);
        foreach (var revision in item.Revisions)
            CheckPrivateReply(revision.StandardMessage?.Quote, author, recipient);
        return true;
    }

    private void CheckPrivateReply(Quote? quote, Entry author, Entry recipient)
    {
        if (quote is null || quote.PrivateReplyDescriptorCase == Quote.PrivateReplyDescriptorOneofCase.None)
            return;
        if (recipient.Kind != Kind.Contact)
            throw Error($"private reply quote found in {recipient.KindName} chat");
        var expected = author.Kind == Kind.Self ? recipient : self;
        if (expected is null || !ReferenceEquals(expected, recipients.Find(quote.AuthorId)))
            throw Error("private reply quotes a message that wasn't authored by the recipient of the reply");
    }

    private static string ItemName(ChatItem item) => item.ItemCase switch
    {
        Item.StandardMessage => MessageRules.IsVoice(item.StandardMessage) ? "Voice" : "Standard",
        Item.StickerMessage => "Sticker",
        Item.RemoteDeletedMessage => "RemoteDeleted",
        Item.AdminDeletedMessage => "AdminDeleted",
        Item.ContactMessage => "Contact",
        Item.UpdateMessage => "Update",
        Item.ViewOnceMessage => "ViewOnce",
        Item.DirectStoryReplyMessage => "DirectStoryReply",
        _ => item.ItemCase.ToString(),
    };
}
