// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup/chat/standard_message.rs, quote.rs, text.rs, link.rs,
// reactions.rs, sticker_message.rs, voice_message.rs, view_once_message.rs, and story_reply.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using LibSignal.MessageBackup.Proto;
using static LibSignal.MessageBackup.Backup.RecordRules;
using static LibSignal.MessageBackup.Backup.RecipientRules;
using Kind = LibSignal.MessageBackup.Proto.Recipient.DestinationOneofCase;

namespace LibSignal.MessageBackup.Backup;

internal sealed class MessageRules(RecipientRules recipients)
{
    internal object Standard(StandardMessage input)
    {
        if (IsVoice(input))
            return WithContext("voice message: ", () => Voice(input));
        var reactions = Reactions(input.Reactions);
        var quote = input.Quote is { } quoted ? WithContext("quote: ", () => QuoteData(quoted)) : null;
        var text = input.Text is { } body ? WithContext("text: ", () => Body(body, allowPlainText: true)) : null;
        var previews = input.LinkPreview.Select(preview => WithContext("link preview: ", () => Preview(preview))).ToArray();
        var longText = input.LongText is { } file ? WithContext("long text: ", () => FilePointerRules.Pointer(file)) : null;
        var attachments = input.Attachments.Select(item => WithContext("attachment: ", () => FilePointerRules.Attachment(item))).ToArray();
        if (input.Text is { } value)
        {
            if (longText is not null && Encoding.UTF8.GetByteCount(value.Body) is int length && length > 2048)
                throw Error($"text: body was {length} bytes (too long to also have a long text attachment)");
        }
        else
        {
            if (attachments.Length == 0)
                throw Error("StandardMessage has neither text nor attachments");
            if (longText is not null)
                throw Error("StandardMessage has longText but no body text");
        }
        return new
        {
            Standard = new
            {
                text, quote, attachments, reactions, link_previews = previews, long_text = longText,
                _limit_construction_to_module = (object?)null,
            },
        };
    }

    internal object Sticker(StickerMessage input)
    {
        var reactions = Reactions(input.Reactions);
        var sticker = input.Sticker ?? throw Error("StickerMessage has no sticker");
        return new
        {
            Sticker = new
            {
                reactions,
                sticker = WithContext("sticker message: ", () => StickerRules.MessageSticker(sticker)),
                _limit_construction_to_module = (object?)null,
            },
        };
    }

    internal object AdminDeleted(AdminDeletedMessage input)
    {
        string id = Id(input.AdminId);
        var admin = recipients.Find(input.AdminId) ?? throw Error($"admin deleted message: unknown admin id {id}");
        if (admin.Kind is not (Kind.Self or Kind.Contact or Kind.DeletedContact))
            throw Error($"admin deleted message: admin id is not self nor contact: {id}(1:?)");
        return new { AdminDeleted = new { admin = admin.Comparable, _limit_construction_to_module = (object?)null } };
    }

    internal object Contact(ContactMessage input)
    {
        var reactions = Reactions(input.Reactions);
        var attachment = input.Contact ?? throw Error("contact message: contact message without attachment");
        return new
        {
            Contact = new
            {
                contact = WithContext("contact message: ", () => ContactAttachmentRules.Parse(attachment)),
                reactions, _limit_construction_to_module = (object?)null,
            },
        };
    }

    internal object ViewOnce(ViewOnceMessage input)
    {
        var attachment = input.Attachment is { } file
            ? WithContext("attachment: ", () => FilePointerRules.Attachment(file)) : null;
        return new
        {
            ViewOnce = new
            {
                attachment, reactions = Reactions(input.Reactions, "invalid reaction: "),
                _limit_construction_to_module = (object?)null,
            },
        };
    }

    internal object StoryReply(DirectStoryReplyMessage input)
    {
        var reactions = Reactions(input.Reactions, "invalid reaction: ");
        object content = input.ReplyCase switch
        {
            DirectStoryReplyMessage.ReplyOneofCase.TextReply => StoryText(input.TextReply),
            DirectStoryReplyMessage.ReplyOneofCase.Emoji when input.Emoji.Length != 0 => new { Emoji = input.Emoji },
            DirectStoryReplyMessage.ReplyOneofCase.Emoji => throw Error("reply emoji is missing"),
            _ => throw Error("story reply has neither textReply nor emoji"),
        };
        return new { DirectStoryReply = new { content, reactions, _limit_construction_to_module = (object?)null } };
    }

    private static object StoryText(DirectStoryReplyMessage.Types.TextReply input)
    {
        var text = input.Text ?? throw Error("reply text is missing");
        var body = WithContext("text: ", () => Body(text));
        var longText = input.LongText is { } file ? WithContext("long text: ", () => FilePointerRules.Pointer(file)) : null;
        int length = Encoding.UTF8.GetByteCount(text.Body);
        if (longText is not null && length > 2048)
            throw Error($"text: body was {length} bytes (too long to also have a long text attachment)");
        return new { Text = new { body, long_text = longText } };
    }

    internal static bool IsVoice(StandardMessage input) =>
        input.Attachments.Count == 1 && EnumName(input.Attachments[0].Flag) == "VOICE_MESSAGE";

    internal object Voice(StandardMessage input)
    {
        if (input.Text is not null)
            throw Error("has unexpected field text");
        if (input.LongText is not null)
            throw Error("has unexpected field longText");
        if (input.LinkPreview.Count != 0)
            throw Error("has unexpected field linkPreview");
        if (input.Attachments.Count != 1)
            throw Error($"has {input.Attachments.Count} attachments");
        var attachment = WithContext("attachment: ", () => FilePointerRules.Attachment(input.Attachments[0]));
        if (!IsVoice(input))
            throw Error($"attachment should be a VOICE_MESSAGE, but was {EnumName(input.Attachments[0].Flag)}");
        var quote = input.Quote is { } source ? WithContext("invalid quote: ", () => QuoteData(source)) : null;
        var reactions = Reactions(input.Reactions, "invalid reaction: ");
        return new { Voice = new { quote, reactions, attachment, _limit_construction_to_module = (object?)null } };
    }

    internal object Reactions(IEnumerable<Reaction> input, string prefix = "reaction: ")
    {
        var seen = new HashSet<ulong>();
        var list = new List<(ulong Order, Entry Author, object Value)>();
        foreach (var reaction in input)
        {
            string id = Id(reaction.AuthorId);
            if (!seen.Add(reaction.AuthorId))
                throw Error(prefix + $"multiple reactions from {id}");
            if (reaction.Emoji.Length == 0)
                throw Error(prefix + "\"emoji\" is an empty string");
            var author = recipients.Find(reaction.AuthorId) ?? throw Error(prefix + $"unknown author {id}");
            if (author.Kind is not (Kind.Self or Kind.Contact))
                throw Error(prefix + $"author {id} was a {author.KindName}, not a contact or self");
            if (author.Kind == Kind.Contact && author.Aci is null && author.E164 is null)
                throw Error(prefix + $"author {id} has neither an ACI nor an E164");
            list.Add((reaction.SortOrder, author, new
            {
                emoji = reaction.Emoji,
                author = author.Comparable,
                sent_timestamp = WithContext(prefix, () => Timestamp(reaction.SentTimestamp, "Reaction.sentTimestamp")),
                _limit_construction_to_module = (object?)null,
            }));
        }
        var ordered = list.GroupBy(item => item.Order).OrderBy(group => group.Key)
            .SelectMany(group => Sort(group, item => item.Author)).Select(item => item.Value);
        return new { reactions = ordered };
    }

    private object QuoteData(Quote input)
    {
        string id = Id(input.AuthorId);
        var author = recipients.Find(input.AuthorId) ?? throw Error($"has unknown author {id}");
        if (author.Kind is Kind.DistributionList or Kind.Group or Kind.CallLink)
            throw Error($"author {id} is a {author.KindName}, not a contact or self");
        if (author.Kind == Kind.Contact && author.Aci is null && author.E164 is null)
            throw Error($"author {id} has neither an ACI nor an E164");
        ulong? time = input.HasTargetSentTimestamp ? Timestamp(input.TargetSentTimestamp, "Quote.targetSentTimestamp") : null;
        string type = EnumName(input.Type) switch
        {
            "NORMAL" when input.Text is null && input.Attachments.Count == 0 =>
                throw Error("quoted message is NORMAL but has no text or attachments"),
            "NORMAL" => "Normal",
            "GIFT_BADGE" => "GiftBadge",
            "VIEW_ONCE" => "ViewOnce",
            "POLL" => "Poll",
            _ => throw Error("\"type\" is unknown"),
        };
        object? text = null;
        if (input.Text is { } body)
        {
            text = WithContext("text error: ", () => Body(body));
            int length = Encoding.UTF8.GetByteCount(body.Body);
            if (length > 2048)
                throw Error($"text error: body was {length} bytes (too long to be in a quote)");
        }
        var attachments = input.Attachments.Select(QuotedAttachment).ToArray();
        object? privateReply = input.PrivateReplyDescriptorCase switch
        {
            Quote.PrivateReplyDescriptorOneofCase.UnknownPrivateReply when input.UnknownPrivateReply => "UnknownGroup",
            Quote.PrivateReplyDescriptorOneofCase.UnknownPrivateReply => throw Error("unknownPrivateReply is present but false"),
            Quote.PrivateReplyDescriptorOneofCase.PrivateReplyGroupRecipientId => PrivateReplyGroup(input.PrivateReplyGroupRecipientId),
            _ => null,
        };
        return new
        {
            author = author.Comparable, quote_type = type, target_sent_timestamp = time,
            attachments, text, private_reply = privateReply,
        };
    }

    private object PrivateReplyGroup(ulong id)
    {
        var group = recipients.Find(id) ?? throw Error($"private reply group {Id(id)} not found");
        if (group.Kind != Kind.Group)
            throw Error($"private reply group {Id(id)} is a {group.KindName}, not a group");
        return new { Group = group.Comparable };
    }

    private static object QuotedAttachment(Quote.Types.QuotedAttachment input)
    {
        var thumbnail = input.Thumbnail is { } thumb
            ? WithContext("attachment thumbnail: ", () => FilePointerRules.Attachment(thumb)) : null;
        if (input.Thumbnail is { } present && EnumName(present.Flag) == "VOICE_MESSAGE")
            throw Error("attachment thumbnail cannot have flag VOICE_MESSAGE");
        return new
        {
            content_type = input.HasContentType ? input.ContentType : null,
            file_name = input.HasFileName ? input.FileName : null,
            thumbnail,
        };
    }

    private static object Preview(LinkPreview input)
    {
        if (input.Url.Length == 0)
            throw Error("missing url");
        ulong? date = input.HasDate ? Timestamp(input.Date, "LinkPreview.date") : null;
        var image = input.Image is { } file ? WithContext("image: ", () => FilePointerRules.Pointer(file)) : null;
        return new
        {
            url = input.Url, title = input.HasTitle ? input.Title : null, image,
            description = input.HasDescription ? input.Description : null, date,
        };
    }

    internal static object Body(Text body, bool allowPlainText = false)
    {
        if (allowPlainText && body.BodyRanges.Count == 0)
            return new { text = body.Body, ranges = Array.Empty<object>() };
        int length = Encoding.UTF8.GetByteCount(body.Body);
        if (length == 0)
            throw Error("body was empty");
        if (length > 128 * 1024)
            throw Error($"body was {length} bytes (too long)");
        var ranges = body.BodyRanges.Select(Range).OrderBy(range => range.Start).ThenBy(range => range.Length)
            .ThenBy(range => range.Kind).ThenBy(range => range.Mention).ThenBy(range => range.Style)
            .Select(range => range.Comparable).ToArray();
        return new { text = body.Body, ranges };
    }

    private static (uint Start, uint Length, int Kind, Guid? Mention, int Style, object Comparable) Range(BodyRange range)
    {
        Guid? mention = null;
        int style = 0;
        object effect;
        switch (range.AssociatedValueCase)
        {
            case BodyRange.AssociatedValueOneofCase.MentionAci:
                if (range.MentionAci.Length != 16)
                    throw Error("mention had invalid ACI");
                mention = Uuid(range.MentionAci);
                effect = new { MentionAci = mention };
                break;
            case BodyRange.AssociatedValueOneofCase.Style:
                style = Enum.IsDefined(range.Style) ? (int)range.Style : 0;
                effect = new { Style = EnumName(range.Style) };
                break;
            default:
                throw Error($"BodyRange.associatedValue is a oneof but has no value, with {UnknownFieldsDescription(range)}");
        }
        return (range.Start, range.Length, mention.HasValue ? 0 : 1, mention, style,
            new { start = range.Start, length = range.Length, effect });
    }
}
