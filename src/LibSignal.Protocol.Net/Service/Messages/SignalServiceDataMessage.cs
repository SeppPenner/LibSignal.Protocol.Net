// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/messages/SignalServiceDataMessage.kt,
// SignalServiceGroupV2.java, SignalServicePreview.java and api/SignalServiceMessageSender.java (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Service.Proto;
using LibSignal.ZkGroup;
using Wire = LibSignal.Service.Proto.DataMessage;

namespace LibSignal.Service.Messages;

/// <summary>A group context embedded in a group message.</summary>
/// <param name="MasterKey">The group's master key.</param>
/// <param name="Revision">The group revision.</param>
/// <param name="SignedGroupChange">The optional signed group change.</param>
/// <param name="DeleteData">The optional group deletion instructions.</param>
public sealed record SignalServiceGroupV2(GroupMasterKey MasterKey, uint Revision, ByteString? SignedGroupChange = null,
    GroupContextV2.Types.DeleteData? DeleteData = null)
{
    /// <summary>Derives the group's public identifier from its master key.</summary>
    public ByteString GroupId => ByteString.CopyFrom(GroupSecretParams.DeriveFromMasterKey(MasterKey).GetGroupIdentifier());

    /// <summary>Reads a group context after checking its required fields.</summary>
    public static SignalServiceGroupV2 FromProto(GroupContextV2 value)
    {
        if (value.MasterKey.Length != 32 || !value.HasRevision)
            throw new InvalidDataException("Invalid group master key or revision.");
        return new(new GroupMasterKey(value.MasterKey.Span), value.Revision,
            value.GroupChange.IsEmpty ? null : value.GroupChange, value.DeleteData?.Clone());
    }

    /// <summary>Encodes the group context for transmission.</summary>
    public GroupContextV2 ToProto()
    {
        var value = new GroupContextV2 { MasterKey = ByteString.CopyFrom(MasterKey.Serialize()), Revision = Revision, DeleteData = DeleteData?.Clone() };
        if (SignedGroupChange is { IsEmpty: false })
            value.GroupChange = SignedGroupChange;
        return value;
    }
}

/// <summary>A link preview with an optional image.</summary>
/// <param name="Url">The link URL.</param>
/// <param name="Title">The optional title.</param>
/// <param name="Description">The optional description.</param>
/// <param name="Date">The optional date in Unix epoch milliseconds.</param>
/// <param name="Image">The preview image.</param>
public sealed record SignalServicePreview(string? Url, string? Title, string? Description, ulong? Date,
    SignalServiceAttachment? Image)
{
    /// <summary>Decodes a wire preview and its optional attachment pointer.</summary>
    public static SignalServicePreview FromProto(Preview preview) => new(preview.HasUrl ? preview.Url : null,
        preview.HasTitle ? preview.Title : null, preview.HasDescription ? preview.Description : null,
        preview.HasDate ? preview.Date : null, MessageConversions.ParseAttachment(preview.Image));

    /// <summary>Encodes the preview and resolves any local image using the supplied function.</summary>
    public Preview ToProto(Func<SignalServiceAttachmentStream, SignalServiceAttachmentPointer>? resolve = null)
    {
        var preview = new Preview { Image = MessageConversions.EncodeAttachment(Image, resolve) };
        if (Url is not null) preview.Url = Url;
        if (Title is not null) preview.Title = Title;
        if (Description is not null) preview.Description = Description;
        if (Date is { } date) preview.Date = date;
        return preview;
    }
}

/// <summary>A mention over a range of UTF-16 code units.</summary>
/// <param name="Recipient">The mentioned account.</param>
/// <param name="Start">The UTF-16 start offset.</param>
/// <param name="Length">The UTF-16 length.</param>
public sealed record SignalServiceMention(Aci Recipient, uint Start, uint Length)
{
    /// <summary>Encodes the mention as a binary account identifier in a body range.</summary>
    public BodyRange ToProto() => new() { MentionAciBinary = MessageConversions.EncodeAci(Recipient), Start = Start, Length = Length };

    /// <summary>Extracts a mention from a body range, or returns null for a style range.</summary>
    public static SignalServiceMention? FromProto(BodyRange range) => range.AssociatedValueCase switch
    {
        BodyRange.AssociatedValueOneofCase.MentionAciBinary or BodyRange.AssociatedValueOneofCase.MentionAci =>
            new(MessageConversions.RequireAci(range.MentionAci, range.MentionAciBinary), range.Start, range.Length),
        _ => null
    };
}

/// <summary>A quoted attachment with an optional thumbnail.</summary>
/// <param name="ContentType">The optional quoted media type.</param>
/// <param name="FileName">The optional quoted file name.</param>
/// <param name="Thumbnail">The thumbnail attachment.</param>
public sealed record SignalServiceQuotedAttachment(string? ContentType, string? FileName, SignalServiceAttachment? Thumbnail)
{
    internal static SignalServiceQuotedAttachment FromProto(Wire.Types.Quote.Types.QuotedAttachment value) =>
        new(value.HasContentType ? value.ContentType : null, value.HasFileName ? value.FileName : null,
            MessageConversions.ParseAttachment(value.Thumbnail));

    internal Wire.Types.Quote.Types.QuotedAttachment ToProto(Func<SignalServiceAttachmentStream, SignalServiceAttachmentPointer>? resolve)
    {
        var value = new Wire.Types.Quote.Types.QuotedAttachment { Thumbnail = MessageConversions.EncodeAttachment(Thumbnail, resolve) };
        if (ContentType is not null) value.ContentType = ContentType;
        if (FileName is not null) value.FileName = FileName;
        return value;
    }
}

/// <summary>A quote referencing the original author and message timestamp.</summary>
/// <param name="Id">The original message's timestamp.</param>
/// <param name="Author">The original author's account identity.</param>
/// <param name="Text">The quoted text.</param>
/// <param name="Type">The kind of message being quoted.</param>
public sealed record SignalServiceQuote(ulong Id, Aci Author, string? Text, Wire.Types.Quote.Types.Type Type)
{
    /// <summary>The quoted attachment metadata.</summary>
    public IReadOnlyList<SignalServiceQuotedAttachment> Attachments { get; init; } = [];

    /// <summary>Mention and styling ranges in the quote.</summary>
    public IReadOnlyList<BodyRange> BodyRanges { get; init; } = [];

    /// <summary>The originating group, when privately replying to a message from another conversation.</summary>
    public ByteString? GroupId { get; init; }

    /// <summary>Reads an attachment quote and resolves the binary or legacy text account identity.</summary>
    public static SignalServiceQuote FromProto(Wire.Types.Quote quote) => new(quote.Id,
        MessageConversions.RequireAci(quote.AuthorAci, quote.AuthorAciBinary), quote.HasText ? quote.Text : null, quote.Type)
    {
        Attachments = quote.Attachments.Select(SignalServiceQuotedAttachment.FromProto).ToArray(),
        BodyRanges = quote.BodyRanges.Select(range => range.Clone()).ToArray(),
        GroupId = quote.HasGroupId ? quote.GroupId : null
    };

    /// <summary>Writes a quote and resolves any local quote thumbnails.</summary>
    public Wire.Types.Quote ToProto(Func<SignalServiceAttachmentStream, SignalServiceAttachmentPointer>? resolve = null)
    {
        var quote = new Wire.Types.Quote { Id = Id, AuthorAciBinary = MessageConversions.EncodeAci(Author), Type = Type };
        if (Text is not null) quote.Text = Text;
        if (GroupId is not null) quote.GroupId = GroupId;
        quote.Attachments.Add(Attachments.Select(attachment => attachment.ToProto(resolve)));
        quote.BodyRanges.Add(BodyRanges.Select(range => range.Clone()));
        return quote;
    }
}

/// <summary>A sticker from a downloadable pack.</summary>
/// <param name="PackId">The pack identifier.</param>
/// <param name="PackKey">The pack key.</param>
/// <param name="StickerId">The sticker identifier in the pack.</param>
/// <param name="Emoji">The optional associated emoji.</param>
/// <param name="Attachment">The sticker image.</param>
public sealed record SignalServiceSticker(ByteString? PackId, ByteString? PackKey, uint StickerId, string? Emoji,
    SignalServiceAttachment? Attachment)
{
    /// <summary>Reads the sticker and any supplied attachment pointer.</summary>
    public static SignalServiceSticker FromProto(Wire.Types.Sticker value) => new(value.HasPackId ? value.PackId : null,
        value.HasPackKey ? value.PackKey : null, value.StickerId, value.HasEmoji ? value.Emoji : null,
        MessageConversions.ParseAttachment(value.Data));

    /// <summary>Writes the sticker and resolves any local attachment.</summary>
    public Wire.Types.Sticker ToProto(Func<SignalServiceAttachmentStream, SignalServiceAttachmentPointer>? resolve = null)
    {
        var value = new Wire.Types.Sticker { StickerId = StickerId, Data = MessageConversions.EncodeAttachment(Attachment, resolve) };
        if (PackId is not null) value.PackId = PackId;
        if (PackKey is not null) value.PackKey = PackKey;
        if (Emoji is not null) value.Emoji = Emoji;
        return value;
    }
}

/// <summary>A reaction to an existing message.</summary>
/// <param name="Emoji">The reaction emoji.</param>
/// <param name="IsRemove">Whether this removes the reaction.</param>
/// <param name="TargetAuthor">The original message author's account.</param>
/// <param name="TargetSentTimestamp">The original message's timestamp.</param>
public sealed record SignalServiceReaction(string Emoji, bool IsRemove, Aci TargetAuthor, ulong TargetSentTimestamp)
{
    /// <summary>Reads a reaction with a binary or legacy text account identifier.</summary>
    public static SignalServiceReaction FromProto(Wire.Types.Reaction value)
    {
        if (!value.HasTargetSentTimestamp)
            throw new InvalidDataException("The reaction requires a target timestamp.");
        return new(value.Emoji, value.Remove, MessageConversions.RequireAci(value.TargetAuthorAci, value.TargetAuthorAciBinary),
            value.TargetSentTimestamp);
    }

    /// <summary>Writes the reaction with the binary target account identifier.</summary>
    public Wire.Types.Reaction ToProto() => new()
    {
        Emoji = Emoji,
        Remove = IsRemove,
        TargetAuthorAciBinary = MessageConversions.EncodeAci(TargetAuthor),
        TargetSentTimestamp = TargetSentTimestamp
    };
}

/// <summary>A payment notification with a MobileCoin receipt, or a request to activate payments.</summary>
/// <param name="Receipt">The MobileCoin receipt, when this is a payment notification.</param>
/// <param name="Note">The payment note.</param>
/// <param name="Activation">The requested payment activation state.</param>
public sealed record SignalServicePayment(ByteString? Receipt, string? Note, Wire.Types.Payment.Types.Activation.Types.Type? Activation)
{
    /// <summary>Whether this is a request to enable payments.</summary>
    public bool IsActivationRequest => Activation == Wire.Types.Payment.Types.Activation.Types.Type.Request;

    /// <summary>Whether the sender reports payments as activated.</summary>
    public bool IsActivated => Activation == Wire.Types.Payment.Types.Activation.Types.Type.Activated;

    /// <summary>Reads the selected payment variant.</summary>
    public static SignalServicePayment FromProto(Wire.Types.Payment payment) => payment.ItemCase switch
    {
        Wire.Types.Payment.ItemOneofCase.Notification when payment.Notification.MobileCoin is { } item =>
            new(item.Receipt, payment.Notification.HasNote ? payment.Notification.Note : null, null),
        Wire.Types.Payment.ItemOneofCase.Activation => new(null, null, payment.Activation.Type),
        _ => throw new InvalidDataException("Missing payment variant.")
    };

    /// <summary>Encodes a payment notification or activation.</summary>
    public Wire.Types.Payment ToProto()
    {
        if (Receipt is not null && Activation is null)
        {
            var notification = new Wire.Types.Payment.Types.Notification { MobileCoin = new() { Receipt = Receipt } };
            if (Note is not null)
                notification.Note = Note;
            return new() { Notification = notification };
        }
        if (Activation is { } type && Receipt is null)
            return new() { Activation = new() { Type = type } };
        throw new InvalidOperationException("Select exactly one payment variant.");
    }
}

/// <summary>References the author and time of a story being replied to.</summary>
/// <param name="Author">The original story author.</param>
/// <param name="SentTimestamp">The original story sent timestamp.</param>
public sealed record SignalServiceStoryContext(Aci Author, ulong SentTimestamp)
{
    /// <summary>Decodes a story context using the account identifier and sent timestamp.</summary>
    public static SignalServiceStoryContext FromProto(Wire.Types.StoryContext value)
    {
        if (!value.HasSentTimestamp)
            throw new InvalidDataException("The story context requires a sent timestamp.");
        return new(MessageConversions.RequireAci(value.AuthorAci, value.AuthorAciBinary), value.SentTimestamp);
    }

    /// <summary>Encodes a story context with a binary account identifier.</summary>
    public Wire.Types.StoryContext ToProto() => new() { AuthorAciBinary = MessageConversions.EncodeAci(Author), SentTimestamp = SentTimestamp };
}

/// <summary>A decrypted Signal data message and its attachments, rich content and updates.</summary>
public sealed record SignalServiceDataMessage
{
    /// <summary>The sent time in Unix epoch milliseconds.</summary>
    public required ulong Timestamp { get; init; }

    /// <summary>The group context of a group message.</summary>
    public SignalServiceGroupV2? GroupContext { get; init; }

    /// <summary>The group identifier derived from the group context, if present.</summary>
    public ByteString? GroupId => GroupContext?.GroupId;

    /// <summary>The message body, when present.</summary>
    public string? Body { get; init; }

    /// <summary>The local or remote attachments.</summary>
    public IReadOnlyList<SignalServiceAttachment> Attachments { get; init; } = [];

    /// <summary>The disappearing message timer in seconds.</summary>
    public uint? ExpiresInSeconds { get; init; }

    /// <summary>The revision of the disappearing message timer.</summary>
    public uint? ExpireTimerVersion { get; init; }

    /// <summary>The message flag bits.</summary>
    public uint? Flags { get; init; }

    /// <summary>Whether this message updates the expiration timer.</summary>
    public bool IsExpirationUpdate => (Flags.GetValueOrDefault() & (uint)Wire.Types.Flags.ExpirationTimerUpdate) != 0;

    /// <summary>Whether this message updates the author's profile key.</summary>
    public bool IsProfileKeyUpdate => (Flags.GetValueOrDefault() & (uint)Wire.Types.Flags.ProfileKeyUpdate) != 0;

    /// <summary>The optional profile key data.</summary>
    public ByteString? ProfileKey { get; init; }

    /// <summary>The quoted message.</summary>
    public SignalServiceQuote? Quote { get; init; }

    /// <summary>The contact cards shared with the message.</summary>
    public IReadOnlyList<SharedContact> SharedContacts { get; init; } = [];

    /// <summary>The links previewed in the message.</summary>
    public IReadOnlyList<SignalServicePreview> Previews { get; init; } = [];

    /// <summary>The serialized mentions and styles with their original ordering.</summary>
    public IReadOnlyList<BodyRange> BodyRanges { get; init; } = [];

    /// <summary>Enumerates the mentions in the body ranges.</summary>
    public IEnumerable<SignalServiceMention> Mentions => BodyRanges.Select(SignalServiceMention.FromProto).OfType<SignalServiceMention>();

    /// <summary>The sticker attached to the message.</summary>
    public SignalServiceSticker? Sticker { get; init; }

    /// <summary>Whether the message can only be viewed once.</summary>
    public bool? IsViewOnce { get; init; }

    /// <summary>The reaction sent in the message.</summary>
    public SignalServiceReaction? Reaction { get; init; }

    /// <summary>The target timestamp of a remote delete.</summary>
    public ulong? RemoteDeleteTimestamp { get; init; }

    /// <summary>The group call update, including its optional era ID.</summary>
    public SignalServiceGroupCallUpdate? GroupCallUpdate { get; init; }

    /// <summary>The payment sent in the message.</summary>
    public SignalServicePayment? Payment { get; init; }

    /// <summary>The story to which the message replies.</summary>
    public SignalServiceStoryContext? StoryContext { get; init; }

    /// <summary>The presentation for a gifted badge.</summary>
    public ReceiptCredentialPresentation? GiftBadge { get; init; }

    /// <summary>The poll being created by the message.</summary>
    public SignalServicePollCreate? PollCreate { get; init; }

    /// <summary>The vote cast in a poll.</summary>
    public SignalServicePollVote? PollVote { get; init; }

    /// <summary>The target timestamp of a poll termination.</summary>
    public ulong? PollTerminateTimestamp { get; init; }

    /// <summary>The message being pinned.</summary>
    public SignalServicePinnedMessage? PinnedMessage { get; init; }

    /// <summary>The message being unpinned.</summary>
    public SignalServiceMessageReference? UnpinnedMessage { get; init; }

    /// <summary>The message deleted by a group administrator.</summary>
    public SignalServiceMessageReference? AdminDelete { get; init; }

    /// <summary>The explicit minimum protocol version, if present.</summary>
    public uint? RequiredProtocolVersion { get; init; }

    private bool HasRenderableContent => Attachments.Count > 0 || !string.IsNullOrEmpty(Body) || Quote is not null ||
        SharedContacts.Count > 0 || Previews.Count > 0 || Mentions.Any() || Sticker is not null || Reaction is not null ||
        RemoteDeleteTimestamp.HasValue || PollCreate is not null || PollVote is not null || PollTerminateTimestamp.HasValue ||
        PinnedMessage is not null || UnpinnedMessage is not null;

    /// <summary>Whether this is a group message.</summary>
    public bool IsGroupV2Message => GroupContext is not null;

    /// <summary>Whether the message carries a signed group change without renderable content.</summary>
    public bool IsGroupV2Update => GroupContext?.SignedGroupChange is { IsEmpty: false } && !HasRenderableContent;

    /// <summary>Whether this is an empty group message.</summary>
    public bool IsEmptyGroupV2Message => IsGroupV2Message && !IsGroupV2Update && !HasRenderableContent;

    /// <summary>Converts a received data message including attachments and rich payloads.</summary>
    public static SignalServiceDataMessage FromProto(Wire message)
    {
        if (!message.HasTimestamp)
            throw new InvalidDataException("The data message requires a timestamp.");
        return new()
        {
            Timestamp = message.Timestamp,
            GroupContext = message.GroupV2 is null ? null : SignalServiceGroupV2.FromProto(message.GroupV2),
            Body = message.Body.Length > 0 ? message.Body : null,
            Attachments = message.Attachments.Select(SignalServiceAttachmentPointer.FromProto).ToArray(),
            ExpiresInSeconds = message.HasExpireTimer ? message.ExpireTimer : null,
            ExpireTimerVersion = message.HasExpireTimerVersion ? message.ExpireTimerVersion : null,
            Flags = message.HasFlags ? message.Flags : null,
            ProfileKey = message.HasProfileKey ? message.ProfileKey : null,
            Quote = message.Quote is null ? null : SignalServiceQuote.FromProto(message.Quote),
            SharedContacts = message.Contact.Select(SharedContact.FromProto).ToArray(),
            Previews = message.Preview.Select(SignalServicePreview.FromProto).ToArray(),
            BodyRanges = message.BodyRanges.Select(range => range.Clone()).ToArray(),
            Sticker = message.Sticker is null ? null : SignalServiceSticker.FromProto(message.Sticker),
            IsViewOnce = message.HasIsViewOnce ? message.IsViewOnce : null,
            Reaction = message.Reaction is null ? null : SignalServiceReaction.FromProto(message.Reaction),
            RemoteDeleteTimestamp = message.Delete is { HasTargetSentTimestamp: true } deleted ? deleted.TargetSentTimestamp : null,
            GroupCallUpdate = message.GroupCallUpdate is { } call ? SignalServiceGroupCallUpdate.FromProto(call) : null,
            Payment = message.Payment is null ? null : SignalServicePayment.FromProto(message.Payment),
            StoryContext = message.StoryContext is null ? null : SignalServiceStoryContext.FromProto(message.StoryContext),
            GiftBadge = message.GiftBadge is null ? null : ReceiptCredentialPresentation.Deserialize(message.GiftBadge.ReceiptCredentialPresentation.Span),
            PollCreate = message.PollCreate is { } poll ? SignalServicePollCreate.FromProto(poll) : null,
            PollVote = message.PollVote is { } vote ? SignalServicePollVote.FromProto(vote) : null,
            PollTerminateTimestamp = message.PollTerminate is { HasTargetSentTimestamp: true } terminated ? terminated.TargetSentTimestamp : null,
            PinnedMessage = message.PinMessage is { } pin ? SignalServicePinnedMessage.FromProto(pin) : null,
            UnpinnedMessage = message.UnpinMessage is { } unpin
                ? new(MessageConversions.RequireAci("", unpin.TargetAuthorAciBinary), unpin.TargetSentTimestamp) : null,
            AdminDelete = message.AdminDelete is { } adminDelete
                ? new(MessageConversions.RequireAci("", adminDelete.TargetAuthorAciBinary), adminDelete.TargetSentTimestamp) : null,
            RequiredProtocolVersion = message.HasRequiredProtocolVersion ? message.RequiredProtocolVersion : null
        };
    }

    /// <summary>Encodes a data message and resolves local attachments to uploaded pointers.</summary>
    public Wire ToProto(Func<SignalServiceAttachmentStream, SignalServiceAttachmentPointer>? resolve = null)
    {
        var value = new Wire
        {
            Timestamp = Timestamp,
            GroupV2 = GroupContext?.ToProto(),
            Quote = Quote?.ToProto(resolve),
            Sticker = Sticker?.ToProto(resolve),
            Reaction = Reaction?.ToProto(),
            GroupCallUpdate = GroupCallUpdate?.ToProto(),
            Payment = Payment?.ToProto(),
            StoryContext = StoryContext?.ToProto(),
            PollCreate = PollCreate?.ToProto(),
            PollVote = PollVote?.ToProto(),
            PinMessage = PinnedMessage?.ToProto(),
            UnpinMessage = UnpinnedMessage is { } unpin
                ? new() { TargetAuthorAciBinary = MessageConversions.EncodeAci(unpin.Author), TargetSentTimestamp = unpin.SentTimestamp } : null,
            AdminDelete = AdminDelete is { } adminDelete
                ? new() { TargetAuthorAciBinary = MessageConversions.EncodeAci(adminDelete.Author), TargetSentTimestamp = adminDelete.SentTimestamp } : null,
            RequiredProtocolVersion = Math.Max(RequiredProtocolVersion.GetValueOrDefault(), MinimumVersion())
        };
        if (!string.IsNullOrEmpty(Body)) value.Body = Body;
        if (Flags is { } flags) value.Flags = flags;
        if (ExpiresInSeconds is { } expiration) value.ExpireTimer = expiration;
        value.ExpireTimerVersion = ExpireTimerVersion ?? 1;
        if (ProfileKey is not null) value.ProfileKey = ProfileKey;
        if (IsViewOnce is { } viewOnce) value.IsViewOnce = viewOnce;
        if (RemoteDeleteTimestamp is { } deleted) value.Delete = new() { TargetSentTimestamp = deleted };
        if (GiftBadge is not null) value.GiftBadge = new() { ReceiptCredentialPresentation = ByteString.CopyFrom(GiftBadge.Serialize()) };
        if (PollTerminateTimestamp is { } terminated) value.PollTerminate = new() { TargetSentTimestamp = terminated };
        value.BodyRanges.Add(BodyRanges.Select(range => range.Clone()));
        value.Contact.Add(SharedContacts.Select(contact => contact.ToProto(resolve)));
        value.Preview.Add(Previews.Select(preview => preview.ToProto(resolve)));
        value.Attachments.Add(Attachments.Select(attachment => MessageConversions.EncodeAttachment(attachment, resolve)!));
        return value;
    }

    private uint MinimumVersion()
    {
        if (PollCreate is not null || PollVote is not null || PollTerminateTimestamp.HasValue)
            return (uint)Wire.Types.ProtocolVersion.Polls;
        if (Payment is not null)
            return (uint)Wire.Types.ProtocolVersion.Payments;
        if (BodyRanges.Any(MessageConversions.IsMention) || Quote?.BodyRanges.Any(MessageConversions.IsMention) == true)
            return (uint)Wire.Types.ProtocolVersion.Mentions;
        if (Reaction is not null)
            return (uint)Wire.Types.ProtocolVersion.Reactions;
        return IsViewOnce == true ? (uint)Wire.Types.ProtocolVersion.ViewOnceVideo : 0;
    }
}

internal static class MessageConversions
{
    internal static bool IsMention(BodyRange range) => range.AssociatedValueCase is
        BodyRange.AssociatedValueOneofCase.MentionAci or BodyRange.AssociatedValueOneofCase.MentionAciBinary;

    internal static Aci? ParseAci(string legacy, ByteString binary) =>
        !binary.IsEmpty ? Aci.ParseBinary(binary.Span) : Aci.Parse(legacy);

    internal static Aci RequireAci(string legacy, ByteString binary) =>
        ParseAci(legacy, binary) is { } aci && aci.Uuid != Guid.Empty
            ? aci : throw new InvalidDataException("A valid Signal account identifier is required.");

    internal static ByteString EncodeAci(Aci aci) => ByteString.CopyFrom(aci.ToBinary());

    internal static SignalServiceAttachmentPointer? ParseAttachment(AttachmentPointer? value) =>
        value is null ? null : SignalServiceAttachmentPointer.FromProto(value);

    internal static AttachmentPointer? EncodeAttachment(SignalServiceAttachment? attachment,
        Func<SignalServiceAttachmentStream, SignalServiceAttachmentPointer>? resolve) => attachment switch
    {
        null => null,
        SignalServiceAttachmentPointer pointer => pointer.ToProto(),
        SignalServiceAttachmentStream stream when resolve is not null => resolve(stream).ToProto(),
        _ => throw new InvalidOperationException("Local attachments must be resolved to uploaded pointers.")
    };
}
