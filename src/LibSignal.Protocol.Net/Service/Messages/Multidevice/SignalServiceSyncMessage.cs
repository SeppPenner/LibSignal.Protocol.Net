// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/messages/multidevice/SignalServiceSyncMessage.java,
// SentTranscriptMessage.java, ContactsMessage.java, ReadMessage.java, ViewedMessage.java, ViewOnceOpenMessage.java,
// and api/messages/SignalServiceStoryMessageRecipient.java (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Service.Proto;
using Sent = LibSignal.Service.Proto.SyncMessage.Types.Sent;

namespace LibSignal.Service.Messages.Multidevice;

/// <summary>Delivery information for a recipient of a sent transcript.</summary>
/// <param name="Destination">The recipient service identity.</param>
/// <param name="IsUnidentified">Whether delivery used sealed sender.</param>
/// <param name="DestinationPniIdentityKey">The recipient's PNI identity key, if supplied.</param>
public sealed record TranscriptDeliveryStatus(ServiceId Destination, bool? IsUnidentified, ByteString? DestinationPniIdentityKey)
{
    internal static TranscriptDeliveryStatus FromProto(Sent.Types.UnidentifiedDeliveryStatus value) =>
        new(LinkedDeviceConversions.ParseServiceId(value.DestinationServiceId, value.DestinationServiceIdBinary)
            ?? throw new InvalidDataException("Invalid transcript delivery destination."),
            value.HasUnidentified ? value.Unidentified : null,
            value.HasDestinationPniIdentityKey ? value.DestinationPniIdentityKey : null);

    internal Sent.Types.UnidentifiedDeliveryStatus ToProto()
    {
        var value = new Sent.Types.UnidentifiedDeliveryStatus { DestinationServiceIdBinary = ByteString.CopyFrom(Destination.ToBinary()) };
        if (IsUnidentified is { } unidentified) value.Unidentified = unidentified;
        if (DestinationPniIdentityKey is not null) value.DestinationPniIdentityKey = DestinationPniIdentityKey;
        return value;
    }
}

/// <summary>A recipient and their distribution list memberships for a story sync.</summary>
/// <param name="Destination">The recipient service identity, if supplied.</param>
/// <param name="DistributionListIds">The lists through which the recipient received the story.</param>
/// <param name="IsAllowedToReply">The recipient's reply permission, if supplied.</param>
public sealed record SignalServiceStoryMessageRecipient(ServiceId? Destination, IReadOnlyList<string> DistributionListIds,
    bool? IsAllowedToReply)
{
    internal static SignalServiceStoryMessageRecipient FromProto(Sent.Types.StoryMessageRecipient value) =>
        new(LinkedDeviceConversions.ParseServiceId(value.DestinationServiceId, value.DestinationServiceIdBinary),
            value.DistributionListIds.ToArray(), value.HasIsAllowedToReply ? value.IsAllowedToReply : null);

    internal Sent.Types.StoryMessageRecipient ToProto()
    {
        var value = new Sent.Types.StoryMessageRecipient();
        if (Destination is { } id) value.DestinationServiceIdBinary = ByteString.CopyFrom(id.ToBinary());
        if (IsAllowedToReply is { } canReply) value.IsAllowedToReply = canReply;
        value.DistributionListIds.Add(DistributionListIds);
        return value;
    }
}

/// <summary>A synchronization transcript of a message sent from another device.</summary>
public sealed record SentTranscriptMessage
{
    /// <summary>The destination service identity for a direct message.</summary>
    public ServiceId? Destination { get; init; }

    /// <summary>The deprecated destination phone number when present in older data.</summary>
    public string? DestinationE164 { get; init; }

    /// <summary>The sent time in Unix epoch milliseconds.</summary>
    public ulong? Timestamp { get; init; }

    /// <summary>When the disappearing message timer started.</summary>
    public ulong? ExpirationStartTimestamp { get; init; }

    /// <summary>The sent data message.</summary>
    public SignalServiceDataMessage? Message { get; init; }

    /// <summary>The sent story.</summary>
    public SignalServiceStoryMessage? Story { get; init; }

    /// <summary>The sent edit.</summary>
    public SignalServiceEditMessage? Edit { get; init; }

    /// <summary>Delivery status keyed by recipient on the wire.</summary>
    public IReadOnlyList<TranscriptDeliveryStatus> DeliveryStatus { get; init; } = [];

    /// <summary>The recipients of the story and their reply permissions.</summary>
    public IReadOnlyList<SignalServiceStoryMessageRecipient> StoryRecipients { get; init; } = [];

    /// <summary>Whether this transcript updates the recipients of an existing message.</summary>
    public bool? IsRecipientUpdate { get; init; }

    /// <summary>Decodes a sent transcript and its optional message, story or edit.</summary>
    public static SentTranscriptMessage FromProto(Sent value) => new()
    {
        Destination = LinkedDeviceConversions.ParseServiceId(value.DestinationServiceId, value.DestinationServiceIdBinary),
        DestinationE164 = value.HasDestinationE164 ? value.DestinationE164 : null,
        Timestamp = value.HasTimestamp ? value.Timestamp : null,
        ExpirationStartTimestamp = value.HasExpirationStartTimestamp ? value.ExpirationStartTimestamp : null,
        Message = value.Message is null ? null : SignalServiceDataMessage.FromProto(value.Message),
        Story = value.StoryMessage is null ? null : SignalServiceStoryMessage.FromProto(value.StoryMessage),
        Edit = value.EditMessage is null ? null : SignalServiceEditMessage.FromProto(value.EditMessage),
        DeliveryStatus = value.UnidentifiedStatus.Select(TranscriptDeliveryStatus.FromProto).ToArray(),
        StoryRecipients = value.StoryMessageRecipients.Select(SignalServiceStoryMessageRecipient.FromProto).ToArray(),
        IsRecipientUpdate = value.HasIsRecipientUpdate ? value.IsRecipientUpdate : null
    };

    /// <summary>Encodes the transcript and its content.</summary>
    public Sent ToProto(Func<SignalServiceAttachmentStream, SignalServiceAttachmentPointer>? resolve = null)
    {
        var value = new Sent { Message = Message?.ToProto(resolve), StoryMessage = Story?.ToProto(resolve), EditMessage = Edit?.ToProto(resolve) };
        if (Destination is { } id) value.DestinationServiceIdBinary = ByteString.CopyFrom(id.ToBinary());
        if (DestinationE164 is not null) value.DestinationE164 = DestinationE164;
        if (Timestamp is { } sent) value.Timestamp = sent;
        if (ExpirationStartTimestamp is { } expiration) value.ExpirationStartTimestamp = expiration;
        if (IsRecipientUpdate is { } update) value.IsRecipientUpdate = update;
        value.UnidentifiedStatus.Add(DeliveryStatus.Select(status => status.ToProto()));
        value.StoryMessageRecipients.Add(StoryRecipients.Select(recipient => recipient.ToProto()));
        return value;
    }
}

/// <summary>A reference to the attachment holding contact sync records.</summary>
/// <param name="Contacts">The contact sync attachment.</param>
/// <param name="Complete">Whether this is the complete contact list.</param>
public sealed record ContactsMessage(SignalServiceAttachment? Contacts, bool? Complete)
{
    internal static ContactsMessage FromProto(SyncMessage.Types.Contacts value) => new(
        MessageConversions.ParseAttachment(value.Blob), value.HasComplete ? value.Complete : null);

    internal SyncMessage.Types.Contacts ToProto(Func<SignalServiceAttachmentStream, SignalServiceAttachmentPointer>? resolve)
    {
        var value = new SyncMessage.Types.Contacts { Blob = MessageConversions.EncodeAttachment(Contacts, resolve) };
        if (Complete is { } complete) value.Complete = complete;
        return value;
    }
}

/// <summary>A message referenced by a read, viewed, or view-once-open sync operation.</summary>
/// <param name="Sender">The original author's ACI.</param>
/// <param name="Timestamp">The original sent timestamp.</param>
public sealed record SyncedMessageReference(Aci Sender, ulong? Timestamp)
{
    internal static SyncedMessageReference FromWire(string sender, ByteString senderBinary, ulong? timestamp) =>
        new(MessageConversions.RequireAci(sender, senderBinary), timestamp);

    internal SyncMessage.Types.Read ToRead()
    {
        var value = new SyncMessage.Types.Read { SenderAciBinary = MessageConversions.EncodeAci(Sender) };
        if (Timestamp is { } timestamp) value.Timestamp = timestamp;
        return value;
    }

    internal SyncMessage.Types.Viewed ToViewed()
    {
        var value = new SyncMessage.Types.Viewed { SenderAciBinary = MessageConversions.EncodeAci(Sender) };
        if (Timestamp is { } timestamp) value.Timestamp = timestamp;
        return value;
    }

    internal SyncMessage.Types.ViewOnceOpen ToViewOnceOpen()
    {
        var value = new SyncMessage.Types.ViewOnceOpen { SenderAciBinary = MessageConversions.EncodeAci(Sender) };
        if (Timestamp is { } timestamp) value.Timestamp = timestamp;
        return value;
    }
}

/// <summary>A sync message with typed projections for messages and attachments and access to the full wire payload.</summary>
public sealed class SignalServiceSyncMessage
{
    private readonly SyncMessage message;

    private SignalServiceSyncMessage(SyncMessage message) => this.message = message;

    /// <summary>The selected singular sync payload.</summary>
    public SyncMessage.ContentOneofCase ContentCase => message.ContentCase;

    /// <summary>Whether the synchronized payload requests urgent delivery.</summary>
    public bool IsUrgent => message.Read.Count != 0 || message.AttachmentBackfillRequest is not null || Request?.IsUrgent == true;

    /// <summary>The sent transcript payload, if present.</summary>
    public SentTranscriptMessage? SentTranscript => message.Sent is null ? null : SentTranscriptMessage.FromProto(message.Sent);

    /// <summary>The contacts payload, if present.</summary>
    public ContactsMessage? Contacts => message.Contacts is null ? null : ContactsMessage.FromProto(message.Contacts);

    /// <summary>The read messages acknowledged by the sync.</summary>
    public IReadOnlyList<SyncedMessageReference> Reads => message.Read.Select(value => SyncedMessageReference.FromWire(
        value.SenderAci, value.SenderAciBinary, value.HasTimestamp ? value.Timestamp : null)).ToArray();

    /// <summary>The viewed messages acknowledged by the sync.</summary>
    public IReadOnlyList<SyncedMessageReference> Views => message.Viewed.Select(value => SyncedMessageReference.FromWire(
        value.SenderAci, value.SenderAciBinary, value.HasTimestamp ? value.Timestamp : null)).ToArray();

    /// <summary>The view-once message opened by another device, if present.</summary>
    public SyncedMessageReference? ViewOnceOpen => message.ViewOnceOpen is not { } value ? null :
        SyncedMessageReference.FromWire(value.SenderAci, value.SenderAciBinary, value.HasTimestamp ? value.Timestamp : null);

    /// <summary>The synchronized account preferences, if present.</summary>
    public ConfigurationMessage? Configuration => message.Configuration is null ? null : ConfigurationMessage.FromProto(message.Configuration);

    /// <summary>The requested account state, if present.</summary>
    public RequestMessage? Request => message.Request is null ? null : RequestMessage.FromProto(message.Request);

    /// <summary>The synchronized sticker pack operations.</summary>
    public IReadOnlyList<StickerPackOperationMessage> StickerPackOperations =>
        message.StickerPackOperation.Select(StickerPackOperationMessage.FromProto).ToArray();

    /// <summary>The synchronized account secret keys, if present.</summary>
    public KeysMessage? Keys => message.Keys is null ? null : KeysMessage.FromProto(message.Keys);

    /// <summary>The synchronized blocked list, if present.</summary>
    public BlockedListMessage? Blocked => message.Blocked is null ? null : BlockedListMessage.FromProto(message.Blocked);

    /// <summary>The decision for a message request, if present.</summary>
    public MessageRequestResponseMessage? MessageRequestResponse => message.MessageRequestResponse is null
        ? null : MessageRequestResponseMessage.FromProto(message.MessageRequestResponse);

    /// <summary>The outgoing payment details, if present.</summary>
    public OutgoingPaymentMessage? OutgoingPayment => message.OutgoingPayment is null
        ? null : OutgoingPaymentMessage.FromProto(message.OutgoingPayment);

    /// <summary>Returns an identity verification update with the associated envelope timestamp.</summary>
    public VerifiedMessage? GetVerified(ulong? timestamp = null) =>
        message.Verified is null ? null : VerifiedMessage.FromProto(message.Verified, timestamp);

    /// <summary>Copies a sync protobuf, retaining all variants, padding and unknown fields.</summary>
    public static SignalServiceSyncMessage FromProto(SyncMessage message) => new(message.Clone());

    /// <summary>Creates a sync message from a sent transcript.</summary>
    public static SignalServiceSyncMessage ForSentTranscript(SentTranscriptMessage sent,
        Func<SignalServiceAttachmentStream, SignalServiceAttachmentPointer>? resolve = null) =>
        new(new SyncMessage { Sent = sent.ToProto(resolve) });

    /// <summary>Creates a sync message with an uploaded contact sync attachment.</summary>
    public static SignalServiceSyncMessage ForContacts(ContactsMessage contacts,
        Func<SignalServiceAttachmentStream, SignalServiceAttachmentPointer>? resolve = null) =>
        new(new SyncMessage { Contacts = contacts.ToProto(resolve) });

    /// <summary>Creates a linked-device read acknowledgment.</summary>
    public static SignalServiceSyncMessage ForRead(IEnumerable<SyncedMessageReference> reads)
    {
        var value = new SyncMessage();
        value.Read.Add(reads.Select(item => item.ToRead()));
        return new(value);
    }

    /// <summary>Creates a linked-device view acknowledgment.</summary>
    public static SignalServiceSyncMessage ForViewed(IEnumerable<SyncedMessageReference> views)
    {
        var value = new SyncMessage();
        value.Viewed.Add(views.Select(item => item.ToViewed()));
        return new(value);
    }

    /// <summary>Creates a linked-device view-once-open acknowledgment.</summary>
    public static SignalServiceSyncMessage ForViewOnceOpen(SyncedMessageReference message) =>
        new(new SyncMessage { ViewOnceOpen = message.ToViewOnceOpen() });

    /// <summary>Creates a synchronized preference update.</summary>
    public static SignalServiceSyncMessage ForConfiguration(ConfigurationMessage preferences) =>
        new(new SyncMessage { Configuration = preferences.ToProto() });

    /// <summary>Creates a request for account state from a linked device.</summary>
    public static SignalServiceSyncMessage ForRequest(RequestMessage request) => new(new SyncMessage { Request = request.ToProto() });

    /// <summary>Creates a linked-device sticker pack update.</summary>
    public static SignalServiceSyncMessage ForStickerPackOperations(IEnumerable<StickerPackOperationMessage> operations)
    {
        var value = new SyncMessage();
        value.StickerPackOperation.Add(operations.Select(item => item.ToProto()));
        return new(value);
    }

    /// <summary>Creates a linked-device key sync.</summary>
    public static SignalServiceSyncMessage ForKeys(KeysMessage keys) => new(new SyncMessage { Keys = keys.ToProto() });

    /// <summary>Creates a linked-device blocked list sync.</summary>
    public static SignalServiceSyncMessage ForBlocked(BlockedListMessage blocked) => new(new SyncMessage { Blocked = blocked.ToProto() });

    /// <summary>Creates a message request decision sync.</summary>
    public static SignalServiceSyncMessage ForMessageRequestResponse(MessageRequestResponseMessage response) =>
        new(new SyncMessage { MessageRequestResponse = response.ToProto() });

    /// <summary>Creates an outgoing payment sync.</summary>
    public static SignalServiceSyncMessage ForOutgoingPayment(OutgoingPaymentMessage payment) =>
        new(new SyncMessage { OutgoingPayment = payment.ToProto() });

    /// <summary>Creates an identity verification sync.</summary>
    public static SignalServiceSyncMessage ForVerified(VerifiedMessage verified) => new(new SyncMessage { Verified = verified.ToProto() });

    /// <summary>Returns a copy of the complete sync protobuf.</summary>
    public SyncMessage ToProto() => message.Clone();
}

internal static class LinkedDeviceConversions
{
    internal static ServiceId? ParseServiceId(string legacy, ByteString binary) =>
        ServiceIdentifiers.Parse(legacy, binary.Span);
}
