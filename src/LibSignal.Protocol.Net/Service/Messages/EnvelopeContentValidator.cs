// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/messages/EnvelopeContentValidator.kt
// (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Protocol;
using LibSignal.Service.Messages.Multidevice;
using LibSignal.Service.Proto;
using LibSignal.ZkGroup;
using WireError = LibSignal.Protocol.DecryptionErrorMessage;

namespace LibSignal.Service.Messages;

/// <summary>Validates decrypted content against the envelope and the Android service message constraints.</summary>
public static class EnvelopeContentValidator
{
    /// <summary>The supported data message protocol version.</summary>
    public const uint CurrentProtocolVersion = (uint)DataMessage.Types.ProtocolVersion.Current;

    /// <summary>The result of validating a decrypted message.</summary>
    public abstract record Result
    {
        private Result() { }

        /// <summary>The decoded message conforms to the service constraints.</summary>
        public sealed record Valid : Result;

        /// <summary>The data message requires a newer protocol.</summary>
        /// <param name="SupportedVersion">The local protocol version.</param>
        /// <param name="RequiredVersion">The protocol version required by the message.</param>
        public sealed record UnsupportedDataMessage(uint SupportedVersion, uint RequiredVersion) : Result;

        /// <summary>The content violates a service message constraint.</summary>
        /// <param name="Reason">A diagnostic identifying the invalid field or combination.</param>
        public sealed record Invalid(string Reason) : Result;
    }

    /// <summary>Checks decoded content, including the authenticated ciphertext type for sealed sender envelopes.</summary>
    public static Result Validate(Envelope envelope, Content content, Aci localAccount, CiphertextMessageType ciphertextType)
    {
        if ((envelope.Type == Envelope.Types.Type.PlaintextContent || ciphertextType == CiphertextMessageType.Plaintext) &&
            (!content.HasDecryptionErrorMessage || content.HasSenderKeyDistributionMessage || content.PniSignatureMessage is not null))
            return Invalid("Plaintext content requires a decryption error and no additional payloads.");

        var source = LinkedDeviceConversions.ParseServiceId(envelope.SourceServiceId, envelope.SourceServiceIdBinary);
        if ((envelope.HasSourceServiceId || envelope.HasSourceServiceIdBinary) && !ValidServiceId(source))
            return Invalid("Invalid envelope source service identifier.");

        try
        {
            if (content.HasSenderKeyDistributionMessage)
                SenderKeyDistributionMessage.Deserialize(content.SenderKeyDistributionMessage.Span);
            if (content.HasDecryptionErrorMessage)
                WireError.Deserialize(content.DecryptionErrorMessage.Span);
        }
        catch (SignalProtocolException)
        {
            return Invalid("Invalid sender-key distribution or decryption error payload.");
        }

        if (content.PniSignatureMessage is { } signature &&
            (!signature.HasSignature || !ValidPni(signature.Pni)))
            return Invalid("Invalid PNI signature payload.");
        if (envelope.Story && !content.HasSenderKeyDistributionMessage && content.StoryMessage is null &&
            content.DataMessage?.Delete is null && content.DataMessage is not { GroupV2: not null, StoryContext: not null })
            return Invalid("An envelope marked as a story requires story-related content.");

        return content.ContentCase switch
        {
            Content.ContentOneofCase.DataMessage => ValidateData(envelope, content.DataMessage),
            Content.ContentOneofCase.SyncMessage => ValidateSync(envelope, content.SyncMessage, source, localAccount),
            Content.ContentOneofCase.CallMessage when content.CallMessage.Hangup is { } hangup &&
                (!hangup.HasType || !Enum.IsDefined(hangup.Type)) => Invalid("Call hangup requires a type."),
            Content.ContentOneofCase.ReceiptMessage when !content.ReceiptMessage.HasType ||
                !Enum.IsDefined(content.ReceiptMessage.Type) => Invalid("Receipt message requires a type."),
            Content.ContentOneofCase.TypingMessage when !content.TypingMessage.HasTimestamp ||
                content.TypingMessage.Timestamp != envelope.ClientTimestamp || !content.TypingMessage.HasAction ||
                !Enum.IsDefined(content.TypingMessage.Action) => Invalid("Typing notification requires a matching timestamp and action."),
            Content.ContentOneofCase.StoryMessage => ValidateStory(content.StoryMessage!),
            Content.ContentOneofCase.EditMessage => ValidateEdit(envelope, content.EditMessage),
            Content.ContentOneofCase.None when !content.HasSenderKeyDistributionMessage &&
                content.PniSignatureMessage is null => Invalid("Content is empty."),
            _ => new Result.Valid()
        };
    }

    private static Result ValidateData(Envelope envelope, DataMessage message, bool edit = false)
    {
        if (!edit && message.RequiredProtocolVersion > CurrentProtocolVersion)
            return new Result.UnsupportedDataMessage(CurrentProtocolVersion, message.RequiredProtocolVersion);
        if (!message.HasTimestamp || message.Timestamp != envelope.ClientTimestamp)
            return Invalid("Data message requires a timestamp matching the envelope.");
        if (Encoding.UTF8.GetByteCount(message.Body) > SignalServiceMessageLimits.MaxInlineBodySizeBytes)
            return Invalid("Inline body exceeds the allowed UTF-8 length.");
        if (message.RequiredProtocolVersion > CurrentProtocolVersion)
            return new Result.UnsupportedDataMessage(CurrentProtocolVersion, message.RequiredProtocolVersion);
        if (!ValidRanges(message.BodyRanges, message.Body, message.Attachments.Any(a => a.ContentType == "text/x-signal-plain"), true))
            return Invalid("Invalid body range.");
        if (message.Attachments.Any(a => !ValidAttachment(a)) ||
            message.Preview.Any(p => p.Image is not null && !ValidAttachment(p.Image)))
            return Invalid("Invalid attachment or link preview.");
        if (!ValidGroup(message.GroupV2))
            return Invalid("Invalid group context.");
        if (edit)
            return new Result.Valid();

        if (message.Quote is { } quote && (!ValidAci(quote.AuthorAci, quote.AuthorAciBinary) ||
            !ValidRanges(quote.BodyRanges, quote.Text, allowOutOfBounds: true, checkMentions: true)))
            return Invalid("Invalid quote author or body range.");
        if (message.Contact.Any(c => c.Avatar?.Avatar_ is { } avatar && !ValidAttachment(avatar)) ||
            message.Sticker is { } sticker && !ValidAttachment(sticker.Data))
            return Invalid("Invalid contact avatar or sticker attachment.");
        if (message.Reaction is { } reaction && (!reaction.HasTargetSentTimestamp ||
            !ValidAci(reaction.TargetAuthorAci, reaction.TargetAuthorAciBinary)))
            return Invalid("Reaction requires a valid target timestamp and author.");
        if (message.Delete is { HasTargetSentTimestamp: false })
            return Invalid("Remote delete requires a target timestamp.");
        if (message.StoryContext is { } story && (!story.HasSentTimestamp || !ValidAci(story.AuthorAci, story.AuthorAciBinary)))
            return Invalid("Story context requires a valid author and timestamp.");
        if (message.GiftBadge is { } gift && !ValidGift(gift))
            return Invalid("Invalid gift badge receipt presentation.");
        return ValidateUpdates(message);
    }

    private static Result ValidateUpdates(DataMessage message)
    {
        if (message.PollCreate is { } poll && (string.IsNullOrWhiteSpace(poll.Question) ||
            new StringInfo(poll.Question).LengthInTextElements > 200 || poll.Options.Count < 2 ||
            poll.Options.Any(option => new StringInfo(option).LengthInTextElements > 100) || !poll.HasAllowMultiple))
            return Invalid("Invalid poll question, options or vote setting.");
        if (message.PollTerminate is { HasTargetSentTimestamp: false })
            return Invalid("Poll termination requires a target timestamp.");
        if (message.PollVote is { } vote && (!ValidAci("", vote.TargetAuthorAciBinary) ||
            !vote.HasTargetSentTimestamp || !vote.HasVoteCount || vote.OptionIndexes.Count > 10))
            return Invalid("Invalid poll vote.");
        if (message.PinMessage is { } pin && (!ValidAci("", pin.TargetAuthorAciBinary) || !pin.HasTargetSentTimestamp ||
            (!pin.HasPinDurationSeconds && !pin.PinDurationForever)))
            return Invalid("Invalid pin target or duration.");
        if (message.UnpinMessage is { } unpin && (!ValidAci("", unpin.TargetAuthorAciBinary) || !unpin.HasTargetSentTimestamp))
            return Invalid("Invalid unpin target.");
        if (message.AdminDelete is { } delete && (!ValidAci("", delete.TargetAuthorAciBinary) || !delete.HasTargetSentTimestamp))
            return Invalid("Invalid admin delete target.");
        return new Result.Valid();
    }

    private static Result ValidateSync(Envelope envelope, SyncMessage sync, ServiceId? source, Aci localAccount)
    {
        if (source != localAccount.ToServiceId())
            return Invalid("Sync content requires an envelope from the local ACI.");
        if (sync.Sent is { } sent)
            return ValidateTranscript(envelope, sent);
        if (sync.Read.Any(read => !read.HasTimestamp || !ValidAci(read.SenderAci, read.SenderAciBinary)) ||
            sync.Viewed.Any(view => !ValidAci(view.SenderAci, view.SenderAciBinary)) ||
            sync.ViewOnceOpen is { } open && !ValidAci(open.SenderAci, open.SenderAciBinary))
            return Invalid("Invalid sync read or view reference.");
        if (sync.Verified is { } verified && !ValidAci(verified.DestinationAci, verified.DestinationAciBinary))
            return Invalid("Identity verification sync requires a valid destination.");
        if (sync.StickerPackOperation.Any(operation => !operation.HasPackId))
            return Invalid("Sticker pack sync requires a pack identifier.");
        if (sync.Blocked is { } blocked && (blocked.Acis.Any(aci => !ValidAci(aci, ByteString.Empty)) ||
            blocked.AcisBinary.Any(aci => !ValidAci("", aci))))
            return Invalid("Invalid account identifier in blocked list.");
        if (sync.MessageRequestResponse is { HasGroupId: false } response && !ValidAci(response.ThreadAci, response.ThreadAciBinary))
            return Invalid("Invalid message request destination.");
        if (sync.OutgoingPayment is { } payment && (!ValidServiceId(ServiceId.Parse(payment.RecipientServiceId)) ||
            payment.MobileCoin is { } coin && (!coin.HasRecipientAddress || !coin.HasAmountPicoMob || !coin.HasFeePicoMob ||
                !coin.HasReceipt || !coin.HasLedgerBlockIndex)))
            return Invalid("Invalid outgoing payment sync.");
        if (sync.CallEvent is { HasCallId: true, HasConversationId: true } call)
        {
            if (call.Type is SyncMessage.Types.CallEvent.Types.Type.AudioCall or SyncMessage.Types.CallEvent.Types.Type.VideoCall &&
                Aci.ParseBinary(call.ConversationId.Span) is null)
                return Invalid("Invalid one-to-one call conversation identifier.");
            if (call.Type == SyncMessage.Types.CallEvent.Types.Type.AdHocCall &&
                call.Event == SyncMessage.Types.CallEvent.Types.Event.Observed &&
                call.Direction == SyncMessage.Types.CallEvent.Types.Direction.Incoming && !call.HasTimestamp)
                return Invalid("Observed incoming ad-hoc call requires a timestamp.");
        }
        return new Result.Valid();
    }

    private static Result ValidateTranscript(Envelope envelope, SyncMessage.Types.Sent sent)
    {
        var dataGroup = sent.Message?.GroupV2;
        var storyGroup = sent.StoryMessage?.Group;
        var editGroup = sent.EditMessage?.DataMessage?.GroupV2;
        bool manifest = sent.StoryMessageRecipients.Count > 0;
        if (!sent.HasTimestamp || !ValidGroup(dataGroup) || !ValidGroup(storyGroup) || !ValidGroup(editGroup))
            return Invalid("Invalid sync transcript timestamp or group.");
        if (LinkedDeviceConversions.ParseServiceId(sent.DestinationServiceId, sent.DestinationServiceIdBinary) is null &&
            dataGroup is null && storyGroup is null && editGroup is null && !manifest)
            return Invalid("The sent transcript lacks a valid destination, group, or story recipient.");
        if (sent.UnidentifiedStatus.Any(status => !ValidServiceId(LinkedDeviceConversions.ParseServiceId(
            status.DestinationServiceId, status.DestinationServiceIdBinary))))
            return Invalid("Invalid transcript delivery status destination.");
        if (sent.StoryMessageRecipients.Any(recipient => (recipient.HasDestinationServiceId || recipient.HasDestinationServiceIdBinary) &&
            (!recipient.HasIsAllowedToReply ||
                LinkedDeviceConversions.ParseServiceId(recipient.DestinationServiceId, recipient.DestinationServiceIdBinary) is null)))
            return Invalid("Invalid story recipient destination or reply setting.");
        if (manifest && sent.StoryMessage is null && !sent.IsRecipientUpdate)
            return Invalid("Story recipients without a story require a recipient update.");
        if (sent.Message is not null)
            return ValidateData(envelope, sent.Message);
        if (sent.StoryMessage is not null)
            return ValidateStory(sent.StoryMessage);
        if (manifest)
            return new Result.Valid();
        return sent.EditMessage is not null ? ValidateEdit(envelope, sent.EditMessage) : Invalid("Empty sent transcript.");
    }

    private static Result ValidateStory(StoryMessage story) =>
        ValidGroup(story.Group) && ValidRanges(story.BodyRanges, story.TextAttachment?.Text ?? story.FileAttachment?.Caption, false, false)
            ? new Result.Valid() : Invalid("Invalid story group or body ranges.");

    private static Result ValidateEdit(Envelope envelope, EditMessage edit) =>
        edit.HasTargetSentTimestamp && edit.DataMessage is not null
            ? ValidateData(envelope, edit.DataMessage, edit: true) : Invalid("Edit requires a target timestamp and data message.");

    private static bool ValidRanges(IEnumerable<BodyRange> ranges, string? body, bool allowOutOfBounds, bool checkMentions) =>
        ranges.All(range =>
            (!range.HasStyle || range.HasStart && range.HasLength) &&
            range.Start <= int.MaxValue && range.Length <= int.MaxValue &&
            (allowOutOfBounds || (long)range.Start + range.Length <= (body?.Length ?? 0)) &&
            (!checkMentions || !MessageConversions.IsMention(range) || ValidAci(range.MentionAci, range.MentionAciBinary)));

    private static bool ValidGroup(GroupContextV2? group) => group is null || group.HasRevision && group.MasterKey.Length == 32;

    private static bool ValidAttachment(AttachmentPointer? pointer) => pointer is not null &&
        pointer.AttachmentIdentifierCase != AttachmentPointer.AttachmentIdentifierOneofCase.None &&
        pointer.AudioWaveform.Length <= SignalServiceMessageLimits.MaxAudioWaveformBarCount;

    private static bool ValidAci(string legacy, ByteString binary) =>
        MessageConversions.ParseAci(legacy, binary) is { } aci && aci.Uuid != Guid.Empty;

    private static bool ValidPni(ByteString binary) => binary.Length == 16
        ? new Guid(binary.Span, bigEndian: true) != Guid.Empty
        : Pni.ParseBinary(binary.Span) is { } pni && pni.Uuid != Guid.Empty;

    private static bool ValidServiceId(ServiceId? value) => value.HasValue && value.Value.Uuid != Guid.Empty;

    private static bool ValidGift(DataMessage.Types.GiftBadge gift)
    {
        if (!gift.HasReceiptCredentialPresentation)
            return false;
        try
        {
            ReceiptCredentialPresentation.Deserialize(gift.ReceiptCredentialPresentation.Span);
            return true;
        }
        catch (Exception ex) when (ex is IOException or ArgumentException or FormatException)
        {
            return false;
        }
    }

    private static Result Invalid(string reason) => new Result.Invalid(reason);
}
