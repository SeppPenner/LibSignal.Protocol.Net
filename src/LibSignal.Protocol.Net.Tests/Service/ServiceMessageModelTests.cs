// SPDX-License-Identifier: AGPL-3.0-only
// Follows lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/messages (Signal-Android v8.40.2).

#nullable enable

using System;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Service.Messages;
using LibSignal.Service.Messages.Multidevice;
using LibSignal.Service.Crypto;
using LibSignal.Service.Proto;
using LibSignal.Service.Proto.Uploads;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Verifies message model conversions with Signal-Android protobufs.</summary>
[TestClass]
public sealed class ServiceMessageModelTests
{
    private static readonly Aci Author = new(Guid.Parse("00f62d90-cc2a-4048-9d8b-832ee5699112"));

    /// <summary>Converts a local attachment via a fake uploader and preserves pointer metadata.</summary>
    [TestMethod]
    public void DataMessageRoundTrip()
    {
        using var local = new SignalServiceAttachmentStream(new MemoryStream([0x12, 0x34]), 2, "audio/ogg");
        var uuid = Guid.Parse("d77ed437-917b-4bfc-aea1-60868796a9b5");
        var pointer = new SignalServiceAttachmentPointer
        {
            RemoteId = new SignalServiceAttachmentRemoteId.V4("test"),
            CdnNumber = 3,
            Key = ByteString.CopyFrom(new byte[64]),
            Digest = ByteString.CopyFrom(new byte[32]),
            Size = 2,
            Uuid = uuid,
            Flags = (uint)AttachmentPointer.Types.Flags.VoiceMessage | 128,
            AudioWaveform = ByteString.CopyFrom([4, 12]),
            AudioDurationSeconds = 1.5f
        };
        var mention = new SignalServiceMention(Author, 2, 1);
        var data = new SignalServiceDataMessage
        {
            Timestamp = 42,
            Body = "a @",
            BodyRanges = [mention.ToProto()],
            Attachments = [local],
            Quote = new(7, Author, "previous", DataMessage.Types.Quote.Types.Type.Normal),
            Reaction = new("🙂", false, Author, 6),
            SharedContacts = [new SharedContact { Name = new("Given", "Family"), Account = Author, Note = "note" }],
            Previews = [new("https://example.com", "Title", "Description", 77, pointer)],
            Payment = new(ByteString.CopyFrom([7]), "Payment", null)
        };
        int uploads = 0;
        DataMessage wire = data.ToProto(attachment =>
        {
            Assert.AreSame(local, attachment);
            uploads++;
            return pointer;
        });
        Assert.AreEqual(1, uploads);
        Assert.AreEqual((uint)DataMessage.Types.ProtocolVersion.Payments, wire.RequiredProtocolVersion);
        var received = SignalServiceDataMessage.FromProto(DataMessage.Parser.ParseFrom(wire.ToByteArray()));
        Assert.AreEqual(mention, received.Mentions.Single());
        Assert.AreEqual(data.Reaction, received.Reaction);
        Assert.AreEqual(data.Payment, received.Payment);
        Assert.AreEqual(Author, received.Quote!.Author);
        Assert.AreEqual(data.SharedContacts[0].Name, received.SharedContacts[0].Name);
        var attachmentPointer = (SignalServiceAttachmentPointer)received.Attachments[0];
        Assert.IsTrue(attachmentPointer.IsVoiceNote);
        Assert.AreEqual(uuid, attachmentPointer.Uuid);
        Assert.AreEqual(wire, received.ToProto());
    }

    /// <summary>Supports a legacy quote author and emits its canonical binary UUID.</summary>
    [TestMethod]
    public void LegacyQuoteAuthor()
    {
        var quote = SignalServiceQuote.FromProto(new DataMessage.Types.Quote { Id = 8, AuthorAci = Author.ToString() });
        Assert.AreEqual(Author, quote.Author);
        Assert.AreEqual(ByteString.CopyFrom(Author.ToBinary()), quote.ToProto().AuthorAciBinary);
    }

    /// <summary>Retains the selected background, explicit zero color, and reply preference of a story.</summary>
    [TestMethod]
    public void StoryAndEdit()
    {
        var story = new SignalServiceStoryMessage
        {
            TextAttachment = new() { Text = "text", Style = TextAttachment.Types.Style.Script, BackgroundColor = 0 },
            AllowsReplies = false
        };
        StoryMessage wire = story.ToProto();
        Assert.IsTrue(wire.HasAllowsReplies);
        Assert.IsTrue(wire.TextAttachment.HasColor);
        Assert.AreEqual(wire, SignalServiceStoryMessage.FromProto(wire).ToProto());

        var edit = new SignalServiceEditMessage(1, new() { Timestamp = 2, Body = "new" });
        EditMessage editWire = edit.ToProto();
        Assert.AreEqual(editWire, SignalServiceEditMessage.FromProto(editWire).ToProto());
    }

    /// <summary>Preserves the explicitly set default values in receipt and typing messages.</summary>
    [TestMethod]
    public void ReceiptAndTyping()
    {
        var receipt = new SignalServiceReceiptMessage(ReceiptMessage.Types.Type.Delivery, [101, 102], 104);
        Assert.IsTrue(receipt.ToProto().HasType);
        Assert.AreEqual(receipt.ToProto(), SignalServiceReceiptMessage.FromProto(receipt.ToProto(), receipt.When).ToProto());

        var typing = new SignalServiceTypingMessage(TypingMessage.Types.Action.Started, 0, ByteString.Empty);
        Assert.IsTrue(typing.ToProto().HasAction);
        Assert.AreEqual(typing, SignalServiceTypingMessage.FromProto(typing.ToProto()));
    }

    /// <summary>Converts sent transcripts and acknowledgments, retaining the selected sync variants.</summary>
    [TestMethod]
    public void LinkedDeviceMessages()
    {
        var sent = SignalServiceSyncMessage.ForSentTranscript(new()
        {
            Destination = Author.ToServiceId(),
            Timestamp = 42,
            Message = new() { Timestamp = 42, Body = "linked" },
            DeliveryStatus = [new(Author.ToServiceId(), false, null)]
        });
        var read = SignalServiceSyncMessage.FromProto(sent.ToProto());
        Assert.AreEqual("linked", read.SentTranscript!.Message!.Body);
        Assert.AreEqual(false, read.SentTranscript.DeliveryStatus.Single().IsUnidentified);

        var acknowledgments = SignalServiceSyncMessage.ForViewed([new(Author, 42)]);
        Assert.AreEqual(new SyncedMessageReference(Author, 42), acknowledgments.Views.Single());
        var settings = SignalServiceSyncMessage.ForConfiguration(new(false, null, true, null));
        Assert.AreEqual(false, settings.Configuration!.ReadReceipts);
        Assert.IsNull(settings.Configuration.LinkPreviews);
    }

    /// <summary>Converts polls and target references using their binary account identifiers.</summary>
    [TestMethod]
    public void DataMessageUpdates()
    {
        var target = new SignalServiceMessageReference(Author, 23);
        var message = new SignalServiceDataMessage
        {
            Timestamp = 42,
            PollCreate = new("Which?", false, ["Yes", "No"]),
            PollVote = new(Author, 23, [1], 3),
            PinnedMessage = new(target, null, true),
            AdminDelete = target
        };
        DataMessage wire = message.ToProto();
        Assert.AreEqual((uint)DataMessage.Types.ProtocolVersion.Polls, wire.RequiredProtocolVersion);
        Assert.AreEqual(ByteString.CopyFrom(Author.ToBinary()), wire.AdminDelete.TargetAuthorAciBinary);
        Assert.IsTrue(wire.PinMessage.HasPinDurationForever);
        var decoded = SignalServiceDataMessage.FromProto(wire);
        Assert.AreEqual(target, decoded.AdminDelete);
        Assert.AreEqual(wire, decoded.ToProto());
    }

    /// <summary>Retains the delivery callback and timestamp when decoding a chat event.</summary>
    [TestMethod]
    public async Task ChatEnvelope()
    {
        int acknowledged = 0;
        var value = new Envelope { Type = Envelope.Types.Type.ServerDeliveryReceipt, ClientTimestamp = 42, ServerTimestamp = 44 };
        var delivery = new ChatIncomingMessage(1, value.ToByteArray(), 45, (status, _) =>
        {
            acknowledged = status;
            return Task.CompletedTask;
        });
        var parsed = (EnvelopeResponse.Parsed)EnvelopeResponse.FromDelivery(delivery);
        Assert.AreEqual(value, parsed.Envelope);
        Assert.AreEqual(45UL, parsed.Delivery.Timestamp);
        await parsed.Delivery.AcknowledgeAsync(200, default);
        Assert.AreEqual(200, acknowledged);
        var invalid = delivery with { Envelope = new byte[] { 0xff } };
        Assert.AreEqual(invalid, ((EnvelopeResponse.Unparseable)EnvelopeResponse.FromDelivery(invalid)).Delivery);
    }

    /// <summary>Keeps the final value of a repeated upload header and round-trips the saved spec.</summary>
    [TestMethod]
    public void ResumableUploadMetadata()
    {
        var wire = new ResumableUpload
        {
            SecretKey = ByteString.CopyFrom(new byte[64]),
            Iv = ByteString.CopyFrom(new byte[16]),
            CdnKey = "object",
            CdnNumber = 3,
            Location = "https://example.com/upload",
            Timeout = 19
        };
        wire.Headers.Add(new ResumableUpload.Types.Header { Key = "key", Value = "first" });
        wire.Headers.Add(new ResumableUpload.Types.Header { Key = "key", Value = "last" });
        var spec = ResumableUploadSpec.FromProto(wire);
        Assert.AreEqual("last", spec.Headers["key"]);
        Assert.AreEqual(spec.ToProto(), ResumableUploadSpec.Deserialize(spec.Serialize()).ToProto());
    }

    /// <summary>Validates an attachment before writing ciphertext and leaves its format unchanged for WebP.</summary>
    [TestMethod]
    public void PrepareWebpForUpload()
    {
        byte[] image = Convert.FromHexString("5249464614000000574542505650384C080000002F00000000888808");
        using var source = new MemoryStream(image);
        using var attachment = new SignalServiceAttachmentStream(source, source.Length, "image/webp", leaveOpen: true);
        using var destination = new MemoryStream();
        using var macs = new MemoryStream();
        byte[] key = new byte[64];
        var (size, digest) = AttachmentPreparation.EncryptForUpload(attachment, destination, key, macs);
        Assert.AreEqual(image.LongLength, size);
        CollectionAssert.AreEqual(macs.ToArray(), digest.IncrementalDigest!.Value.ToArray());
        destination.Position = 0;
        using var decoded = AttachmentCipherInputStream.CreateForAttachment(destination, destination.Length, size, key,
            new AttachmentCipherInputStream.IntegrityCheck(digest.Digest.Span), macs.ToArray(), digest.IncrementalMacChunkSize);
        using var actual = new MemoryStream();
        decoded.CopyTo(actual);
        CollectionAssert.AreEqual(image, actual.ToArray());

        using var encryptedWithoutMacs = new MemoryStream();
        source.Position = 0;
        var standard = AttachmentPreparation.EncryptForUpload(attachment, encryptedWithoutMacs, key);
        Assert.IsNull(standard.Digest.IncrementalDigest);
        Assert.AreEqual(0, standard.Digest.IncrementalMacChunkSize);

        image[0] = 0;
        using var outputForInvalid = new MemoryStream();
        source.Position = 0;
        Assert.ThrowsExactly<InvalidDataException>(() => AttachmentPreparation.EncryptForUpload(attachment, outputForInvalid, key));
        Assert.AreEqual(0L, outputForInvalid.Length);
    }
}
