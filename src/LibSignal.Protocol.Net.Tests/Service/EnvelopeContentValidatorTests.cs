// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/test/java/org/whispersystems/signalservice/api/messages/EnvelopeContentValidatorTest.kt
// (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Linq;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Service.Messages;
using LibSignal.Service.Proto;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using WireError = LibSignal.Protocol.DecryptionErrorMessage;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Exercises the Android service envelope validation scenarios.</summary>
[TestClass]
public sealed class EnvelopeContentValidatorTests
{
    private static readonly Aci LocalAci = new(Guid.Parse("0a5ebe7e-9de7-41a5-a25f-6ace4f8e11d1"));
    private static readonly ByteString AciBytes = ByteString.CopyFrom(LocalAci.ToBinary());
    private static readonly Aci OtherAci = new(Guid.Parse("11111111-9de7-41a5-a25f-6ace4f8e11d1"));
    private static readonly ByteString OtherAciBytes = ByteString.CopyFrom(OtherAci.ToBinary());
    private static readonly ByteString InvalidAci = ByteString.CopyFromUtf8("bad");
    private const ulong Timestamp = 1234;
    private const string FamilyEmoji = "\U0001F468\u200D\U0001F469\u200D\U0001F467\u200D\U0001F466";
    private const string FlagEmoji = "\U0001F1FA\U0001F1F8";

    /// <summary>Checks timestamps and the inline UTF-8 limit in data messages, edits and transcripts.</summary>
    [TestMethod]
    [DataRow(0, 2048, false, 0, true)]
    [DataRow(0, 2049, false, 0, false)]
    [DataRow(0, 1025, true, 0, false)]
    [DataRow(0, 1, false, 1, false)]
    [DataRow(1, 1, false, 1, false)]
    [DataRow(1, 1, false, 2, false)]
    [DataRow(1, 1, false, 0, true)]
    [DataRow(1, 2049, false, 0, false)]
    [DataRow(2, 2049, false, 0, false)]
    [DataRow(2, 1, false, 0, true)]
    public void DataAndEditBounds(int kind, int characters, bool multibyte, int timestampCase, bool valid)
    {
        var data = new DataMessage();
        if (characters > 1)
            data.Body = new string(multibyte ? 'é' : 'a', characters);
        if (timestampCase != 2)
            data.Timestamp = timestampCase != 1 ? Timestamp : kind == 1 ? 5678UL : 12345UL;
        Content content = kind switch
        {
            1 => new() { EditMessage = new() { TargetSentTimestamp = 1000, DataMessage = data } },
            2 => new() { SyncMessage = new() { Sent = new() { DestinationServiceId = OtherAci.ToString(), Timestamp = Timestamp, Message = data } } },
            _ => new() { DataMessage = data }
        };
        Check(content, valid);
    }

    /// <summary>Checks required poll fields and boundaries measured in grapheme clusters.</summary>
    [TestMethod]
    [DataRow(0, 2, 1, false, true, false)]
    [DataRow(202, 2, 1, false, true, false)]
    [DataRow(1, 1, 1, false, true, false)]
    [DataRow(1, 2, 101, false, true, false)]
    [DataRow(200, 2, 1, true, true, true)]
    [DataRow(201, 2, 1, true, true, false)]
    [DataRow(1, 2, 100, true, true, true)]
    [DataRow(1, 2, 101, true, true, false)]
    [DataRow(1, 2, 1, false, false, false)]
    public void PollCreation(int question, int options, int optionLength, bool combined, bool hasAllowMultiple, bool valid)
    {
        var poll = new DataMessage.Types.PollCreate();
        if (question != 0)
            poll.Question = string.Concat(Enumerable.Repeat(combined ? FamilyEmoji : "a", question));
        poll.Options.Add(string.Concat(Enumerable.Repeat(combined ? FlagEmoji : "a", optionLength)));
        if (options == 2)
            poll.Options.Add(combined && optionLength == 100 ? string.Concat(Enumerable.Repeat("e\u0301", optionLength)) : "option2");
        if (hasAllowMultiple)
            poll.AllowMultiple = true;
        Check(new() { DataMessage = new() { Timestamp = Timestamp, PollCreate = poll } }, valid);
    }

    /// <summary>Checks required vote metadata and the vote option limit.</summary>
    [TestMethod]
    [DataRow(0, false, false)]
    [DataRow(11, true, false)]
    [DataRow(10, true, true)]
    public void PollVote(int options, bool hasAuthor, bool valid)
    {
        var vote = new DataMessage.Types.PollVote { TargetAuthorAciBinary = hasAuthor ? OtherAciBytes : InvalidAci };
        if (hasAuthor)
        {
            vote.TargetSentTimestamp = 1000;
            vote.VoteCount = 1;
            vote.OptionIndexes.Add(Enumerable.Range(0, options).Select(i => options == 11 ? 0u : (uint)i));
        }
        Check(new() { DataMessage = new() { Timestamp = Timestamp, PollVote = vote } }, valid);
    }

    /// <summary>Rejects poll termination without the target timestamp.</summary>
    [TestMethod]
    public void PollTermination() => Check(new() { DataMessage = new() { Timestamp = Timestamp, PollTerminate = new() } }, false);

    /// <summary>Checks that pins require an author, timestamp and duration.</summary>
    [TestMethod]
    [DataRow(false, true, 1, false)]
    [DataRow(true, false, 1, false)]
    [DataRow(true, true, 0, false)]
    [DataRow(true, true, 2, false)]
    [DataRow(true, true, 1, true)]
    [DataRow(true, true, 3, true)]
    public void Pin(bool hasAuthor, bool hasTimestamp, int duration, bool valid)
    {
        var pin = new DataMessage.Types.PinMessage { TargetAuthorAciBinary = hasAuthor ? OtherAciBytes : InvalidAci };
        if (hasTimestamp) pin.TargetSentTimestamp = 1000;
        if (duration == 1) pin.PinDurationSeconds = 60;
        if (duration >= 2) pin.PinDurationForever = duration == 3;
        Check(new() { DataMessage = new() { Timestamp = Timestamp, PinMessage = pin } }, valid);
    }

    /// <summary>Applies plaintext validation to both envelope and sealed inner types.</summary>
    [TestMethod]
    [DataRow(0, 0, true)]
    [DataRow(0, 1, true)]
    [DataRow(1, 0, false)]
    [DataRow(1, 1, false)]
    [DataRow(2, 0, false)]
    [DataRow(2, 1, false)]
    [DataRow(3, 0, false)]
    [DataRow(1, 2, true)]
    public void PlaintextContent(int contents, int envelopeType, bool valid)
    {
        Content content = contents switch
        {
            0 => new() { DecryptionErrorMessage = ByteString.CopyFrom(WireError.ForOriginal(new byte[64],
                CiphertextMessageType.SenderKey, new Timestamp(Timestamp), 1).Serialize()) },
            1 => new() { DataMessage = new() { Timestamp = Timestamp } },
            3 => new() { SyncMessage = new() },
            _ => new()
        };
        var envelope = MakeEnvelope();
        envelope.Type = envelopeType switch
        {
            0 => Envelope.Types.Type.PlaintextContent,
            1 => Envelope.Types.Type.UnidentifiedSender,
            _ => Envelope.Types.Type.DoubleRatchet
        };
        var type = envelopeType == 2 ? CiphertextMessageType.Whisper : CiphertextMessageType.Plaintext;
        Check(content, valid, envelope, type);
    }

    /// <summary>Checks UTF-16 range arithmetic, style offsets, binary mentions and the long-text exception.</summary>
    [TestMethod]
    [DataRow(1, 0L, 1L, 2, 0, false)]
    [DataRow(1, 0L, 1L, 1, 0, true)]
    [DataRow(1, 4294967295L, 2L, 3, 0, false)]
    [DataRow(1, 1L, 4294967294L, 3, 0, false)]
    [DataRow(1, 3L, 10L, 3, 0, true)]
    [DataRow(0, 1L, 2147483647L, 1, 0, false)]
    [DataRow(0, 3L, 10L, 3, 0, false)]
    [DataRow(0, 3L, 10L, 3, 1, true)]
    [DataRow(0, 4294967295L, 10L, 3, 1, false)]
    [DataRow(0, 0L, 5L, 3, 0, true)]
    [DataRow(0, -1L, 1L, 3, 0, false)]
    [DataRow(0, 0L, -1L, 3, 0, false)]
    [DataRow(0, 0L, 1L, 3, 0, true)]
    [DataRow(1, -1L, 1L, 3, 0, false)]
    [DataRow(2, 2L, 4294967293L, 3, 0, false)]
    [DataRow(2, 4294967295L, 1L, 3, 0, false)]
    [DataRow(2, 2L, 10L, 3, 0, false)]
    [DataRow(2, 0L, -1L, 3, 0, false)]
    [DataRow(2, 0L, 3L, 3, 0, true)]
    [DataRow(2, 0L, 3L, 4, 1, true)]
    [DataRow(2, 2L, 10L, 3, 1, false)]
    public void Ranges(int payload, long start, long length, int associated, int usesAttachment, bool valid)
    {
        var range = new BodyRange();
        if (start >= 0) range.Start = (uint)start;
        if (length >= 0) range.Length = (uint)length;
        if (associated == 1) range.MentionAci = OtherAci.ToString();
        if (associated == 2) range.MentionAci = "not-a-uuid";
        if (associated == 3) range.Style = BodyRange.Types.Style.Bold;
        if (associated == 4) range.Style = BodyRange.Types.Style.Italic;
        var data = new DataMessage { Timestamp = Timestamp };
        if (payload == 1)
        {
            data.Quote = new() { Id = 1000, AuthorAci = OtherAci.ToString() };
            if (associated != 2 && start >= 0)
                data.Quote.Text = "hello";
            data.Quote.BodyRanges.Add(range);
        }
        else
        {
            if (start >= 0 && length >= 0)
                data.Body = "hello";
            data.BodyRanges.Add(range);
            if (usesAttachment == 1)
                data.Attachments.Add(new AttachmentPointer { CdnKey = "abc", ContentType = "text/x-signal-plain" });
        }
        var story = new StoryMessage();
        if (usesAttachment == 1)
            story.FileAttachment = new AttachmentPointer { CdnKey = "key", Caption = "abc" };
        else
            story.TextAttachment = new TextAttachment { Text = "abc" };
        story.BodyRanges.Add(range);
        Check(payload == 2 ? new() { StoryMessage = story } : new() { DataMessage = data }, valid);
    }

    /// <summary>Checks the maximum audio waveform size for standard and edited attachments.</summary>
    [TestMethod]
    [DataRow(100, false, true)]
    [DataRow(101, false, false)]
    [DataRow(101, true, false)]
    public void Waveform(int length, bool edit, bool valid)
    {
        var data = new DataMessage { Timestamp = Timestamp };
        data.Attachments.Add(new AttachmentPointer { CdnKey = "abc", AudioWaveform = ByteString.CopyFrom(new byte[length]) });
        Check(edit ? new() { EditMessage = new() { TargetSentTimestamp = 1000, DataMessage = data } } : new() { DataMessage = data }, valid);
    }

    /// <summary>Requires a story context author and sent timestamp.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void StoryContext(bool hasTimestamp)
    {
        var story = new DataMessage.Types.StoryContext { AuthorAci = OtherAci.ToString() };
        if (hasTimestamp) story.SentTimestamp = 1000;
        var reaction = new DataMessage.Types.Reaction { Emoji = "👍", TargetAuthorAci = OtherAci.ToString(), TargetSentTimestamp = 1 };
        Check(new() { DataMessage = new() { Timestamp = Timestamp, StoryContext = story, Reaction = reaction } }, hasTimestamp);
    }

    /// <summary>Checks legacy and binary blocked-list ACIs.</summary>
    [TestMethod]
    [DataRow(0, false)]
    [DataRow(1, false)]
    [DataRow(2, true)]
    public void BlockedList(int mode, bool valid)
    {
        var blocked = new SyncMessage.Types.Blocked();
        if (mode != 1) blocked.Acis.Add(mode == 2 ? OtherAci.ToString() : "not-a-uuid");
        if (mode == 1) blocked.AcisBinary.Add(InvalidAci);
        Check(new() { SyncMessage = new() { Blocked = blocked } }, valid, new Envelope { SourceServiceId = LocalAci.ToString() });
    }

    /// <summary>Checks linked-device transcript timestamps and story recipient updates.</summary>
    [TestMethod]
    [DataRow(0, false)]
    [DataRow(1, false)]
    [DataRow(2, true)]
    [DataRow(3, false)]
    [DataRow(4, false)]
    public void SentTranscript(int mode, bool valid)
    {
        var sent = new SyncMessage.Types.Sent();
        if (mode != 0) sent.Timestamp = Timestamp;
        if (mode == 0)
        {
            sent.Message = new() { Timestamp = Timestamp };
            sent.DestinationServiceId = OtherAci.ToString();
        }
        else
        {
            if (mode == 2) sent.IsRecipientUpdate = true;
            if (mode >= 3) sent.StoryMessage = new();
            var recipient = new SyncMessage.Types.Sent.Types.StoryMessageRecipient
            {
                DestinationServiceId = mode == 3 ? "not-a-uuid" : OtherAci.ToString()
            };
            if (mode != 4) recipient.IsAllowedToReply = true;
            sent.StoryMessageRecipients.Add(recipient);
        }
        Check(new() { SyncMessage = new() { Sent = sent } }, valid,
            new Envelope { SourceServiceId = LocalAci.ToString(), ClientTimestamp = Timestamp });
    }

    /// <summary>Requires a timestamp on a read sync and the local identity on the envelope.</summary>
    [TestMethod]
    [DataRow(false, true, false)]
    [DataRow(true, true, true)]
    [DataRow(true, false, false)]
    public void ReadSync(bool hasTimestamp, bool hasSource, bool valid)
    {
        var read = new SyncMessage.Types.Read { SenderAci = OtherAci.ToString() };
        if (hasTimestamp) read.Timestamp = 1000;
        var sync = new SyncMessage();
        var envelope = new Envelope();
        if (hasSource)
        {
            envelope.SourceServiceId = LocalAci.ToString();
            sync.Read.Add(read);
        }
        Check(new() { SyncMessage = sync }, valid, envelope);
    }

    /// <summary>Checks the required fields in synchronized MobileCoin payment notifications.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void PaymentSync(bool complete)
    {
        var coin = new SyncMessage.Types.OutgoingPayment.Types.MobileCoin
        {
            RecipientAddress = ByteString.CopyFromUtf8("address"), AmountPicoMob = 1, FeePicoMob = 1,
            Receipt = ByteString.CopyFromUtf8("receipt")
        };
        if (complete) coin.LedgerBlockIndex = 1;
        Check(new() { SyncMessage = new() { OutgoingPayment = new() { RecipientServiceId = OtherAci.ToString(), MobileCoin = coin } } },
            complete, new Envelope { SourceServiceId = LocalAci.ToString() });
    }

    /// <summary>Validates call conversation IDs and timestamp presence for observed calls.</summary>
    [TestMethod]
    [DataRow(false, false)]
    [DataRow(false, true)]
    [DataRow(true, false)]
    [DataRow(true, true)]
    public void CallEvent(bool adHoc, bool valid)
    {
        var call = new SyncMessage.Types.CallEvent
        {
            CallId = 1,
            Type = adHoc ? SyncMessage.Types.CallEvent.Types.Type.AdHocCall : SyncMessage.Types.CallEvent.Types.Type.AudioCall,
            ConversationId = adHoc ? ByteString.CopyFromUtf8("room") : valid ? OtherAciBytes : InvalidAci
        };
        if (adHoc)
        {
            call.Direction = SyncMessage.Types.CallEvent.Types.Direction.Incoming;
            call.Event = SyncMessage.Types.CallEvent.Types.Event.Observed;
            if (valid) call.Timestamp = 1000;
        }
        Check(new() { SyncMessage = new() { CallEvent = call } }, valid, new Envelope { SourceServiceId = LocalAci.ToString() });
    }

    /// <summary>Requires a hangup type when a hangup is present.</summary>
    [TestMethod]
    [DataRow(0, true)]
    [DataRow(1, false)]
    [DataRow(2, true)]
    public void Hangup(int mode, bool valid)
    {
        var call = new CallMessage();
        if (mode == 0) call.Busy = new() { Id = 1 };
        else call.Hangup = new() { Id = 1 };
        if (mode == 2) call.Hangup.Type = CallMessage.Types.Hangup.Types.Type.HangupNormal;
        Check(new() { CallMessage = call }, valid, new Envelope());
    }

    private static Envelope MakeEnvelope() => new()
    {
        SourceServiceIdBinary = AciBytes,
        ClientTimestamp = Timestamp,
        Type = Envelope.Types.Type.DoubleRatchet
    };

    private static void Check(Content content, bool expected, Envelope? envelope = null,
        CiphertextMessageType type = CiphertextMessageType.Whisper)
    {
        var result = EnvelopeContentValidator.Validate(envelope ?? MakeEnvelope(), content, LocalAci, type);
        if (expected)
            Assert.IsInstanceOfType<EnvelopeContentValidator.Result.Valid>(result);
        else
            Assert.IsInstanceOfType<EnvelopeContentValidator.Result.Invalid>(result);
    }
}
