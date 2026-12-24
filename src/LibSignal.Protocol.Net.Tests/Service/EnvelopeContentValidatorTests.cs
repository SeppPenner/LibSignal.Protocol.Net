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
using WireError = LibSignal.Service.Proto.DecryptionErrorMessage;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Exercises the Android service envelope validation scenarios.</summary>
[TestClass]
public sealed class EnvelopeContentValidatorTests
{
    private static readonly Aci LocalAci = new(Guid.Parse("a31bcc4f-2ac0-42e3-987d-5b13a4855b72"));
    private static readonly ByteString AciBytes = ByteString.CopyFrom(LocalAci.ToBinary());
    private const ulong Timestamp = 42;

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
        var data = new DataMessage { Body = new string(multibyte ? 'é' : 'a', characters) };
        if (timestampCase != 2)
            data.Timestamp = timestampCase == 1 ? Timestamp + 1 : Timestamp;
        Content content = kind switch
        {
            1 => new() { EditMessage = new() { TargetSentTimestamp = 1, DataMessage = data } },
            2 => new() { SyncMessage = new() { Sent = new() { DestinationServiceIdBinary = AciBytes, Timestamp = Timestamp, Message = data } } },
            _ => new() { DataMessage = data }
        };
        Check(content, valid);
    }

    /// <summary>Checks required poll fields and boundaries measured in grapheme clusters.</summary>
    [TestMethod]
    [DataRow(0, 2, 1, false, true, false)]
    [DataRow(201, 2, 1, false, true, false)]
    [DataRow(1, 1, 1, false, true, false)]
    [DataRow(1, 2, 101, false, true, false)]
    [DataRow(200, 2, 1, true, true, true)]
    [DataRow(201, 2, 1, true, true, false)]
    [DataRow(1, 2, 100, true, true, true)]
    [DataRow(1, 2, 101, true, true, false)]
    [DataRow(1, 2, 1, false, false, false)]
    public void PollCreation(int question, int options, int optionLength, bool combined, bool hasAllowMultiple, bool valid)
    {
        string grapheme = combined ? "a\u0301" : "a";
        var poll = new DataMessage.Types.PollCreate { Question = string.Concat(Enumerable.Repeat(grapheme, question)) };
        poll.Options.Add(Enumerable.Repeat(string.Concat(Enumerable.Repeat(grapheme, optionLength)), options));
        if (hasAllowMultiple)
            poll.AllowMultiple = false;
        Check(new() { DataMessage = new() { Timestamp = Timestamp, PollCreate = poll } }, valid);
    }

    /// <summary>Checks required vote metadata and the vote option limit.</summary>
    [TestMethod]
    [DataRow(0, false, false)]
    [DataRow(11, true, false)]
    [DataRow(10, true, true)]
    public void PollVote(int options, bool hasAuthor, bool valid)
    {
        var vote = new DataMessage.Types.PollVote { TargetSentTimestamp = 7, VoteCount = 1 };
        if (hasAuthor) vote.TargetAuthorAciBinary = AciBytes;
        vote.OptionIndexes.Add(Enumerable.Range(0, options).Select(i => (uint)i));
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
        var pin = new DataMessage.Types.PinMessage();
        if (hasAuthor) pin.TargetAuthorAciBinary = AciBytes;
        if (hasTimestamp) pin.TargetSentTimestamp = 7;
        if (duration == 1) pin.PinDurationSeconds = 10;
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
            0 => new() { DecryptionErrorMessage = new WireError { Timestamp = 22, DeviceId = 1 }.ToByteString() },
            1 => new() { DataMessage = new() { Timestamp = Timestamp } },
            3 => new() { SyncMessage = new() { Request = new() } },
            _ => new()
        };
        var envelope = MakeEnvelope();
        envelope.Type = envelopeType switch
        {
            0 => Envelope.Types.Type.PlaintextContent,
            1 => Envelope.Types.Type.UnidentifiedSender,
            _ => Envelope.Types.Type.DoubleRatchet
        };
        var type = envelopeType == 1 ? CiphertextMessageType.Plaintext : CiphertextMessageType.Whisper;
        Check(content, valid, envelope, type);
    }

    /// <summary>Checks UTF-16 range arithmetic, style offsets, binary mentions and the long-text exception.</summary>
    [TestMethod]
    [DataRow(1, 0L, 3L, 2, 0, false)]
    [DataRow(1, 0L, 3L, 1, 0, true)]
    [DataRow(1, 4294967295L, 1L, 0, 0, false)]
    [DataRow(1, 0L, 4294967295L, 0, 0, false)]
    [DataRow(1, 0L, 20L, 0, 0, true)]
    [DataRow(0, 2147483647L, 2147483647L, 0, 0, false)]
    [DataRow(0, 1L, 3L, 0, 0, false)]
    [DataRow(0, 1L, 3L, 0, 1, true)]
    [DataRow(0, 4294967295L, 1L, 0, 1, false)]
    [DataRow(0, 0L, 3L, 0, 0, true)]
    [DataRow(0, -1L, 1L, 3, 0, false)]
    [DataRow(0, 0L, -1L, 3, 0, false)]
    [DataRow(0, 0L, 1L, 3, 0, true)]
    [DataRow(1, -1L, 1L, 3, 0, false)]
    [DataRow(2, 0L, 4294967295L, 0, 0, false)]
    [DataRow(2, 4294967295L, 1L, 0, 0, false)]
    [DataRow(2, 1L, 3L, 0, 0, false)]
    [DataRow(2, 0L, -1L, 3, 0, false)]
    [DataRow(2, 0L, 3L, 0, 0, true)]
    [DataRow(2, 0L, 3L, 0, 1, true)]
    [DataRow(2, 0L, 4L, 0, 1, false)]
    public void Ranges(int payload, long start, long length, int associated, int usesAttachment, bool valid)
    {
        var range = new BodyRange();
        if (start >= 0) range.Start = (uint)start;
        if (length >= 0) range.Length = (uint)length;
        if (associated == 1) range.MentionAciBinary = AciBytes;
        if (associated == 2) range.MentionAci = "invalid";
        if (associated == 3) range.Style = BodyRange.Types.Style.Bold;
        var data = new DataMessage { Timestamp = Timestamp, Body = "abc" };
        if (payload == 1)
        {
            data.Quote = new() { AuthorAciBinary = AciBytes, Text = "abc" };
            data.Quote.BodyRanges.Add(range);
        }
        else
        {
            data.BodyRanges.Add(range);
            if (usesAttachment == 1)
                data.Attachments.Add(new AttachmentPointer { CdnId = 1, ContentType = "text/x-signal-plain" });
        }
        var story = new StoryMessage();
        if (usesAttachment == 1)
            story.FileAttachment = new AttachmentPointer { Caption = "abc" };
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
        data.Attachments.Add(new AttachmentPointer { CdnId = 1, AudioWaveform = ByteString.CopyFrom(new byte[length]) });
        Check(edit ? new() { EditMessage = new() { TargetSentTimestamp = 1, DataMessage = data } } : new() { DataMessage = data }, valid);
    }

    /// <summary>Requires a story context author and sent timestamp.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void StoryContext(bool hasTimestamp)
    {
        var story = new DataMessage.Types.StoryContext { AuthorAciBinary = AciBytes };
        if (hasTimestamp) story.SentTimestamp = 7;
        Check(new() { DataMessage = new() { Timestamp = Timestamp, StoryContext = story } }, hasTimestamp);
    }

    /// <summary>Checks legacy and binary blocked-list ACIs.</summary>
    [TestMethod]
    [DataRow(0, false)]
    [DataRow(1, false)]
    [DataRow(2, true)]
    public void BlockedList(int mode, bool valid)
    {
        var blocked = new SyncMessage.Types.Blocked();
        if (mode != 1) blocked.Acis.Add(mode == 2 ? LocalAci.ToString() : "invalid");
        if (mode != 0) blocked.AcisBinary.Add(mode == 2 ? AciBytes : ByteString.CopyFrom([1]));
        Check(new() { SyncMessage = new() { Blocked = blocked } }, valid);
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
        var sent = new SyncMessage.Types.Sent { DestinationServiceIdBinary = AciBytes };
        if (mode != 0) sent.Timestamp = Timestamp;
        if (mode == 0) sent.Message = new() { Timestamp = Timestamp };
        if (mode != 0)
        {
            sent.IsRecipientUpdate = mode != 1;
            var recipient = new SyncMessage.Types.Sent.Types.StoryMessageRecipient
            {
                DestinationServiceIdBinary = mode == 3 ? ByteString.CopyFrom([1]) : AciBytes
            };
            if (mode != 4) recipient.IsAllowedToReply = false;
            sent.StoryMessageRecipients.Add(recipient);
        }
        Check(new() { SyncMessage = new() { Sent = sent } }, valid);
    }

    /// <summary>Requires a timestamp on a read sync and the local identity on the envelope.</summary>
    [TestMethod]
    [DataRow(false, true, false)]
    [DataRow(true, true, true)]
    [DataRow(true, false, false)]
    public void ReadSync(bool hasTimestamp, bool hasSource, bool valid)
    {
        var read = new SyncMessage.Types.Read { SenderAciBinary = AciBytes };
        if (hasTimestamp) read.Timestamp = 7;
        var sync = new SyncMessage();
        sync.Read.Add(read);
        var envelope = MakeEnvelope();
        if (!hasSource) envelope.ClearSourceServiceIdBinary();
        Check(new() { SyncMessage = sync }, valid, envelope);
    }

    /// <summary>Checks the required fields in synchronized MobileCoin payment notifications.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void PaymentSync(bool complete)
    {
        var coin = new SyncMessage.Types.OutgoingPayment.Types.MobileCoin();
        if (complete)
        {
            coin.RecipientAddress = ByteString.CopyFrom([1]);
            coin.AmountPicoMob = 1;
            coin.FeePicoMob = 2;
            coin.Receipt = ByteString.CopyFrom([3]);
            coin.LedgerBlockIndex = 4;
        }
        Check(new() { SyncMessage = new() { OutgoingPayment = new() { RecipientServiceId = LocalAci.ToString(), MobileCoin = coin } } }, complete);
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
            Direction = SyncMessage.Types.CallEvent.Types.Direction.Incoming,
            Event = SyncMessage.Types.CallEvent.Types.Event.Observed,
            ConversationId = adHoc || valid ? AciBytes : ByteString.CopyFrom([1])
        };
        if (valid) call.Timestamp = Timestamp;
        Check(new() { SyncMessage = new() { CallEvent = call } }, valid);
    }

    /// <summary>Requires a hangup type when a hangup is present.</summary>
    [TestMethod]
    [DataRow(0, true)]
    [DataRow(1, false)]
    [DataRow(2, true)]
    public void Hangup(int mode, bool valid)
    {
        var call = new CallMessage();
        if (mode != 0) call.Hangup = new();
        if (mode == 2) call.Hangup.Type = CallMessage.Types.Hangup.Types.Type.HangupNormal;
        Check(new() { CallMessage = call }, valid);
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
        Assert.AreEqual(expected, result is EnvelopeContentValidator.Result.Valid, result.ToString());
    }
}
