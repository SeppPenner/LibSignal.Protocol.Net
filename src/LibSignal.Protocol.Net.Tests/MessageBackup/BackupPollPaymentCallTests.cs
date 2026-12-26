// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup/chat/{poll,payment}.rs and rust/message-backup/src/backup/call.rs
// (libsignal v0.110.0).

#nullable enable

using System;
using System.Globalization;
using System.Linq;
using System.Text.Json;
using Google.Protobuf;
using LibSignal.MessageBackup.Backup;
using LibSignal.MessageBackup.Proto;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Details = LibSignal.MessageBackup.Proto.PaymentNotification.Types.TransactionDetails;
using Option = LibSignal.MessageBackup.Proto.Poll.Types.PollOption;

namespace LibSignal.MessageBackup.Tests;

/// <summary>Exercises the upstream poll, payment and call record validation rules.</summary>
[TestClass]
public sealed class BackupPollPaymentCallTests
{
    private const ulong Recorded = 1_715_636_551_000;
    private const ulong CallRecorded = (2024UL - 1970) * 365 * 24 * 60 * 60 * 1000;
    private const ulong FarFuture = 8_640_000_000_000_001;
    private const string CallContactAci = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
    private const string CallLinkKeyHex = "52525252525252525252525252525252";

    /// <summary>Preserves the original MobileCoin decimal spelling and rejects malformed values.</summary>
    [TestMethod]
    [DataRow("12", true)]
    [DataRow("0.5551895", true)]
    [DataRow(".5551895", true)]
    [DataRow("", false)]
    [DataRow(".", false)]
    [DataRow("123.", true)]
    [DataRow("a.5551895", false)]
    [DataRow("123.abc", false)]
    public void MobileCoinAmount(string input, bool valid)
    {
        var proto = new PaymentNotification { AmountMob = input };
        if (valid)
            Assert.AreEqual(input, ParseJson(() => PaymentRules.Parse(proto)).GetProperty("PaymentNotification").GetProperty("amount").GetString());
        else
            AssertInvalid(() => PaymentRules.Parse(proto), "\"amountMob\" was not parsable");
    }

    /// <summary>Validates amount and fee independently and preserves their presence.</summary>
    [TestMethod]
    [DataRow("123", "0", null)]
    [DataRow("abc", "0", "\"amountMob\" was not parsable")]
    [DataRow("123", "0.five", "\"fee\" was not parsable")]
    [DataRow(null, "0", null)]
    [DataRow("123", null, null)]
    public void PaymentNotificationFields(string? amount, string? fee, string? error)
    {
        var proto = new PaymentNotification { Note = "note" };
        if (amount is not null)
            proto.AmountMob = amount;
        if (fee is not null)
            proto.FeeMob = fee;
        if (error is not null)
        {
            AssertInvalid(() => PaymentRules.Parse(proto), error);
            return;
        }
        JsonElement payment = ParseJson(() => PaymentRules.Parse(proto)).GetProperty("PaymentNotification");
        Assert.AreEqual(amount, payment.GetProperty("amount").GetString());
        Assert.AreEqual(fee, payment.GetProperty("fee").GetString());
        Assert.AreEqual("note", payment.GetProperty("note").GetString());
        Assert.AreEqual(JsonValueKind.Null, payment.GetProperty("details").ValueKind);
    }

    /// <summary>Checks MobileCoin identification alternatives and transaction timestamp fields.</summary>
    [TestMethod]
    [DataRow(true, false, 0, null)]
    [DataRow(false, true, 0, null)]
    [DataRow(false, false, 0, "has neither keyImages nor publicKey values")]
    [DataRow(true, true, 0, "has keyImages and publicKey values")]
    [DataRow(true, false, 1, "'Transaction.timestamp' was too far")]
    [DataRow(true, false, 2, "'Transaction.blockTimestamp' was too far")]
    public void PaymentTransaction(bool keyImages, bool publicKeys, int invalidTime, string? error)
    {
        var txo = new Details.Types.MobileCoinTxoIdentification();
        var identificationBytes = keyImages && publicKeys ? ByteString.CopyFrom(new byte[] { 1, 2, 3 }) : ByteString.CopyFromUtf8("key");
        if (keyImages)
            txo.KeyImages.Add(identificationBytes);
        if (publicKeys)
            txo.PublicKey.Add(identificationBytes);
        var proto = new PaymentNotification
        {
            TransactionDetails = new Details
            {
                Transaction = new Details.Types.Transaction
                {
                    MobileCoinIdentification = txo,
                    Timestamp = invalidTime == 1 ? FarFuture : CallRecorded,
                    BlockTimestamp = invalidTime == 2 ? FarFuture : CallRecorded,
                    BlockIndex = 123,
                },
            },
        };
        if (error is not null)
        {
            AssertInvalid(() => PaymentRules.Parse(proto), error);
            return;
        }
        var tx = ParseJson(() => PaymentRules.Parse(proto)).GetProperty("PaymentNotification")
            .GetProperty("details").GetProperty("Transaction");
        Assert.AreEqual("INITIAL", tx.GetProperty("status").GetString());
        Assert.AreEqual(CallRecorded, tx.GetProperty("timestamp").GetUInt64());
        Assert.AreEqual(CallRecorded, tx.GetProperty("block_timestamp").GetUInt64());
        Assert.AreEqual(123UL, tx.GetProperty("block_index").GetUInt64());
        Assert.AreEqual(JsonValueKind.Null, tx.GetProperty("transaction").ValueKind);
        Assert.AreEqual(JsonValueKind.Null, tx.GetProperty("receipt").ValueKind);
        var identification = tx.GetProperty("identification").GetProperty(keyImages ? "Sent" : "Received");
        var keys = identification.GetProperty(keyImages ? "key_images" : "public_keys");
        Assert.AreEqual(1, keys.GetArrayLength());
        Assert.AreEqual("6b6579", keys[0].GetString());
    }

    /// <summary>Accepts self and contact votes and rejects all other recipient types or missing recipients.</summary>
    [TestMethod]
    [DataRow(1, null)]
    [DataRow(2, null)]
    [DataRow(3, "voter id is not self nor contact")]
    [DataRow(4, "voter id is not self nor contact")]
    [DataRow(5, "voter id is not self nor contact")]
    [DataRow(6, "voter id is not self nor contact")]
    [DataRow(999, "voter id is not present")]
    public void PollVote(int voter, string? error)
    {
        Poll proto = MakePoll();
        proto.Options[0].Votes[0] = new Option.Types.PollVote { VoterId = (ulong)voter };
        PollRules rules = MakePollRules();
        if (error is not null)
        {
            AssertInvalid(() => rules.Parse(proto), error);
            return;
        }
        var parsed = ParseJson(() => rules.Parse(proto)).GetProperty("Poll");
        var vote = parsed.GetProperty("options")[0].GetProperty("votes")[0];
        Assert.AreEqual(0U, vote.GetProperty("vote_count").GetUInt32());
        Assert.AreEqual(JsonSerializer.Serialize(Recipients().Find((ulong)voter)!.Comparable), vote.GetProperty("voter").GetRawText());
    }

    /// <summary>Keeps the original poll attributes, four ordered options, self vote and reaction.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void FullPollProjection(bool standaloneOption)
    {
        var proto = MakePoll();
        if (standaloneOption)
            proto.Options[0].Option = "test";
        var result = ParseJson(() => MakePollRules().Parse(proto)).GetProperty("Poll");
        Assert.AreEqual("To be or not to be?", result.GetProperty("question").GetString());
        Assert.IsTrue(result.GetProperty("allow_multiple").GetBoolean());
        Assert.IsFalse(result.GetProperty("has_ended").GetBoolean());
        JsonElement[] options = result.GetProperty("options").EnumerateArray().ToArray();
        CollectionAssert.AreEqual(new[] { standaloneOption ? "test" : "that", "is", "the", "question" },
            options.Select(option => option.GetProperty("option").GetString()).ToArray());
        string self = JsonSerializer.Serialize(Recipients().Find(1)!.Comparable);
        foreach (var option in options)
        {
            var vote = option.GetProperty("votes").EnumerateArray().Single();
            Assert.AreEqual(42U, vote.GetProperty("vote_count").GetUInt32());
            Assert.AreEqual(self, vote.GetProperty("voter").GetRawText());
        }
        var reaction = result.GetProperty("reactions").GetProperty("reactions").EnumerateArray().Single();
        Assert.AreEqual("📲", reaction.GetProperty("emoji").GetString());
        Assert.AreEqual(CallRecorded, reaction.GetProperty("sent_timestamp").GetUInt64());
        Assert.AreEqual(self, reaction.GetProperty("author").GetRawText());
    }

    /// <summary>Validates the five original grapheme cases at the ten-character helper boundary.</summary>
    [TestMethod]
    [DataRow("a", null)]
    [DataRow("0000000000", null)]
    [DataRow("", "test string size (0) is out of bounds")]
    [DataRow("00000000000", "test string size (11) is out of bounds")]
    [DataRow("🧑‍🧑‍🧒‍🧒🧑‍🧑‍🧒‍🧒🧑‍🧑‍🧒‍🧒🧑‍🧑‍🧒‍🧒🧑‍🧑‍🧒‍🧒", null)]
    public void PollGraphemeLength(string value, string? error)
    {
        if (error is null)
            PollRules.CheckLength(value, 10, "test string");
        else
        {
            var failure = Assert.ThrowsExactly<BackupException>(() => PollRules.CheckLength(value, 10, "test string"));
            Assert.AreEqual(BackupError.BackupValidation, failure.Error);
            Assert.AreEqual(error, failure.Message);
        }
    }

    /// <summary>Uses grapheme counts and checks both bounds for poll questions, options and termination updates.</summary>
    [TestMethod]
    [DataRow("option", 0, false)]
    [DataRow("option", 1, true)]
    [DataRow("option", 100, true)]
    [DataRow("option", 101, false)]
    [DataRow("question", 0, false)]
    [DataRow("question", 1, true)]
    [DataRow("question", 200, true)]
    [DataRow("question", 201, false)]
    [DataRow("terminate", 0, false)]
    [DataRow("terminate", 1, true)]
    [DataRow("terminate", 200, true)]
    [DataRow("terminate", 201, false)]
    public void PollTextBounds(string field, int length, bool valid)
    {
        string value = length == 1 ? "a" : new string('0', length);
        Poll proto = MakePoll();
        if (field == "option")
            proto.Options[0].Option = value;
        else if (field == "question")
            proto.Question = value;
        ulong timestamp = (ulong)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var terminate = new PollTerminateUpdate { TargetSentTimestamp = timestamp, Question = value };
        JsonElement Convert() => ParseJson(() => field == "terminate" ? PollRules.Terminate(terminate) : MakePollRules().Parse(proto));
        if (!valid)
        {
            AssertInvalid(() => Convert(), $"poll {(field == "option" ? "option" : "question")} size ({length}) is out of bounds");
            return;
        }
        JsonElement result = Convert();
        string? actual = field switch
        {
            "option" => result.GetProperty("Poll").GetProperty("options")[0].GetProperty("option").GetString(),
            "question" => result.GetProperty("Poll").GetProperty("question").GetString(),
            _ => result.GetProperty("question").GetString(),
        };
        Assert.AreEqual(value, actual);
        if (field == "terminate")
            Assert.AreEqual(timestamp, result.GetProperty("target_sent_timestamp").GetUInt64());
    }

    /// <summary>Checks minimum option count, per-option and per-poll duplicate voters, and reaction validation.</summary>
    [TestMethod]
    [DataRow("unchanged", null)]
    [DataRow("no options", "0 option(s) is too few")]
    [DataRow("one option", "1 option(s) is too few")]
    [DataRow("two options", null)]
    [DataRow("no reactions", null)]
    [DataRow("invalid reaction", "emoji")]
    [DataRow("duplicate across single-choice poll", "multiple vote records")]
    [DataRow("duplicate within option", "multiple vote records")]
    public void PollVariants(string scenario, string? error)
    {
        Poll proto = MakePoll();
        switch (scenario)
        {
            case "no options":
                proto.Options.Clear();
                break;
            case "one option":
            case "two options":
                while (proto.Options.Count > (scenario == "one option" ? 1 : 2))
                    proto.Options.RemoveAt(proto.Options.Count - 1);
                break;
            case "no reactions":
                proto.Reactions.Clear();
                break;
            case "invalid reaction":
                proto.Reactions.Add(new Reaction());
                break;
            case "duplicate across single-choice poll":
                proto.AllowMultiple = false;
                break;
            case "duplicate within option":
                proto.Options[0].Votes.Add(proto.Options[0].Votes[0].Clone());
                proto.Options[0].Votes.Add(new Option.Types.PollVote { VoterId = 2 });
                proto.Options[0].Votes.Add(new Option.Types.PollVote { VoterId = 2 });
                break;
        }
        PollRules rules = MakePollRules();
        if (error is not null)
        {
            BackupException failure = AssertInvalid(() => rules.Parse(proto), error);
            if (scenario == "duplicate within option")
            {
                StringAssert.Contains(failure.Message, "RecipientId(1)");
                StringAssert.Contains(failure.Message, "RecipientId(2)");
            }
        }
        else
        {
            var poll = ParseJson(() => rules.Parse(proto)).GetProperty("Poll");
            Assert.AreEqual(proto.Options.Count, poll.GetProperty("options").GetArrayLength());
            Assert.AreEqual(proto.Reactions.Count, poll.GetProperty("reactions").GetProperty("reactions").GetArrayLength());
        }
    }

    /// <summary>Checks the full original termination update and rejects the first timestamp beyond the supported range.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void PollTerminationTimestamp(bool valid)
    {
        const string question = "To be or not to be";
        ulong timestamp = valid ? (ulong)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() : FarFuture;
        var update = new PollTerminateUpdate { Question = question, TargetSentTimestamp = timestamp };
        if (valid)
        {
            var result = ParseJson(() => PollRules.Terminate(update));
            Assert.AreEqual(question, result.GetProperty("question").GetString());
            Assert.AreEqual(timestamp, result.GetProperty("target_sent_timestamp").GetUInt64());
        }
        else
            AssertInvalid(() => PollRules.Terminate(update), $"Timestamp {FarFuture} for 'PollTerminateUpdate.targetSentTimestamp' was too far in the future");
    }

    /// <summary>Checks individual call type, state, direction and start time validation.</summary>
    [TestMethod]
    [DataRow("", null)]
    [DataRow("type", "UNKNOWN_TYPE")]
    [DataRow("state", "UNKNOWN_STATE")]
    [DataRow("direction", "UNKNOWN_DIRECTION")]
    [DataRow("timestamp", "'Call.timestamp' was too far")]
    public void IndividualCallFields(string field, string? error)
    {
        var proto = new IndividualCall
        {
            CallId = 33333,
            Type = field == "type" ? default : IndividualCall.Types.Type.VideoCall,
            State = field == "state" ? default : IndividualCall.Types.State.Accepted,
            Direction = field == "direction" ? default : IndividualCall.Types.Direction.Outgoing,
            StartedCallTimestamp = field == "timestamp" ? FarFuture : CallRecorded,
            Read = true,
        };
        if (error is not null)
            AssertInvalid(() => CallRules.Individual(proto), error);
        else
        {
            var parsed = ParseJson(() => CallRules.Individual(proto));
            Assert.AreEqual(33333UL, parsed.GetProperty("id").GetUInt64());
            Assert.AreEqual("Video", parsed.GetProperty("call_type").GetString());
            Assert.AreEqual("Accepted", parsed.GetProperty("state").GetString());
            Assert.IsTrue(parsed.GetProperty("outgoing").GetBoolean());
            Assert.IsTrue(parsed.GetProperty("read").GetBoolean());
            Assert.AreEqual(CallRecorded, parsed.GetProperty("started_at").GetUInt64());
        }
    }

    /// <summary>Validates recipient types for the group call ringer and starter.</summary>
    [TestMethod]
    [DataRow(false, 0, null)]
    [DataRow(false, 2, null)]
    [DataRow(false, 999, "no record for ringer")]
    [DataRow(false, 4, "is a CallLink, not a contact or self")]
    [DataRow(false, 6, null)]
    [DataRow(false, 7, "ringer RecipientId(7) has no ACI")]
    [DataRow(true, 2, null)]
    [DataRow(true, 999, "call starter RecipientId(999) not found")]
    [DataRow(true, 4, "is a CallLink, not a contact or self")]
    [DataRow(true, 6, null)]
    [DataRow(true, 7, "call starter RecipientId(7) has no ACI")]
    public void GroupCallParticipants(bool starter, int id, string? error)
    {
        var proto = new GroupCall { State = GroupCall.Types.State.Accepted, StartedCallTimestamp = CallRecorded,
            EndedCallTimestamp = CallRecorded + 1000, RingerRecipientId = 2, Read = true };
        if (starter)
            proto.StartedCallRecipientId = (ulong)id;
        else if (id > 0)
            proto.RingerRecipientId = (ulong)id;
        else
            proto.ClearRingerRecipientId();
        var rules = new CallRules(Recipients());
        if (error is not null)
            AssertInvalid(() => rules.Group(proto), error);
        else
        {
            var parsed = ParseJson(() => rules.Group(proto));
            Assert.AreEqual("Accepted", parsed.GetProperty("state").GetString());
            Assert.IsTrue(parsed.GetProperty("read").GetBoolean());
            Assert.AreEqual(CallRecorded, parsed.GetProperty("started_at").GetUInt64());
            Assert.AreEqual(id == 0 ? JsonValueKind.Null : id == 6 ? JsonValueKind.String : JsonValueKind.Object,
                parsed.GetProperty(starter ? "started_call_recipient" : "ringer_recipient").ValueKind);
        }
    }

    /// <summary>Checks group call timing, optional end time and state.</summary>
    [TestMethod]
    [DataRow(0, null)]
    [DataRow(1, null)]
    [DataRow(2, "UNKNOWN_STATE")]
    [DataRow(3, "'GroupCall.startedCallTimestamp' was too far")]
    [DataRow(4, "'GroupCall.endedCallTimestamp' was too far")]
    public void GroupCallFields(int scenario, string? error)
    {
        var proto = new GroupCall
        {
            State = scenario == 2 ? default : GroupCall.Types.State.Accepted,
            StartedCallTimestamp = scenario == 3 ? FarFuture : CallRecorded,
            RingerRecipientId = 2,
            Read = true,
        };
        if (scenario != 1)
            proto.EndedCallTimestamp = scenario == 4 ? FarFuture : CallRecorded + 1000;
        var rules = new CallRules(Recipients());
        if (error is not null)
            AssertInvalid(() => rules.Group(proto), error);
        else
        {
            var parsed = ParseJson(() => rules.Group(proto));
            Assert.AreEqual(JsonValueKind.Null, parsed.GetProperty("id").ValueKind);
            Assert.AreEqual("Accepted", parsed.GetProperty("state").GetString());
            Assert.AreEqual(JsonValueKind.Null, parsed.GetProperty("started_call_recipient").ValueKind);
            Assert.AreEqual(CallContactAci, parsed.GetProperty("ringer_recipient").GetProperty("Contact").GetProperty("aci").GetString());
            Assert.AreEqual(CallRecorded, parsed.GetProperty("started_at").GetUInt64());
            Assert.IsTrue(parsed.GetProperty("read").GetBoolean());
            var end = parsed.GetProperty("ended_at");
            if (scenario == 1)
                Assert.AreEqual(JsonValueKind.Null, end.ValueKind);
            else
                Assert.AreEqual(CallRecorded + 1000, end.GetUInt64());
        }
    }

    /// <summary>Accepts only call-link recipients for ad hoc calls and checks their state and time.</summary>
    [TestMethod]
    [DataRow(4, "valid", null)]
    [DataRow(4, "state", "UNKNOWN_STATE")]
    [DataRow(999, "valid", "no record for ad-hoc")]
    [DataRow(2, "valid", "is not a call link")]
    [DataRow(6, "valid", "is not a call link")]
    [DataRow(4, "time", "'AdHocCall.startedCallTimestamp' was too far")]
    public void AdHocCallFields(int recipient, string scenario, string? error)
    {
        var proto = new AdHocCall
        {
            CallId = 888888,
            RecipientId = (ulong)recipient,
            State = scenario == "state" ? default : AdHocCall.Types.State.Generic,
            CallTimestamp = scenario == "time" ? FarFuture : CallRecorded,
        };
        var rules = new CallRules(Recipients());
        if (error is not null)
            AssertInvalid(() => rules.AdHoc(proto), error);
        else
        {
            var parsed = ParseJson(() => rules.AdHoc(proto));
            Assert.AreEqual(888888UL, parsed.GetProperty("id").GetUInt64());
            Assert.AreEqual(CallRecorded, parsed.GetProperty("timestamp").GetUInt64());
            Assert.AreEqual(CallLinkKeyHex, parsed.GetProperty("recipient").GetProperty("CallLink").GetProperty("root_key").GetString());
        }
    }

    /// <summary>Checks call link key sizes, restriction fallbacks and expiration.</summary>
    [TestMethod]
    [DataRow("valid", null)]
    [DataRow("root key", "expected at least 16-byte root key")]
    [DataRow("empty admin key", "admin key was present but empty")]
    [DataRow("no admin key", null)]
    [DataRow("unknown restriction", null)]
    [DataRow("future restriction", null)]
    [DataRow("expiration", "'CallLink.expirationMs' was too far")]
    public void CallLinkFields(string scenario, string? error)
    {
        CallLink link = MakeCallLink();
        switch (scenario)
        {
            case "root key": link.RootKey = ByteString.CopyFrom([123]); break;
            case "empty admin key": link.AdminKey = ByteString.Empty; break;
            case "no admin key": link.ClearAdminKey(); break;
            case "unknown restriction": link.Restrictions = default; break;
            case "future restriction": link.Restrictions = (CallLink.Types.Restrictions)1000; break;
            case "expiration": link.ExpirationMs = FarFuture; break;
        }
        var rules = new RecipientRules();
        JsonElement Parse()
        {
            rules.Add(new Recipient { Id = 1, CallLink = link });
            return JsonSerializer.SerializeToElement(rules.Find(1)!.Comparable).GetProperty("CallLink");
        }
        if (error is not null)
            AssertInvalid(() => Parse(), error);
        else
        {
            JsonElement parsed = Parse();
            Assert.AreEqual(CallRecorded, parsed.GetProperty("expiration").GetUInt64());
            Assert.AreEqual(CallLinkKeyHex, parsed.GetProperty("root_key").GetString());
            Assert.AreEqual("", parsed.GetProperty("name").GetString());
            Assert.AreEqual(scenario != "no admin key", parsed.TryGetProperty("admin_key", out var admin));
            if (scenario != "no admin key")
                Assert.AreEqual("41", admin.GetString());
            Assert.AreEqual(scenario is "unknown restriction" or "future restriction" ? "UNKNOWN" : "NONE",
                parsed.GetProperty("restrictions").GetString());
        }
    }

    private static Poll MakePoll()
    {
        var poll = new Poll { Question = "To be or not to be?", AllowMultiple = true };
        foreach (string option in new[] { "that", "is", "the", "question" })
            poll.Options.Add(new Option { Option = option, Votes = { new Option.Types.PollVote { VoterId = 1, VoteCount = 42 } } });
        poll.Reactions.Add(new Reaction { AuthorId = 1, Emoji = "📲", SentTimestamp = CallRecorded, SortOrder = 3 });
        return poll;
    }

    private static PollRules MakePollRules()
    {
        var recipients = Recipients();
        return new PollRules(recipients, new MessageRules(recipients));
    }

    private static RecipientRules Recipients()
    {
        var recipients = new RecipientRules();
        recipients.Add(new Recipient { Id = 1, Self = new Self() });
        recipients.Add(new Recipient { Id = 2, Contact = new Contact
            { Aci = ByteString.CopyFrom(new Guid(CallContactAci).ToByteArray(bigEndian: true)), Registered = new() } });
        recipients.Add(new Recipient { Id = 3, Group = new Group { MasterKey = ByteString.CopyFrom(new byte[32]), Snapshot = new() } });
        recipients.Add(new Recipient { Id = 4, CallLink = MakeCallLink() });
        recipients.Add(new Recipient { Id = 5, ReleaseNotes = new ReleaseNotes() });
        recipients.Add(new Recipient { Id = 6, DeletedContact = new DeletedContact() });
        recipients.Add(new Recipient { Id = 7, Contact = new Contact { Pni = ByteString.CopyFrom(new byte[16]), E164 = 18005550101, Registered = new() } });
        return recipients;
    }

    private static CallLink MakeCallLink() => new()
    {
        RootKey = ByteString.CopyFromUtf8("RRRRRRRRRRRRRRRR"), AdminKey = ByteString.CopyFromUtf8("A"),
        Restrictions = CallLink.Types.Restrictions.None, ExpirationMs = CallRecorded,
    };

    private static JsonElement ParseJson(Func<object> parse) => JsonSerializer.SerializeToElement(parse());

    private static BackupException AssertInvalid(Func<object> parse, string message)
    {
        var error = Assert.ThrowsExactly<BackupException>(() => parse());
        Assert.AreEqual(BackupError.BackupValidation, error.Error);
        StringAssert.Contains(error.Message.ToLower(CultureInfo.InvariantCulture), message.ToLower(CultureInfo.InvariantCulture));
        return error;
    }
}
