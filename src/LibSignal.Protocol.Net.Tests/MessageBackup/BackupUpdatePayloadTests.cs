// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup/chat/{update_message,group,pinned,standard_message,voice_message,
// view_once_message,story_reply,admin_deleted}.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using Google.Protobuf;
using LibSignal.MessageBackup.Backup;
using LibSignal.MessageBackup.Proto;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PinDetails = LibSignal.MessageBackup.Proto.ChatItem.Types.PinDetails;
using UpdateType = LibSignal.MessageBackup.Proto.SimpleChatUpdate.Types.Type;

namespace LibSignal.MessageBackup.Tests;

/// <summary>Exercises backup update and message payload conversion with recipient references.</summary>
[TestClass]
public sealed partial class BackupUpdatePayloadTests
{
    private static readonly ByteString GroupUpdateAci = ByteString.CopyFrom(Convert.FromHexString("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
    private static readonly ByteString GroupUpdatePni = ByteString.CopyFrom(Convert.FromHexString("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"));
    private static readonly ByteString GroupUpdatePniServiceId = ByteString.CopyFrom([1, .. GroupUpdatePni.Span]);
    private const string GroupUpdateAciString = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
    private const ulong Recorded = 1_715_636_551_000;
    private const ulong TooLate = 8_640_000_000_000_001;

    /// <summary>Enumerates valid and malformed chat update variants.</summary>
    public static IEnumerable<(ChatUpdateMessage Update, string? Error)> UpdateCases()
    {
        yield return (new(), "ChatUpdateMessage.update is a oneof but is empty");
        yield return (new() { SimpleUpdate = new() { Type = UpdateType.IdentityVerified } }, null);
        yield return (new() { ExpirationTimerChange = new() }, null);
        yield return (new() { ProfileChange = new() }, "must have both a previousName and a newName");
        yield return (new() { ProfileChange = new() { PreviousName = "Kon" } }, "must have both a previousName and a newName");
        yield return (new() { ProfileChange = new() { NewName = "Bak" } }, "must have both a previousName and a newName");
        yield return (new() { ProfileChange = new() { PreviousName = "Kon", NewName = "Bak" } }, null);
        yield return (new() { ThreadMerge = new() }, "invalid e164");
        yield return (new() { SessionSwitchover = new() }, "invalid e164");
        yield return (new() { LearnedProfileChange = new() }, "no e164 or name");
        yield return (new() { PinMessage = new() }, "author id is not present");
        yield return (new() { PinMessage = new() { AuthorId = 1, TargetSentTimestamp = Recorded } }, null);
        yield return (new() { PollTerminate = new() { Question = "To be or not to be", TargetSentTimestamp = Recorded } }, null);
        yield return (new()
        {
            IndividualCall = new IndividualCall
            {
                Type = IndividualCall.Types.Type.VideoCall, Direction = IndividualCall.Types.Direction.Outgoing,
                State = IndividualCall.Types.State.Accepted, StartedCallTimestamp = Recorded,
            },
        }, null);
        yield return (new() { GroupCall = new() { State = GroupCall.Types.State.Accepted, StartedCallRecipientId = 2, RingerRecipientId = 2 } }, null);
        yield return (new() { GroupCall = new() { State = GroupCall.Types.State.Accepted, RingerRecipientId = 2 } }, null);
        yield return (new() { GroupCall = new() { State = GroupCall.Types.State.Accepted, StartedCallRecipientId = 99 } }, "call starter RecipientId(99) not found");
    }

    /// <summary>Converts each chat update or reports its specific validation error.</summary>
    [TestMethod]
    [DynamicData(nameof(UpdateCases))]
    public void UpdateVariants(ChatUpdateMessage update, string? error) => Check(() => new UpdateRules(Recipients()).Parse(update), error);

    /// <summary>Allows session switchover updates from self and rejects those from Release Notes.</summary>
    [TestMethod]
    [DataRow(1, null)]
    [DataRow(5, "session switchover from release notes")]
    public void SessionSwitchoverAuthor(int author, string? error)
    {
        var update = new ChatUpdateMessage { SessionSwitchover = new() { E164 = 1234567890 } };
        var recipients = Recipients();
        _ = new UpdateRules(recipients).Parse(update);
        Check(() =>
        {
            UpdateRules.Author(update, recipients.Find((ulong)author)!);
            return update;
        }, error);
    }

    /// <summary>Accepts block state updates in all chat destination kinds.</summary>
    [TestMethod]
    [DataRow(UpdateType.Blocked, 1)]
    [DataRow(UpdateType.Blocked, 2)]
    [DataRow(UpdateType.Blocked, 3)]
    [DataRow(UpdateType.Blocked, 5)]
    [DataRow(UpdateType.Blocked, 7)]
    [DataRow(UpdateType.Unblocked, 1)]
    [DataRow(UpdateType.Unblocked, 2)]
    [DataRow(UpdateType.Unblocked, 3)]
    [DataRow(UpdateType.Unblocked, 5)]
    [DataRow(UpdateType.Unblocked, 7)]
    public void BlockUpdateDestination(UpdateType type, int destination)
    {
        var update = new ChatUpdateMessage { SimpleUpdate = new SimpleChatUpdate { Type = type } };
        var recipients = Recipients();
        _ = new UpdateRules(recipients).Parse(update);
        UpdateRules.Destination(update, recipients.Find((ulong)destination)!);
    }

    /// <summary>Checks presence and encoding of inviter and updater account IDs.</summary>
    [TestMethod]
    [DataRow(false, false, null)]
    [DataRow(false, true, null)]
    [DataRow(true, true, null)]
    [DataRow(true, false, "inviter ACI is present but hadOpenInvitation is false")]
    public void GroupUpdateInviter(bool inviter, bool openInvitation, string? error)
    {
        var update = new GroupMemberAddedUpdate { NewMemberAci = GroupUpdateAci, HadOpenInvitation = openInvitation };
        if (inviter)
            update.InviterAci = GroupUpdateAci;
        if (error is not null)
        {
            var failure = Assert.ThrowsExactly<BackupException>(() => GroupUpdateRules.ConvertUpdate(update));
            Assert.AreEqual("group update: GroupMemberAddedUpdate.inviterAci: " + error, failure.Message);
            return;
        }
        var result = JsonSerializer.SerializeToElement(GroupUpdateRules.ConvertUpdate(update)).GetProperty(nameof(GroupMemberAddedUpdate));
        Assert.AreEqual(GroupUpdateAciString, result.GetProperty("newMemberAci").GetString());
        Assert.AreEqual(inviter ? GroupUpdateAciString : null, result.GetProperty("inviterAci").GetString());
        Assert.AreEqual(openInvitation, result.GetProperty("hadOpenInvitation").GetBoolean());
    }

    /// <summary>Distinguishes an omitted updater from an empty or valid encoded updater.</summary>
    [TestMethod]
    [DataRow(-1, null)]
    [DataRow(16, null)]
    [DataRow(0, "GroupTerminateChangeUpdate.updaterAci: invalid ACI")]
    [DataRow(17, "GroupTerminateChangeUpdate.updaterAci: invalid ACI")]
    public void GroupUpdateAccountId(int length, string? error)
    {
        var update = new GroupTerminateChangeUpdate();
        if (length >= 0)
            update.UpdaterAci = length == 16 ? GroupUpdateAci : ByteString.CopyFrom(new byte[length]);
        if (error is not null)
        {
            var failure = Assert.ThrowsExactly<BackupException>(() => GroupUpdateRules.ConvertUpdate(update));
            Assert.AreEqual("group update: " + error, failure.Message);
            return;
        }
        var result = JsonSerializer.SerializeToElement(GroupUpdateRules.ConvertUpdate(update)).GetProperty(nameof(GroupTerminateChangeUpdate));
        Assert.AreEqual(length == 16 ? GroupUpdateAciString : null, result.GetProperty("updaterAci").GetString());
        Assert.IsFalse(result.GetProperty("deleteData").GetBoolean());
    }

    /// <summary>Checks group update access levels, required counts and nested invitee identifiers.</summary>
    [TestMethod]
    [DataRow("unrestricted value", null)]
    [DataRow("zero count", "count must be nonzero")]
    [DataRow("positive count", null)]
    [DataRow("unknown access", "accessLevel is UNKNOWN")]
    [DataRow("unsatisfiable access", "accessLevel is UNSATISFIABLE")]
    [DataRow("member access", null)]
    [DataRow("empty invitees", "count must be nonzero")]
    [DataRow("invalid invitee ACI", "invitee has invalid ACI for invitee")]
    [DataRow("invalid invitee PNI", "invitee has invalid PNI for invitee")]
    [DataRow("valid invitee", null)]
    [DataRow("valid service ID", null)]
    [DataRow("invalid service ID", "invalid binary service ID")]
    [DataRow("required ACI", null)]
    [DataRow("empty required ACI", "invalid ACI")]
    [DataRow("required PNI", "invalid ACI")]
    [DataRow("optional ACI", null)]
    [DataRow("absent optional ACI", null)]
    [DataRow("empty optional ACI", "invalid ACI")]
    [DataRow("optional PNI", "invalid ACI")]
    public void GroupUpdateFields(string scenario, string? error)
    {
        IMessage update = scenario switch
        {
            "unrestricted value" => new GroupExpirationTimerUpdate { ExpiresInMs = 123 },
            "zero count" => new GroupUnknownInviteeUpdate(),
            "positive count" => new GroupUnknownInviteeUpdate { InviteeCount = 123 },
            "unknown access" => new GroupMembershipAccessLevelChangeUpdate(),
            "unsatisfiable access" => new GroupMembershipAccessLevelChangeUpdate { AccessLevel = GroupV2AccessLevel.Unsatisfiable },
            "member access" => new GroupMembershipAccessLevelChangeUpdate { AccessLevel = GroupV2AccessLevel.Member },
            "valid service ID" => new SelfInvitedOtherUserToGroupUpdate { InviteeServiceId = GroupUpdateAci },
            "invalid service ID" => new SelfInvitedOtherUserToGroupUpdate { InviteeServiceId = ByteString.Empty },
            "required ACI" => new GroupMemberLeftUpdate { Aci = GroupUpdateAci },
            "empty required ACI" => new GroupMemberLeftUpdate(),
            "required PNI" => new GroupMemberLeftUpdate { Aci = GroupUpdatePniServiceId },
            "optional ACI" => new SelfInvitedToGroupUpdate { InviterAci = GroupUpdateAci },
            "absent optional ACI" => new SelfInvitedToGroupUpdate(),
            "empty optional ACI" => new SelfInvitedToGroupUpdate { InviterAci = ByteString.Empty },
            "optional PNI" => new SelfInvitedToGroupUpdate { InviterAci = GroupUpdatePniServiceId },
            "empty invitees" => new GroupInvitationRevokedUpdate(),
            "invalid invitee ACI" => new GroupInvitationRevokedUpdate
            {
                Invitees = { new GroupInvitationRevokedUpdate.Types.Invitee { InviteeAci = ByteString.Empty } },
            },
            "invalid invitee PNI" => new GroupInvitationRevokedUpdate
            {
                Invitees = { new GroupInvitationRevokedUpdate.Types.Invitee { InviteePni = GroupUpdatePniServiceId } },
            },
            "valid invitee" => new GroupInvitationRevokedUpdate
            {
                Invitees = { new GroupInvitationRevokedUpdate.Types.Invitee(), new GroupInvitationRevokedUpdate.Types.Invitee
                    { InviterAci = GroupUpdateAci, InviteePni = GroupUpdatePni } },
            },
            _ => throw new ArgumentOutOfRangeException(nameof(scenario)),
        };
        if (error is not null)
        {
            var failure = Assert.ThrowsExactly<BackupException>(() => GroupUpdateRules.ConvertUpdate(update));
            Assert.AreEqual(BackupError.BackupValidation, failure.Error);
            StringAssert.EndsWith(failure.Message, ": " + error);
            return;
        }
        var result = JsonSerializer.SerializeToElement(GroupUpdateRules.ConvertUpdate(update)).GetProperty(update.Descriptor.Name);
        switch (scenario)
        {
            case "unrestricted value": Assert.AreEqual(123UL, result.GetProperty("expiresInMs").GetUInt64()); break;
            case "positive count": Assert.AreEqual(123u, result.GetProperty("inviteeCount").GetUInt32()); break;
            case "member access": Assert.AreEqual("Member", result.GetProperty("accessLevel").GetString()); break;
            case "valid service ID": Assert.AreEqual(GroupUpdateAciString, result.GetProperty("inviteeServiceId").GetString()); break;
            case "required ACI": Assert.AreEqual(GroupUpdateAciString, result.GetProperty("aci").GetString()); break;
            case "optional ACI": Assert.AreEqual(GroupUpdateAciString, result.GetProperty("inviterAci").GetString()); break;
            case "absent optional ACI": Assert.AreEqual(JsonValueKind.Null, result.GetProperty("inviterAci").ValueKind); break;
            case "valid invitee":
                var invitees = result.GetProperty("invitees");
                Assert.AreEqual(2, invitees.GetArrayLength());
                Assert.AreEqual(JsonValueKind.Null, invitees[0].GetProperty("inviter").ValueKind);
                Assert.AreEqual(JsonValueKind.Null, invitees[0].GetProperty("invitee_aci").ValueKind);
                Assert.AreEqual(JsonValueKind.Null, invitees[0].GetProperty("invitee_pni").ValueKind);
                Assert.AreEqual(GroupUpdateAciString, invitees[1].GetProperty("inviter").GetString());
                Assert.AreEqual(JsonValueKind.Null, invitees[1].GetProperty("invitee_aci").ValueKind);
                Assert.AreEqual("PNI:bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", invitees[1].GetProperty("invitee_pni").GetString());
                break;
        }
    }

    /// <summary>Reports the exact group update field and reason for an empty inviter ACI.</summary>
    [TestMethod]
    public void OriginalGroupInvitationRevokedError()
    {
        var update = new GroupInvitationRevokedUpdate
        {
            Invitees = { new GroupInvitationRevokedUpdate.Types.Invitee { InviterAci = ByteString.Empty } },
        };
        var failure = Assert.ThrowsExactly<BackupException>(() => GroupUpdateRules.ConvertUpdate(update));
        Assert.AreEqual(BackupError.BackupValidation, failure.Error);
        Assert.AreEqual("group update: GroupInvitationRevokedUpdate.invitees: invitee has invalid inviter ACI", failure.Message);
    }

    /// <summary>Checks pin update authors and target timestamps.</summary>
    [TestMethod]
    [DataRow(1, false, null)]
    [DataRow(2, false, null)]
    [DataRow(1, true, "'PinMessageUpdate.targetSentTimestamp' was too far")]
    [DataRow(99, false, "author id is not present")]
    [DataRow(3, false, "author id is not self nor an existing contact")]
    [DataRow(4, false, "author id is not self nor an existing contact")]
    [DataRow(5, false, "author id is not self nor an existing contact")]
    [DataRow(6, false, "author id is not self nor an existing contact")]
    public void PinUpdate(int author, bool badTime, string? error)
    {
        var recipients = Recipients();
        var update = new ChatUpdateMessage
        {
            PinMessage = new PinMessageUpdate { AuthorId = (ulong)author, TargetSentTimestamp = badTime ? TooLate : ReferenceTimestamp },
        };
        var rules = new UpdateRules(recipients);
        if (error is not null)
        {
            Check(() => rules.Parse(update), error);
            return;
        }
        var result = JsonSerializer.SerializeToElement(rules.Parse(update)).GetProperty("Update").GetProperty("PinMessage");
        Assert.AreEqual(ReferenceTimestamp, result.GetProperty("target_sent_timestamp").GetUInt64());
        Assert.AreEqual(JsonSerializer.Serialize(recipients.Find((ulong)author)!.Comparable), result.GetProperty("author").GetRawText());
    }

    /// <summary>Checks the allowed pin expiry and date range permutations.</summary>
    [TestMethod]
    [DataRow("expires", null)]
    [DataRow("concrete expiry", null)]
    [DataRow("never expires", null)]
    [DataRow("missing expiry", "pin expiration is not set")]
    [DataRow("false never expires", "pin expiration is not set")]
    [DataRow("invalid pin time", "'PinDetails.pinAtTimestamp' was too far")]
    [DataRow("invalid expiry time", "'PinDetails.pinExpiry.pinExpiresAtTimestamp' was too far")]
    [DataRow("expiry precedes pin", "pin message expires before it is pinned")]
    public void PinExpiry(string scenario, string? error)
    {
        var pin = new PinDetails { PinnedAtTimestamp = ReferenceTimestamp };
        switch (scenario)
        {
            case "never expires": pin.PinnedAtTimestamp = 0; pin.PinNeverExpires = true; break;
            case "concrete expiry": pin.PinnedAtTimestamp = 0; pin.PinExpiresAtTimestamp = 42; break;
            case "false never expires": pin.PinNeverExpires = false; break;
            case "missing expiry": break;
            case "invalid pin time": pin.PinnedAtTimestamp = TooLate; pin.PinExpiresAtTimestamp = ReferenceTimestamp + 1; break;
            case "invalid expiry time": pin.PinExpiresAtTimestamp = TooLate; break;
            case "expiry precedes pin": pin.PinnedAtTimestamp = TooLate - 1; pin.PinExpiresAtTimestamp = TooLate - 2; break;
            default: pin.PinExpiresAtTimestamp = ReferenceTimestamp + 1; break;
        }
        if (error is not null)
        {
            Check(() => UpdateRules.PinDetails(pin), error);
            return;
        }
        var result = JsonSerializer.SerializeToElement(UpdateRules.PinDetails(pin));
        Assert.AreEqual(scenario == "expires" ? ReferenceTimestamp : 0UL, result.GetProperty("pinned_at").GetUInt64());
        var expiry = result.GetProperty("expires");
        if (scenario == "never expires")
            Assert.AreEqual("Never", expiry.GetString());
        else
            Assert.AreEqual(scenario == "concrete expiry" ? 42UL : ReferenceTimestamp + 1, expiry.GetProperty("At").GetUInt64());
    }

    /// <summary>Accepts or rejects admin deletion according to the referenced recipient kind.</summary>
    [TestMethod]
    [DataRow(1, null)]
    [DataRow(2, null)]
    [DataRow(3, "admin id is not self nor contact")]
    [DataRow(4, "admin id is not self nor contact")]
    [DataRow(5, "admin id is not self nor contact")]
    [DataRow(6, null)]
    [DataRow(99, "unknown admin id")]
    public void AdminDeleted(int recipient, string? error)
    {
        var rules = new MessageRules(Recipients());
        object Parse() => rules.AdminDeleted(new AdminDeletedMessage { AdminId = (ulong)recipient });
        if (error is not null)
        {
            string separator = recipient == 99 ? " " : ": ";
            Check(Parse, $"{error}{separator}RecipientId({recipient})");
            return;
        }

        var actual = JsonSerializer.SerializeToElement(Parse()).GetProperty("AdminDeleted");
        var admin = actual.GetProperty("admin");
        if (recipient == 1)
        {
            Assert.AreEqual(JsonValueKind.Null, admin.GetProperty("Self_").GetProperty("avatar_color").ValueKind);
            Assert.AreEqual(JsonValueKind.Null, actual.GetProperty("_limit_construction_to_module").ValueKind);
        }
        else if (recipient == 2)
            Assert.AreEqual("00000000-0000-0000-0000-000000000000", admin.GetProperty("Contact").GetProperty("aci").GetString());
        else
            Assert.AreEqual("DeletedContact", admin.GetString());
    }

    /// <summary>Checks inline text, attachment and long text combinations.</summary>
    [TestMethod]
    [DataRow(true, true, 17, null)]
    [DataRow(true, false, 0, null)]
    [DataRow(false, true, 17, null)]
    [DataRow(true, true, 0, "has longText but no body text")]
    [DataRow(true, true, 2048, null)]
    [DataRow(true, true, 2049, "body was 2049 bytes")]
    [DataRow(false, false, 0, "has neither text nor attachments")]
    public void StandardMessageFields(bool attachment, bool longText, int textLength, string? error)
    {
        var message = new StandardMessage { Quote = MakeQuote(), Reactions = { MakeReaction() } };
        if (attachment)
            message.Attachments.Add(MakeAttachment());
        if (longText)
            message.LongText = new FilePointer { LocatorInfo = new() };
        if (textLength != 0)
        {
            message.Text = MakeText();
            if (textLength != 17)
                message.Text.Body = new string('x', textLength);
        }
        object Parse() => new MessageRules(Recipients()).Standard(message);
        if (error is not null)
        {
            Check(Parse, error);
            return;
        }

        var result = JsonSerializer.SerializeToElement(Parse()).GetProperty("Standard");
        AssertReactions(result, 1);
        AssertQuote(result.GetProperty("quote"));
        Assert.AreEqual(0, result.GetProperty("link_previews").GetArrayLength());
        var inline = result.GetProperty("text");
        if (message.Text is null)
            Assert.AreEqual(JsonValueKind.Null, inline.ValueKind);
        else
            AssertText(inline, message.Text.Body);
        var files = result.GetProperty("attachments");
        Assert.AreEqual(attachment ? 1 : 0, files.GetArrayLength());
        if (attachment)
            AssertAttachment(files[0], "NONE");
        AssertMinimalPointer(result.GetProperty("long_text"), longText);
    }

    /// <summary>Checks presence and validation of attachments and reactions for view-once messages.</summary>
    [TestMethod]
    [DataRow("valid", null)]
    [DataRow("no reactions", null)]
    [DataRow("invalid reaction", "\"emoji\" is an empty string")]
    [DataRow("already viewed", null)]
    [DataRow("invalid attachment", "missing file pointer")]
    public void ViewOnceMessageFields(string scenario, string? error)
    {
        var message = new ViewOnceMessage { Attachment = MakeAttachment(), Reactions = { MakeReaction() } };
        switch (scenario)
        {
            case "no reactions": message.Reactions.Clear(); break;
            case "invalid reaction": message.Reactions.Add(new Reaction()); break;
            case "already viewed": message.Attachment = null; break;
            case "invalid attachment": message.Attachment = new MessageAttachment(); break;
        }
        object Parse() => new MessageRules(Recipients()).ViewOnce(message);
        if (error is not null)
        {
            Check(Parse, error);
            return;
        }
        var result = JsonSerializer.SerializeToElement(Parse()).GetProperty("ViewOnce");
        AssertReactions(result, message.Reactions.Count);
        var attachment = result.GetProperty("attachment");
        if (message.Attachment is null)
            Assert.AreEqual(JsonValueKind.Null, attachment.ValueKind);
        else
            AssertAttachment(attachment, "NONE");
    }

    /// <summary>Validates text and emoji story reply variants along with attachments and reactions.</summary>
    [TestMethod]
    [DataRow("valid", null)]
    [DataRow("missing reply", "has neither textReply nor emoji")]
    [DataRow("empty text", "reply text is missing")]
    [DataRow("invalid text", "mention")]
    [DataRow("long text", null)]
    [DataRow("invalid long text", "FilePointer.locatorInfo is missing")]
    [DataRow("long text with long body", "body was 4000 bytes")]
    [DataRow("empty emoji", "reply emoji is missing")]
    [DataRow("valid emoji", null)]
    [DataRow("no reactions", null)]
    [DataRow("invalid reaction", "\"emoji\" is an empty string")]
    public void StoryReplyFields(string scenario, string? error)
    {
        var message = new DirectStoryReplyMessage
        {
            TextReply = new() { Text = MakeText() },
            Reactions = { MakeReaction() },
        };
        switch (scenario)
        {
            case "missing reply": message.ClearReply(); break;
            case "empty text": message.TextReply.Text = null; break;
            case "invalid text": message.TextReply.Text.BodyRanges.Add(new BodyRange { MentionAci = ByteString.Empty }); break;
            case "long text": message.TextReply.LongText = BackupFixtures.FilePointer(); break;
            case "invalid long text": message.TextReply.LongText = new FilePointer(); break;
            case "long text with long body":
                message.TextReply.LongText = BackupFixtures.FilePointer();
                message.TextReply.Text.Body = string.Concat(Enumerable.Repeat("long", 1000));
                break;
            case "empty emoji": message.Emoji = ""; break;
            case "valid emoji": message.Emoji = "x"; break;
            case "no reactions": message.Reactions.Clear(); break;
            case "invalid reaction": message.Reactions.Add(new Reaction()); break;
        }
        object Parse() => new MessageRules(Recipients()).StoryReply(message);
        if (error is not null)
        {
            Check(Parse, error);
            return;
        }
        var result = JsonSerializer.SerializeToElement(Parse()).GetProperty("DirectStoryReply");
        AssertReactions(result, message.Reactions.Count);
        var content = result.GetProperty("content");
        if (scenario == "valid emoji")
            Assert.AreEqual("x", content.GetProperty("Emoji").GetString());
        else
        {
            var text = content.GetProperty("Text");
            AssertText(text.GetProperty("body"), "test message text");
            var longText = text.GetProperty("long_text");
            if (scenario == "long text")
            {
                Assert.AreEqual("image/jpeg", longText.GetProperty("content_type").GetString());
                Assert.AreEqual("test.jpg", longText.GetProperty("file_name").GetString());
                Assert.AreEqual("1234", longText.GetProperty("incremental_mac").GetString());
                Assert.AreEqual(16U, longText.GetProperty("incremental_mac_chunk_size").GetUInt32());
                Assert.AreEqual("Invalid", longText.GetProperty("locator_info").GetString());
            }
            else
                Assert.AreEqual(JsonValueKind.Null, longText.ValueKind);
        }
    }

    /// <summary>Checks voice attachment count, quote presence and reactions.</summary>
    [TestMethod]
    [DataRow("valid", null)]
    [DataRow("no reactions", null)]
    [DataRow("invalid reaction", "\"emoji\" is an empty string")]
    [DataRow("no quote", null)]
    [DataRow("no attachments", "has 0 attachments")]
    [DataRow("extra attachment", "has 2 attachments")]
    public void VoiceMessageFields(string scenario, string? error)
    {
        var attachment = MakeAttachment();
        attachment.Flag = MessageAttachment.Types.Flag.VoiceMessage;
        var message = new StandardMessage
        {
            Attachments = { attachment }, Reactions = { MakeReaction() },
            Quote = MakeQuote(),
        };
        switch (scenario)
        {
            case "no reactions": message.Reactions.Clear(); break;
            case "invalid reaction": message.Reactions.Add(new Reaction()); break;
            case "no quote": message.Quote = null; break;
            case "no attachments": message.Attachments.Clear(); break;
            case "extra attachment": message.Attachments.Add(new MessageAttachment()); break;
        }
        object Parse() => new MessageRules(Recipients()).Voice(message);
        if (error is not null)
        {
            Check(Parse, error);
            return;
        }
        var result = JsonSerializer.SerializeToElement(Parse()).GetProperty("Voice");
        AssertReactions(result, message.Reactions.Count);
        AssertAttachment(result.GetProperty("attachment"), "VOICE_MESSAGE");
        if (message.Quote is null)
            Assert.AreEqual(JsonValueKind.Null, result.GetProperty("quote").ValueKind);
        else
            AssertQuote(result.GetProperty("quote"));
    }

    private static Text MakeText() => new()
    {
        Body = "test message text",
        BodyRanges = { new BodyRange { Start = 2, Length = 5, Style = BodyRange.Types.Style.Monospace } },
    };

    private static Quote MakeQuote() => new()
    {
        AuthorId = 1, TargetSentTimestamp = ReferenceTimestamp, Type = Quote.Types.Type.Normal, Text = MakeText(),
        Attachments =
        {
            new Quote.Types.QuotedAttachment { ContentType = "video/mpeg", FileName = "test.mpg", Thumbnail = MakeAttachment() },
        },
    };

    private static MessageAttachment MakeAttachment() => new()
    {
        ClientUuid = ByteString.CopyFrom(Convert.FromHexString("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")),
        Pointer = new FilePointer { LocatorInfo = new() },
    };

    private static Reaction MakeReaction() => new() { AuthorId = 1, Emoji = "📲", SortOrder = 3, SentTimestamp = ReferenceTimestamp };

    private static void AssertText(JsonElement value, string expectedText)
    {
        Assert.AreEqual(expectedText, value.GetProperty("text").GetString());
        var ranges = value.GetProperty("ranges");
        Assert.AreEqual(1, ranges.GetArrayLength());
        Assert.AreEqual(2U, ranges[0].GetProperty("start").GetUInt32());
        Assert.AreEqual(5U, ranges[0].GetProperty("length").GetUInt32());
        Assert.AreEqual("MONOSPACE", ranges[0].GetProperty("effect").GetProperty("Style").GetString());
    }

    private static void AssertReactions(JsonElement value, int expectedCount)
    {
        var reactions = value.GetProperty("reactions").GetProperty("reactions");
        Assert.AreEqual(expectedCount, reactions.GetArrayLength());
        if (expectedCount == 0)
            return;
        var reaction = reactions[0];
        Assert.AreEqual("📲", reaction.GetProperty("emoji").GetString());
        Assert.AreEqual(ReferenceTimestamp, reaction.GetProperty("sent_timestamp").GetUInt64());
        Assert.AreEqual(JsonValueKind.Null, reaction.GetProperty("author").GetProperty("Self_").GetProperty("avatar_color").ValueKind);
    }

    private static void AssertQuote(JsonElement value)
    {
        Assert.AreEqual("Normal", value.GetProperty("quote_type").GetString());
        Assert.AreEqual(ReferenceTimestamp, value.GetProperty("target_sent_timestamp").GetUInt64());
        Assert.AreEqual(JsonValueKind.Null, value.GetProperty("author").GetProperty("Self_").GetProperty("avatar_color").ValueKind);
        Assert.AreEqual(JsonValueKind.Null, value.GetProperty("private_reply").ValueKind);
        AssertText(value.GetProperty("text"), "test message text");
        var attachments = value.GetProperty("attachments");
        Assert.AreEqual(1, attachments.GetArrayLength());
        Assert.AreEqual("video/mpeg", attachments[0].GetProperty("content_type").GetString());
        Assert.AreEqual("test.mpg", attachments[0].GetProperty("file_name").GetString());
        AssertAttachment(attachments[0].GetProperty("thumbnail"), "NONE");
    }

    private static void AssertAttachment(JsonElement value, string flag)
    {
        Assert.AreEqual(flag, value.GetProperty("flag").GetString());
        Assert.AreEqual(new Guid("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"), value.GetProperty("client_uuid").GetGuid());
        AssertMinimalPointer(value.GetProperty("pointer"), true);
    }

    private static void AssertMinimalPointer(JsonElement value, bool present)
    {
        if (!present)
        {
            Assert.AreEqual(JsonValueKind.Null, value.ValueKind);
            return;
        }
        Assert.AreEqual("Invalid", value.GetProperty("locator_info").GetString());
        foreach (var field in value.EnumerateObject())
            if (field.Name != "locator_info")
                Assert.AreEqual(JsonValueKind.Null, field.Value.ValueKind, field.Name);
    }

    private static RecipientRules Recipients()
    {
        var recipients = new RecipientRules();
        recipients.Add(new Recipient { Id = 1, Self = new Self() });
        recipients.Add(new Recipient { Id = 2, Contact = new Contact { Aci = ByteString.CopyFrom(new byte[16]), Registered = new() } });
        recipients.Add(new Recipient { Id = 3, Group = new Group { MasterKey = ByteString.CopyFrom(new byte[32]), Snapshot = new() } });
        recipients.Add(new Recipient { Id = 4, CallLink = new CallLink { RootKey = ByteString.CopyFrom(new byte[16]), ExpirationMs = Recorded } });
        recipients.Add(new Recipient { Id = 5, ReleaseNotes = new ReleaseNotes() });
        recipients.Add(new Recipient { Id = 6, DeletedContact = new DeletedContact() });
        recipients.Add(new Recipient { Id = 7, Contact = new Contact { E164 = 18005550101, Registered = new() } });
        return recipients;
    }

    private static void Check(Func<object> parse, string? expected)
    {
        if (expected is null)
            Assert.AreEqual(JsonValueKind.Object, JsonSerializer.SerializeToElement(parse()).ValueKind);
        else
        {
            BackupException error = Assert.ThrowsExactly<BackupException>(() => parse());
            Assert.AreEqual(BackupError.BackupValidation, error.Error);
            Assert.IsTrue(error.Message.Contains(expected, StringComparison.OrdinalIgnoreCase), error.Message);
        }
    }
}
