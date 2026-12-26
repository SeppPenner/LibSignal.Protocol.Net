// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup/recipient.rs and rust/message-backup/src/backup/recipient/group{,/members}.rs
// (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using Google.Protobuf;
using Google.Protobuf.Collections;
using LibSignal.Core;
using LibSignal.MessageBackup.Backup;
using LibSignal.MessageBackup.Proto;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Data = LibSignal.MessageBackup.Proto.Group.Types;
using Access = LibSignal.MessageBackup.Proto.Group.Types.AccessControl.Types.AccessRequired;
using Role = LibSignal.MessageBackup.Proto.Group.Types.Member.Types.Role;
using Privacy = LibSignal.MessageBackup.Proto.DistributionList.Types.PrivacyMode;

namespace LibSignal.MessageBackup.Tests;

/// <summary>Exercises the upstream group, membership and distribution-list validation matrices.</summary>
[TestClass]
public sealed class BackupGroupDistributionTests
{
    private const ulong Recorded = (2024UL - 1970) * 365 * 24 * 60 * 60 * 1000;
    private const ulong FarFuture = 100_000_000_000_000_000;
    private const ulong ContactId = 123_456_789;
    private const ulong SelfId = 1_111_111_111;
    private const ulong DeletedId = 0xDE1E7ED;
    private const ulong E164OnlyId = 164;
    private static readonly ByteString AciBytes = Repeat(0xaa, 16);
    private static readonly ByteString PniBytes = ByteString.CopyFrom(new Pni(Guid.Parse("babababa-baba-baba-baba-babababababa")).ToBinary());
    private static readonly ByteString OtherAci = Repeat(0xa1, 16);
    private static readonly ByteString CustomDistributionId = Repeat(0x99, 16);

    /// <summary>Enumerates changes to group snapshots and their membership records.</summary>
    public static IEnumerable<(string Name, Action<Group> Modify, string? Error)> GroupCases()
    {
        yield return ("baseline", _ => { }, null);
        yield return ("empty master key", group => group.MasterKey = ByteString.Empty, "master key has wrong number of bytes");
        yield return ("missing snapshot", group => group.Snapshot = null, "missing snapshot");
        yield return ("missing title", group => group.Snapshot.Title = null, null);
        yield return ("empty title blob", group => group.Snapshot.Title = new(), "title blob missing content");
        yield return ("wrong title blob", group => group.Snapshot.Title = group.Snapshot.DisappearingMessagesTimer, "title blob contained disappearingMessagesDuration content");
        yield return ("missing description", group => group.Snapshot.Description = null, null);
        yield return ("empty description blob", group => group.Snapshot.Description = new(), "description blob missing content");
        yield return ("wrong description blob", group => group.Snapshot.Description = group.Snapshot.DisappearingMessagesTimer, "description blob contained disappearingMessagesDuration content");
        yield return ("missing timer", group => group.Snapshot.DisappearingMessagesTimer = null, null);
        yield return ("empty timer blob", group => group.Snapshot.DisappearingMessagesTimer = new(), "disappearingMessagesDuration blob missing content");
        yield return ("wrong timer blob", group => group.Snapshot.DisappearingMessagesTimer = group.Snapshot.Title, "disappearingMessagesDuration blob contained title content");
        yield return ("missing access control", group => group.Snapshot.AccessControl = null, null);
        yield return ("bad attributes access", group => group.Snapshot.AccessControl.Attributes = Access.Any, "access control for attributes was ANY");
        yield return ("bad members access", group => group.Snapshot.AccessControl.Members = Access.Any, "access control for members was ANY");
        yield return ("bad invite link access", group => group.Snapshot.AccessControl.AddFromInviteLink = Access.Member, "access control for addFromInviteLink was MEMBER");
        yield return ("any member label access", group => group.Snapshot.AccessControl.MemberLabel = Access.Any, "access control for memberLabel was ANY");
        yield return ("unsatisfiable member label access", group => group.Snapshot.AccessControl.MemberLabel = Access.Unsatisfiable, "access control for memberLabel was UNSATISFIABLE");
        yield return ("unknown member label access", group => group.Snapshot.AccessControl.MemberLabel = default, null);
        yield return ("member label access", group => group.Snapshot.AccessControl.MemberLabel = Access.Member, null);
        yield return ("administrator label access", group => group.Snapshot.AccessControl.MemberLabel = Access.Administrator, null);
        yield return ("empty invite password", group => group.Snapshot.InviteLinkPassword = ByteString.Empty, null);
        yield return ("empty member ID", group => group.Snapshot.Members[0].UserId = ByteString.Empty, "member user ID was not a valid service ID");
        yield return ("PNI member ID", group => group.Snapshot.Members[0].UserId = PniBytes, "member user ID should be an ACI");
        yield return ("administrator member", group => group.Snapshot.Members[0].Role = Role.Administrator, null);
        yield return ("unknown member role", group => group.Snapshot.Members[0].Role = default, "member role was UNKNOWN");
        yield return ("member emoji only", group => group.Snapshot.Members[0].LabelEmoji = ":)", "member labelEmoji was set without labelString set");
        yield return ("member text only", group => group.Snapshot.Members[0].LabelString = "abc", null);
        yield return ("member text and emoji", group =>
        {
            group.Snapshot.Members[0].LabelString = "abc";
            group.Snapshot.Members[0].LabelEmoji = ":)";
        }, null);
        yield return ("missing invited member", group => group.Snapshot.MembersPendingProfileKey[0].Member = null, "missing nested Member info");
        yield return ("PNI invited member", group => group.Snapshot.MembersPendingProfileKey[0].Member.UserId = PniBytes, null);
        yield return ("empty invited member ID", group => group.Snapshot.MembersPendingProfileKey[0].Member.UserId = ByteString.Empty, "invited member user ID was not a valid service ID");
        yield return ("administrator invited member", group => group.Snapshot.MembersPendingProfileKey[0].Member.Role = Role.Administrator, null);
        yield return ("unknown invited member role", group => group.Snapshot.MembersPendingProfileKey[0].Member.Role = default, "member role was UNKNOWN");
        yield return ("PNI inviter", group => group.Snapshot.MembersPendingProfileKey[0].AddedByUserId = PniBytes, "inviter user ID should be an ACI");
        yield return ("empty inviter", group => group.Snapshot.MembersPendingProfileKey[0].AddedByUserId = ByteString.Empty, "inviter user ID was not a valid service ID");
        yield return ("self invitation", group => group.Snapshot.MembersPendingProfileKey[0].AddedByUserId = AciBytes, "userId and addedByUserId are the same");
        yield return ("invalid invitation time", group => group.Snapshot.MembersPendingProfileKey[0].Timestamp = FarFuture, "'MemberPendingProfileKey' was too far");
        yield return ("invited member with label", group => group.Snapshot.MembersPendingProfileKey[0].Member.LabelString = "abc", "labels were set");
        yield return ("invited member with emoji", group => group.Snapshot.MembersPendingProfileKey[0].Member.LabelEmoji = ":(", "labels were set");
        yield return ("PNI requesting member", group => group.Snapshot.MembersPendingAdminApproval[0].UserId = PniBytes, "requesting member user ID should be an ACI");
        yield return ("empty requesting member", group => group.Snapshot.MembersPendingAdminApproval[0].UserId = ByteString.Empty, "requesting member user ID was not a valid service ID");
        yield return ("invalid request time", group => group.Snapshot.MembersPendingAdminApproval[0].Timestamp = FarFuture, "'MemberPendingAdminApproval' was too far");
        yield return ("PNI banned member", group => group.Snapshot.MembersBanned[0].UserId = PniBytes, null);
        yield return ("empty banned member", group => group.Snapshot.MembersBanned[0].UserId = ByteString.Empty, "banned member user ID was not a valid service ID");
        yield return ("invalid ban time", group => group.Snapshot.MembersBanned[0].Timestamp = FarFuture, "'MemberBanned' was too far");
    }

    /// <summary>Checks group data including normal, invited, requesting and banned members.</summary>
    [TestMethod]
    [DynamicData(nameof(GroupCases))]
    public void GroupVariants(string name, Action<Group> modify, string? error)
    {
        Group proto = MakeGroup();
        modify(proto);
        if (error is not null)
        {
            StringAssert.Contains(Assert.ThrowsExactly<BackupException>(() => GroupRules.GroupData(proto), name).Message, error);
            return;
        }
        JsonElement group = JsonSerializer.SerializeToElement(GroupRules.GroupData(proto).Comparable).GetProperty("Group");
        Assert.AreEqual(new string('3', 64), group.GetProperty("master_key").GetString());
        Assert.AreEqual("ENABLED", group.GetProperty("story_send_mode").GetString());
        Assert.IsFalse(group.GetProperty("whitelisted").GetBoolean());
        Assert.IsFalse(group.GetProperty("hide_story").GetBoolean());
        Assert.IsFalse(group.GetProperty("blocked").GetBoolean());
        Assert.IsFalse(group.GetProperty("deleted_tombstone").GetBoolean());
        Assert.AreEqual(JsonValueKind.Null, group.GetProperty("blocked_at").ValueKind);
        Assert.AreEqual(JsonValueKind.Null, group.GetProperty("avatar_color").ValueKind);

        JsonElement snapshot = group.GetProperty("snapshot");
        Assert.AreEqual(proto.Snapshot.Title?.Title, snapshot.GetProperty("title").GetString(), name);
        Assert.AreEqual(proto.Snapshot.Description?.DescriptionText, snapshot.GetProperty("description").GetString(), name);
        Assert.AreEqual("axolotl.png", snapshot.GetProperty("avatar_url").GetString());
        Assert.AreEqual(5U, snapshot.GetProperty("version").GetUInt32());
        Assert.IsTrue(snapshot.GetProperty("announcements_only").GetBoolean());
        Assert.IsTrue(snapshot.GetProperty("terminated").GetBoolean());
        Assert.AreEqual(proto.Snapshot.InviteLinkPassword.IsEmpty ? "" : "0505050505", snapshot.GetProperty("invite_link_password").GetString());
        var duration = snapshot.GetProperty("disappearing_messages_timer");
        if (proto.Snapshot.DisappearingMessagesTimer is null)
            Assert.AreEqual(JsonValueKind.Null, duration.ValueKind);
        else
            Assert.AreEqual(5000UL, duration.GetUInt64());
        var access = proto.Snapshot.AccessControl;
        Assert.AreEqual(access is null ? "UNKNOWN" : "ADMINISTRATOR", snapshot.GetProperty("access_control_attributes").GetString());
        Assert.AreEqual(access is null ? "UNKNOWN" : "MEMBER", snapshot.GetProperty("access_control_members").GetString());
        Assert.AreEqual(access is null ? "UNKNOWN" : "ANY", snapshot.GetProperty("access_control_add_from_invite_link").GetString());
        string labelAccess = access?.MemberLabel switch
        { Access.Member => "MEMBER", Access.Administrator => "ADMINISTRATOR", _ => "UNKNOWN" };
        Assert.AreEqual(labelAccess, snapshot.GetProperty("access_control_member_label").GetString());
        foreach (string field in new[] { "members", "members_pending_profile_key", "members_pending_admin_approval", "members_banned" })
            Assert.AreEqual(1, snapshot.GetProperty(field).GetArrayLength(), name);

        var member = snapshot.GetProperty("members")[0];
        var invited = snapshot.GetProperty("members_pending_profile_key")[0];
        var requested = snapshot.GetProperty("members_pending_admin_approval")[0];
        var banned = snapshot.GetProperty("members_banned")[0];
        const string aci = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
        const string pni = "PNI:babababa-baba-baba-baba-babababababa";
        Assert.AreEqual(aci, member.GetProperty("user_id").GetString());
        Assert.AreEqual(name == "PNI invited member" ? pni : aci, invited.GetProperty("user_id").GetString());
        Assert.AreEqual(aci, requested.GetProperty("user_id").GetString());
        Assert.AreEqual(name == "PNI banned member" ? pni : aci, banned.GetProperty("user_id").GetString());
        Assert.AreEqual("a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1", invited.GetProperty("added_by_user_id").GetString());
        Assert.AreEqual(name == "administrator member" ? "Administrator" : "Default", member.GetProperty("role").GetString());
        Assert.AreEqual(name == "administrator invited member" ? "Administrator" : "Default", invited.GetProperty("role").GetString());
        Assert.AreEqual(1U, member.GetProperty("joined_at_version").GetUInt32());
        Assert.AreEqual(1U, invited.GetProperty("joined_at_version").GetUInt32());
        Assert.AreEqual(name is "member text only" or "member text and emoji", member.TryGetProperty("label_string", out var label));
        if (label.ValueKind == JsonValueKind.String)
            Assert.AreEqual("abc", label.GetString());
        Assert.AreEqual(name == "member text and emoji", member.TryGetProperty("label_emoji", out var emoji));
        if (emoji.ValueKind == JsonValueKind.String)
            Assert.AreEqual(":)", emoji.GetString());
        foreach (var timed in new[] { invited, requested, banned })
            Assert.AreEqual(Recorded, timed.GetProperty("timestamp").GetUInt64(), name);
    }

    /// <summary>Serializes all four membership lists in the same order after reversing their input.</summary>
    [TestMethod]
    public void OriginalGroupMemberOrdering()
    {
        Group proto = MakeGroup();
        ByteString first = Repeat(0x11, 16);
        ByteString second = Repeat(0x22, 16);
        var snapshot = proto.Snapshot;
        snapshot.Members[0].UserId = first;
        snapshot.Members.Add(new Data.Member { UserId = second, Role = Role.Default, JoinedAtVersion = 1 });
        snapshot.MembersPendingProfileKey[0].Member.UserId = first;
        snapshot.MembersPendingProfileKey.Add(new Data.MemberPendingProfileKey
        { Member = snapshot.Members[1].Clone(), AddedByUserId = OtherAci, Timestamp = Recorded });
        snapshot.MembersPendingAdminApproval[0].UserId = first;
        snapshot.MembersPendingAdminApproval.Add(new Data.MemberPendingAdminApproval { UserId = second, Timestamp = Recorded });
        snapshot.MembersBanned[0].UserId = first;
        snapshot.MembersBanned.Add(new Data.MemberBanned { UserId = second, Timestamp = Recorded });

        var reversed = proto.Clone();
        Swap(reversed.Snapshot.Members);
        Swap(reversed.Snapshot.MembersPendingProfileKey);
        Swap(reversed.Snapshot.MembersPendingAdminApproval);
        Swap(reversed.Snapshot.MembersBanned);
        var original = JsonSerializer.SerializeToElement(GroupRules.GroupData(proto).Comparable);
        Assert.AreEqual(original.GetRawText(), JsonSerializer.Serialize(GroupRules.GroupData(reversed).Comparable));
        var result = original.GetProperty("Group").GetProperty("snapshot");
        foreach (string field in new[] { "members", "members_pending_profile_key", "members_pending_admin_approval", "members_banned" })
            CollectionAssert.AreEqual(new[] { "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222" },
                result.GetProperty(field).EnumerateArray().Select(member => member.GetProperty("user_id").GetString()).ToArray());

        static void Swap<T>(RepeatedField<T> list) => (list[0], list[1]) = (list[1], list[0]);
    }

    /// <summary>Enumerates distribution-list privacy, membership and deletion cases.</summary>
    public static IEnumerable<(string Name, Action<DistributionListItem> Modify, string? Error)> DistributionCases()
    {
        yield return ("baseline", _ => { }, null);
        yield return ("invalid UUID", item => item.DistributionId = Repeat(0x55, 50), "distribution destination has invalid UUID");
        yield return ("unknown privacy", item => item.DistributionList.PrivacyMode = default, "privacy mode UNKNOWN");
        yield return ("unknown member", item => item.DistributionList.MemberRecipientIds.Add(9_999_999_999), "RecipientId(9999999999) is unknown");
        yield return ("duplicate member", item => item.DistributionList.MemberRecipientIds.Add(ContactId), $"RecipientId({ContactId}) appears multiple times");
        yield return ("self member", item => item.DistributionList.MemberRecipientIds.Add(SelfId), $"RecipientId({SelfId}) is a Self_ not a contact");
        yield return ("deleted contact member", item => item.DistributionList.MemberRecipientIds.Add(DeletedId), $"RecipientId({DeletedId}) is a DeletedContact not a contact");
        yield return ("member with no service ID", item => item.DistributionList.MemberRecipientIds.Add(E164OnlyId), $"RecipientId({E164OnlyId}) is a contact with no service IDs");
        yield return ("all with members", item => item.DistributionList.PrivacyMode = Privacy.All, "has members but has privacy ALL");
        yield return ("all except without members", item => item.DistributionList.MemberRecipientIds.Clear(), "has no members but has privacy ALL_EXCEPT");
        yield return ("only with without members", item =>
        {
            item.DistributionList.PrivacyMode = Privacy.OnlyWith;
            item.DistributionList.MemberRecipientIds.Clear();
        }, null);
        yield return ("custom story all except", item => item.DistributionId = CustomDistributionId, "privacy mode ALL_EXCEPT but is not");
        yield return ("custom story only with", item =>
        {
            item.DistributionId = CustomDistributionId;
            item.DistributionList.PrivacyMode = Privacy.OnlyWith;
        }, null);
        yield return ("delete My Story", item => item.DeletionTimestamp = Recorded, "My Story should not be deleted");
        yield return ("delete custom story", item => { item.DistributionId = CustomDistributionId; item.DeletionTimestamp = Recorded; }, null);
        yield return ("invalid deletion time", item => { item.DistributionId = CustomDistributionId; item.DeletionTimestamp = FarFuture; },
            "'DistributionList.deletionTimestamp' was too far");
    }

    /// <summary>Checks distribution-list records against previously seen recipients.</summary>
    [TestMethod]
    [DynamicData(nameof(DistributionCases))]
    public void DistributionVariants(string name, Action<DistributionListItem> modify, string? error)
    {
        var recipient = new Recipient
        {
            Id = 5,
            DistributionList = new DistributionListItem
            {
                DistributionId = ByteString.CopyFrom(new byte[16]),
                DistributionList = new DistributionList { PrivacyMode = Privacy.AllExcept, MemberRecipientIds = { ContactId } },
            },
        };
        modify(recipient.DistributionList);
        var rules = new RecipientRules();
        rules.Add(new Recipient { Id = SelfId, Self = new Self() });
        rules.Add(new Recipient { Id = ContactId, Contact = new Contact { Aci = AciBytes, Registered = new() } });
        rules.Add(new Recipient { Id = DeletedId, DeletedContact = new DeletedContact() });
        rules.Add(new Recipient { Id = E164OnlyId, Contact = new Contact { E164 = 16_505_550_101, Registered = new() } });
        if (error is not null)
        {
            StringAssert.Contains(Assert.ThrowsExactly<BackupException>(() => rules.Add(recipient), name).Message, error);
            return;
        }
        rules.Add(recipient);
        JsonElement parsed = JsonSerializer.SerializeToElement(rules.Find(5)!.Comparable).GetProperty("DistributionList");
        if (recipient.DistributionList.ItemCase == DistributionListItem.ItemOneofCase.DeletionTimestamp)
        {
            var deleted = parsed.GetProperty("Deleted");
            Assert.AreEqual(Recorded, deleted.GetProperty("at").GetUInt64(), name);
            Assert.AreEqual(new Guid("99999999-9999-9999-9999-999999999999"), deleted.GetProperty("distribution_id").GetGuid());
        }
        else
        {
            DistributionList list = recipient.DistributionList.DistributionList;
            var value = parsed.GetProperty("List");
            Assert.AreEqual(new Guid(recipient.DistributionList.DistributionId.Span), value.GetProperty("distribution_id").GetGuid());
            Assert.AreEqual("", value.GetProperty("name").GetString());
            Assert.IsFalse(value.GetProperty("allow_replies").GetBoolean());
            var members = value.GetProperty("privacy_mode").GetProperty(list.PrivacyMode.ToString());
            Assert.AreEqual(list.MemberRecipientIds.Count, members.GetArrayLength(), name);
            if (list.MemberRecipientIds.Count == 1)
                Assert.AreEqual(JsonSerializer.Serialize(rules.Find(ContactId)!.Comparable), members[0].GetRawText());
        }
    }

    /// <summary>Checks group destinations retain valid story and blocking fields through the recipient wrapper.</summary>
    [TestMethod]
    [DataRow("valid", null)]
    [DataRow("no master key", "master key has wrong number of bytes")]
    [DataRow("default story mode", null)]
    [DataRow("blocked with time", null)]
    [DataRow("blocked without time", null)]
    [DataRow("timestamp without blocking", "group has a blockedAtTimestamp but is not blocked")]
    [DataRow("invalid timestamp without blocking", "group has a blockedAtTimestamp but is not blocked")]
    public void OriginalGroupDestination(string scenario, string? error)
    {
        Group proto = MakeGroup();
        switch (scenario)
        {
            case "no master key": proto.MasterKey = ByteString.Empty; break;
            case "default story mode": proto.StorySendMode = default; break;
            case "blocked with time": proto.Blocked = true; proto.BlockedAtTimestamp = 1000; break;
            case "blocked without time": proto.Blocked = true; break;
            case "timestamp without blocking": proto.BlockedAtTimestamp = 1000; break;
            case "invalid timestamp without blocking": proto.BlockedAtTimestamp = FarFuture; break;
        }
        var recipient = new Recipient { Id = SelfId, Group = proto };
        var rules = new RecipientRules();
        if (error is not null)
        {
            var failure = Assert.ThrowsExactly<BackupException>(() => rules.Add(recipient));
            Assert.AreEqual(BackupError.BackupValidation, failure.Error);
            Assert.AreEqual($"recipient RecipientId({SelfId}) error: invalid group: {error}", failure.Message);
            return;
        }
        rules.Add(recipient);
        var actual = JsonSerializer.SerializeToElement(rules.Find(SelfId)!.Comparable).GetProperty("Group");
        Assert.AreEqual(proto.Blocked, actual.GetProperty("blocked").GetBoolean());
        Assert.AreEqual(scenario == "default story mode" ? "DEFAULT" : "ENABLED", actual.GetProperty("story_send_mode").GetString());
        var timestamp = actual.GetProperty("blocked_at");
        if (scenario == "blocked with time")
            Assert.AreEqual(1000UL, timestamp.GetUInt64());
        else
            Assert.AreEqual(JsonValueKind.Null, timestamp.ValueKind);
        Assert.AreEqual(JsonSerializer.SerializeToElement(GroupRules.GroupData(proto).Comparable).GetProperty("Group").GetRawText(),
            actual.GetRawText());
    }

    internal static Group MakeGroup() => new()
    {
        MasterKey = Repeat(0x33, 32),
        StorySendMode = Data.StorySendMode.Enabled,
        Snapshot = new Data.GroupSnapshot
        {
            Title = new Data.GroupAttributeBlob { Title = "Axolotls" },
            Description = new Data.GroupAttributeBlob { DescriptionText = "Endangered! :-(" },
            AvatarUrl = "axolotl.png",
            DisappearingMessagesTimer = new Data.GroupAttributeBlob { DisappearingMessagesDuration = 5000 },
            AccessControl = new Data.AccessControl
            { Attributes = Access.Administrator, Members = Access.Member, AddFromInviteLink = Access.Any, MemberLabel = Access.Administrator },
            Version = 5, AnnouncementsOnly = true, Terminated = true,
            Members = { MakeMember() },
            MembersPendingProfileKey = { new Data.MemberPendingProfileKey { Member = MakeMember(), AddedByUserId = OtherAci, Timestamp = Recorded } },
            MembersPendingAdminApproval = { new Data.MemberPendingAdminApproval { UserId = AciBytes, Timestamp = Recorded } },
            MembersBanned = { new Data.MemberBanned { UserId = AciBytes, Timestamp = Recorded } },
            InviteLinkPassword = Repeat(5, 5),
        },
    };

    private static Data.Member MakeMember() => new() { UserId = AciBytes, Role = Role.Default, JoinedAtVersion = 1 };

    private static ByteString Repeat(byte value, int count) => ByteString.CopyFrom(Enumerable.Repeat(value, count).ToArray());
}
