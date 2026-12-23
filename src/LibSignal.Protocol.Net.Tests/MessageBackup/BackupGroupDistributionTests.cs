// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup/recipient.rs and rust/message-backup/src/backup/recipient/group{,/members}.rs
// (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Text.Json;
using Google.Protobuf;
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
    private const ulong Recorded = 1_715_636_551_000;
    private const ulong FarFuture = 8_640_000_000_000_001;
    private static readonly ByteString AciBytes = ByteString.CopyFrom(new Aci(Guid.Parse("10000000-0000-0000-0000-000000000001")).ToBinary());
    private static readonly ByteString PniBytes = ByteString.CopyFrom(new Pni(Guid.Parse("10000000-0000-0000-0000-000000000002")).ToBinary());
    private static readonly ByteString OtherAci = ByteString.CopyFrom(new Aci(Guid.Parse("10000000-0000-0000-0000-000000000003")).ToBinary());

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
        JsonElement snapshot = JsonSerializer.SerializeToElement(GroupRules.GroupData(proto).Comparable).GetProperty("Group").GetProperty("snapshot");
        Assert.AreEqual(proto.Snapshot.Title?.Title, snapshot.GetProperty("title").GetString(), name);
        Assert.AreEqual(proto.Snapshot.Description?.DescriptionText, snapshot.GetProperty("description").GetString(), name);
        foreach (string field in new[] { "members", "members_pending_profile_key", "members_pending_admin_approval", "members_banned" })
            Assert.AreEqual(1, snapshot.GetProperty(field).GetArrayLength(), name);
        Assert.AreEqual(Recorded, snapshot.GetProperty("members_pending_profile_key")[0].GetProperty("timestamp").GetUInt64(), name);
    }

    /// <summary>Enumerates distribution-list privacy, membership and deletion cases.</summary>
    public static IEnumerable<(string Name, Action<DistributionListItem> Modify, string? Error)> DistributionCases()
    {
        yield return ("baseline", _ => { }, null);
        yield return ("invalid UUID", item => item.DistributionId = ByteString.CopyFrom(new byte[50]), "distribution destination has invalid UUID");
        yield return ("unknown privacy", item => item.DistributionList.PrivacyMode = default, "privacy mode UNKNOWN");
        yield return ("unknown member", item => item.DistributionList.MemberRecipientIds.Add(99), "RecipientId(99) is unknown");
        yield return ("duplicate member", item => item.DistributionList.MemberRecipientIds.Add(2), "RecipientId(2) appears multiple times");
        yield return ("self member", item => item.DistributionList.MemberRecipientIds.Add(1), "RecipientId(1) is a Self_ not a contact");
        yield return ("deleted contact member", item => item.DistributionList.MemberRecipientIds.Add(3), "RecipientId(3) is a DeletedContact not a contact");
        yield return ("member with no service ID", item => item.DistributionList.MemberRecipientIds.Add(4), "RecipientId(4) is a contact with no service IDs");
        yield return ("all with members", item => item.DistributionList.PrivacyMode = Privacy.All, "has members but has privacy ALL");
        yield return ("all except without members", item => item.DistributionList.MemberRecipientIds.Clear(), "has no members but has privacy ALL_EXCEPT");
        yield return ("only with without members", item =>
        {
            item.DistributionList.PrivacyMode = Privacy.OnlyWith;
            item.DistributionList.MemberRecipientIds.Clear();
        }, null);
        yield return ("custom story all except", item => item.DistributionId = OtherAci, "privacy mode ALL_EXCEPT but is not");
        yield return ("custom story only with", item =>
        {
            item.DistributionId = OtherAci;
            item.DistributionList.PrivacyMode = Privacy.OnlyWith;
        }, null);
        yield return ("delete My Story", item => item.DeletionTimestamp = Recorded, "My Story should not be deleted");
        yield return ("delete custom story", item => { item.DistributionId = OtherAci; item.DeletionTimestamp = Recorded; }, null);
        yield return ("invalid deletion time", item => { item.DistributionId = OtherAci; item.DeletionTimestamp = FarFuture; },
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
                DistributionList = new DistributionList { PrivacyMode = Privacy.AllExcept, MemberRecipientIds = { 2 } },
            },
        };
        modify(recipient.DistributionList);
        var rules = new RecipientRules();
        rules.Add(new Recipient { Id = 1, Self = new Self() });
        rules.Add(new Recipient { Id = 2, Contact = new Contact { Aci = AciBytes, Registered = new() } });
        rules.Add(new Recipient { Id = 3, DeletedContact = new DeletedContact() });
        rules.Add(new Recipient { Id = 4, Contact = new Contact { E164 = 18005550101, Registered = new() } });
        if (error is not null)
        {
            StringAssert.Contains(Assert.ThrowsExactly<BackupException>(() => rules.Add(recipient), name).Message, error);
            return;
        }
        rules.Add(recipient);
        JsonElement parsed = JsonSerializer.SerializeToElement(rules.Find(5)!.Comparable).GetProperty("DistributionList");
        if (recipient.DistributionList.ItemCase == DistributionListItem.ItemOneofCase.DeletionTimestamp)
            Assert.AreEqual(Recorded, parsed.GetProperty("Deleted").GetProperty("at").GetUInt64(), name);
        else
        {
            DistributionList list = recipient.DistributionList.DistributionList;
            Assert.AreEqual(list.MemberRecipientIds.Count, parsed.GetProperty("List").GetProperty("privacy_mode")
                .GetProperty(list.PrivacyMode.ToString()).GetArrayLength(), name);
        }
    }

    private static Group MakeGroup() => new()
    {
        MasterKey = ByteString.CopyFrom(new byte[32]),
        Snapshot = new Data.GroupSnapshot
        {
            Title = new Data.GroupAttributeBlob { Title = "group" },
            Description = new Data.GroupAttributeBlob { DescriptionText = "description" },
            DisappearingMessagesTimer = new Data.GroupAttributeBlob { DisappearingMessagesDuration = 30 },
            AccessControl = new Data.AccessControl { Attributes = Access.Member, Members = Access.Administrator, AddFromInviteLink = Access.Any },
            Members = { MakeMember() },
            MembersPendingProfileKey = { new Data.MemberPendingProfileKey { Member = MakeMember(), AddedByUserId = OtherAci, Timestamp = Recorded } },
            MembersPendingAdminApproval = { new Data.MemberPendingAdminApproval { UserId = AciBytes, Timestamp = Recorded } },
            MembersBanned = { new Data.MemberBanned { UserId = AciBytes, Timestamp = Recorded } },
            InviteLinkPassword = ByteString.CopyFromUtf8("password"),
        },
    };

    private static Data.Member MakeMember() => new() { UserId = AciBytes, Role = Role.Default, JoinedAtVersion = 3 };
}
