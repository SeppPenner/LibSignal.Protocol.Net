// SPDX-License-Identifier: AGPL-3.0-only
// Follows lib/libsignal-service/src/test/java/org/whispersystems/signalservice/api/groupsv2/GroupsV2Operations_decrypt_group_Test.java,
// GroupsV2Operations_decrypt_groupJoinInfo_Test.java, GroupsV2Operations_decrypt_change_Test.java,
// GroupsV2Operations_ban_Test.kt, GroupChangeUtil_changeIsEmpty_Test.java, GroupChangeUtil_resolveConflict_Test.java,
// GroupChangeUtil_resolveConflict_decryptedOnly_Test.java, DecryptedGroupUtil_apply_Test.java,
// DecryptedGroupUtil_empty_Test.java, GroupChangeReconstructTest.java and TestZkGroupServer.java (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using Google.Protobuf;
using Google.Protobuf.Reflection;
using LibSignal.Core;
using LibSignal.Service.GroupsV2;
using LibSignal.Service.Proto.Groups;
using LibSignal.Service.Proto.Groups.Local;
using LibSignal.ZkGroup;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Access = LibSignal.Service.Proto.Groups.AccessControl.Types.AccessRequired;
using Actions = LibSignal.Service.Proto.Groups.GroupChange.Types.Actions;
using Change = LibSignal.Service.Proto.Groups.GroupChange.Types.Actions.Types;
using Role = LibSignal.Service.Proto.Groups.Member.Types.Role;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Exercises the Android group operations with an in-process credential and signature issuer.</summary>
[TestClass]
public sealed class GroupsV2OperationsTests
{
    private static readonly Aci Alice = new(Guid.Parse("60b6f576-c960-4ae3-9051-45f1f83e0d1b"));
    private static readonly Aci Bob = new(Guid.Parse("f92f2679-f639-4727-86c1-3154918a6030"));
    private static readonly Aci Carol = new(Guid.Parse("e2d911e9-3163-433e-829a-f2589dd0169d"));
    private static readonly Pni BobPni = new(Guid.Parse("517cb80f-3aae-4285-9846-abef6ccdfad7"));
    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1_750_000_000);
    private static readonly ProfileKey Profile = new(Enumerable.Range(1, 32).Select(value => (byte)value).ToArray());
    private static readonly ServerSecretParams Server = ServerSecretParams.Generate(new byte[32]);
    private static readonly GroupsV2Operations Operations = new(new ClientZkOperations(Server.GetPublicParams()), 4);

    /// <summary>Decodes a group with direct members, pending invites, requests, bans and encrypted attributes.</summary>
    [TestMethod]
    public void DecryptsGroup()
    {
        var group = GroupSecretParams.Generate();
        var operations = Operations.ForGroup(group);
        var newGroup = Operations.CreateNewGroup(group, "  group title  ", new(Alice.ToServiceId(), Issue(Alice)),
            [new(Bob.ToServiceId(), Issue(Bob)), new(Carol.ToServiceId())], disappearingTimer: 400);
        foreach (var member in newGroup.State.Members)
            Assert.IsTrue(ProfileKeyCredentialPresentation.Deserialize(member.Presentation.Span)
                .Verify(Server, group.GetPublicParams(), (ulong)Now.ToUnixTimeSeconds()));
        newGroup.State.MembersPendingProfileKey[0].AddedByUserId = operations.EncryptServiceId(Alice.ToServiceId());
        newGroup.State.MembersPendingAdminApproval.Add(operations.RequestJoin(Issue(Carol)).AddMembersPendingAdminApproval[0].Added);
        newGroup.State.MembersBanned.Add(new MemberBanned { UserId = operations.EncryptServiceId(Bob.ToServiceId()), Timestamp = 42 });
        newGroup.State.Description = operations.ModifyDescription("  summary  ").ModifyDescription.Description;
        newGroup.State.AvatarUrl = "group-avatar";
        newGroup.State.Version = 5;
        newGroup.State.InviteLinkPassword = KeyBytes(1, 2, 3);
        newGroup.State.AnnouncementsOnly = true;
        newGroup.State.Terminated = true;
        var result = operations.DecryptGroup(newGroup.State);
        Assert.AreEqual("group title", result.Title);
        Assert.AreEqual(400U, result.DisappearingMessagesTimer.Duration);
        Assert.AreEqual(Role.Administrator, result.FindMember(Alice)!.Role);
        CollectionAssert.AreEqual(Profile.Serialize(), result.FindMember(Bob)!.ProfileKey.ToByteArray());
        Assert.AreEqual(Access.Member, result.AccessControl.Attributes);
        Assert.AreEqual(Bytes(Alice), result.FindPending(Carol.ToServiceId())!.AddedByAci);
        Assert.IsNotNull(result.FindRequesting(Carol));
        Assert.AreEqual(42UL, result.BannedMembers.Single().Timestamp);
        Assert.AreEqual("summary", result.Description);
        Assert.AreEqual("group-avatar", result.Avatar);
        Assert.AreEqual(5U, result.Revision);
        Assert.AreEqual(KeyBytes(1, 2, 3), result.InviteLinkPassword);
        Assert.AreEqual(EnabledState.Enabled, result.IsAnnouncementGroup);
        Assert.IsTrue(result.Terminated);
    }

    /// <summary>Decodes direct membership, profile changes, removals and joins across the supported wire actions.</summary>
    [TestMethod]
    [DataRow(3, false)]
    [DataRow(3, true)]
    [DataRow(4, false)]
    [DataRow(5, false)]
    [DataRow(5, true)]
    [DataRow(6, false)]
    [DataRow(6, true)]
    [DataRow(7, false)]
    [DataRow(8, false)]
    [DataRow(8, true)]
    [DataRow(9, false)]
    [DataRow(9, true)]
    [DataRow(16, false)]
    [DataRow(16, true)]
    [DataRow(17, false)]
    [DataRow(18, false)]
    [DataRow(22, false)]
    [DataRow(23, false)]
    [DataRow(26, false)]
    [DataRow(26, true)]
    public void DecryptsMembershipActions(int field, bool alternate)
    {
        var group = GroupSecretParams.Generate();
        var operations = Operations.ForGroup(group);
        var bob = operations.EncryptServiceId(Bob.ToServiceId());
        var profile = ByteString.CopyFrom(group.EncryptProfileKey(Profile, Bob).Serialize());
        var stored = new Member { UserId = bob, ProfileKey = profile, Role = alternate ? Role.Administrator : Role.Default };
        var actions = new Actions { Version = 11 };
        var expected = new DecryptedGroupChange { Revision = 11, EditorServiceIdBytes = Bytes(Alice) };
        var member = new DecryptedMember { AciBytes = Bytes(Bob), ProfileKey = ByteString.CopyFrom(Profile.Serialize()) };
        switch (field)
        {
            case 3:
                actions.AddMembers.Add(new Change.AddMemberAction { Added = stored, JoinFromInviteLink = alternate });
                member.Role = stored.Role;
                member.JoinedAtRevision = actions.Version;
                expected.NewMembers.Add(member);
                break;
            case 4:
                actions.DeleteMembers.Add(new Change.DeleteMemberAction { DeletedUserId = bob });
                expected.DeleteMembers.Add(Bytes(Bob));
                break;
            case 5:
                actions.MergeFrom(operations.ModifyMemberRole(Bob, stored.Role));
                expected.ModifyMemberRoles.Add(new DecryptedModifyMemberRole { AciBytes = Bytes(Bob), Role = stored.Role });
                break;
            case 6:
                if (alternate)
                    actions.MergeFrom(operations.UpdateProfileKey(Issue(Bob)));
                else
                    actions.ModifyMemberProfileKeys.Add(new Change.ModifyMemberProfileKeyAction { UserId = bob, ProfileKey = profile });
                member.JoinedAtRevision = uint.MaxValue;
                expected.ModifiedProfileKeys.Add(member);
                break;
            case 7:
                var invite = new MemberPendingProfileKey { Member = stored, AddedByUserId = operations.EncryptServiceId(Alice.ToServiceId()), Timestamp = 27 };
                actions.AddMembersPendingProfileKey.Add(new Change.AddMemberPendingProfileKeyAction { Added = invite });
                expected.NewPendingMembers.Add(new DecryptedPendingMember
                {
                    ServiceIdBytes = Bytes(Bob), ServiceIdCipherText = bob, AddedByAci = Bytes(Alice), Timestamp = 27, Role = stored.Role
                });
                break;
            case 8:
                var deleted = alternate ? KeyBytes(1) : bob;
                actions.MergeFrom(GroupsV2Operations.GroupOperations.RemoveInvitations([deleted]));
                expected.DeletePendingMembers.Add(new DecryptedPendingMemberRemoval
                {
                    ServiceIdBytes = alternate ? Bytes(new Aci(Guid.Empty)) : Bytes(Bob), ServiceIdCipherText = deleted
                });
                break;
            case 9:
                if (alternate)
                    actions.MergeFrom(operations.AcceptInvite(Issue(Bob)));
                else
                    actions.PromoteMembersPendingProfileKey.Add(new Change.PromoteMemberPendingProfileKeyAction { UserId = bob, ProfileKey = profile });
                member.Role = Role.Default;
                member.JoinedAtRevision = uint.MaxValue;
                expected.PromotePendingMembers.Add(member);
                break;
            case 16:
                if (alternate)
                    actions.MergeFrom(operations.RequestJoin(Issue(Bob)));
                else
                    actions.AddMembersPendingAdminApproval.Add(new Change.AddMemberPendingAdminApprovalAction
                    {
                        Added = new MemberPendingAdminApproval { UserId = bob, ProfileKey = profile, Timestamp = 42 }
                    });
                expected.NewRequestingMembers.Add(new DecryptedRequestingMember
                {
                    AciBytes = Bytes(Bob), ProfileKey = member.ProfileKey, Timestamp = alternate ? 0UL : 42UL
                });
                break;
            case 17:
                actions.MergeFrom(operations.RefuseJoinRequests([Bob]));
                expected.DeleteRequestingMembers.Add(Bytes(Bob));
                break;
            case 18:
                actions.MergeFrom(operations.ApproveJoinRequests([Bob]));
                expected.PromoteRequestingMembers.Add(new DecryptedApproveMember { AciBytes = Bytes(Bob), Role = Role.Default });
                break;
            case 22:
                actions.MergeFrom(operations.Ban([Bob], []));
                expected.NewBannedMembers.Add(new DecryptedBannedMember { ServiceIdBytes = Bytes(Bob) });
                break;
            case 23:
                actions.MergeFrom(operations.Unban([Bob.ToServiceId()]));
                expected.DeleteBannedMembers.Add(new DecryptedBannedMember { ServiceIdBytes = Bytes(Bob) });
                break;
            case 26:
                actions.MergeFrom(operations.ModifyMemberLabel(Bob, "label", "⭐"));
                if (alternate)
                    actions.ModifyMemberLabels[0].LabelEmoji = KeyBytes(1);
                expected.ModifyMemberLabels.Add(new DecryptedModifyMemberLabel
                {
                    AciBytes = Bytes(Bob), LabelString = "label", LabelEmoji = alternate ? "" : "⭐"
                });
                break;
        }
        Assert.AreEqual(expected, operations.DecryptChange(actions, Alice.ToServiceId()));
    }

    /// <summary>Rejects malformed encrypted members instead of adding or removing an unidentified account.</summary>
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public void RejectsMalformedMemberCiphertext(bool adding)
    {
        var operations = Operations.ForGroup(GroupSecretParams.Generate());
        var actions = new Actions();
        if (adding)
            actions.AddMembers.Add(new Change.AddMemberAction { Added = new Member { UserId = KeyBytes(1) } });
        else
            actions.DeleteMembers.Add(new Change.DeleteMemberAction { DeletedUserId = KeyBytes(1) });
        Assert.ThrowsExactly<FormatException>(() => operations.DecryptChange(actions, Alice.ToServiceId()));
    }

    /// <summary>Decodes link information and treats invalid encrypted display attributes as empty.</summary>
    [TestMethod]
    [DataRow(Access.Any, true)]
    [DataRow(Access.Administrator, false)]
    public void DecodesJoinInfo(Access access, bool pending)
    {
        var operations = Operations.ForGroup(GroupSecretParams.Generate());
        var record = new GroupJoinInfo
        {
            Title = operations.ModifyTitle("  join  ").ModifyTitle.Title,
            Description = operations.ModifyDescription("  description  ").ModifyDescription.Description,
            AddFromInviteLink = access,
            PendingAdminApproval = pending,
            Avatar = "avatar",
            MemberCount = 50,
            Version = 9
        };
        var result = operations.DecryptJoinInfo(record);
        Assert.AreEqual("join", result.Title);
        Assert.AreEqual("description", result.Description);
        Assert.AreEqual("avatar", result.Avatar);
        Assert.AreEqual(access, result.AddFromInviteLink);
        Assert.AreEqual(pending, result.PendingAdminApproval);
        Assert.AreEqual(50U, result.MemberCount);
        Assert.AreEqual(9U, result.Revision);
        record.Title = ByteString.CopyFrom(new byte[30]);
        Assert.AreEqual("", operations.DecryptJoinInfo(record).Title);
        var avatar = ByteString.CopyFrom([1, 2, 3]);
        Assert.AreEqual(avatar, operations.DecryptAvatar(operations.EncryptAvatar(avatar)));
    }

    /// <summary>Authenticates the original change bytes and binds the signature to the group ID.</summary>
    [TestMethod]
    public void SignedGroupChanges()
    {
        var group = GroupSecretParams.Generate();
        var operations = Operations.ForGroup(group);
        var actions = operations.ModifyTitle("new");
        actions.SourceUserId = operations.EncryptServiceId(Alice.ToServiceId());
        actions.GroupId = ByteString.CopyFrom(group.GetGroupIdentifier());
        actions.Version = 9;
        var change = Sign(actions);
        var decrypted = operations.DecryptChange(change);
        Assert.AreEqual("new", decrypted!.NewTitle.Value);
        Assert.AreEqual(9U, decrypted.Revision);
        Assert.AreEqual(Alice.ToServiceId(), DecryptedGroupUtil.GetEditor(decrypted));
        Assert.ThrowsExactly<CryptographicException>(() => Operations.ForGroup(GroupSecretParams.Generate()).DecryptChange(change));
        change.Actions = ByteString.CopyFrom([0]);
        Assert.ThrowsExactly<CryptographicException>(() => operations.DecryptChange(change));
        change.ChangeEpoch = GroupsV2Operations.HighestKnownEpoch + 1U;
        Assert.IsNull(operations.DecryptChange(change));
    }

    /// <summary>Applies an encrypted group attribute change while retaining the previous revision.</summary>
    [TestMethod]
    public void ChangeApplyAndReconstruct()
    {
        var operations = Operations.ForGroup(GroupSecretParams.Generate());
        var actions = operations.ModifyTitle("name");
        actions.MergeFrom(operations.ModifyDescription("description"));
        actions.MergeFrom(GroupsV2Operations.GroupOperations.ModifyAvatar("cdn-avatar"));
        actions.MergeFrom(operations.ModifyTimer(500));
        actions.MergeFrom(GroupsV2Operations.GroupOperations.ModifyAccess(Access.Administrator, Access.Member, Access.Any, Access.Administrator));
        actions.MergeFrom(GroupsV2Operations.GroupOperations.ModifyAnnouncementsOnly(true));
        actions.MergeFrom(GroupsV2Operations.GroupOperations.ModifyInviteLink(ByteString.CopyFrom([1, 2])));
        actions.MergeFrom(operations.ModifyMemberLabel(Alice, "label", "⭐"));
        actions.Version = 11;
        var previous = new DecryptedGroup { Revision = 10 };
        previous.Members.Add(new DecryptedMember { AciBytes = Bytes(Alice), Role = Role.Default });
        var decoded = operations.DecryptChange(actions, Alice.ToServiceId());
        var next = DecryptedGroupUtil.Apply(previous, decoded);
        Assert.AreEqual("name", next.Title);
        Assert.AreEqual("description", next.Description);
        Assert.AreEqual("cdn-avatar", next.Avatar);
        Assert.AreEqual(500U, next.DisappearingMessagesTimer.Duration);
        Assert.AreEqual(EnabledState.Enabled, next.IsAnnouncementGroup);
        Assert.AreEqual(Access.Administrator, next.AccessControl.MemberLabel);
        Assert.AreEqual("label", next.Members[0].LabelString);
        Assert.AreEqual("⭐", next.Members[0].LabelEmoji);
        Assert.AreEqual("", previous.Members[0].LabelString);
        Assert.AreEqual(next, DecryptedGroupUtil.Apply(previous, GroupChangeReconstruct.Reconstruct(previous, next)));
        Assert.ThrowsExactly<GroupChangeApplicationException>(() => DecryptedGroupUtil.Apply(next, decoded));
        var repeat = GroupChangeUtil.ResolveConflict(next, decoded, actions);
        Assert.AreEqual(actions.ModifyInviteLinkPassword, repeat.ModifyInviteLinkPassword);
        repeat.ModifyInviteLinkPassword = null;
        Assert.IsTrue(GroupChangeUtil.IsEmpty(repeat));
        Assert.IsFalse(GroupChangeUtil.IsEmpty(GroupChangeUtil.ResolveConflict(previous, decoded, actions)));
    }

    /// <summary>Reconciles pending additions and requesting members into encrypted promotions.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void RewritesConflictingAdditions(bool requesting)
    {
        var operations = Operations.ForGroup(GroupSecretParams.Generate());
        var candidate = Issue(Bob);
        var actions = requesting ? operations.RequestJoin(candidate) : operations.JoinDirect(candidate);
        actions.Version = 8;
        var attempted = operations.DecryptChange(actions, Alice.ToServiceId());
        var state = new DecryptedGroup { Revision = 7 };
        state.PendingMembers.Add(new DecryptedPendingMember { ServiceIdBytes = Bytes(Bob), Role = Role.Default });
        var plain = GroupChangeUtil.ResolveConflict(state, attempted);
        var wire = GroupChangeUtil.ResolveConflict(state, attempted, actions);
        Assert.IsEmpty(plain.NewMembers);
        Assert.IsEmpty(plain.NewRequestingMembers);
        Assert.HasCount(1, wire.PromoteMembersPendingProfileKey);
        var promoted = operations.DecryptChange(wire, Alice.ToServiceId());
        Assert.AreEqual(Bytes(Bob), plain.PromotePendingMembers.Single().AciBytes);
        Assert.AreEqual(Bytes(Bob), promoted.PromotePendingMembers.Single().AciBytes);
        var updated = DecryptedGroupUtil.Apply(state, promoted);
        Assert.IsEmpty(updated.PendingMembers);
        Assert.IsNotNull(updated.FindMember(Bob));
    }

    /// <summary>Applies PNI to ACI promotion, admin approval and malformed pending removal handling.</summary>
    [TestMethod]
    public void MemberTransitions()
    {
        var group = GroupSecretParams.Generate();
        var operations = Operations.ForGroup(group);
        var state = new DecryptedGroup();
        state.PendingMembers.Add(new DecryptedPendingMember { ServiceIdBytes = ByteString.CopyFrom(BobPni.ToBinary()) });
        var change = operations.ApproveJoinRequests([Carol]);
        change.MergeFrom(operations.RequestJoin(Issue(Carol)));
        change.PromoteMembersPendingPniAciProfileKey.Add(new Change.PromoteMemberPendingPniAciProfileKeyAction
        {
            UserId = operations.EncryptServiceId(Bob.ToServiceId()),
            Pni = operations.EncryptServiceId(BobPni.ToServiceId()),
            ProfileKey = ByteString.CopyFrom(group.EncryptProfileKey(Profile, Bob).Serialize())
        });
        change.DeleteMembersPendingProfileKey.Add(new Change.DeleteMemberPendingProfileKeyAction { DeletedUserId = ByteString.CopyFrom([1]) });
        change.Version = 1;
        var decoded = operations.DecryptChange(change, BobPni.ToServiceId());
        Assert.AreEqual(Bytes(Bob), decoded.EditorServiceIdBytes);
        Assert.AreEqual(ByteString.CopyFrom(new byte[16]), decoded.DeletePendingMembers.Single().ServiceIdBytes);
        var updated = DecryptedGroupUtil.Apply(state, decoded);
        Assert.IsNotNull(updated.FindMember(Bob));
        Assert.IsNotNull(updated.FindMember(Carol));
        Assert.IsEmpty(updated.PendingMembers);
        Assert.IsEmpty(updated.RequestingMembers);
        var invalid = new DecryptedGroupChange { Revision = 2 };
        invalid.ModifyMemberRoles.Add(new DecryptedModifyMemberRole { AciBytes = Bytes(Alice), Role = Role.Administrator });
        Assert.ThrowsExactly<GroupChangeApplicationException>(() => DecryptedGroupUtil.Apply(updated, invalid));
    }

    /// <summary>Evicts oldest bans only when the new entries would exceed the configured limit.</summary>
    [TestMethod]
    [DataRow(0, 1, 0)]
    [DataRow(2, 1, 0)]
    [DataRow(4, 1, 1)]
    [DataRow(4, 2, 2)]
    public void BanCapacity(int previous, int added, int evicted)
    {
        var operations = Operations.ForGroup(GroupSecretParams.Generate());
        var bans = Enumerable.Range(1, previous).Select(i => new DecryptedBannedMember
        {
            ServiceIdBytes = Bytes(new Aci(Guid.NewGuid())), Timestamp = (ulong)i
        }).Reverse().ToArray();
        var members = Enumerable.Range(1, added).Select(_ => new Aci(Guid.NewGuid())).ToArray();
        var change = operations.Ban(members, bans, rejectJoinRequests: true);
        var result = operations.DecryptChange(change, Alice.ToServiceId());
        Assert.HasCount(added, result.NewBannedMembers);
        Assert.HasCount(added, result.DeleteRequestingMembers);
        CollectionAssert.AreEqual(bans.OrderBy(ban => ban.Timestamp).Take(evicted).Select(ban => ban.ServiceIdBytes).ToArray(),
            result.DeleteBannedMembers.Select(ban => ban.ServiceIdBytes).ToArray());
    }

    /// <summary>Verifies endorsements for an ordered member list and creates a token for the exact recipients.</summary>
    [TestMethod]
    public void GroupEndorsementFlow()
    {
        var group = GroupSecretParams.Generate();
        var state = new DecryptedGroup();
        state.Members.Add(new[] { new DecryptedMember { AciBytes = Bytes(Alice) }, new DecryptedMember { AciBytes = Bytes(Bob) } });
        ulong now = (ulong)Now.ToUnixTimeSeconds();
        ulong expiration = GroupSendEndorsementsResponse.DefaultExpiration(now);
        var key = GroupSendDerivedKeyPair.ForExpiration(expiration, Server);
        var response = GroupSendEndorsementsResponse.Issue(new[] { Alice, Bob }.Select(aci => group.EncryptServiceId(aci.ToServiceId())),
            key, new byte[32]);
        var operations = Operations.ForGroup(group);
        var endorsements = operations.ReceiveEndorsements(Alice, state, response, Now);
        Assert.IsNotNull(endorsements);
        var token = endorsements.Members[Bob].ToToken(group).ToFullToken(expiration);
        Assert.IsTrue(token.Verify([Bob.ToServiceId()], key, now));
        Assert.IsFalse(token.Verify([Alice.ToServiceId()], key, now));
        Assert.IsNull(operations.ReceiveEndorsements(Carol, state, response, Now));
        Assert.IsNull(operations.ReceiveEndorsements(Alice, state, response, DateTimeOffset.FromUnixTimeSeconds((long)expiration + 1)));
    }

    /// <summary>Enumerates every group change field in both schemas to verify action detection.</summary>
    [TestMethod]
    [DynamicData(nameof(ChangeFields))]
    public void IncludesGroupAction(bool encrypted, int field)
    {
        if (encrypted)
        {
            var change = new Actions { Version = 10, SourceUserId = ByteString.CopyFrom([1]) };
            Assert.IsTrue(GroupChangeUtil.IsEmpty(change));
            SetAction(change, field);
            Assert.IsFalse(GroupChangeUtil.IsEmpty(change));
        }
        else
        {
            var change = new DecryptedGroupChange { Revision = 10, EditorServiceIdBytes = Bytes(Alice) };
            Assert.IsTrue(GroupChangeUtil.IsEmpty(change));
            SetAction(change, field);
            Assert.IsFalse(GroupChangeUtil.IsEmpty(change));
        }
    }

    /// <summary>Supplies every non-metadata action field for both change schemas.</summary>
    public static IEnumerable<object[]> ChangeFields =>
        Actions.Descriptor.Fields.InFieldNumberOrder().Where(descriptor => descriptor.FieldNumber is not (1 or 2 or 25))
            .Select(descriptor => new object[] { true, descriptor.FieldNumber })
            .Concat(DecryptedGroupChange.Descriptor.Fields.InFieldNumberOrder().Where(descriptor => descriptor.FieldNumber is not (1 or 2))
                .Select(descriptor => new object[] { false, descriptor.FieldNumber }));

    private static void SetAction(IMessage message, int number)
    {
        var field = message.Descriptor.FindFieldByNumber(number);
        object item = field.FieldType switch
        {
            FieldType.Message => field.MessageType.Parser.ParseFrom(ByteString.Empty),
            FieldType.Enum => Enum.ToObject(field.EnumType.ClrType, 1),
            FieldType.Bytes => ByteString.CopyFrom([1]),
            FieldType.Bool => true,
            _ => throw new InvalidOperationException("Unsupported test field type.")
        };
        if (field.IsRepeated)
            ((IList)field.Accessor.GetValue(message)).Add(item);
        else
            field.Accessor.SetValue(message, item);
    }

    private static ExpiringProfileKeyCredential Issue(Aci aci)
    {
        ulong day = GroupsV2Service.RedemptionTime(Now);
        var context = ProfileKeyCredentialRequestContext.Create(aci, Profile, new byte[32]);
        var response = context.Request.Issue(Server, aci, Profile.GetCommitment(aci), day + 3 * 86_400, new byte[32]);
        return context.Receive(Server.GetPublicParams(), response, (ulong)Now.ToUnixTimeSeconds());
    }

    private static GroupChange Sign(Actions actions)
    {
        byte[] bytes = actions.ToByteArray();
        return new GroupChange { ChangeEpoch = 7, Actions = ByteString.CopyFrom(bytes), ServerSignature = ByteString.CopyFrom(Server.Sign(bytes)) };
    }

    private static ByteString Bytes(Aci aci) => ByteString.CopyFrom(aci.ToBinary());

    private static ByteString KeyBytes(params byte[] bytes) => ByteString.CopyFrom(bytes);
}
