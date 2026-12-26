// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/test/java/org/whispersystems/signalservice/api/groupsv2/GroupChangeUtil_resolveConflict_Test.java
// and GroupChangeUtil_resolveConflict_decryptedOnly_Test.java (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Linq;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Service.GroupsV2;
using LibSignal.Service.Proto.Groups;
using LibSignal.Service.Proto.Groups.Local;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Access = LibSignal.Service.Proto.Groups.AccessControl.Types.AccessRequired;
using Actions = LibSignal.Service.Proto.Groups.GroupChange.Types.Actions;
using Change = LibSignal.Service.Proto.Groups.GroupChange.Types.Actions.Types;
using Role = LibSignal.Service.Proto.Groups.Member.Types.Role;

namespace LibSignal.Protocol.Net.Tests.Service;

public sealed partial class DecryptedGroupChangeTests
{
    /// <summary>Keeps only the original applicable member actions and the corresponding encrypted entries.</summary>
    [TestMethod]
    public void ReconcilesExactMemberConflicts()
    {
        var a = new DecryptedMember { AciBytes = A, Role = Role.Default };
        var b = new DecryptedMember { AciBytes = B, Role = Role.Default };
        var c = new DecryptedMember { AciBytes = C, Role = Role.Default };
        var admin = new DecryptedMember { AciBytes = A, Role = Role.Administrator };
        var outsider = ByteString.CopyFrom(new Aci(Guid.Parse("d2d2d2d2-0000-4000-8000-000000000002")).ToBinary());
        var roles = new[] { RoleChange(A, Role.Administrator), RoleChange(B, Role.Administrator), RoleChange(C, Role.Default),
            RoleChange(outsider, Role.Administrator) };
        var roleChanges = new[] { RoleChange(A, Role.Default), RoleChange(B, Role.Administrator) };
        var roleState = new DecryptedGroup { Members = { admin, b, c } };
        var keys = new[] { Keyed(A, 1), Keyed(B, 2), Keyed(C, 3) };
        var updated = Keyed(B, 22);
        DecryptedMember[] keyChanges = [keys[0], updated, keys[2], Keyed(outsider, 4)];
        ByteString[] ids = [A, B, C];
        var invites = ids.Select(Invite).ToArray();
        var drops = ids.Select(id => new DecryptedPendingMemberRemoval { ServiceIdBytes = id, ServiceIdCipherText = FixtureCiphertext(id) }).ToArray();
        var promotions = ids.Select((id, i) => Keyed(id, (byte)(i + 1))).ToArray();

        VerifyListConflict(3, new() { Members = { a, c } }, new() { NewMembers = { a, b, c } }, new() { NewMembers = { b } },
            keys.Select(member => new Change.AddMemberAction { Added = new Member { Presentation = FixturePresentation(member.AciBytes, member.ProfileKey) } }).ToArray(), 1);
        VerifyListConflict(4, new() { Members = { b } }, new() { DeleteMembers = { ids } }, new() { DeleteMembers = { B } },
            ids.Select(id => new Change.DeleteMemberAction { DeletedUserId = FixtureCiphertext(id) }).ToArray(), 1);
        var deletedData = GroupChangeUtil.ResolveConflict(new DecryptedGroup { Members = { b, c } },
            new DecryptedGroupChange { DeleteMembers = { ids }, DeleteMembersDeleteData = { A, B } });
        Assert.AreEqual(new DecryptedGroupChange { DeleteMembers = { B, C }, DeleteMembersDeleteData = { B } }, deletedData);
        VerifyListConflict(5, roleState, new() { ModifyMemberRoles = { roleChanges } }, new() { ModifyMemberRoles = { roleChanges } },
            roleChanges.Select(WireRole).ToArray(), 0, 1);
        VerifyListConflict(5, roleState, new() { ModifyMemberRoles = { roles } }, new() { ModifyMemberRoles = { roles[1] } },
            roles.Select(WireRole).ToArray(), 1);
        VerifyListConflict(6, new() { Members = { keys } }, new() { ModifiedProfileKeys = { keyChanges } }, new() { ModifiedProfileKeys = { updated } },
            keyChanges.Select(member => new Change.ModifyMemberProfileKeyAction { Presentation = FixturePresentation(member.AciBytes, member.ProfileKey) }).ToArray(), 1);
        VerifyListConflict(7, new() { Members = { a }, PendingMembers = { invites[2] } }, new() { NewPendingMembers = { invites } },
            new() { NewPendingMembers = { invites[1] } }, keys.Select(member => new Change.AddMemberPendingProfileKeyAction
            {
                Added = new MemberPendingProfileKey { Member = new Member { Presentation = FixturePresentation(member.AciBytes, member.ProfileKey) } },
            }).ToArray(), 1);
        VerifyListConflict(8, new() { Members = { a }, PendingMembers = { invites[1] } }, new() { DeletePendingMembers = { drops } },
            new() { DeletePendingMembers = { drops[1] } }, drops.Select(remove => new Change.DeleteMemberPendingProfileKeyAction
            { DeletedUserId = remove.ServiceIdCipherText }).ToArray(), 1);
        VerifyListConflict(9, new() { Members = { a }, PendingMembers = { invites[1] } }, new() { PromotePendingMembers = { promotions } },
            new() { PromotePendingMembers = { promotions[1] } }, promotions.Select(member => new Change.PromoteMemberPendingProfileKeyAction
            { Presentation = FixturePresentation(member.AciBytes, member.ProfileKey) }).ToArray(), 1);

        var presentation = FixturePresentation(A, keys[0].ProfileKey);
        VerifyConflict(new() { PendingMembers = { invites[0] } }, new() { NewMembers = { a } }, new() { PromotePendingMembers = { a } },
            new() { AddMembers = { new Change.AddMemberAction { Added = new Member { Presentation = presentation } } } },
            new() { PromoteMembersPendingProfileKey = { new Change.PromoteMemberPendingProfileKeyAction { Presentation = presentation } } });
    }

    /// <summary>Resolves the original ordered request, ban and PNI promotion actions on both representations.</summary>
    [TestMethod]
    public void ReconcilesExactRequestAndBanConflicts()
    {
        var a = new DecryptedMember { AciBytes = A, Role = Role.Default };
        var c = new DecryptedMember { AciBytes = C, Role = Role.Default };
        ByteString[] ids = [A, B, C];
        var requests = ids.Select((id, i) => new DecryptedRequestingMember { AciBytes = id, ProfileKey = Keyed(id, (byte)(i + 1)).ProfileKey }).ToArray();
        var approvals = ids.Select(id => new DecryptedApproveMember { AciBytes = id, Role = Role.Default }).ToArray();
        var bans = ids.Select(id => new DecryptedBannedMember { ServiceIdBytes = id }).ToArray();
        var pniPromotion = new[] { Keyed(A, 1), Keyed(B, 2) };
        pniPromotion[0].PniBytes = ByteString.CopyFrom(Carol.Uuid.ToByteArray(bigEndian: true));
        pniPromotion[1].PniBytes = ByteString.CopyFrom(Alice.Uuid.ToByteArray(bigEndian: true));
        var additions = requests.Select(member => new Change.AddMemberPendingAdminApprovalAction
        {
            Added = new MemberPendingAdminApproval { Presentation = FixturePresentation(member.AciBytes, member.ProfileKey) },
        }).ToArray();

        VerifyListConflict(16, new() { Members = { a, c } }, new() { NewRequestingMembers = { requests } },
            new() { NewRequestingMembers = { requests[1] } }, additions, 1);
        var approvedA = Keyed(A, 1);
        var approvedC = Keyed(C, 3);
        VerifyConflict(new() { PendingMembers = { Invite(A), Invite(C) } }, new() { NewRequestingMembers = { requests } },
            new() { NewRequestingMembers = { requests[1] }, PromotePendingMembers = { approvedC, approvedA } },
            new() { AddMembersPendingAdminApproval = { additions } },
            new() { AddMembersPendingAdminApproval = { additions[1] }, PromoteMembersPendingProfileKey =
            {
                new Change.PromoteMemberPendingProfileKeyAction { Presentation = additions[2].Added.Presentation },
                new Change.PromoteMemberPendingProfileKeyAction { Presentation = additions[0].Added.Presentation },
            } });
        VerifyListConflict(17, new() { RequestingMembers = { requests[1] } }, new() { DeleteRequestingMembers = { ids } },
            new() { DeleteRequestingMembers = { B } }, ids.Select(id => new Change.DeleteMemberPendingAdminApprovalAction
            { DeletedUserId = FixtureCiphertext(id) }).ToArray(), 1);
        VerifyListConflict(18, new() { Members = { a }, RequestingMembers = { requests[1] } }, new() { PromoteRequestingMembers = { approvals } },
            new() { PromoteRequestingMembers = { approvals[1] } }, approvals.Select(item => new Change.PromoteMemberPendingAdminApprovalAction
            { UserId = item.AciBytes, Role = item.Role }).ToArray(), 1);
        VerifyListConflict(22, new() { Members = { a }, BannedMembers = { bans[2] } }, new() { NewBannedMembers = { bans } },
            new() { NewBannedMembers = { bans[0], bans[1] } }, bans.Select(ban => new Change.AddMemberBannedAction
            { Added = new MemberBanned { UserId = FixtureCiphertext(ban.ServiceIdBytes) } }).ToArray(), 0, 1);
        VerifyListConflict(23, new() { Members = { a }, BannedMembers = { bans[1] } }, new() { DeleteBannedMembers = { bans } },
            new() { DeleteBannedMembers = { bans[1] } }, bans.Select(ban => new Change.DeleteMemberBannedAction
            { DeletedUserId = FixtureCiphertext(ban.ServiceIdBytes) }).ToArray(), 1);
        VerifyListConflict(24, new() { Members = { a } }, new() { PromotePendingPniAciMembers = { pniPromotion } },
            new() { PromotePendingPniAciMembers = { pniPromotion[1] } }, pniPromotion.Select(member => new Change.PromoteMemberPendingPniAciProfileKeyAction
            { Presentation = FixturePresentation(member.PniBytes, member.ProfileKey) }).ToArray(), 1);
    }

    /// <summary>Retains changed scalar values and removes matching actions with the original wire payloads.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void ReconcilesExactAttributeConflicts(bool matching)
    {
        string title = matching ? "Existing title" : "New title";
        string description = matching ? "Existing description" : "New description";
        string avatar = matching ? "Existing avatar" : "New avatar";
        uint duration = matching ? 123U : 456U;
        Access policy = matching ? Access.Administrator : Access.Member;
        var wireTitle = ByteString.CopyFromUtf8(title + " encrypted");
        VerifyScalar(new() { Title = "Existing title" }, new() { NewTitle = new() { Value = title } },
            new() { ModifyTitle = new() { Title = wireTitle } });
        VerifyScalar(new() { Description = "Existing title" }, new() { NewDescription = new() { Value = title } },
            new() { ModifyDescription = new() { Description = wireTitle } });
        var descriptionState = new DecryptedGroup { Description = "Existing description" };
        var descriptionDelta = new DecryptedGroupChange { NewDescription = new() { Value = description } };
        Assert.AreEqual(matching ? new DecryptedGroupChange() : descriptionDelta, GroupChangeUtil.ResolveConflict(descriptionState, descriptionDelta));
        VerifyScalar(new() { Avatar = "Existing avatar" }, new() { NewAvatar = new() { Value = avatar } },
            new() { ModifyAvatar = new() { Avatar = avatar + " possibly encrypted" } });
        VerifyScalar(new() { DisappearingMessagesTimer = new() { Duration = 123 } }, new() { NewTimer = new() { Duration = duration } },
            new() { ModifyDisappearingMessageTimer = new() });
        VerifyScalar(new() { AccessControl = new() { Attributes = Access.Administrator } }, new() { NewAttributeAccess = policy },
            new() { ModifyAttributesAccess = new() { AttributesAccess = policy } });
        VerifyScalar(new() { AccessControl = new() { Members = Access.Administrator } }, new() { NewMemberAccess = policy },
            new() { ModifyMemberAccess = new() { MembersAccess = policy } });
        VerifyScalar(new() { AccessControl = new() { MemberLabel = Access.Administrator } }, new() { NewMemberLabelAccess = policy },
            new() { ModifyMemberLabelAccess = new() { MemberLabelAccess = policy } });
        VerifyScalar(new() { IsAnnouncementGroup = matching ? EnabledState.Enabled : EnabledState.Disabled },
            new() { NewIsAnnouncementGroup = EnabledState.Enabled }, new() { ModifyAnnouncementsOnly = new() { AnnouncementsOnly = true } });
        if (matching)
            VerifyScalar(new() { AccessControl = new() { AddFromInviteLink = Access.Administrator } }, new() { NewInviteLinkAccess = Access.Administrator },
                new() { ModifyAddFromInviteLinkAccess = new() { AddFromInviteLinkAccess = Access.Administrator } });
        else
        {
            var oldPassword = ByteString.CopyFrom(Enumerable.Repeat((byte)1, 16).ToArray());
            var newPassword = ByteString.CopyFrom(Enumerable.Repeat((byte)2, 16).ToArray());
            VerifyScalar(new() { InviteLinkPassword = oldPassword }, new() { NewInviteLinkPassword = newPassword },
                new() { ModifyInviteLinkPassword = new() { InviteLinkPassword = newPassword } });
        }

        void VerifyScalar(DecryptedGroup before, DecryptedGroupChange delta, Actions wire) =>
            VerifyConflict(before, delta, matching ? new() : delta, wire, matching ? new() : wire);
    }

    /// <summary>Resolves matching, different and absent-target labels and handles group termination flags.</summary>
    [TestMethod]
    public void ReconcilesExactLabelAndTerminationConflicts()
    {
        var id = ByteString.CopyFrom(new Aci(Guid.Parse("d1d1d1d1-0000-4000-8000-000000000001")).ToBinary());
        var missing = ByteString.CopyFrom(new Aci(Guid.Parse("d2d2d2d2-0000-4000-8000-000000000002")).ToBinary());
        VerifyLabel(id, "matching label", "matching label", "🔥", false);
        VerifyLabel(id, "Already Set", "Already Set", "🔥", false);
        VerifyLabel(id, "Old Label", "New Label", "🎉", true);
        VerifyLabel(missing, "", "foo bar", "🔥", false);
        VerifyLabel(missing, "", "Test", "🔥", false);
        VerifyConflict(new(), new(), new(), new(), new());

        foreach (bool terminated in new[] { false, true })
        foreach (bool deleteData in new[] { false, true })
        {
            var before = new DecryptedGroup { Revision = 5, Terminated = terminated };
            var update = new DecryptedGroupChange { Revision = 6, TerminateGroup = true, TerminateGroupDeleteData = deleteData };
            var wire = new Actions { Version = 6, TerminateGroup = new() { ClearMembership = deleteData } };
            VerifyConflict(before, update, terminated ? new() { Revision = 6 } : update, wire, terminated ? new() { Version = 6 } : wire);
        }

        void VerifyLabel(ByteString target, string current, string requested, string emoji, bool keep)
        {
            var before = new DecryptedGroup { Revision = 10, Members =
                { new DecryptedMember { AciBytes = id, Role = Role.Default, LabelString = current, LabelEmoji = current.Length == 0 ? "" : "🔥" } } };
            var change = new DecryptedGroupChange { ModifyMemberLabels =
                { new DecryptedModifyMemberLabel { AciBytes = target, LabelString = requested, LabelEmoji = emoji } } };
            var wire = new Actions { ModifyMemberLabels = { new Change.ModifyMemberLabelAction() } };
            VerifyConflict(before, change, keep ? change : new(), wire, keep ? wire : new());
        }
    }

    private static void VerifyListConflict(int field, DecryptedGroup state, DecryptedGroupChange change, DecryptedGroupChange expected,
        IMessage[] original, params int[] retained)
    {
        var wire = new Actions();
        foreach (var action in original)
            SetWireAction(wire, field, action);
        var wireExpected = new Actions();
        foreach (int index in retained)
            SetWireAction(wireExpected, field, original[index]);
        VerifyConflict(state, change, expected, wire, wireExpected);
    }

    private static void VerifyConflict(DecryptedGroup state, DecryptedGroupChange attempted, DecryptedGroupChange expected,
        Actions wire, Actions wireExpected)
    {
        Assert.AreEqual(expected, GroupChangeUtil.ResolveConflict(state, attempted));
        Assert.AreEqual(wireExpected, GroupChangeUtil.ResolveConflict(state, attempted, wire));
    }

    private static DecryptedMember Keyed(ByteString id, byte key) => new()
    { AciBytes = id, Role = Role.Default, ProfileKey = ByteString.CopyFrom(Enumerable.Repeat(key, 32).ToArray()) };

    private static DecryptedPendingMember Invite(ByteString id) => new()
    { ServiceIdBytes = id, ServiceIdCipherText = FixtureCiphertext(id), Role = Role.Default };

    private static DecryptedModifyMemberRole RoleChange(ByteString id, Role role) => new() { AciBytes = id, Role = role };

    private static Change.ModifyMemberRoleAction WireRole(DecryptedModifyMemberRole change) =>
        new() { UserId = FixtureCiphertext(change.AciBytes), Role = change.Role };

    private static ByteString FixtureCiphertext(ByteString id) => ByteString.CopyFrom([.. id, 0]);

    private static ByteString FixturePresentation(ByteString id, ByteString key) => ByteString.CopyFrom([.. id, .. key]);
}
