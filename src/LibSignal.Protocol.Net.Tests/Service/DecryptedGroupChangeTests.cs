// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/test/java/org/whispersystems/signalservice/api/groupsv2/DecryptedGroupUtil_apply_Test.java,
// DecryptedGroupUtilTest.kt, GroupChangeReconstructTest.java, GroupChangeUtil_resolveConflict_Test.java and
// GroupChangeUtil_resolveConflict_decryptedOnly_Test.java (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections;
using System.Collections.Generic;
using System.Linq;
using Google.Protobuf;
using Google.Protobuf.Reflection;
using LibSignal.Core;
using LibSignal.Service;
using LibSignal.Service.GroupsV2;
using LibSignal.Service.Proto.Groups;
using LibSignal.Service.Proto.Groups.Local;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Access = LibSignal.Service.Proto.Groups.AccessControl.Types.AccessRequired;
using Actions = LibSignal.Service.Proto.Groups.GroupChange.Types.Actions;
using Role = LibSignal.Service.Proto.Groups.Member.Types.Role;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Exercises the decrypted group change and conflict rules field by field.</summary>
[TestClass]
public sealed partial class DecryptedGroupChangeTests
{
    private static readonly Aci Alice = new(Guid.Parse("7d8f6fa5-c002-44c9-8edc-7bc780990a0d"));
    private static readonly Aci Bob = new(Guid.Parse("cb3f66d5-c18b-4b9d-9aac-51e5bba3675a"));
    private static readonly Aci Carol = new(Guid.Parse("b5832f6d-04f1-4108-ab20-bc375c2be774"));
    private static readonly ByteString A = ByteString.CopyFrom(Alice.ToBinary());
    private static readonly ByteString B = ByteString.CopyFrom(Bob.ToBinary());
    private static readonly ByteString C = ByteString.CopyFrom(Carol.ToBinary());
    private static readonly ByteString Key = ByteString.CopyFrom([1]);
    private static readonly ByteString NewKey = ByteString.CopyFrom([2]);
    private static readonly ByteString PendingCiphertext = ByteString.CopyFrom([3]);

    /// <summary>Applies each attribute change and reconstructs it from the resulting snapshot.</summary>
    [TestMethod]
    [DataRow(10)]
    [DataRow(11)]
    [DataRow(12)]
    [DataRow(13)]
    [DataRow(14)]
    [DataRow(15)]
    [DataRow(19)]
    [DataRow(20)]
    [DataRow(21)]
    [DataRow(27)]
    [DataRow(28)]
    public void AttributeChanges(int field)
    {
        var old = new DecryptedGroup { Revision = 2, AccessControl = new AccessControl() };
        var expected = old.Clone();
        expected.Revision = 3;
        var change = new DecryptedGroupChange { Revision = 3 };
        switch (field)
        {
            case 10:
                change.NewTitle = new DecryptedString { Value = "title" };
                expected.Title = "title";
                break;
            case 11:
                change.NewAvatar = new DecryptedString { Value = "avatar" };
                expected.Avatar = "avatar";
                break;
            case 12:
                change.NewTimer = new DecryptedTimer { Duration = 15 };
                expected.DisappearingMessagesTimer = new DecryptedTimer { Duration = 15 };
                break;
            case 13:
                change.NewAttributeAccess = expected.AccessControl.Attributes = Access.Administrator;
                break;
            case 14:
                change.NewMemberAccess = expected.AccessControl.Members = Access.Member;
                break;
            case 15:
                change.NewInviteLinkAccess = expected.AccessControl.AddFromInviteLink = Access.Any;
                break;
            case 19:
                change.NewInviteLinkPassword = expected.InviteLinkPassword = ByteString.CopyFrom([6]);
                break;
            case 20:
                change.NewDescription = new DecryptedString { Value = "description" };
                expected.Description = "description";
                break;
            case 21:
                change.NewIsAnnouncementGroup = expected.IsAnnouncementGroup = EnabledState.Enabled;
                break;
            case 27:
                change.NewMemberLabelAccess = expected.AccessControl.MemberLabel = Access.Administrator;
                break;
            case 28:
                change.TerminateGroup = expected.Terminated = true;
                break;
            default:
                throw new AssertFailedException("Unrecognized group action test case.");
        }
        Assert.AreEqual(expected, DecryptedGroupUtil.Apply(old, change));
        Assert.AreEqual(change, GroupChangeReconstruct.Reconstruct(old, expected));
        var wire = new Actions { Version = 3 };
        SetWireAction(wire, field, value: null);
        Assert.AreEqual(wire, GroupChangeUtil.ResolveConflict(old, change, wire));
        Assert.AreEqual(change, GroupChangeUtil.ResolveConflict(old, change));
        if (field == 19)
        {
            Assert.AreEqual(wire, GroupChangeUtil.ResolveConflict(expected, change, wire));
            Assert.AreEqual(change, GroupChangeUtil.ResolveConflict(expected, change));
        }
        else
        {
            Assert.IsTrue(GroupChangeUtil.IsEmpty(GroupChangeUtil.ResolveConflict(expected, change, wire)));
            Assert.IsTrue(GroupChangeUtil.IsEmpty(GroupChangeUtil.ResolveConflict(expected, change)));
        }
    }

    /// <summary>Checks applicable and redundant membership changes on both encrypted and decrypted conflict paths.</summary>
    [TestMethod]
    [DataRow(3)]
    [DataRow(4)]
    [DataRow(5)]
    [DataRow(6)]
    [DataRow(7)]
    [DataRow(8)]
    [DataRow(9)]
    [DataRow(16)]
    [DataRow(17)]
    [DataRow(18)]
    [DataRow(22)]
    [DataRow(23)]
    [DataRow(24)]
    [DataRow(26)]
    public void MembershipChanges(int field)
    {
        var old = new DecryptedGroup { Revision = 8 };
        old.Members.Add(Member(A));
        var change = new DecryptedGroupChange { Revision = 9 };
        var expected = old.Clone();
        expected.Revision = 9;
        bool reconstructable = true;
        switch (field)
        {
            case 3:
                change.NewMembers.Add(Member(B));
                expected.Members.Add(Member(B));
                break;
            case 4:
                change.DeleteMembers.Add(A);
                expected.Members.Clear();
                break;
            case 5:
                change.ModifyMemberRoles.Add(new DecryptedModifyMemberRole { AciBytes = A, Role = Role.Administrator });
                expected.Members[0].Role = Role.Administrator;
                break;
            case 6:
                expected.Members[0].ProfileKey = NewKey;
                change.ModifiedProfileKeys.Add(expected.Members[0].Clone());
                break;
            case 7:
                change.NewPendingMembers.Add(Pending(B));
                expected.PendingMembers.Add(Pending(B));
                break;
            case 8:
                old.PendingMembers.Add(Pending(B));
                change.DeletePendingMembers.Add(new DecryptedPendingMemberRemoval { ServiceIdBytes = B, ServiceIdCipherText = PendingCiphertext });
                break;
            case 9:
                old.PendingMembers.Add(Pending(B));
                change.PromotePendingMembers.Add(Member(B));
                expected.Members.Add(Member(B));
                break;
            case 16:
                change.NewRequestingMembers.Add(Request(B));
                expected.RequestingMembers.Add(Request(B));
                break;
            case 17:
                old.RequestingMembers.Add(Request(B));
                change.DeleteRequestingMembers.Add(B);
                break;
            case 18:
                old.RequestingMembers.Add(Request(B));
                change.PromoteRequestingMembers.Add(new DecryptedApproveMember { AciBytes = B, Role = Role.Default });
                expected.Members.Add(Member(B));
                break;
            case 22:
                change.NewBannedMembers.Add(new DecryptedBannedMember { ServiceIdBytes = B, Timestamp = 42 });
                expected.BannedMembers.Add(change.NewBannedMembers[0].Clone());
                break;
            case 23:
                old.BannedMembers.Add(new DecryptedBannedMember { ServiceIdBytes = B, Timestamp = 42 });
                change.DeleteBannedMembers.Add(new DecryptedBannedMember { ServiceIdBytes = B });
                break;
            case 24:
                var pni = ByteString.CopyFrom(new Pni(Bob.Uuid).ToBinary());
                old.PendingMembers.Add(Pending(pni));
                var member = Member(B);
                member.PniBytes = pni;
                change.PromotePendingPniAciMembers.Add(member);
                expected.Members.Add(member.Clone());
                reconstructable = false;
                break;
            case 26:
                change.ModifyMemberLabels.Add(new DecryptedModifyMemberLabel { AciBytes = A, LabelString = "member", LabelEmoji = "🔔" });
                expected.Members[0].LabelString = "member";
                expected.Members[0].LabelEmoji = "🔔";
                break;
            default:
                throw new AssertFailedException("Unrecognized group membership test case.");
        }
        var snapshot = old.Clone();
        Assert.AreEqual(expected, DecryptedGroupUtil.Apply(old, change));
        Assert.AreEqual(snapshot, old);
        if (reconstructable)
            Assert.AreEqual(change, GroupChangeReconstruct.Reconstruct(old, expected));
        var wire = new Actions { Version = 9 };
        SetWireAction(wire, field, value: null);
        Assert.AreEqual(wire, GroupChangeUtil.ResolveConflict(old, change, wire));
        Assert.AreEqual(change, GroupChangeUtil.ResolveConflict(old, change));
        // The server can assign a different timestamp to a repeated join request.
        Assert.AreEqual(field == 16 ? wire : new Actions { Version = 9 }, GroupChangeUtil.ResolveConflict(expected, change, wire));
        Assert.AreEqual(field == 16 ? change : new DecryptedGroupChange { Revision = 9 },
            GroupChangeUtil.ResolveConflict(expected, change));
    }

    /// <summary>Rejects invalid member changes while leaving the source snapshot intact.</summary>
    [TestMethod]
    [DataRow(5, false)]
    [DataRow(5, true)]
    [DataRow(6, false)]
    [DataRow(7, true)]
    [DataRow(9, false)]
    [DataRow(18, true)]
    [DataRow(24, false)]
    [DataRow(26, false)]
    public void RejectsInapplicableActions(int field, bool exists)
    {
        var previous = new DecryptedGroup { Revision = 10 };
        if (exists)
            previous.Members.Add(Member(A));
        var change = new DecryptedGroupChange { Revision = 11 };
        switch (field)
        {
            case 5:
                change.ModifyMemberRoles.Add(new DecryptedModifyMemberRole { AciBytes = A, Role = exists ? Role.Unknown : Role.Default });
                break;
            case 6:
                change.ModifiedProfileKeys.Add(Member(A));
                break;
            case 7:
                change.NewPendingMembers.Add(Pending(A));
                break;
            case 9:
                change.PromotePendingMembers.Add(Member(A));
                break;
            case 18:
                previous.Members.Clear();
                previous.RequestingMembers.Add(Request(A));
                change.PromoteRequestingMembers.Add(new DecryptedApproveMember { AciBytes = A, Role = Role.Unknown });
                break;
            case 24:
                change.PromotePendingPniAciMembers.Add(Member(A));
                break;
            case 26:
                change.ModifyMemberLabels.Add(new DecryptedModifyMemberLabel { AciBytes = A, LabelString = "label" });
                break;
        }
        var snapshot = previous.Clone();
        Assert.ThrowsExactly<GroupChangeApplicationException>(() => DecryptedGroupUtil.Apply(previous, change));
        Assert.AreEqual(snapshot, previous);
    }

    /// <summary>Checks no-op removals, repeated additions and direct promotion from pending or requesting state.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    [DataRow(3)]
    [DataRow(4)]
    [DataRow(5)]
    [DataRow(6)]
    [DataRow(7)]
    public void ToleratesRedundantOrOverlappingState(int mode)
    {
        var before = new DecryptedGroup();
        var expected = new DecryptedGroup { Revision = 1 };
        var change = new DecryptedGroupChange { Revision = 1 };
        switch (mode)
        {
            case 0:
                before.Members.Add(Member(A));
                change.NewMembers.Add(new DecryptedMember { AciBytes = A, Role = Role.Administrator, ProfileKey = NewKey });
                expected.Members.Add(change.NewMembers[0]);
                break;
            case 1:
                change.DeleteMembers.Add([A, B]);
                break;
            case 2:
                before.PendingMembers.Add(Pending(A));
                change.NewPendingMembers.Add(Pending(A));
                expected.PendingMembers.Add(Pending(A));
                break;
            case 3:
                change.DeletePendingMembers.Add(new DecryptedPendingMemberRemoval { ServiceIdBytes = A, ServiceIdCipherText = PendingCiphertext });
                break;
            case 4:
                before.PendingMembers.Add(Pending(A));
                change.NewMembers.Add(Member(A));
                expected.Members.Add(Member(A));
                break;
            case 5:
                before.RequestingMembers.Add(Request(A));
                change.NewMembers.Add(Member(A));
                expected.Members.Add(Member(A));
                break;
            case 6:
                before.BannedMembers.Add(new DecryptedBannedMember { ServiceIdBytes = B, Timestamp = 1 });
                change.NewBannedMembers.Add(new DecryptedBannedMember { ServiceIdBytes = B, Timestamp = 2 });
                expected.BannedMembers.Add(before.BannedMembers[0]);
                break;
            case 7:
                before.InviteLinkPassword = expected.InviteLinkPassword = Key;
                break;
        }
        Assert.AreEqual(expected, DecryptedGroupUtil.Apply(before, change));
    }

    /// <summary>Preserves the remaining member while applying removals and drops stale delete-data instructions.</summary>
    [TestMethod]
    public void RemovesMembersInOrder()
    {
        var before = new DecryptedGroup { Revision = 8 };
        before.Members.Add([Member(A), Member(B), Member(C)]);
        var change = new DecryptedGroupChange { Revision = 9 };
        change.DeleteMembers.Add([A, B]);
        change.DeleteMembersDeleteData.Add([B, C]);
        var reconciled = GroupChangeUtil.ResolveConflict(before, change);
        CollectionAssert.AreEqual(new[] { B }, reconciled.DeleteMembersDeleteData.ToArray());
        var after = DecryptedGroupUtil.Apply(before, reconciled);
        Assert.AreEqual(C, after.Members.Single().AciBytes);
        CollectionAssert.AreEqual(new[] { A, B }, GroupChangeReconstruct.Reconstruct(before, after).DeleteMembers.ToArray());
        Assert.AreEqual(after, before.RemoveMember(Alice, 9).RemoveMember(Bob, 9));
    }

    /// <summary>Decodes editor, pending and deleted member identifiers, including malformed entries.</summary>
    [TestMethod]
    public void ExtractsServiceIdentifiers()
    {
        var pni = new Pni(Bob.Uuid);
        var pniBytes = ByteString.CopyFrom(pni.ToBinary());
        var bad = ByteString.CopyFrom([1]);
        var change = new DecryptedGroupChange { EditorServiceIdBytes = pniBytes };
        change.DeleteMembers.Add([A, bad]);
        change.DeletePendingMembers.Add([new DecryptedPendingMemberRemoval { ServiceIdBytes = bad },
            new DecryptedPendingMemberRemoval { ServiceIdBytes = pniBytes }]);
        change.DeleteRequestingMembers.Add([bad, B]);
        Assert.AreEqual(pni.ToServiceId(), DecryptedGroupUtil.GetEditor(change));
        CollectionAssert.AreEqual(new[] { Alice.ToServiceId() }, DecryptedGroupUtil.GetRemovedMemberIds(change).ToArray());
        CollectionAssert.AreEqual(new[] { pni.ToServiceId() }, DecryptedGroupUtil.GetRemovedPendingIds(change).ToArray());
        CollectionAssert.AreEqual(new[] { Bob.ToServiceId() }, DecryptedGroupUtil.GetRemovedRequestingIds(change).ToArray());
        CollectionAssert.AreEqual(new[] { Alice.ToServiceId(), pni.ToServiceId(), new Aci(Guid.Empty).ToServiceId() },
            DecryptedGroupUtil.GetPendingIds([Pending(A), Pending(pniBytes), Pending(bad)]).ToArray());
    }

    /// <summary>Extracts the original two pending and removed ACIs and handles an 18-byte malformed identifier.</summary>
    [TestMethod]
    public void ExtractsPendingAndRemovedAcis()
    {
        var malformed = ByteString.CopyFrom(Enumerable.Range(1, 18).Select(value => (byte)value).ToArray());
        var change = new DecryptedGroupChange { EditorServiceIdBytes = A };
        change.NewPendingMembers.Add([new() { ServiceIdBytes = A }, new() { ServiceIdBytes = B }, new() { ServiceIdBytes = malformed }]);
        change.DeletePendingMembers.Add([new() { ServiceIdBytes = A }, new() { ServiceIdBytes = B }, new() { ServiceIdBytes = malformed }]);
        change.DeleteMembers.Add([A, B, malformed]);

        Assert.AreEqual(Alice.ToServiceId(), DecryptedGroupUtil.GetEditor(change));
        Assert.AreEqual(Alice.ToServiceId(), ServiceIdentifiers.Parse(null, change.NewPendingMembers[0].ServiceIdBytes.Span));
        Assert.IsNull(ServiceIdentifiers.Parse(null, change.NewPendingMembers[2].ServiceIdBytes.Span));
        ServiceId[] expected = [Alice.ToServiceId(), Bob.ToServiceId()];
        CollectionAssert.AreEqual(new[] { expected[0], expected[1], new Aci(Guid.Empty).ToServiceId() },
            DecryptedGroupUtil.GetPendingIds(change.NewPendingMembers).ToArray());
        CollectionAssert.AreEqual(expected, DecryptedGroupUtil.GetRemovedPendingIds(change).ToArray());
        CollectionAssert.AreEqual(expected, DecryptedGroupUtil.GetRemovedMemberIds(change).ToArray());
    }

    /// <summary>Reconstructs each original group attribute change as a complete decrypted delta.</summary>
    [TestMethod]
    public void ReconstructsExactAttributeDeltas()
    {
        var oldPassword = ByteString.CopyFrom(Enumerable.Repeat((byte)1, 16).ToArray());
        var newPassword = ByteString.CopyFrom(Enumerable.Repeat((byte)2, 16).ToArray());
        (DecryptedGroup Before, DecryptedGroup After, DecryptedGroupChange Expected)[] cases =
        [
            (new(), new(), new()),
            (new() { Revision = 10 }, new() { Revision = 20 }, new() { Revision = 20 }),
            (new() { Title = "A" }, new() { Title = "B" }, new() { NewTitle = new() { Value = "B" } }),
            (new() { Description = "A" }, new() { Description = "B" }, new() { NewDescription = new() { Value = "B" } }),
            (new() { IsAnnouncementGroup = EnabledState.Disabled }, new() { IsAnnouncementGroup = EnabledState.Enabled },
                new() { NewIsAnnouncementGroup = EnabledState.Enabled }),
            (new() { Avatar = "A" }, new() { Avatar = "B" }, new() { NewAvatar = new() { Value = "B" } }),
            (new() { DisappearingMessagesTimer = new() { Duration = 100 } }, new() { DisappearingMessagesTimer = new() { Duration = 200 } },
                new() { NewTimer = new() { Duration = 200 } }),
            (new() { AccessControl = new() { Attributes = Access.Member } }, new() { AccessControl = new() { Attributes = Access.Administrator } },
                new() { NewAttributeAccess = Access.Administrator }),
            (new() { AccessControl = new() { Members = Access.Administrator } }, new() { AccessControl = new() { Members = Access.Member } },
                new() { NewMemberAccess = Access.Member }),
            (new() { AccessControl = new() { Members = Access.Member, Attributes = Access.Administrator } },
                new() { AccessControl = new() { Members = Access.Administrator, Attributes = Access.Member } },
                new() { NewMemberAccess = Access.Administrator, NewAttributeAccess = Access.Member }),
            (new() { AccessControl = new() { AddFromInviteLink = Access.Administrator } },
                new() { AccessControl = new() { AddFromInviteLink = Access.Unsatisfiable } },
                new() { NewInviteLinkAccess = Access.Unsatisfiable }),
            (new() { InviteLinkPassword = oldPassword }, new() { InviteLinkPassword = newPassword }, new() { NewInviteLinkPassword = newPassword }),
            (new() { AccessControl = new() { MemberLabel = Access.Administrator } }, new() { AccessControl = new() { MemberLabel = Access.Member } },
                new() { NewMemberLabelAccess = Access.Member }),
            (new(), new() { Terminated = true }, new() { TerminateGroup = true }),
        ];
        foreach (var (before, after, expected) in cases)
            Assert.AreEqual(expected, GroupChangeReconstruct.Reconstruct(before, after));
    }

    /// <summary>Reconstructs membership, invitations, approvals, roles, profile keys and bans as complete deltas.</summary>
    [TestMethod]
    public void ReconstructsExactMembershipDeltas()
    {
        var a = new DecryptedMember { AciBytes = A, Role = Role.Default };
        var b = new DecryptedMember { AciBytes = B, Role = Role.Default };
        var invited = new DecryptedPendingMember { ServiceIdBytes = A, ServiceIdCipherText = PendingCiphertext, Role = Role.Default };
        var removedInvite = new DecryptedPendingMemberRemoval { ServiceIdBytes = A, ServiceIdCipherText = PendingCiphertext };
        var aWithKey = Member(A);
        var adminA = aWithKey.Clone();
        adminA.Role = Role.Administrator;
        var adminWithNewKey = adminA.Clone();
        adminWithNewKey.ProfileKey = ByteString.CopyFrom(Enumerable.Repeat((byte)121, 32).ToArray());
        var requestA = Request(A);
        var updatedRequest = new DecryptedRequestingMember { AciBytes = A, ProfileKey = adminWithNewKey.ProfileKey };
        var requestB = new DecryptedRequestingMember { AciBytes = B, ProfileKey = adminWithNewKey.ProfileKey };
        var banned = new DecryptedBannedMember { ServiceIdBytes = A };
        (DecryptedGroup Before, DecryptedGroup After, DecryptedGroupChange Expected)[] cases =
        [
            (new(), new() { Members = { a } }, new() { NewMembers = { a } }),
            (new() { Members = { a } }, new(), new() { DeleteMembers = { A } }),
            (new() { Members = { a } }, new() { Members = { a, b } }, new() { NewMembers = { b } }),
            (new() { Members = { a, b } }, new() { Members = { b } }, new() { DeleteMembers = { A } }),
            (new() { PendingMembers = { invited } }, new() { Members = { a } }, new() { PromotePendingMembers = { a } }),
            (new() { PendingMembers = { invited } }, new(), new() { DeletePendingMembers = { removedInvite } }),
            (new(), new() { PendingMembers = { invited } }, new() { NewPendingMembers = { invited } }),
            (new() { Members = { aWithKey } }, new() { Members = { adminA } }, new() { ModifyMemberRoles =
                { new DecryptedModifyMemberRole { AciBytes = A, Role = Role.Administrator } } }),
            (new() { Members = { adminA } }, new() { Members = { aWithKey } }, new() { ModifyMemberRoles =
                { new DecryptedModifyMemberRole { AciBytes = A, Role = Role.Default } } }),
            (new() { Members = { adminA } }, new() { Members = { adminWithNewKey } }, new() { ModifiedProfileKeys = { adminWithNewKey } }),
            (new(), new() { RequestingMembers = { requestA } }, new() { NewRequestingMembers = { requestA } }),
            (new() { RequestingMembers = { requestA } }, new() { RequestingMembers = { updatedRequest, requestB } }, new() { NewRequestingMembers = { requestB } }),
            (new() { RequestingMembers = { requestA } }, new(), new() { DeleteRequestingMembers = { A } }),
            (new() { RequestingMembers = { requestB } }, new() { Members =
                { new DecryptedMember { AciBytes = B, Role = Role.Administrator, ProfileKey = requestB.ProfileKey } } },
                new() { PromoteRequestingMembers = { new DecryptedApproveMember { AciBytes = B, Role = Role.Administrator } } }),
            (new(), new() { BannedMembers = { banned } }, new() { NewBannedMembers = { banned } }),
            (new() { BannedMembers = { banned } }, new(), new() { DeleteBannedMembers = { banned } }),
        ];
        foreach (var (before, after, expected) in cases)
            Assert.AreEqual(expected, GroupChangeReconstruct.Reconstruct(before, after));
    }

    /// <summary>Reconstructs the original member label replacement and removal with the exact editor identifier.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void ReconstructsExactLabelDeltas(bool removing)
    {
        var id = ByteString.CopyFrom(new Aci(Guid.Parse("d1d1d1d1-0000-4000-8000-000000000001")).ToBinary());
        var before = new DecryptedMember { AciBytes = id, Role = Role.Default };
        var after = before.Clone();
        if (removing)
        {
            before.LabelEmoji = "🎉";
            before.LabelString = "existing label";
        }
        else
        {
            after.LabelEmoji = "🎉";
            after.LabelString = "New Label";
        }
        var change = GroupChangeReconstruct.Reconstruct(new DecryptedGroup { Members = { before } }, new DecryptedGroup { Members = { after } });
        Assert.AreEqual(new DecryptedModifyMemberLabel { AciBytes = id, LabelEmoji = after.LabelEmoji, LabelString = after.LabelString },
            change.ModifyMemberLabels.Single());
    }

    /// <summary>Applies the original revision, attribute, access policy and password changes to complete snapshots.</summary>
    [TestMethod]
    public void AppliesExactAttributeDeltas()
    {
        var oldPassword = ByteString.CopyFrom(Enumerable.Repeat((byte)1, 16).ToArray());
        var newPassword = ByteString.CopyFrom(Enumerable.Repeat((byte)2, 16).ToArray());
        var access = new AccessControl { Attributes = Access.Administrator, Members = Access.Member };
        var originalLink = new AccessControl { Attributes = Access.Member, Members = Access.Member, AddFromInviteLink = Access.Unsatisfiable };
        var labelAccess = new AccessControl { Attributes = Access.Administrator, Members = Access.Administrator, MemberLabel = Access.Administrator };
        Apply(new(), new(), new(), revision: 9);
        Apply(new() { Title = "Old title" }, new() { NewTitle = new() { Value = "New title" } }, new() { Title = "New title" });
        Apply(new() { Description = "Old description" }, new() { NewDescription = new() { Value = "New Description" } },
            new() { Description = "New Description" });
        Apply(new() { IsAnnouncementGroup = EnabledState.Disabled }, new() { NewIsAnnouncementGroup = EnabledState.Enabled },
            new() { IsAnnouncementGroup = EnabledState.Enabled });
        Apply(new() { Avatar = "https://cnd/oldavatar" }, new() { NewAvatar = new() { Value = "https://cnd/newavatar" } },
            new() { Avatar = "https://cnd/newavatar" });
        Apply(new() { DisappearingMessagesTimer = new() { Duration = 100 } }, new() { NewTimer = new() { Duration = 2000 } },
            new() { DisappearingMessagesTimer = new() { Duration = 2000 } });
        Apply(new() { AccessControl = access }, new() { NewAttributeAccess = Access.Member },
            new() { AccessControl = new() { Attributes = Access.Member, Members = Access.Member } });
        Apply(new() { AccessControl = access }, new() { NewMemberAccess = Access.Administrator },
            new() { AccessControl = new() { Attributes = Access.Administrator, Members = Access.Administrator } });
        Apply(new() { AccessControl = access }, new() { NewAttributeAccess = Access.Member, NewMemberAccess = Access.Administrator },
            new() { AccessControl = new() { Attributes = Access.Member, Members = Access.Administrator } });
        Apply(new() { AccessControl = originalLink }, new() { NewInviteLinkAccess = Access.Administrator },
            new() { AccessControl = new() { Attributes = Access.Member, Members = Access.Member, AddFromInviteLink = Access.Administrator } });
        Apply(new() { AccessControl = labelAccess }, new() { NewMemberLabelAccess = Access.Member },
            new() { AccessControl = new() { Attributes = Access.Administrator, Members = Access.Administrator, MemberLabel = Access.Member } });
        Apply(new() { InviteLinkPassword = oldPassword }, new() { NewInviteLinkPassword = newPassword }, new() { InviteLinkPassword = newPassword });
        Apply(new() { InviteLinkPassword = oldPassword }, new(), new() { InviteLinkPassword = oldPassword });
        Apply(new(), new() { TerminateGroup = true }, new() { Terminated = true });
    }

    /// <summary>Applies additions, replacements, role changes and removals to the original ordered member fixtures.</summary>
    [TestMethod]
    public void AppliesExactMemberDeltas()
    {
        var alice = new DecryptedMember { AciBytes = A, Role = Role.Default };
        var bob = new DecryptedMember { AciBytes = B, Role = Role.Default };
        var keyedBob = bob.Clone();
        keyedBob.ProfileKey = ByteString.CopyFrom(Enumerable.Repeat((byte)1, 32).ToArray());
        var bobWithNewKey = keyedBob.Clone();
        bobWithNewKey.ProfileKey = ByteString.CopyFrom(Enumerable.Repeat((byte)2, 32).ToArray());
        var adminAlice = new DecryptedMember { AciBytes = A, Role = Role.Administrator };
        var adminBob = new DecryptedMember { AciBytes = B, Role = Role.Administrator };
        Apply(new() { Members = { alice } }, new() { NewMembers = { bob } }, new() { Members = { alice, bob } });
        Apply(new() { Members = { alice, bob } }, new() { NewMembers = { bob } }, new() { Members = { alice, bob } });
        Apply(new() { Members = { alice, keyedBob } }, new() { NewMembers = { bobWithNewKey } }, new() { Members = { alice, bobWithNewKey } });
        Apply(new() { Members = { alice, bob } }, new() { DeleteMembers = { A } }, new() { Members = { bob } }, revision: 13);
        Apply(new() { Members = { alice, bob } }, new() { DeleteMembers = { A, B } }, new(), revision: 13);
        Apply(new() { Members = { alice } }, new() { DeleteMembers = { B } }, new() { Members = { alice } }, revision: 13);
        Apply(new() { Members = { alice, adminBob } }, new() { ModifyMemberRoles =
        {
            new DecryptedModifyMemberRole { AciBytes = A, Role = Role.Administrator },
            new DecryptedModifyMemberRole { AciBytes = B, Role = Role.Default },
        } }, new() { Members = { adminAlice, bob } }, revision: 13);
        Apply(new() { Members = { alice, keyedBob } }, new() { ModifiedProfileKeys = { bobWithNewKey } },
            new() { Members = { alice, bobWithNewKey } }, revision: 13);
        adminBob.ProfileKey = keyedBob.ProfileKey;
        var updatedAdmin = adminBob.Clone();
        updatedAdmin.ProfileKey = bobWithNewKey.ProfileKey;
        Apply(new() { Members = { alice, adminBob } }, new() { ModifiedProfileKeys =
            { new DecryptedMember { AciBytes = B, ProfileKey = updatedAdmin.ProfileKey } } },
            new() { Members = { alice, updatedAdmin } }, revision: 13);
        Reject(new() { Members = { alice } }, new() { ModifyMemberRoles =
            { new DecryptedModifyMemberRole { AciBytes = B, Role = Role.Administrator } } }, revision: 13);
        Reject(new() { Members = { alice } }, new() { ModifyMemberRoles =
            { new DecryptedModifyMemberRole { AciBytes = A } } }, revision: 13);
        Reject(new() { Members = { alice, keyedBob } }, new() { ModifiedProfileKeys =
            { new DecryptedMember { AciBytes = C, ProfileKey = bobWithNewKey.ProfileKey } } }, revision: 13);
    }

    /// <summary>Applies complete invitation, request and ban deltas with existing members and sibling records.</summary>
    [TestMethod]
    public void AppliesExactInvitationDeltas()
    {
        var alice = new DecryptedMember { AciBytes = A, Role = Role.Default };
        var bob = Member(B);
        var carol = Member(C);
        var fourth = ByteString.CopyFrom(new Aci(Guid.Parse("fdf52f6a-ec91-4c3b-9bd1-be34b69b8aeb")).ToBinary());
        var invite = new DecryptedPendingMember { ServiceIdBytes = B, ServiceIdCipherText = B, Role = Role.Default };
        var inviteC = new DecryptedPendingMember { ServiceIdBytes = C, ServiceIdCipherText = C, Role = Role.Default };
        var lastInvite = new DecryptedPendingMember { ServiceIdBytes = fourth, ServiceIdCipherText = fourth, Role = Role.Default };
        var ban = new DecryptedBannedMember { ServiceIdBytes = B };
        var removal = new DecryptedPendingMemberRemoval { ServiceIdCipherText = B };
        var requestB = Request(B);
        var requestC = Request(C);
        var requestFourth = Request(fourth);
        Apply(new() { Members = { alice } }, new() { NewPendingMembers = { invite } }, new() { Members = { alice }, PendingMembers = { invite } });
        Apply(new() { Members = { alice }, PendingMembers = { invite } }, new() { NewPendingMembers = { invite } },
            new() { Members = { alice }, PendingMembers = { invite } });
        Reject(new() { Members = { alice, bob } }, new() { NewPendingMembers = { invite } });
        Apply(new() { Members = { alice }, PendingMembers = { invite } }, new() { DeletePendingMembers = { removal } }, new() { Members = { alice } });
        Apply(new() { Members = { alice } }, new() { DeletePendingMembers = { removal } }, new() { Members = { alice } });
        Apply(new() { Members = { alice }, PendingMembers = { invite } }, new() { PromotePendingMembers = { bob } }, new() { Members = { alice, bob } });
        Reject(new() { Members = { alice } }, new() { PromotePendingMembers = { new DecryptedMember { AciBytes = B, Role = Role.Administrator, ProfileKey = Key } } });
        Apply(new() { Members = { alice }, PendingMembers = { invite, inviteC, lastInvite } }, new() { NewMembers = { bob, carol } },
            new() { Members = { alice, bob, carol }, PendingMembers = { lastInvite } });
        Apply(new() { Members = { alice }, RequestingMembers = { requestB, requestC, requestFourth } }, new() { NewMembers = { bob, carol } },
            new() { Members = { alice, bob, carol }, RequestingMembers = { requestFourth } });
        Apply(new() { RequestingMembers = { requestB } }, new() { NewRequestingMembers = { requestC } }, new() { RequestingMembers = { requestB, requestC } });
        Apply(new() { RequestingMembers = { requestB, requestC } }, new() { DeleteRequestingMembers = { B } },
            new() { RequestingMembers = { requestC } }, revision: 13);
        var adminCarol = carol.Clone();
        adminCarol.Role = Role.Administrator;
        Apply(new() { RequestingMembers = { requestB, requestC, requestFourth } }, new() { PromoteRequestingMembers =
        {
            new DecryptedApproveMember { AciBytes = B, Role = Role.Default },
            new DecryptedApproveMember { AciBytes = C, Role = Role.Administrator },
        } }, new() { Members = { bob, adminCarol }, RequestingMembers = { requestFourth } }, revision: 13);
        Reject(new() { RequestingMembers = { requestB } }, new() { PromoteRequestingMembers = { new DecryptedApproveMember { AciBytes = B } } }, revision: 13);
        Apply(new() { Members = { alice } }, new() { NewBannedMembers = { ban } }, new() { Members = { alice }, BannedMembers = { ban } });
        Apply(new() { Members = { alice }, BannedMembers = { ban } }, new() { NewBannedMembers = { ban } },
            new() { Members = { alice }, BannedMembers = { ban } });
        Apply(new() { Members = { alice }, BannedMembers = { ban } }, new() { DeleteBannedMembers = { ban } }, new() { Members = { alice } });
        var pendingPni = new DecryptedPendingMember { ServiceIdBytes = C, ServiceIdCipherText = C, Role = Role.Default };
        var promoted = new DecryptedMember { AciBytes = B, PniBytes = C, ProfileKey = Key };
        Apply(new() { Members = { alice }, PendingMembers = { pendingPni } }, new() { PromotePendingPniAciMembers = { promoted } },
            new() { Members = { alice, promoted } });
    }

    /// <summary>Applies the exact member label setting and clearing cases and rejects an unknown target.</summary>
    [TestMethod]
    public void AppliesExactMemberLabels()
    {
        var id = ByteString.CopyFrom(new Aci(Guid.Parse("d1d1d1d1-0000-4000-8000-000000000001")).ToBinary());
        var absentId = ByteString.CopyFrom(new Aci(Guid.Parse("d2d2d2d2-0000-4000-8000-000000000002")).ToBinary());
        var member = new DecryptedMember { AciBytes = id, Role = Role.Default };
        var labeled = new DecryptedMember { AciBytes = id, Role = Role.Default, LabelEmoji = "🎉", LabelString = "Test Label" };
        Apply(new() { Members = { member } }, new() { ModifyMemberLabels =
            { new DecryptedModifyMemberLabel { AciBytes = id, LabelEmoji = "🎉", LabelString = "Test Label" } } }, new() { Members = { labeled } });
        Apply(new() { Members = { labeled } }, new() { ModifyMemberLabels =
            { new DecryptedModifyMemberLabel { AciBytes = id, LabelEmoji = "", LabelString = "" } } }, new() { Members = { member } });
        Reject(new() { Members = { member } }, new() { ModifyMemberLabels =
            { new DecryptedModifyMemberLabel { AciBytes = absentId, LabelEmoji = "🎉", LabelString = "Test Label" } } });
    }

    /// <summary>Marks identity-key updates, labels and added bans as silent and rechecks on adding a visible change.</summary>
    [TestMethod]
    public void SilentFields()
    {
        var change = new DecryptedGroupChange { Revision = 7 };
        Assert.IsTrue(GroupChangeUtil.IsSilent(change));
        change.ModifiedProfileKeys.Add(Member(A));
        change.ModifyMemberLabels.Add(new DecryptedModifyMemberLabel { AciBytes = A });
        change.NewBannedMembers.Add(new DecryptedBannedMember { ServiceIdBytes = B });
        Assert.IsFalse(GroupChangeUtil.IsEmpty(change));
        Assert.IsTrue(GroupChangeUtil.IsSilent(change));
        Assert.IsTrue(GroupChangeUtil.GetChangedFields(change).SetEquals(
            [GroupChangeField.ProfileKeys, GroupChangeField.MemberLabels, GroupChangeField.BannedMembers]));
        change.DeleteBannedMembers.Add(new DecryptedBannedMember { ServiceIdBytes = B });
        Assert.IsFalse(GroupChangeUtil.IsSilent(change));
    }

    /// <summary>Classifies mixed profile-key updates according to the accompanying membership action.</summary>
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public void SilentProfileKeyCombinations(bool addBan)
    {
        var change = new DecryptedGroupChange();
        change.ModifiedProfileKeys.Add(Member(A));
        if (addBan)
            change.NewBannedMembers.Add(new DecryptedBannedMember());
        else
            change.NewMembers.Add(Member(B));

        Assert.IsTrue(GroupChangeUtil.GetChangedFields(change).SetEquals(
            [GroupChangeField.ProfileKeys, addBan ? GroupChangeField.BannedMembers : GroupChangeField.Members]));
        Assert.AreEqual(addBan, GroupChangeUtil.IsSilent(change));
    }

    /// <summary>Applies compound membership and access updates while keeping untouched state in order.</summary>
    [TestMethod]
    public void AppliesCompoundChanges()
    {
        var old = new DecryptedGroup
        {
            Revision = 13, InviteLinkPassword = Key, AccessControl = new AccessControl { AddFromInviteLink = Access.Any }
        };
        var admin = Member(A);
        admin.Role = Role.Administrator;
        admin.LabelString = "original";
        admin.LabelEmoji = "⭐";
        old.Members.Add([admin, Member(B)]);
        old.RequestingMembers.Add(Request(C));
        var change = new DecryptedGroupChange { Revision = 14, NewAttributeAccess = Access.Administrator, NewMemberAccess = Access.Member };
        change.ModifiedProfileKeys.Add(new DecryptedMember { AciBytes = A, ProfileKey = NewKey });
        change.ModifyMemberLabels.Add(new DecryptedModifyMemberLabel { AciBytes = A });
        change.DeleteMembers.Add(C);
        change.DeleteRequestingMembers.Add(C);
        var expected = old.Clone();
        expected.Revision = 14;
        expected.AccessControl.Attributes = Access.Administrator;
        expected.AccessControl.Members = Access.Member;
        expected.Members[0].ProfileKey = NewKey;
        expected.Members[0].LabelString = "";
        expected.Members[0].LabelEmoji = "";
        expected.RequestingMembers.Clear();
        Assert.AreEqual(expected, DecryptedGroupUtil.Apply(old, change));
        var reconstructed = GroupChangeReconstruct.Reconstruct(old, expected);
        CollectionAssert.AreEqual(new[] { C }, reconstructed.DeleteRequestingMembers.ToArray());
        Assert.IsEmpty(reconstructed.DeleteMembers);
        Assert.AreEqual(expected, DecryptedGroupUtil.Apply(old, reconstructed));
    }

    /// <summary>Reconstructs revisions, independent membership changes and label clearing.</summary>
    [TestMethod]
    public void ReconstructsRevisionAndMembershipByIdentifier()
    {
        var old = new DecryptedGroup();
        Assert.AreEqual(new DecryptedGroupChange(), GroupChangeReconstruct.Reconstruct(old, new()));
        Assert.AreEqual(new DecryptedGroupChange { Revision = 5 },
            GroupChangeReconstruct.Reconstruct(old, new() { Revision = 5 }));
        var member = Member(A);
        member.Role = Role.Administrator;
        member.LabelString = "label";
        member.LabelEmoji = "⭐";
        old.Members.Add(member);
        old.RequestingMembers.Add(Request(B));
        var next = old.Clone();
        next.Revision = 6;
        next.Members[0] = Member(A);
        next.RequestingMembers[0].ProfileKey = NewKey;
        next.RequestingMembers.Add(Request(C));
        var actual = GroupChangeReconstruct.Reconstruct(old, next);
        var expected = new DecryptedGroupChange { Revision = 6 };
        expected.ModifyMemberRoles.Add(new DecryptedModifyMemberRole { AciBytes = A, Role = Role.Default });
        expected.ModifyMemberLabels.Add(new DecryptedModifyMemberLabel { AciBytes = A });
        expected.NewRequestingMembers.Add(Request(C));
        Assert.AreEqual(expected, actual);
        next.RequestingMembers.Clear();
        next.Members.Add(Member(B));
        next.PendingMembers.Add(Pending(C));
        actual = GroupChangeReconstruct.Reconstruct(old, next);
        Assert.IsEmpty(actual.NewMembers);
        Assert.IsEmpty(actual.DeleteRequestingMembers);
        Assert.AreEqual(B, actual.PromoteRequestingMembers.Single().AciBytes);
        Assert.AreEqual(C, actual.NewPendingMembers.Single().ServiceIdBytes);
    }

    /// <summary>Preserves requesting member order when adding, deleting and approving requests with distinct roles.</summary>
    [TestMethod]
    public void AppliesOrderedJoinRequests()
    {
        var old = new DecryptedGroup { Revision = 10 };
        old.RequestingMembers.Add(Request(A));
        var added = new DecryptedGroupChange { Revision = 11 };
        added.NewRequestingMembers.Add([Request(B), Request(C)]);
        var all = DecryptedGroupUtil.Apply(old, added);
        CollectionAssert.AreEqual(new[] { A, B, C }, all.RequestingMembers.Select(member => member.AciBytes).ToArray());
        var approved = new DecryptedGroupChange { Revision = 12 };
        approved.PromoteRequestingMembers.Add([new DecryptedApproveMember { AciBytes = A, Role = Role.Default },
            new DecryptedApproveMember { AciBytes = B, Role = Role.Administrator }]);
        var some = DecryptedGroupUtil.Apply(all, approved);
        Assert.AreEqual(C, some.RequestingMembers.Single().AciBytes);
        CollectionAssert.AreEqual(new[] { Role.Default, Role.Administrator }, some.Members.Select(member => member.Role).ToArray());
        var refused = new DecryptedGroupChange { Revision = 13 };
        refused.DeleteRequestingMembers.Add(C);
        Assert.IsEmpty(DecryptedGroupUtil.Apply(some, refused).RequestingMembers);
    }

    /// <summary>Keeps the applicable actions in mixed encrypted and decrypted batches in matching order.</summary>
    [TestMethod]
    public void FiltersMixedBatches()
    {
        var state = new DecryptedGroup();
        var admin = Member(A);
        admin.Role = Role.Administrator;
        state.Members.Add([admin, Member(B)]);
        var change = new DecryptedGroupChange();
        change.ModifyMemberRoles.Add([new DecryptedModifyMemberRole { AciBytes = A, Role = Role.Default },
            new DecryptedModifyMemberRole { AciBytes = B, Role = Role.Default },
            new DecryptedModifyMemberRole { AciBytes = B, Role = Role.Administrator }]);
        change.PromotePendingPniAciMembers.Add([Member(B), Member(C)]);
        var wire = new Actions();
        wire.ModifyMemberRoles.Add(change.ModifyMemberRoles.Select(role =>
            new GroupChange.Types.Actions.Types.ModifyMemberRoleAction { UserId = role.AciBytes, Role = role.Role }));
        wire.PromoteMembersPendingPniAciProfileKey.Add(change.PromotePendingPniAciMembers.Select(member =>
            new GroupChange.Types.Actions.Types.PromoteMemberPendingPniAciProfileKeyAction { Presentation = member.AciBytes }));
        var resolved = GroupChangeUtil.ResolveConflict(state, change);
        CollectionAssert.AreEqual(new[] { change.ModifyMemberRoles[0], change.ModifyMemberRoles[2] }, resolved.ModifyMemberRoles.ToArray());
        Assert.AreEqual(C, resolved.PromotePendingPniAciMembers.Single().AciBytes);
        var encrypted = GroupChangeUtil.ResolveConflict(state, change, wire);
        CollectionAssert.AreEqual(new[] { wire.ModifyMemberRoles[0], wire.ModifyMemberRoles[2] }, encrypted.ModifyMemberRoles.ToArray());
        Assert.AreEqual(C, encrypted.PromoteMembersPendingPniAciProfileKey.Single().Presentation);
    }

    /// <summary>Removes redundant requests, labels and termination without losing live delete-data intent.</summary>
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public void ResolvesMissingMembersAndTermination(bool terminated)
    {
        var old = new DecryptedGroup { Terminated = terminated };
        old.Members.Add(Member(A));
        var change = new DecryptedGroupChange { Revision = 1, TerminateGroup = true, TerminateGroupDeleteData = true };
        change.NewRequestingMembers.Add(Request(A));
        change.ModifyMemberLabels.Add(new DecryptedModifyMemberLabel { AciBytes = B, LabelString = "missing" });
        var wire = new Actions { Version = 1 };
        SetWireAction(wire, 16, null);
        SetWireAction(wire, 26, null);
        SetWireAction(wire, 28, null);
        var resolved = GroupChangeUtil.ResolveConflict(old, change);
        Assert.IsEmpty(resolved.NewRequestingMembers);
        Assert.IsEmpty(resolved.ModifyMemberLabels);
        Assert.AreEqual(!terminated, resolved.TerminateGroup);
        Assert.AreEqual(!terminated, resolved.TerminateGroupDeleteData);
        Assert.AreEqual(terminated, GroupChangeUtil.IsEmpty(GroupChangeUtil.ResolveConflict(old, change, wire)));
        Assert.IsTrue(GroupChangeUtil.IsEmpty(GroupChangeUtil.ResolveConflict(old, new DecryptedGroupChange(), new Actions())));
    }

    private static void SetWireAction(Actions wire, int field, IMessage? value)
    {
        FieldDescriptor descriptor = Actions.Descriptor.FindFieldByNumber(field);
        var action = value ?? descriptor.MessageType.Parser.ParseFrom(ByteString.Empty);
        if (descriptor.IsRepeated)
            ((IList)descriptor.Accessor.GetValue(wire)).Add(action);
        else
            descriptor.Accessor.SetValue(wire, action);
    }

    private static void Apply(DecryptedGroup before, DecryptedGroupChange delta, DecryptedGroup expected, uint revision = 10)
    {
        before.Revision = revision;
        expected.Revision = delta.Revision = revision + 1;
        Assert.AreEqual(expected, DecryptedGroupUtil.Apply(before, delta));
    }

    private static void Reject(DecryptedGroup before, DecryptedGroupChange delta, uint revision = 10)
    {
        before.Revision = revision;
        delta.Revision = revision + 1;
        Assert.ThrowsExactly<GroupChangeApplicationException>(() => DecryptedGroupUtil.Apply(before, delta));
    }

    private static DecryptedMember Member(ByteString aci) => new() { AciBytes = aci, ProfileKey = Key, Role = Role.Default };

    private static DecryptedPendingMember Pending(ByteString id) => new()
    {
        ServiceIdBytes = id, ServiceIdCipherText = PendingCiphertext, AddedByAci = C, Role = Role.Default
    };

    private static DecryptedRequestingMember Request(ByteString aci) => new() { AciBytes = aci, ProfileKey = Key };
}
