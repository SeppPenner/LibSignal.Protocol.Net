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
public sealed class DecryptedGroupChangeTests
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
        Assert.IsTrue(GroupChangeUtil.IsEmpty(GroupChangeUtil.ResolveConflict(expected, change, wire)));
        Assert.IsTrue(GroupChangeUtil.IsEmpty(GroupChangeUtil.ResolveConflict(expected, change)));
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

    private static void SetWireAction(Actions wire, int field, IMessage? value)
    {
        FieldDescriptor descriptor = Actions.Descriptor.FindFieldByNumber(field);
        var action = value ?? descriptor.MessageType.Parser.ParseFrom(ByteString.Empty);
        if (descriptor.IsRepeated)
            ((IList)descriptor.Accessor.GetValue(wire)).Add(action);
        else
            descriptor.Accessor.SetValue(wire, action);
    }

    private static DecryptedMember Member(ByteString aci) => new() { AciBytes = aci, ProfileKey = Key, Role = Role.Default };

    private static DecryptedPendingMember Pending(ByteString id) => new()
    {
        ServiceIdBytes = id, ServiceIdCipherText = PendingCiphertext, AddedByAci = C, Role = Role.Default
    };

    private static DecryptedRequestingMember Request(ByteString aci) => new() { AciBytes = aci, ProfileKey = Key };
}
