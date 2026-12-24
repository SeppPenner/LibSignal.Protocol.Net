// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/groupsv2/GroupChangeUtil.java,
// ChangeSetModifier.java, GroupChangeActionsBuilderChangeSetModifier.kt and
// DecryptedGroupChangeActionsBuilderChangeSetModifier.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections;
using System.Collections.Generic;
using System.Linq;
using Google.Protobuf;
using Google.Protobuf.Collections;
using LibSignal.Service.Proto.Groups;
using LibSignal.Service.Proto.Groups.Local;
using Actions = LibSignal.Service.Proto.Groups.GroupChange.Types.Actions;
using Change = LibSignal.Service.Proto.Groups.GroupChange.Types.Actions.Types;

namespace LibSignal.Service.GroupsV2;

/// <summary>Fields that describe a user-visible or silent change to a group.</summary>
public enum GroupChangeField
{
    /// <summary>Direct member additions.</summary>
    Members = 3,
    /// <summary>Removal of full members.</summary>
    MemberRemovals = 4,
    /// <summary>Role changes for full members.</summary>
    MemberRoles = 5,
    /// <summary>Profile key changes.</summary>
    ProfileKeys = 6,
    /// <summary>New pending invitations.</summary>
    PendingMembers = 7,
    /// <summary>Removal of pending invitations.</summary>
    PendingMemberRemovals = 8,
    /// <summary>Acceptance of pending invitations.</summary>
    PendingMemberPromotions = 9,
    /// <summary>An updated group title.</summary>
    Title = 10,
    /// <summary>An updated group avatar.</summary>
    Avatar = 11,
    /// <summary>An updated disappearing message timer.</summary>
    Timer = 12,
    /// <summary>Permissions to update group attributes.</summary>
    AttributeAccess = 13,
    /// <summary>Permissions to change group membership.</summary>
    MemberAccess = 14,
    /// <summary>Permissions to join through an invite link.</summary>
    InviteLinkAccess = 15,
    /// <summary>New pending join requests.</summary>
    RequestingMembers = 16,
    /// <summary>Removal or refusal of join requests.</summary>
    RequestingMemberRemovals = 17,
    /// <summary>Approval of join requests.</summary>
    RequestingMemberApprovals = 18,
    /// <summary>An updated invite link password.</summary>
    InviteLinkPassword = 19,
    /// <summary>An updated group description.</summary>
    Description = 20,
    /// <summary>An updated announcement-only policy.</summary>
    AnnouncementGroup = 21,
    /// <summary>New bans.</summary>
    BannedMembers = 22,
    /// <summary>Removal of existing bans.</summary>
    BannedMemberRemovals = 23,
    /// <summary>Acceptance of invitations addressed to a PNI.</summary>
    PniAciPromotions = 24,
    /// <summary>Updated group member labels.</summary>
    MemberLabels = 26,
    /// <summary>Permissions to set member labels.</summary>
    MemberLabelAccess = 27,
    /// <summary>Termination of the group.</summary>
    TerminateGroup = 28
}

/// <summary>Reconciles pending group changes against the latest known group revision.</summary>
public static class GroupChangeUtil
{
    /// <summary>Returns whether the change contains only the revision and addressing metadata.</summary>
    public static bool IsEmpty(Actions actions)
    {
        var copy = actions.Clone();
        copy.SourceUserId = ByteString.Empty;
        copy.GroupId = ByteString.Empty;
        copy.Version = 0;
        return copy.CalculateSize() == 0;
    }

    /// <summary>Returns whether the decrypted change has no membership or attribute actions.</summary>
    public static bool IsEmpty(DecryptedGroupChange change)
    {
        var copy = change.Clone();
        copy.EditorServiceIdBytes = ByteString.Empty;
        copy.Revision = 0;
        return copy.CalculateSize() == 0;
    }

    /// <summary>Checks whether the change consists only of profile keys, new bans and member labels.</summary>
    public static bool IsSilent(DecryptedGroupChange change) => GetChangedFields(change).All(field =>
        field is GroupChangeField.ProfileKeys or GroupChangeField.BannedMembers or GroupChangeField.MemberLabels);

    /// <summary>Reports the known action fields present in a decrypted change.</summary>
    public static IReadOnlySet<GroupChangeField> GetChangedFields(DecryptedGroupChange change)
    {
        var fields = new HashSet<GroupChangeField>();
        foreach (var action in Enum.GetValues<GroupChangeField>())
        {
            var descriptor = DecryptedGroupChange.Descriptor.FindFieldByNumber((int)action);
            var value = descriptor.Accessor.GetValue(change);
            bool present = value switch
            {
                IList list => list.Count != 0,
                ByteString bytes => !bytes.IsEmpty,
                Enum mode => Convert.ToInt32(mode) != 0,
                bool enabled => enabled,
                IMessage => true,
                _ => false
            };
            if (present)
                fields.Add(action);
        }
        return fields;
    }

    /// <summary>Removes actions that are redundant or inapplicable against the latest state.</summary>
    public static DecryptedGroupChange ResolveConflict(DecryptedGroup state, DecryptedGroupChange attempted) =>
        Resolve(state, attempted, null);

    /// <summary>Reconciles an encrypted request using the corresponding decrypted actions.</summary>
    public static Actions ResolveConflict(DecryptedGroup state, DecryptedGroupChange attempted, Actions encrypted)
    {
        var wire = encrypted.Clone();
        _ = Resolve(state, attempted, wire);
        return wire;
    }

    private static DecryptedGroupChange Resolve(DecryptedGroup state, DecryptedGroupChange attempted, Actions? wire)
    {
        var result = attempted.Clone();
        var members = state.Members.ToLookup(member => member.AciBytes);
        var pending = state.PendingMembers.Select(member => member.ServiceIdBytes).ToHashSet();
        var requests = state.RequestingMembers.Select(member => member.AciBytes).ToHashSet();
        var banned = state.BannedMembers.Select(member => member.ServiceIdBytes).ToHashSet();

        Filter(result.NewMembers, Actions.AddMembersFieldNumber, member =>
        {
            if (members.Contains(member.AciBytes))
                return true;
            if (!pending.Contains(member.AciBytes) && !pending.Contains(member.PniBytes))
                return false;
            result.PromotePendingMembers.Add(member);
            return true;
        }, wire, (item, index) =>
        {
            if (!members.Contains(item.AciBytes))
                wire!.PromoteMembersPendingProfileKey.Add(new Change.PromoteMemberPendingProfileKeyAction
                {
                    Presentation = wire.AddMembers[index].Added.Presentation
                });
        });
        Filter(result.DeleteMembers, Actions.DeleteMembersFieldNumber, id => !members.Contains(id), wire);
        Filter(result.DeleteMembersDeleteData, 0, id => !result.DeleteMembers.Contains(id), null);
        Filter(result.ModifyMemberRoles, Actions.ModifyMemberRolesFieldNumber,
            item => members[item.AciBytes].LastOrDefault() is not { } member || member.Role == item.Role, wire);
        Filter(result.ModifiedProfileKeys, Actions.ModifyMemberProfileKeysFieldNumber,
            item => members[item.AciBytes].LastOrDefault() is not { } member || member.ProfileKey == item.ProfileKey, wire);
        Filter(result.NewPendingMembers, Actions.AddMembersPendingProfileKeyFieldNumber,
            item => members.Contains(item.ServiceIdBytes) || pending.Contains(item.ServiceIdBytes), wire);
        Filter(result.DeletePendingMembers, Actions.DeleteMembersPendingProfileKeyFieldNumber, item => !pending.Contains(item.ServiceIdBytes), wire);

        // Check the attempted promotions only. Rewritten additions were just confirmed to have a pending invite.
        Filter(result.PromotePendingMembers, Actions.PromoteMembersPendingProfileKeyFieldNumber,
            member => !pending.Contains(member.AciBytes) && !pending.Contains(member.PniBytes), wire);

        Filter(result.NewRequestingMembers, Actions.AddMembersPendingAdminApprovalFieldNumber, request =>
        {
            if (members.Contains(request.AciBytes))
                return true;
            if (!pending.Contains(request.AciBytes))
                return false;
            result.PromotePendingMembers.Add(new DecryptedMember
            {
                AciBytes = request.AciBytes, ProfileKey = request.ProfileKey, Role = Member.Types.Role.Default
            });
            return true;
        }, wire, (item, index) =>
        {
            if (!members.Contains(item.AciBytes))
                wire!.PromoteMembersPendingProfileKey.Add(new Change.PromoteMemberPendingProfileKeyAction
                {
                    Presentation = wire.AddMembersPendingAdminApproval[index].Added.Presentation
                });
        });
        Filter(result.DeleteRequestingMembers, Actions.DeleteMembersPendingAdminApprovalFieldNumber, id => !requests.Contains(id), wire);
        Filter(result.PromoteRequestingMembers, Actions.PromoteMembersPendingAdminApprovalFieldNumber, item => !requests.Contains(item.AciBytes), wire);
        Filter(result.NewBannedMembers, Actions.AddMembersBannedFieldNumber, item => banned.Contains(item.ServiceIdBytes), wire);
        Filter(result.DeleteBannedMembers, Actions.DeleteMembersBannedFieldNumber, item => !banned.Contains(item.ServiceIdBytes), wire);
        Filter(result.PromotePendingPniAciMembers, Actions.PromoteMembersPendingPniAciProfileKeyFieldNumber, item => members.Contains(item.AciBytes), wire);
        Filter(result.ModifyMemberLabels, Actions.ModifyMemberLabelsFieldNumber,
            item => members[item.AciBytes].LastOrDefault() is not { } member ||
                member.LabelEmoji == item.LabelEmoji && member.LabelString == item.LabelString, wire);
        ClearIf(result.NewTitle?.Value == state.Title, result, wire, Actions.ModifyTitleFieldNumber);
        ClearIf(result.NewAvatar?.Value == state.Avatar, result, wire, Actions.ModifyAvatarFieldNumber);
        ClearIf(result.NewDescription?.Value == state.Description, result, wire, Actions.ModifyDescriptionFieldNumber);
        ClearIf(result.NewTimer?.Duration == state.DisappearingMessagesTimer?.Duration && result.NewTimer is not null,
            result, wire, Actions.ModifyDisappearingMessageTimerFieldNumber);
        ClearIf(result.NewAttributeAccess == state.AccessControl?.Attributes, result, wire, Actions.ModifyAttributesAccessFieldNumber);
        ClearIf(result.NewMemberAccess == state.AccessControl?.Members, result, wire, Actions.ModifyMemberAccessFieldNumber);
        ClearIf(result.NewInviteLinkAccess == state.AccessControl?.AddFromInviteLink, result, wire, Actions.ModifyAddFromInviteLinkAccessFieldNumber);
        ClearIf(result.NewMemberLabelAccess == state.AccessControl?.MemberLabel, result, wire, Actions.ModifyMemberLabelAccessFieldNumber);
        ClearIf(result.NewIsAnnouncementGroup == state.IsAnnouncementGroup, result, wire, Actions.ModifyAnnouncementsOnlyFieldNumber);
        ClearIf(result.TerminateGroup && state.Terminated, result, wire, Actions.TerminateGroupFieldNumber);
        if (!result.TerminateGroup)
            result.TerminateGroupDeleteData = false;
        return result;
    }

    private static void ClearIf(bool redundant, DecryptedGroupChange result, Actions? wire, int field)
    {
        if (!redundant)
            return;
        DecryptedGroupChange.Descriptor.FindFieldByNumber(field).Accessor.Clear(result);
        if (wire is not null)
            Actions.Descriptor.FindFieldByNumber(field).Accessor.Clear(wire);
    }

    private static void Filter<T>(RepeatedField<T> values, int field, Func<T, bool> remove, Actions? wire,
        Action<T, int>? onRemoveWire = null)
    {
        var encrypted = wire is null ? null : (IList)Actions.Descriptor.FindFieldByNumber(field).Accessor.GetValue(wire);
        if (encrypted is not null && encrypted.Count != values.Count)
            throw new ArgumentException("The encrypted and decrypted changes have different action counts.", nameof(wire));
        for (int i = values.Count - 1; i >= 0; i--)
        {
            var value = values[i];
            if (!remove(value))
                continue;
            if (encrypted is not null)
            {
                onRemoveWire?.Invoke(value, i);
                encrypted.RemoveAt(i);
            }
            values.RemoveAt(i);
        }
    }
}
