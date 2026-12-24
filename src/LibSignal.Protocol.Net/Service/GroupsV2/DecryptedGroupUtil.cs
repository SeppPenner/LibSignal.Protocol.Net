// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/groupsv2/DecryptedGroupUtil.java,
// DecryptedGroupExtensions.kt, NotAbleToApplyGroupV2ChangeException.java and GroupChangeReconstruct.java
// (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using Google.Protobuf;
using Google.Protobuf.Collections;
using LibSignal.Core;
using LibSignal.Service.Proto.Groups;
using LibSignal.Service.Proto.Groups.Local;
using Access = LibSignal.Service.Proto.Groups.AccessControl.Types.AccessRequired;
using Role = LibSignal.Service.Proto.Groups.Member.Types.Role;

namespace LibSignal.Service.GroupsV2;

/// <summary>Indicates that a group change cannot be applied to the supplied decrypted state.</summary>
public sealed class GroupChangeApplicationException : Exception
{
    /// <summary>Creates an exception with the reason a group change could not be applied.</summary>
    public GroupChangeApplicationException(string message) : base(message) { }
}

/// <summary>Queries and applies changes to decrypted group state.</summary>
public static class DecryptedGroupUtil
{
    /// <summary>Returns the member ACIs in order, optionally including unknown identifiers.</summary>
    public static IReadOnlyList<Aci> GetAcis(IEnumerable<DecryptedMember> members, bool includeUnknown = false) =>
        includeUnknown
            ? members.Select(member => Aci.ParseBinary(member.AciBytes.Span) ?? new Aci(Guid.Empty)).ToArray()
            : members.Select(member => ServiceIdentifiers.ParseAci(null, member.AciBytes.Span)).OfType<Aci>().ToArray();

    /// <summary>Returns pending member identifiers in order, with unknown ACIs for undecodable entries.</summary>
    public static IReadOnlyList<ServiceId> GetPendingIds(IEnumerable<DecryptedPendingMember> members) =>
        members.Select(member => ServiceIdentifiers.Parse(null, member.ServiceIdBytes.Span) ??
            new Aci(Guid.Empty).ToServiceId()).ToArray();

    /// <summary>Returns the group members removed by a change.</summary>
    public static IReadOnlyList<ServiceId> GetRemovedMemberIds(DecryptedGroupChange change) => ValidIds(change.DeleteMembers);

    /// <summary>Returns the identifiers of pending invitations removed by a change when their decryption succeeded.</summary>
    public static IReadOnlyList<ServiceId> GetRemovedPendingIds(DecryptedGroupChange change) =>
        ValidIds(change.DeletePendingMembers.Select(member => member.ServiceIdBytes));

    /// <summary>Returns the identifiers of removed or refused join requests.</summary>
    public static IReadOnlyList<ServiceId> GetRemovedRequestingIds(DecryptedGroupChange change) =>
        ValidIds(change.DeleteRequestingMembers);

    /// <summary>Returns the valid identifiers of banned members.</summary>
    public static IReadOnlySet<ServiceId> GetBannedIds(IEnumerable<DecryptedBannedMember> members) =>
        ValidIds(members.Select(member => member.ServiceIdBytes)).ToHashSet();

    /// <summary>Returns the editor from a decrypted change, when known.</summary>
    public static ServiceId? GetEditor(DecryptedGroupChange? change) => change is null
        ? null : ServiceIdentifiers.Parse(null, change.EditorServiceIdBytes.Span);

    /// <summary>Returns the member identifiers in their binary storage representation.</summary>
    public static IReadOnlySet<ByteString> GetMemberAciBytes(IEnumerable<DecryptedMember> members) =>
        members.Select(member => member.AciBytes).ToHashSet();

    /// <summary>Finds the current member with the specified account identifier.</summary>
    public static DecryptedMember? FindMember(this DecryptedGroup group, Aci aci)
    {
        var id = ByteString.CopyFrom(aci.ToBinary());
        return group.Members.FirstOrDefault(member => member.AciBytes == id);
    }

    /// <summary>Finds a pending invitation for a specific service identifier.</summary>
    public static DecryptedPendingMember? FindPending(this DecryptedGroup group, ServiceId serviceId)
    {
        var id = ByteString.CopyFrom(serviceId.ToBinary());
        return group.PendingMembers.FirstOrDefault(member => member.ServiceIdBytes == id);
    }

    /// <summary>Finds a pending join request for a specific account.</summary>
    public static DecryptedRequestingMember? FindRequesting(this DecryptedGroup group, Aci aci)
    {
        var id = ByteString.CopyFrom(aci.ToBinary());
        return group.RequestingMembers.FirstOrDefault(member => member.AciBytes == id);
    }

    /// <summary>Checks for a pending invitation or join request addressed to either local identifier.</summary>
    public static bool IsPendingOrRequesting(this DecryptedGroup group, Aci aci, Pni? pni = null) =>
        group.FindPending(aci.ToServiceId()) is not null ||
        pni is { } phone && group.FindPending(phone.ToServiceId()) is not null ||
        group.FindRequesting(aci) is not null;

    /// <summary>Removes the account from local state when it can no longer fetch a snapshot after leaving.</summary>
    public static DecryptedGroup RemoveMember(this DecryptedGroup group, Aci aci, uint revision)
    {
        var id = ByteString.CopyFrom(aci.ToBinary());
        if (!group.Members.Any(member => member.AciBytes == id))
            return group;
        var result = group.Clone();
        RemoveWhere(result.Members, member => member.AciBytes == id);
        result.Revision = revision;
        return result;
    }

    /// <summary>Returns a local tombstone for a group whose data was deleted.</summary>
    public static DecryptedGroup ToDeletedDataTombstone(this DecryptedGroup group) =>
        new() { Title = group.Title, Revision = group.Revision, Terminated = group.Terminated, IsDeletedDataTombstone = true };

    /// <summary>Applies an authenticated change to the immediately preceding revision.</summary>
    public static DecryptedGroup Apply(DecryptedGroup state, DecryptedGroupChange change)
    {
        if (state.Revision == uint.MaxValue || change.Revision != state.Revision + 1)
            throw new GroupChangeApplicationException("The change does not follow the current group revision.");
        return ApplyWithoutRevisionCheck(state, change);
    }

    /// <summary>Applies an authenticated change to a detached copy without checking revision continuity.</summary>
    public static DecryptedGroup ApplyWithoutRevisionCheck(DecryptedGroup state, DecryptedGroupChange change)
    {
        var result = state.Clone();
        result.Revision = change.Revision;
        if (change.NewMembers.Count != 0)
        {
            var members = new Dictionary<ByteString, DecryptedMember>();
            foreach (var member in result.Members.Concat(change.NewMembers))
                members[member.AciBytes] = member.Clone();
            result.Members.Clear();
            result.Members.Add(members.Values);
            RemoveWhere(result.PendingMembers, pending => members.ContainsKey(pending.ServiceIdBytes));
            RemoveWhere(result.RequestingMembers, request => members.ContainsKey(request.AciBytes));
        }

        foreach (var id in change.DeleteMembers)
            RemoveFirst(result.Members, member => member.AciBytes == id);
        foreach (var update in change.ModifyMemberRoles)
            RequireMember(result, update.AciBytes).Role = ValidateRole(update.Role);
        foreach (var update in change.ModifiedProfileKeys)
            RequireMember(result, update.AciBytes).ProfileKey = update.ProfileKey;
        var invites = result.PendingMembers.Select(member => member.ServiceIdCipherText).ToHashSet();
        foreach (var invite in change.NewPendingMembers)
        {
            if (result.Members.Any(member => member.AciBytes == invite.ServiceIdBytes))
                throw new GroupChangeApplicationException("A pending invitation would duplicate a group member.");
            if (invites.Add(invite.ServiceIdCipherText))
                result.PendingMembers.Add(invite.Clone());
        }
        foreach (var removed in change.DeletePendingMembers)
            RemoveFirst(result.PendingMembers, invite => invite.ServiceIdCipherText == removed.ServiceIdCipherText);
        foreach (var accepted in change.PromotePendingMembers)
            PromoteInvitation(result, accepted.AciBytes, accepted);

        ApplyAttributes(result, change);

        result.RequestingMembers.Add(change.NewRequestingMembers.Select(member => member.Clone()));
        foreach (var id in change.DeleteRequestingMembers)
            RemoveFirst(result.RequestingMembers, member => member.AciBytes == id);
        foreach (var approval in change.PromoteRequestingMembers)
        {
            var request = result.RequestingMembers.FirstOrDefault(member => member.AciBytes == approval.AciBytes);
            if (request is null)
                continue;
            result.RequestingMembers.Remove(request);
            result.Members.Add(new DecryptedMember { AciBytes = approval.AciBytes, ProfileKey = request.ProfileKey, Role = ValidateRole(approval.Role) });
        }

        var bans = result.BannedMembers.Select(member => member.ServiceIdBytes).ToHashSet();
        result.BannedMembers.Add(change.NewBannedMembers.Where(member => bans.Add(member.ServiceIdBytes)).Select(member => member.Clone()));
        foreach (var removed in change.DeleteBannedMembers)
            RemoveFirst(result.BannedMembers, ban => ban.ServiceIdBytes == removed.ServiceIdBytes);
        foreach (var accepted in change.PromotePendingPniAciMembers)
            PromoteInvitation(result, accepted.PniBytes, accepted);
        foreach (var label in change.ModifyMemberLabels)
        {
            var member = RequireMember(result, label.AciBytes);
            member.LabelEmoji = label.LabelEmoji;
            member.LabelString = label.LabelString;
        }
        result.Terminated |= change.TerminateGroup;
        return result;
    }

    private static void ApplyAttributes(DecryptedGroup state, DecryptedGroupChange change)
    {
        if (change.NewTitle is { } title)
            state.Title = title.Value;
        if (change.NewDescription is { } description)
            state.Description = description.Value;
        if (change.NewAvatar is { } avatar)
            state.Avatar = avatar.Value;
        if (change.NewTimer is { } timer)
            state.DisappearingMessagesTimer = timer.Clone();
        if (change.NewIsAnnouncementGroup != EnabledState.Unknown)
            state.IsAnnouncementGroup = change.NewIsAnnouncementGroup;
        if (!change.NewInviteLinkPassword.IsEmpty)
            state.InviteLinkPassword = change.NewInviteLinkPassword;

        if (change.NewAttributeAccess != Access.Unknown)
            (state.AccessControl ??= new AccessControl()).Attributes = change.NewAttributeAccess;
        if (change.NewMemberAccess != Access.Unknown)
            (state.AccessControl ??= new AccessControl()).Members = change.NewMemberAccess;
        if (change.NewInviteLinkAccess != Access.Unknown)
            (state.AccessControl ??= new AccessControl()).AddFromInviteLink = change.NewInviteLinkAccess;
        if (change.NewMemberLabelAccess != Access.Unknown)
            (state.AccessControl ??= new AccessControl()).MemberLabel = change.NewMemberLabelAccess;
    }

    private static void PromoteInvitation(DecryptedGroup state, ByteString invitedId, DecryptedMember accepted)
    {
        if (!RemoveFirst(state.PendingMembers, member => member.ServiceIdBytes == invitedId))
            throw new GroupChangeApplicationException("The promoted member has no pending invitation.");
        state.Members.Add(accepted.Clone());
    }

    private static DecryptedMember RequireMember(DecryptedGroup state, ByteString id) =>
        state.Members.FirstOrDefault(member => member.AciBytes == id) ??
        throw new GroupChangeApplicationException("The changed group member could not be found.");

    private static Role ValidateRole(Role role) => role is Role.Administrator or Role.Default
        ? role : throw new GroupChangeApplicationException("Invalid group member role.");

    private static ServiceId[] ValidIds(IEnumerable<ByteString> ids) =>
        ids.Select(id => ServiceIdentifiers.Parse(null, id.Span)).OfType<ServiceId>().ToArray();

    private static bool RemoveFirst<T>(RepeatedField<T> values, Func<T, bool> predicate)
    {
        for (int i = 0; i < values.Count; i++)
        {
            if (predicate(values[i]))
            {
                values.RemoveAt(i);
                return true;
            }
        }
        return false;
    }

    private static void RemoveWhere<T>(RepeatedField<T> values, Func<T, bool> predicate)
    {
        for (int i = values.Count - 1; i >= 0; i--)
        {
            if (predicate(values[i]))
                values.RemoveAt(i);
        }
    }
}

/// <summary>Reconstructs the change between two decrypted group snapshots.</summary>
public static class GroupChangeReconstruct
{
    /// <summary>Returns the attribute and membership changes visible between the two supplied states.</summary>
    public static DecryptedGroupChange Reconstruct(DecryptedGroup previous, DecryptedGroup current)
    {
        var change = new DecryptedGroupChange { Revision = current.Revision, TerminateGroup = !previous.Terminated && current.Terminated };
        if (previous.Title != current.Title)
            change.NewTitle = new DecryptedString { Value = current.Title };
        if (previous.Description != current.Description)
            change.NewDescription = new DecryptedString { Value = current.Description };
        if (previous.Avatar != current.Avatar)
            change.NewAvatar = new DecryptedString { Value = current.Avatar };
        if (!Equals(previous.DisappearingMessagesTimer, current.DisappearingMessagesTimer))
            change.NewTimer = current.DisappearingMessagesTimer?.Clone();
        if (previous.IsAnnouncementGroup != current.IsAnnouncementGroup)
            change.NewIsAnnouncementGroup = current.IsAnnouncementGroup;
        if (previous.InviteLinkPassword != current.InviteLinkPassword)
            change.NewInviteLinkPassword = current.InviteLinkPassword;
        if (current.AccessControl is { } access)
        {
            if (previous.AccessControl?.Attributes != access.Attributes)
                change.NewAttributeAccess = access.Attributes;
            if (previous.AccessControl?.Members != access.Members)
                change.NewMemberAccess = access.Members;
            if (previous.AccessControl?.AddFromInviteLink != access.AddFromInviteLink)
                change.NewInviteLinkAccess = access.AddFromInviteLink;
            if (previous.AccessControl?.MemberLabel != access.MemberLabel)
                change.NewMemberLabelAccess = access.MemberLabel;
        }

        var oldMembers = previous.Members.ToLookup(member => member.AciBytes);
        var members = current.Members.Select(member => member.AciBytes).ToHashSet();
        var remainingInvites = current.PendingMembers.Select(member => member.ServiceIdBytes).ToHashSet();
        var removedInvites = previous.PendingMembers.Where(member => !remainingInvites.Contains(member.ServiceIdBytes))
            .Select(member => member.ServiceIdBytes).ToHashSet();
        var remainingRequests = current.RequestingMembers.Select(member => member.AciBytes).ToHashSet();
        var removedRequests = previous.RequestingMembers.Where(member => !remainingRequests.Contains(member.AciBytes))
            .Select(member => member.AciBytes).ToHashSet();
        foreach (var member in current.Members)
        {
            if (oldMembers[member.AciBytes].LastOrDefault() is { } old)
            {
                if (old.Role != member.Role)
                    change.ModifyMemberRoles.Add(new DecryptedModifyMemberRole { AciBytes = member.AciBytes, Role = member.Role });
                if (old.ProfileKey != member.ProfileKey)
                    change.ModifiedProfileKeys.Add(member.Clone());
                if (old.LabelString != member.LabelString || old.LabelEmoji != member.LabelEmoji)
                    change.ModifyMemberLabels.Add(new DecryptedModifyMemberLabel
                    {
                        AciBytes = member.AciBytes, LabelString = member.LabelString, LabelEmoji = member.LabelEmoji
                    });
            }
            else
            {
                bool invited = removedInvites.Remove(member.AciBytes);
                bool requested = removedRequests.Remove(member.AciBytes);
                if (invited)
                    change.PromotePendingMembers.Add(member.Clone());
                if (requested)
                    change.PromoteRequestingMembers.Add(new DecryptedApproveMember { AciBytes = member.AciBytes, Role = member.Role });
                if (!invited && !requested)
                    change.NewMembers.Add(member.Clone());
            }
        }

        change.DeleteMembers.Add(previous.Members.Where(member => !members.Contains(member.AciBytes)).Select(member => member.AciBytes));
        change.DeletePendingMembers.Add(previous.PendingMembers.Where(member => removedInvites.Contains(member.ServiceIdBytes)).Select(member =>
            new DecryptedPendingMemberRemoval { ServiceIdBytes = member.ServiceIdBytes, ServiceIdCipherText = member.ServiceIdCipherText }));
        change.DeleteRequestingMembers.Add(previous.RequestingMembers.Where(member => removedRequests.Contains(member.AciBytes)).Select(member => member.AciBytes));
        var oldInvites = previous.PendingMembers.Select(member => member.ServiceIdBytes).ToHashSet();
        var oldRequests = previous.RequestingMembers.Select(member => member.AciBytes).ToHashSet();
        change.NewPendingMembers.Add(current.PendingMembers.Where(member => !oldInvites.Contains(member.ServiceIdBytes)).Select(member => member.Clone()));
        change.NewRequestingMembers.Add(current.RequestingMembers.Where(member => !oldRequests.Contains(member.AciBytes)).Select(member => member.Clone()));
        var oldBans = previous.BannedMembers.Select(member => member.ServiceIdBytes).ToHashSet();
        var currentBans = current.BannedMembers.Select(member => member.ServiceIdBytes).ToHashSet();
        change.NewBannedMembers.Add(current.BannedMembers.Where(member => !oldBans.Contains(member.ServiceIdBytes)).Select(member => member.Clone()));
        change.DeleteBannedMembers.Add(previous.BannedMembers.Where(member => !currentBans.Contains(member.ServiceIdBytes)).Select(member =>
            new DecryptedBannedMember { ServiceIdBytes = member.ServiceIdBytes }));
        return change;
    }
}
