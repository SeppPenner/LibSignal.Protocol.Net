// SPDX-License-Identifier: AGPL-3.0-only

using System.Globalization;
using System.Security.Cryptography;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Service.Proto.Groups;
using LibSignal.ZkGroup;
using Access = LibSignal.Service.Proto.Groups.AccessControl.Types.AccessRequired;
using Actions = LibSignal.Service.Proto.Groups.GroupChange.Types.Actions;
using Role = LibSignal.Service.Proto.Groups.Member.Types.Role;

namespace LibSignal.Service.MockServer;

public sealed partial class LocalSignalServer
{
    private readonly Dictionary<string, GroupEntry> groups = [];

    /// <summary>Returns the active revision of an encrypted group, if created.</summary>
    public uint? GetGroupRevision(GroupPublicParams parameters)
    {
        lock (gate)
            return groups.GetValueOrDefault(GroupKey(parameters))?.State.Version;
    }

    private Reply GroupCredentials(string query, Device? device)
    {
        if (device is null)
            return new(401);
        const ulong day = 86400;
        if (!ulong.TryParse(Query(query, "redemptionStartSeconds"), out ulong start) ||
            !ulong.TryParse(Query(query, "redemptionEndSeconds"), out ulong end) || start % day != 0 ||
            start < Now / 1000 / day * day || end < start || end - start > 7 * day)
            return new(400);
        return Json(new
        {
            credentials = Enumerable.Range(0, checked((int)((end - start) / day + 1))).Select(offset =>
            {
                ulong redemptionTime = start + (ulong)offset * day;
                var account = device.Account;
                var credential = AuthCredentialWithPniResponse.Issue(groupIssuer, new Aci(account.Aci.Uuid),
                    new Pni(account.Pni.Uuid), redemptionTime, RandomNumberGenerator.GetBytes(32));
                return new { credential = credential.Serialize(), redemptionTime };
            }).ToArray()
        });
    }

    private Reply GroupRequest(string method, string[] route, string query, string authorization, ByteString body)
    {
        var (key, proof) = Basic(authorization);
        if (key.Length == 0 || proof.Length == 0)
            return new(401);
        var parameters = GroupPublicParams.Deserialize(Convert.FromHexString(key));
        var credential = AuthCredentialPresentation.Deserialize(Convert.FromHexString(proof));
        if (!credential.Verify(groupIssuer, parameters, Now / 1000))
            return new(401);
        var actor = ByteString.CopyFrom(credential.AciCiphertext.Serialize());
        string groupId = GroupKey(parameters);
        if (route.Length == 0 && method == "PUT")
            return CreateGroup(groupId, parameters, actor, body);
        if (!groups.TryGetValue(groupId, out var entry))
            return new(404);
        var state = entry.State;
        if (route.Length == 0 && method == "PATCH")
            return ChangeGroup(entry, parameters, actor, query, body);
        if (route is ["join", string password] && method == "GET")
        {
            if (!ValidInvite(state, password))
                return new(403);
            return Protobuf(new GroupJoinInfo
            {
                PublicKey = state.PublicKey,
                Title = state.Title,
                Description = state.Description,
                Avatar = state.AvatarUrl,
                Version = state.Version,
                MemberCount = (uint)state.Members.Count,
                AddFromInviteLink = state.AccessControl.AddFromInviteLink,
                PendingAdminApproval = state.MembersPendingAdminApproval.Any(member => member.UserId == actor)
            });
        }
        var membership = state.Members.FirstOrDefault(member => member.UserId == actor);
        if (method != "GET" || membership is null)
            return new(403);
        if (route.Length == 0)
            return GroupSnapshot(state);
        if (route is ["joined_at_version"])
            return Protobuf(membership);
        if (route is ["logs", string from] && uint.TryParse(from, out uint revision))
        {
            var changes = new GroupChanges { GroupSendEndorsementsResponse = Endorse(state) };
            foreach (var item in entry.History.Where(item => item.GroupState.Version >= revision))
            {
                var response = new GroupChanges.Types.GroupChangeState { GroupChange = item.GroupChange };
                if (changes.GroupChanges_.Count == 0 && Query(query, "includeFirstState") == "true")
                    response.GroupState = item.GroupState;
                changes.GroupChanges_.Add(response);
            }
            return Protobuf(changes);
        }
        return new(404);
    }

    private Reply CreateGroup(string id, GroupPublicParams parameters, ByteString actor, ByteString body)
    {
        if (groups.ContainsKey(id))
            return new(409);
        var state = Group.Parser.ParseFrom(body);
        if (!state.PublicKey.Span.SequenceEqual(parameters.Serialize()) || state.Version != 0 || state.AccessControl is null)
            return new(400);
        foreach (var member in state.Members)
            MaterializeMember(member, parameters, state.Version);
        foreach (var pending in state.MembersPendingProfileKey)
        {
            pending.AddedByUserId = actor;
            pending.Timestamp = Now;
        }
        if (!state.Members.Any(member => member.UserId == actor && member.Role == Role.Administrator) ||
            state.Members.Select(member => member.UserId).Distinct().Count() != state.Members.Count)
            return new(403);
        var entry = new GroupEntry(state);
        entry.History.Add(new() { GroupState = state });
        groups.Add(id, entry);
        return GroupSnapshot(state);
    }

    private Reply ChangeGroup(GroupEntry entry, GroupPublicParams parameters, ByteString actor, string query, ByteString body)
    {
        var old = entry.State;
        var state = old.Clone();
        var actions = Actions.Parser.ParseFrom(body);
        if (actions.Version != state.Version + 1)
            return new(409);
        if (!actions.GroupId.IsEmpty || !actions.SourceUserId.IsEmpty || !SupportedChange(actions))
            return new(400);
        var membership = state.Members.FirstOrDefault(member => member.UserId == actor);
        bool acceptInvite = actions.PromoteMembersPendingProfileKey.Count == 1;
        bool joinByLink = membership is null && actions.AddMembers.Count == 1 &&
            ValidInvite(state, Query(query, "inviteLinkPassword")) && state.AccessControl.AddFromInviteLink == Access.Any;
        if (membership is null && !acceptInvite && !joinByLink)
            return new(403);
        if (membership?.Role != Role.Administrator && (actions.ModifyMemberRoles.Count != 0 ||
            actions.ModifyInviteLinkPassword is not null || actions.ModifyAddFromInviteLinkAccess is not null))
            return new(403);
        if (membership is null && (actions.ModifyTitle is not null || actions.ModifyDescription is not null ||
            actions.AddMembersPendingProfileKey.Count != 0 || actions.ModifyDisappearingMessageTimer is not null ||
            (acceptInvite && actions.AddMembers.Count != 0)))
            return new(403);

        foreach (var addition in actions.AddMembers)
        {
            var member = addition.Added;
            MaterializeMember(member, parameters, actions.Version);
            if (state.Members.Any(current => current.UserId == member.UserId) ||
                (joinByLink && (member.UserId != actor || member.Role != Role.Default)))
                return new(403);
            addition.JoinFromInviteLink = joinByLink;
            state.Members.Add(member.Clone());
        }
        foreach (var invitation in actions.AddMembersPendingProfileKey)
        {
            var pending = invitation.Added;
            if (pending.Member.UserId.IsEmpty || state.Members.Any(member => member.UserId == pending.Member.UserId) ||
                state.MembersPendingProfileKey.Any(member => member.Member.UserId == pending.Member.UserId))
                return new(400);
            pending.AddedByUserId = actor;
            pending.Timestamp = Now;
            state.MembersPendingProfileKey.Add(pending.Clone());
        }
        foreach (var promotion in actions.PromoteMembersPendingProfileKey)
        {
            var invitation = state.MembersPendingProfileKey.FirstOrDefault(pending => pending.Member.UserId == actor);
            if (invitation is null)
                return new(403);
            var member = new Member { Role = invitation.Member.Role, Presentation = promotion.Presentation };
            MaterializeMember(member, parameters, actions.Version);
            if (member.UserId != actor)
                return new(403);
            promotion.UserId = member.UserId;
            promotion.ProfileKey = member.ProfileKey;
            promotion.Presentation = ByteString.Empty;
            state.MembersPendingProfileKey.Remove(invitation);
            state.Members.Add(member);
        }
        foreach (var role in actions.ModifyMemberRoles)
        {
            var affected = state.Members.FirstOrDefault(member => member.UserId == role.UserId);
            if (affected is null || role.Role is not (Role.Default or Role.Administrator))
                return new(400);
            affected.Role = role.Role;
        }
        if (actions.ModifyTitle is { } title)
            state.Title = title.Title;
        if (actions.ModifyDescription is { } description)
            state.Description = description.Description;
        if (actions.ModifyDisappearingMessageTimer is { } timer)
            state.DisappearingMessagesTimer = timer.Timer;
        if (actions.ModifyInviteLinkPassword is { } invite)
            state.InviteLinkPassword = invite.InviteLinkPassword;
        if (actions.ModifyAddFromInviteLinkAccess is { } linkAccess)
            state.AccessControl.AddFromInviteLink = linkAccess.AddFromInviteLinkAccess;

        state.Version = actions.Version;
        actions.SourceUserId = actor;
        actions.GroupId = ByteString.CopyFrom(parameters.GetGroupIdentifier());
        var bytes = actions.ToByteString();
        var change = new GroupChange
        {
            Actions = bytes,
            ServerSignature = ByteString.CopyFrom(groupIssuer.Sign(bytes.Span)),
            ChangeEpoch = 2
        };
        var endorsements = Endorse(state);
        entry.State = state;
        entry.History.Add(new() { GroupChange = change, GroupState = state });
        return Protobuf(new GroupChangeResponse { GroupChange = change, GroupSendEndorsementsResponse = endorsements });
    }

    private static bool SupportedChange(Actions actions)
    {
        var supported = new Actions
        {
            Version = actions.Version,
            ModifyTitle = actions.ModifyTitle,
            ModifyDescription = actions.ModifyDescription,
            ModifyDisappearingMessageTimer = actions.ModifyDisappearingMessageTimer,
            ModifyInviteLinkPassword = actions.ModifyInviteLinkPassword,
            ModifyAddFromInviteLinkAccess = actions.ModifyAddFromInviteLinkAccess
        };
        supported.AddMembers.Add(actions.AddMembers);
        supported.AddMembersPendingProfileKey.Add(actions.AddMembersPendingProfileKey);
        supported.PromoteMembersPendingProfileKey.Add(actions.PromoteMembersPendingProfileKey);
        supported.ModifyMemberRoles.Add(actions.ModifyMemberRoles);
        return supported.Equals(actions);
    }

    private void MaterializeMember(Member member, GroupPublicParams parameters, uint version)
    {
        var credential = ProfileKeyCredentialPresentation.Deserialize(member.Presentation.Span);
        if (!credential.Verify(groupIssuer, parameters, Now / 1000))
            throw new CryptographicException("Invalid group member profile credential.");
        member.UserId = ByteString.CopyFrom(credential.UidCiphertext.Serialize());
        member.ProfileKey = ByteString.CopyFrom(credential.ProfileKeyCiphertext.Serialize());
        member.Presentation = ByteString.Empty;
        member.JoinedAtVersion = version;
    }

    private static bool ValidInvite(Group state, string password)
    {
        if (state.InviteLinkPassword.IsEmpty || password.Length == 0 ||
            state.AccessControl.AddFromInviteLink is not (Access.Any or Access.Administrator))
            return false;
        return CryptographicOperations.FixedTimeEquals(state.InviteLinkPassword.Span,
            Decode(password.Replace('-', '+').Replace('_', '/')));
    }

    private Reply GroupSnapshot(Group state) => Protobuf(new GroupResponse { Group = state, GroupSendEndorsementsResponse = Endorse(state) });

    private ByteString Endorse(Group state)
    {
        ulong expiration = GroupSendEndorsementsResponse.DefaultExpiration(Now / 1000);
        var key = GroupSendDerivedKeyPair.ForExpiration(expiration, groupIssuer);
        var members = state.Members.Select(member => UuidCiphertext.Deserialize(member.UserId.Span));
        return ByteString.CopyFrom(GroupSendEndorsementsResponse.Issue(members, key, RandomNumberGenerator.GetBytes(32)).Serialize());
    }

    private static string GroupKey(GroupPublicParams parameters) => Convert.ToHexString(parameters.GetGroupIdentifier());

    private sealed class GroupEntry(Group state)
    {
        internal Group State { get; set; } = state;
        internal List<GroupChanges.Types.GroupChangeState> History { get; } = [];
    }
}
