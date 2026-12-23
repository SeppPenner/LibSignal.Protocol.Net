// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup/recipient/group.rs and
// rust/message-backup/src/backup/recipient/group/members.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.MessageBackup.Proto;
using static LibSignal.MessageBackup.Backup.RecordRules;
using Blob = LibSignal.MessageBackup.Proto.Group.Types.GroupAttributeBlob;
using Data = LibSignal.MessageBackup.Proto.Group.Types;

namespace LibSignal.MessageBackup.Backup;

internal static class GroupRules
{
    internal static RecipientRules.Entry GroupData(Group input)
    {
        if (input.MasterKey.Length != 32)
            throw Error("master key has wrong number of bytes");
        if (input.BlockedAtTimestamp != 0 && !input.Blocked)
            throw Error("group has a blockedAtTimestamp but is not blocked");
        ulong? blockedAt = input.BlockedAtTimestamp == 0 ? null : Timestamp(input.BlockedAtTimestamp, "Group.blockedAtTimestamp");
        var snapshot = Snapshot(input.Snapshot ?? throw Error("missing snapshot"));
        string key = Hex(input.MasterKey);
        return new RecipientRules.Entry(Recipient.DestinationOneofCase.Group, new
        {
            Group = new
            {
                master_key = key,
                whitelisted = input.Whitelisted,
                hide_story = input.HideStory,
                story_send_mode = EnumName(input.StorySendMode),
                snapshot,
                blocked = input.Blocked,
                blocked_at = blockedAt,
                avatar_color = input.HasAvatarColor ? EnumName(input.AvatarColor) : null,
                deleted_tombstone = input.DeletedTombstone,
                _limit_construction_to_module = (object?)null,
            },
        }, Key: key);
    }

    private static object Snapshot(Data.GroupSnapshot input)
    {
        string? title = input.Title is { } titleBlob
            ? CheckBlob(titleBlob, "title", Blob.ContentOneofCase.Title).Title : null;
        string? description = input.Description is { } descriptionBlob
            ? CheckBlob(descriptionBlob, "description", Blob.ContentOneofCase.DescriptionText).DescriptionText : null;
        ulong? duration = input.DisappearingMessagesTimer is { } durationBlob
            ? CheckBlob(durationBlob, "disappearingMessagesDuration", Blob.ContentOneofCase.DisappearingMessagesDuration)
                .DisappearingMessagesDuration : null;
        var access = input.AccessControl ?? new Data.AccessControl();
        return new
        {
            title,
            description,
            avatar_url = input.AvatarUrl,
            disappearing_messages_timer = duration,
            access_control_attributes = Access(access.Attributes, "attributes"),
            access_control_members = Access(access.Members, "members"),
            access_control_add_from_invite_link = Access(access.AddFromInviteLink, "addFromInviteLink", inviteLink: true),
            access_control_member_label = Access(access.MemberLabel, "memberLabel"),
            version = input.Version,
            members = Sorted(input.Members.Select(Member)),
            members_pending_profile_key = Sorted(input.MembersPendingProfileKey.Select(Invited)),
            members_pending_admin_approval = Sorted(input.MembersPendingAdminApproval.Select(Requesting)),
            invite_link_password = Hex(input.InviteLinkPassword),
            announcements_only = input.AnnouncementsOnly,
            members_banned = Sorted(input.MembersBanned.Select(Banned)),
            terminated = input.Terminated,
            _limit_construction_to_module = (object?)null,
        };
    }

    private static Blob CheckBlob(Blob input, string name, Blob.ContentOneofCase kind)
    {
        if (input.ContentCase == Blob.ContentOneofCase.None)
            throw Error($"{name} blob missing content");
        if (input.ContentCase != kind)
        {
            string unexpected = input.ContentCase.ToString();
            throw Error($"{name} blob contained {char.ToLowerInvariant(unexpected[0]) + unexpected[1..]} content");
        }
        return input;
    }

    private static string Access(Data.AccessControl.Types.AccessRequired access, string member, bool inviteLink = false)
    {
        string name = EnumName(access);
        if (inviteLink ? name == "MEMBER" : name is "ANY" or "UNSATISFIABLE")
            throw Error($"access control for {member} was {name}");
        return name;
    }

    private static object[] Sorted(IEnumerable<(ServiceId User, object Value)> members) =>
        members.OrderBy(entry => entry.User).Select(entry => entry.Value).ToArray();

    private static (ServiceId User, object Value) Member(Data.Member member)
    {
        var user = Service(member.UserId, "member", requireAci: true);
        string role = Role(member.Role);
        if (member.LabelEmoji.Length != 0 && member.LabelString.Length == 0)
            throw Error("member labelEmoji was set without labelString set");
        var fields = new Dictionary<string, object?>
        {
            ["user_id"] = user.ToString(),
            ["role"] = role,
            ["joined_at_version"] = member.JoinedAtVersion,
        };
        if (member.LabelEmoji.Length != 0)
            fields.Add("label_emoji", member.LabelEmoji);
        if (member.LabelString.Length != 0)
            fields.Add("label_string", member.LabelString);
        fields.Add("_limit_construction_to_module", null);
        return (user, fields);
    }

    private static (ServiceId User, object Value) Invited(Data.MemberPendingProfileKey input)
    {
        var member = input.Member ?? throw Error("MemberPendingProfileKey missing nested Member info");
        var user = Service(member.UserId, "invited member", requireAci: false);
        string role = Role(member.Role);
        var inviter = Service(input.AddedByUserId, "inviter", requireAci: true);
        if (inviter == user)
            throw Error("MemberPendingProfileKey's userId and addedByUserId are the same");
        ulong timestamp = Timestamp(input.Timestamp, "MemberPendingProfileKey");
        if (member.LabelEmoji.Length != 0 || member.LabelString.Length != 0)
            throw Error("MemberPendingProfileKey's labels were set");
        return (user, new
        {
            user_id = user.ToString(),
            role,
            joined_at_version = member.JoinedAtVersion,
            added_by_user_id = inviter.ToString(),
            timestamp,
            _limit_construction_to_module = (object?)null,
        });
    }

    private static (ServiceId User, object Value) Requesting(Data.MemberPendingAdminApproval input)
    {
        var user = Service(input.UserId, "requesting member", requireAci: true);
        return (user, TimedMember(user, input.Timestamp, "MemberPendingAdminApproval"));
    }

    private static (ServiceId User, object Value) Banned(Data.MemberBanned input)
    {
        var user = Service(input.UserId, "banned member", requireAci: false);
        return (user, TimedMember(user, input.Timestamp, "MemberBanned"));
    }

    private static object TimedMember(ServiceId user, ulong time, string context) =>
        new { user_id = user.ToString(), timestamp = Timestamp(time, context), _limit_construction_to_module = (object?)null };

    private static ServiceId Service(ByteString bytes, string context, bool requireAci)
    {
        var user = ServiceId.ParseBinary(bytes.Span) ?? throw Error($"{context} user ID was not a valid service ID");
        if (requireAci && user.Kind != ServiceIdKind.Aci)
            throw Error($"{context} user ID should be an ACI, but was PNI");
        return user;
    }

    private static string Role(Data.Member.Types.Role role) => EnumName(role) switch
    {
        "DEFAULT" => "Default",
        "ADMINISTRATOR" => "Administrator",
        _ => throw Error("member role was UNKNOWN"),
    };
}
