// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup/chat/group.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using Google.Protobuf;
using Google.Protobuf.Reflection;
using LibSignal.Core;
using LibSignal.MessageBackup.Proto;
using static LibSignal.MessageBackup.Backup.RecordRules;

namespace LibSignal.MessageBackup.Backup;

internal static class GroupUpdateRules
{
    internal static object Change(GroupChangeChatUpdate change)
    {
        if (change.Updates.Count == 0)
            throw Error("GroupChange has no changes.");
        return new { updates = change.Updates.Select(Convert).ToArray() };
    }

    private static object Convert(GroupChangeChatUpdate.Types.Update input, int index)
    {
        var selected = GroupChangeChatUpdate.Types.Update.Descriptor.Oneofs[0].Accessor.GetCaseFieldDescriptor(input)
            ?? throw Error($"for GroupUpdate change {index}, Update.update is a oneof but is empty with {UnknownFieldsDescription(input)}");
        var update = (IMessage)selected.Accessor.GetValue(input);
        return WithContext("group update: ", () => ConvertUpdate(update));
    }

    internal static object ConvertUpdate(IMessage update)
    {
        string name = update.Descriptor.Name;
        if (update is GroupV2MigrationUpdate or GroupV2MigrationSelfInvitedUpdate)
            return name;
        var fields = new Dictionary<string, object?>();
        var declared = update.Descriptor.Fields.InDeclarationOrder();
        IEnumerable<FieldDescriptor> ordered = update switch
        {
            GroupMemberAddedUpdate => declared.OrderBy(field => field.Name == "hadOpenInvitation"),
            GroupExpirationTimerUpdate => declared.OrderBy(field => field.Name != "updaterAci"),
            _ => declared,
        };
        foreach (var field in ordered)
        {
            string path = $"group update: {name}.{field.Name}: ";
            fields.Add(field.Name, WithContext(path, () => ReadField(update, field)));
        }
        if (update is GroupMemberAddedUpdate { HasInviterAci: true, HadOpenInvitation: false })
            throw Error("group update: GroupMemberAddedUpdate.inviterAci: inviter ACI is present but hadOpenInvitation is false");
        return new Dictionary<string, object> { [name] = fields };
    }

    private static object? ReadField(IMessage update, FieldDescriptor field)
    {
        if (field.HasPresence && !field.Accessor.HasValue(update))
            return null;
        var value = field.Accessor.GetValue(update);
        return value switch
        {
            ByteString bytes when field.Name == "inviteeServiceId" =>
                ServiceId.ParseBinary(bytes.Span)?.ToString() ?? throw Error("invalid binary service ID"),
            ByteString bytes => bytes.Length == 16 ? Uuid(bytes) : throw Error("invalid ACI"),
            GroupV2AccessLevel access => EnumName(access) switch
            {
                "ANY" => "Any",
                "MEMBER" => "Member",
                "ADMINISTRATOR" => "Administrator",
                var name => throw Error($"accessLevel is {name}"),
            },
            IEnumerable<GroupInvitationRevokedUpdate.Types.Invitee> invitees => Invitees(invitees),
            uint amount when amount == 0 => throw Error("count must be nonzero"),
            _ => value,
        };
    }

    private static object Invitees(IEnumerable<GroupInvitationRevokedUpdate.Types.Invitee> input)
    {
        var members = input.Select(invitee => new
        {
            inviter = ReadId(invitee.HasInviterAci, invitee.InviterAci, "invalid inviter ACI"),
            invitee_aci = ReadId(invitee.HasInviteeAci, invitee.InviteeAci, "invalid ACI for invitee"),
            invitee_pni = invitee.HasInviteePni ? "PNI:" + ReadId(true, invitee.InviteePni, "invalid PNI for invitee") : null,
        }).OrderBy(invitee => invitee.invitee_aci, StringComparer.Ordinal)
            .ThenBy(invitee => invitee.invitee_pni, StringComparer.Ordinal)
            .ThenBy(invitee => invitee.inviter, StringComparer.Ordinal).ToArray();
        return members.Length == 0 ? throw Error("count must be nonzero") : members;
    }

    private static string? ReadId(bool present, ByteString bytes, string error) =>
        !present ? null : bytes.Length == 16 ? Uuid(bytes).ToString() : throw Error("invitee has " + error);
}
