// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup/chat_folder.rs and rust/message-backup/src/backup/notification_profile.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using Google.Protobuf;
using LibSignal.MessageBackup.Proto;
using static LibSignal.MessageBackup.Backup.RecordRules;
using static LibSignal.MessageBackup.Backup.RecipientRules;
using Kind = LibSignal.MessageBackup.Proto.Recipient.DestinationOneofCase;

namespace LibSignal.MessageBackup.Backup;

internal sealed class PreferenceRules(RecipientRules recipients)
{
    private readonly List<object> folders = new();
    private readonly List<(ulong Created, object Comparable)> profiles = new();
    private int allFolders;

    internal IEnumerable<object> Folders => folders;
    internal IEnumerable<object> Profiles => profiles.OrderBy(profile => profile.Created).Select(profile => profile.Comparable);

    internal void Add(ChatFolder input)
    {
        switch (EnumName(input.FolderType))
        {
            case "ALL":
                CheckAllFolder(input);
                folders.Add("All");
                allFolders++;
                break;
            case "CUSTOM":
                folders.Add(CustomFolder(input));
                break;
            default:
                throw Error($"unknown type {(int)input.FolderType}");
        }
    }

    internal void Complete()
    {
        if (folders.Count != 0 && allFolders == 0)
            throw new BackupException(BackupError.BackupCompletion, "no ALL ChatFolder found");
        if (allFolders > 1)
            throw new BackupException(BackupError.BackupCompletion, "multiple ALL ChatFolders found");
    }

    internal void Add(NotificationProfile input)
    {
        if (input.Name.Length == 0)
            throw Error("missing name");
        if (input.HasEmoji && input.Emoji.Length == 0)
            throw Error("emoji is present but empty");
        if (input.Color >> 24 != 255)
            throw Error($"color was not opaque (ARGB 0x{input.Color:X8})");
        ulong created = Timestamp(input.CreatedAtMs, "NotificationProfile.createdAtMs");
        var members = Members(input.AllowedMembers, "member", folder: false);
        uint start = ClockTime(input.ScheduleStartTime);
        uint end = ClockTime(input.ScheduleEndTime);
        var days = new HashSet<NotificationProfile.Types.DayOfWeek>();
        foreach (var day in input.ScheduleDaysEnabled)
        {
            if ((int)day == 0 || !Enum.IsDefined(day))
                throw Error($"invalid day of week value {(int)day}");
            if (!days.Add(day))
                throw Error($"{day} appears twice in enabledDays");
        }
        CheckId(input.Id, "profile");
        profiles.Add((created, new
        {
            name = input.Name,
            emoji = input.HasEmoji ? input.Emoji : null,
            color = input.Color,
            created_at = created,
            allow_all_calls = input.AllowAllCalls,
            allow_all_mentions = input.AllowAllMentions,
            enabled = input.ScheduleEnabled,
            start_time = start,
            end_time = end,
            days_enabled = days.Order().Select(day => day.ToString()),
            allowed_members = members,
            id = input.Id.Select(value => (int)value).ToArray(),
        }));
    }

    private object CustomFolder(ChatFolder input)
    {
        if (input.Name.Length == 0)
            throw Error("missing name for non-ALL folder");
        var included = Members(input.IncludedRecipientIds, "included member", folder: true);
        var excluded = Members(input.ExcludedRecipientIds, "excluded member", folder: true, input.IncludedRecipientIds.ToHashSet());
        CheckId(input.Id, "folder");
        return new
        {
            Custom = new
            {
                name = input.Name,
                show_only_unread = input.ShowOnlyUnread,
                show_muted_chats = input.ShowMutedChats,
                include_all_individual_chats = input.IncludeAllIndividualChats,
                include_all_group_chats = input.IncludeAllGroupChats,
                included_recipients = included,
                excluded_recipients = excluded,
                id = input.Id.Select(value => (int)value).ToArray(),
                _limit_construction_to_module = (object?)null,
            },
        };
    }

    private object[] Members(IEnumerable<ulong> ids, string member, bool folder, HashSet<ulong>? included = null)
    {
        var seen = new HashSet<ulong>();
        var entries = new List<Entry>();
        foreach (ulong id in ids)
        {
            if (!seen.Add(id))
                throw Error($"{member} {Id(id)} appears multiple times");
            if (included?.Contains(id) == true)
                throw Error($"recipient {Id(id)} is in both the included and excluded lists");
            var entry = recipients.Find(id) ?? throw Error($"{member} {Id(id)} is unknown");
            if (entry.Kind is not (Kind.Contact or Kind.Group) && !(folder && entry.Kind is Kind.Self or Kind.ReleaseNotes))
            {
                string trailing = folder ? "" : " not a contact or group";
                throw Error($"{member} {Id(id)} is a {entry.KindName}{trailing}");
            }
            entries.Add(entry);
        }
        return Sort(entries).Select(entry => entry.Comparable).ToArray();
    }

    private static void CheckAllFolder(ChatFolder input)
    {
        if (input.Name.Length != 0)
            throw Error("ALL folder name must be empty");
        if (input.ShowOnlyUnread)
            throw Error("ALL folder must not only show unread");
        if (!input.ShowMutedChats)
            throw Error("ALL folder must show muted chats");
        if (!input.IncludeAllIndividualChats)
            throw Error("ALL folder must include individual chats by default");
        if (!input.IncludeAllGroupChats)
            throw Error("ALL folder must include group chats by default");
        if (input.IncludedRecipientIds.Count != 0)
            throw Error("ALL folder must not have specific includes");
        if (input.ExcludedRecipientIds.Count != 0)
            throw Error("ALL folder must not exclude chats");
        CheckId(input.Id, "folder");
    }

    private static void CheckId(ByteString id, string kind)
    {
        if (id.IsEmpty)
            throw Error($"missing id for {kind}");
        if (id.Length != 16)
            throw Error("id is invalid (not 16 bytes)");
    }

    private static uint ClockTime(uint value) => value < 2400 && value % 100 < 60
        ? value : throw Error($"invalid 24-hour clock time {value:D4}");
}
