// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup.rs, rust/message-backup/src/backup/recipient.rs,
// rust/message-backup/src/backup/call.rs, and rust/message-backup/src/backup/serialize.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.MessageBackup.Proto;
using LibSignal.Usernames;
using static LibSignal.MessageBackup.Backup.RecordRules;
using Kind = LibSignal.MessageBackup.Proto.Recipient.DestinationOneofCase;

namespace LibSignal.MessageBackup.Backup;

internal sealed class RecipientRules
{
    private readonly Dictionary<ulong, Entry> recipients = new();

    internal sealed record Entry(Kind Kind, object Comparable, string? Key = null, string? Aci = null,
        string? Pni = null, ulong? E164 = null, string? ProfileKey = null, string? Username = null)
    {
        internal string KindName => Kind == Kind.Self ? "Self_" : Kind.ToString();
    }

    internal Entry? Find(ulong id) => recipients.GetValueOrDefault(id);

    internal void Add(Recipient recipient)
    {
        string prefix = $"recipient {Id(recipient.Id)} error: ";
        if (recipient.Id == 0)
            throw Error(prefix + "0 is not a valid recipient ID");
        var parsed = WithContext(prefix, () => recipient.DestinationCase switch
        {
            Kind.Contact => ContactData(recipient.Contact),
            Kind.Group => WithContext("invalid group: ", () => GroupRules.GroupData(recipient.Group)),
            Kind.Self => new Entry(Kind.Self, new { Self_ = new { avatar_color = recipient.Self.HasAvatarColor ? EnumName(recipient.Self.AvatarColor) : null } }),
            Kind.ReleaseNotes => new Entry(Kind.ReleaseNotes, "ReleaseNotes"),
            Kind.DeletedContact => new Entry(Kind.DeletedContact, "DeletedContact"),
            Kind.DistributionList => Distribution(recipient.DistributionList),
            Kind.CallLink => WithContext("invalid call link: ", () => CallLinkData(recipient.CallLink)),
            Kind.None => throw Error($"Recipient.destination is a oneof but is empty with {UnknownFieldsDescription(recipient)}"),
            _ => throw Error($"Recipient.destination is a oneof but is empty with {UnknownFieldsDescription(recipient)}"),
        });
        if (!recipients.TryAdd(recipient.Id, parsed))
            throw Error(prefix + "multiple frames with the same ID");
    }

    internal IEnumerable<Entry> Sorted => Sort(recipients.Values);

    internal static IOrderedEnumerable<Entry> Sort(IEnumerable<Entry> entries) => Sort(entries, static item => item);

    internal static IOrderedEnumerable<T> Sort<T>(IEnumerable<T> entries, Func<T, Entry> recipient) => entries
        .OrderBy(item => recipient(item).Kind switch
        {
            Kind.Self => 0,
            Kind.ReleaseNotes => 1,
            Kind.Contact => 2,
            Kind.Group => 3,
            Kind.DistributionList => 4,
            Kind.CallLink => 5,
            Kind.DeletedContact => 6,
            _ => throw new InvalidOperationException(),
        })
        .ThenBy(item => recipient(item).Aci, StringComparer.Ordinal)
        .ThenBy(item => recipient(item).Pni, StringComparer.Ordinal)
        .ThenBy(item => recipient(item).E164)
        .ThenBy(item => recipient(item).ProfileKey, StringComparer.Ordinal)
        .ThenBy(item => recipient(item).Username, StringComparer.Ordinal)
        .ThenBy(item => recipient(item).Key, StringComparer.Ordinal);

    internal void CheckDuplicates()
    {
        var identifiers = new Dictionary<(string Field, string Value), ulong>();
        bool hasSelf = false;
        foreach (var (id, entry) in recipients)
        {
            switch (entry.Kind)
            {
                case Kind.Contact:
                    Check(id, "have the same username", entry.Username);
                    Check(id, "have the same phone number", entry.E164?.ToString(System.Globalization.CultureInfo.InvariantCulture));
                    Check(id, "have the same ACI", entry.Aci);
                    Check(id, "have the same PNI", entry.Pni);
                    break;
                case Kind.Group:
                    Check(id, "have the same group master key", entry.Key);
                    break;
                case Kind.Self:
                    Check(id, "both represent the Self recipient", "");
                    hasSelf = true;
                    break;
                case Kind.ReleaseNotes:
                    Check(id, "both represent the release notes channel", "");
                    break;
                case Kind.DeletedContact:
                    Check(id, "both represent the deleted contact placeholder", "");
                    break;
                case Kind.CallLink:
                    Check(id, "have the same call link root key", entry.Key);
                    break;
                case Kind.DistributionList:
                    Check(id, "have the same distribution list ID", entry.Key);
                    break;
            }
        }
        if (!hasSelf)
            throw new BackupException(BackupError.BackupCompletion, "no Self recipient found");

        void Check(ulong id, string description, string? value)
        {
            if (value is not null && !identifiers.TryAdd((description, value), id))
            {
                ulong previous = identifiers[(description, value)];
                throw new BackupException(BackupError.BackupCompletion, $"{Id(Math.Min(id, previous))} and {Id(Math.Max(id, previous))} {description}");
            }
        }
    }

    internal static string Id(ulong id) => $"RecipientId({id})";

    private static Entry ContactData(Contact input)
    {
        string? aci = input.HasAci ? ServiceUuid(input.Aci, "ACI") : null;
        string? pni = input.HasPni ? "PNI:" + ServiceUuid(input.Pni, "PNI") : null;
        string? username = null;
        if (input.HasUsername)
        {
            try
            {
                _ = Username.Parse(input.Username);
                username = input.Username.ToLowerInvariant();
            }
            catch (UsernameFormatException error)
            {
                throw new BackupException(BackupError.BackupValidation, "contact has invalid username", error);
            }
        }

        if (input.HasProfileKey && input.ProfileKey.Length != 32)
            throw Error("profile key is present but invalid");
        string? profileKey = input.HasProfileKey ? Hex(input.ProfileKey) : null;
        object registration = input.RegistrationCase switch
        {
            Contact.RegistrationOneofCase.Registered => "Registered",
            Contact.RegistrationOneofCase.NotRegistered => new
            {
                NotRegistered = new { unregistered_at = OptionalTimestamp(input.NotRegistered.UnregisteredTimestamp, "Contact.notRegistered.unregisteredTimestamp") },
            },
            _ => throw Error("contact registered value is UNKNOWN"),
        };
        string visibility = EnumName(input.Visibility);
        if (input.HiddenAtTimestamp != 0 && visibility == "VISIBLE")
            throw Error("contact has a hiddenAtTimestamp but is visible");
        var hiddenAt = OptionalTimestamp(input.HiddenAtTimestamp, "Contact.hiddenAtTimestamp");

        if (input.HasE164 && input.E164 == 0)
            throw Error("invalid e164");
        ulong? e164 = input.HasE164 ? input.E164 : null;
        if (input.BlockedAtTimestamp != 0 && !input.Blocked)
            throw Error("contact has a blockedAtTimestamp but is not blocked");
        var blockedAt = OptionalTimestamp(input.BlockedAtTimestamp, "Contact.blockedAtTimestamp");
        if (aci is null && pni is null && e164 is null)
            throw Error("contact has neither an ACI, nor a PNI, nor an e164");

        int[]? identity = null;
        if (input.HasIdentityKey)
        {
            try
            {
                identity = PublicKey.Deserialize(input.IdentityKey.Span).Serialize().Select(value => (int)value).ToArray();
            }
            catch (CurveException error)
            {
                throw new BackupException(BackupError.BackupValidation, "identity key is present but invalid", error);
            }
        }
        string state = EnumName(input.IdentityState);
        if (state != "DEFAULT" && identity is null)
            throw Error($"missing identity key for contact marked {state}");

        var nickname = Name(input.Nickname, "Contact.nickname");
        var sharedName = Name(input.SharedName, "Contact.sharedName");
        return new Entry(Kind.Contact, new
        {
            Contact = new
            {
                aci, pni, profile_key = profileKey, username, registration, e164,
                blocked = input.Blocked,
                blocked_at = blockedAt,
                visibility,
                hidden_at = hiddenAt,
                profile_sharing = input.ProfileSharing,
                profile_given_name = input.HasProfileGivenName ? input.ProfileGivenName : null,
                profile_family_name = input.HasProfileFamilyName ? input.ProfileFamilyName : null,
                hide_story = input.HideStory,
                identity_key = identity,
                identity_state = state,
                nickname,
                note = input.Note,
                system_given_name = input.SystemGivenName,
                system_family_name = input.SystemFamilyName,
                system_nickname = input.SystemNickname,
                shared_name = sharedName,
                avatar_color = input.HasAvatarColor ? EnumName(input.AvatarColor) : null,
                key_transparency_data = input.HasKeyTransparencyData ? input.KeyTransparencyData.Select(value => (int)value).ToArray() : null,
            },
        }, Aci: aci, Pni: pni, E164: e164, ProfileKey: profileKey, Username: username);
    }

    private Entry Distribution(DistributionListItem item)
    {
        if (item.DistributionId.Length != 16)
            throw Error("distribution destination has invalid UUID");
        var id = Uuid(item.DistributionId);
        object data = item.ItemCase switch
        {
            DistributionListItem.ItemOneofCase.DeletionTimestamp when id == Guid.Empty =>
                throw Error("DistributionList for My Story should not be deleted"),
            DistributionListItem.ItemOneofCase.DeletionTimestamp => new
            {
                Deleted = new { distribution_id = id, at = Timestamp(item.DeletionTimestamp, "DistributionList.deletionTimestamp") },
            },
            DistributionListItem.ItemOneofCase.DistributionList => DistributionListData(id, item.DistributionList),
            _ => throw Error($"DistributionList.item is a oneof but is empty with {UnknownFieldsDescription(item)}"),
        };
        return new Entry(Kind.DistributionList, new { DistributionList = data }, Key: id.ToString());
    }

    private object DistributionListData(Guid listId, DistributionList list)
    {
        var seen = new HashSet<ulong>();
        var members = new List<Entry>();
        foreach (ulong memberId in list.MemberRecipientIds)
        {
            string subject = $"distribution list member {Id(memberId)}";
            if (!seen.Add(memberId))
                throw Error($"{subject} appears multiple times");
            var member = Find(memberId) ?? throw Error($"{subject} is unknown");
            if (member.Kind != Kind.Contact)
                throw Error($"{subject} is a {member.KindName} not a contact");
            if (member.Aci is null && member.Pni is null)
                throw Error($"{subject} is a contact with no service IDs");
            members.Add(member);
        }
        var ordered = Sort(members).Select(member => member.Comparable);
        object privacy = EnumName(list.PrivacyMode) switch
        {
            "UNKNOWN" => throw Error("distribution list has privacy mode UNKNOWN"),
            "ONLY_WITH" => new { OnlyWith = ordered },
            "ALL_EXCEPT" when listId == Guid.Empty && members.Count == 0 =>
                throw Error("distribution list has no members but has privacy ALL_EXCEPT"),
            "ALL_EXCEPT" when listId == Guid.Empty => new { AllExcept = ordered },
            "ALL" when listId == Guid.Empty && members.Count != 0 =>
                throw Error("distribution list has members but has privacy ALL"),
            "ALL" when listId == Guid.Empty => "All",
            string value => throw Error($"distribution list has privacy mode {value} but is not \"My Story\""),
        };
        return new { List = new { distribution_id = listId, name = list.Name, allow_replies = list.AllowReplies, privacy_mode = privacy } };
    }

    private static Entry CallLinkData(CallLink link)
    {
        if (link.RootKey.Length < 16)
            throw Error($"expected at least 16-byte root key, found {link.RootKey.Length} bytes");
        if (link.HasAdminKey && link.AdminKey.IsEmpty)
            throw Error("admin key was present but empty");
        string key = Hex(link.RootKey);
        var json = new Dictionary<string, object>
        {
            ["restrictions"] = EnumName(link.Restrictions),
            ["root_key"] = key,
        };
        if (link.HasAdminKey)
            json.Add("admin_key", Hex(link.AdminKey));
        json.Add("expiration", Timestamp(link.ExpirationMs, "CallLink.expirationMs"));
        json.Add("name", link.Name);
        return new Entry(Kind.CallLink, new { CallLink = json }, Key: key);
    }

    private static object? Name(Contact.Types.Name? input, string field)
    {
        if (input is null)
            return null;
        if (input.Given.Length == 0 && input.Family.Length == 0)
            throw Error($"{field} is present but empty");
        return new { given_name = input.Given, family_name = input.Family };
    }

    private static ulong? OptionalTimestamp(ulong value, string field) => value == 0 ? null : Timestamp(value, field);

    private static string ServiceUuid(ByteString input, string kind) => input.Length == 16
        ? Uuid(input).ToString() : throw Error($"invalid {kind}");
}
