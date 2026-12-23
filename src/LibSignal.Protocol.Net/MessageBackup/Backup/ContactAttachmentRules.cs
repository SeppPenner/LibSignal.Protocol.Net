// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup/chat/contact_message.rs and rust/message-backup/src/backup/serialize.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Linq;
using LibSignal.MessageBackup.Proto;
using static LibSignal.MessageBackup.Backup.RecordRules;

namespace LibSignal.MessageBackup.Backup;

internal static class ContactAttachmentRules
{
    internal static object Parse(ContactAttachment input)
    {
        var name = input.Name is { } fields ? ContactName(fields) : null;
        var nickname = input.Nickname is { } names ? Nickname(names) : null;
        if (!input.Aci.IsEmpty && input.Aci.Length != 16)
            throw Error("aci is present but invalid");
        var numbers = input.Number.Select(number =>
        {
            string type = RequiredType(number.Type, "phone number");
            if (number.Value.Length == 0)
                throw Error($"{type} phone number missing value");
            return new { value = number.Value, type_ = type, label = number.Label };
        }).ToArray();
        var emails = input.Email.Select(email =>
        {
            string type = RequiredType(email.Type, "email");
            if (email.Value.Length == 0)
                throw Error($"{type} email missing value");
            return new { value = email.Value, type_ = type, label = email.Label };
        }).ToArray();
        var addresses = input.Address.Select(address =>
        {
            string type = RequiredType(address.Type, "address");
            if (address.Street.Length == 0 && address.Pobox.Length == 0 && address.Neighborhood.Length == 0 &&
                address.City.Length == 0 && address.Region.Length == 0 && address.Postcode.Length == 0 && address.Country.Length == 0)
                throw Error($"{type} address is empty");
            return new
            {
                type_ = type, label = address.Label, street = address.Street, pobox = address.Pobox,
                neighborhood = address.Neighborhood, city = address.City, region = address.Region,
                postcode = address.Postcode, country = address.Country,
            };
        }).ToArray();
        return new
        {
            name, number = numbers, email = emails, address = addresses, organization = input.Organization,
            avatar = input.Avatar is { } file ? WithContext("avatar: ", () => FilePointerRules.Pointer(file)) : null,
            aci = input.Aci.IsEmpty ? (Guid?)null : Uuid(input.Aci), nickname, note = input.Note,
        };
    }

    private static object ContactName(ContactAttachment.Types.Name name)
    {
        if (name.GivenName.Length == 0 && name.FamilyName.Length == 0 && name.Prefix.Length == 0 &&
            name.Suffix.Length == 0 && name.MiddleName.Length == 0 && name.Nickname.Length == 0)
            throw Error("Name is present but empty");
        return new
        {
            givenName = name.GivenName, familyName = name.FamilyName, prefix = name.Prefix,
            suffix = name.Suffix, middleName = name.MiddleName, nickname = name.Nickname,
        };
    }

    private static object Nickname(ContactAttachment.Types.SignalNickname name) =>
        name.Given.Length == 0 && name.Family.Length == 0
            ? throw Error("nickname is present but empty") : new { given = name.Given, family = name.Family };

    private static string RequiredType<T>(T type, string field) where T : struct, Enum =>
        EnumName(type) is string name && name != "UNKNOWN" ? name : throw Error($"{field} type is unknown");
}
