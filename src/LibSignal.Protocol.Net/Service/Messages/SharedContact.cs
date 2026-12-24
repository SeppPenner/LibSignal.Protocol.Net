// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/messages/shared/SharedContact.java
// and api/SignalServiceMessageSender.java (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using LibSignal.Core;
using Wire = LibSignal.Service.Proto.DataMessage.Types.Contact;

namespace LibSignal.Service.Messages;

/// <summary>The displayed name of a shared contact.</summary>
/// <param name="GivenName">The given name.</param>
/// <param name="FamilyName">The family name.</param>
/// <param name="Prefix">The title or prefix.</param>
/// <param name="Suffix">The name suffix.</param>
/// <param name="MiddleName">The middle name.</param>
/// <param name="Nickname">The nickname.</param>
public sealed record SharedContactName(string? GivenName = null, string? FamilyName = null, string? Prefix = null, string? Suffix = null, string? MiddleName = null, string? Nickname = null)
{
    internal static SharedContactName FromProto(Wire.Types.Name value) => new(
        value.HasGivenName ? value.GivenName : null,
        value.HasFamilyName ? value.FamilyName : null,
        value.HasPrefix ? value.Prefix : null,
        value.HasSuffix ? value.Suffix : null,
        value.HasMiddleName ? value.MiddleName : null,
        value.HasNickname ? value.Nickname : null);

    internal Wire.Types.Name ToProto()
    {
        var value = new Wire.Types.Name();
        if (GivenName is not null) value.GivenName = GivenName;
        if (FamilyName is not null) value.FamilyName = FamilyName;
        if (Prefix is not null) value.Prefix = Prefix;
        if (Suffix is not null) value.Suffix = Suffix;
        if (MiddleName is not null) value.MiddleName = MiddleName;
        if (Nickname is not null) value.Nickname = Nickname;
        return value;
    }
}

/// <summary>A phone number in a shared contact.</summary>
/// <param name="Value">The telephone number.</param>
/// <param name="Type">The phone number category.</param>
/// <param name="Label">The custom label.</param>
public sealed record SharedContactPhone(string? Value = null, Wire.Types.Phone.Types.Type? Type = null, string? Label = null)
{
    internal static SharedContactPhone FromProto(Wire.Types.Phone value) => new(
        value.HasValue ? value.Value : null,
        value.HasType ? value.Type : null,
        value.HasLabel ? value.Label : null);

    internal Wire.Types.Phone ToProto()
    {
        var value = new Wire.Types.Phone();
        if (Value is not null) value.Value = Value;
        if (Type is { } type) value.Type = type;
        if (Label is not null) value.Label = Label;
        return value;
    }
}

/// <summary>An email address in a shared contact.</summary>
/// <param name="Value">The email address.</param>
/// <param name="Type">The email address category.</param>
/// <param name="Label">The custom label.</param>
public sealed record SharedContactEmail(string? Value = null, Wire.Types.Email.Types.Type? Type = null, string? Label = null)
{
    internal static SharedContactEmail FromProto(Wire.Types.Email value) => new(
        value.HasValue ? value.Value : null,
        value.HasType ? value.Type : null,
        value.HasLabel ? value.Label : null);

    internal Wire.Types.Email ToProto()
    {
        var value = new Wire.Types.Email();
        if (Value is not null) value.Value = Value;
        if (Type is { } type) value.Type = type;
        if (Label is not null) value.Label = Label;
        return value;
    }
}

/// <summary>A postal address in a shared contact.</summary>
/// <param name="Type">The postal address category.</param>
/// <param name="Label">The custom label.</param>
/// <param name="Street">The street address.</param>
/// <param name="Pobox">The post office box.</param>
/// <param name="Neighborhood">The neighborhood.</param>
/// <param name="City">The city.</param>
/// <param name="Region">The region.</param>
/// <param name="Postcode">The postal code.</param>
/// <param name="Country">The country.</param>
public sealed record SharedContactPostalAddress(Wire.Types.PostalAddress.Types.Type? Type = null, string? Label = null, string? Street = null, string? Pobox = null, string? Neighborhood = null, string? City = null, string? Region = null, string? Postcode = null, string? Country = null)
{
    internal static SharedContactPostalAddress FromProto(Wire.Types.PostalAddress value) => new(
        value.HasType ? value.Type : null,
        value.HasLabel ? value.Label : null,
        value.HasStreet ? value.Street : null,
        value.HasPobox ? value.Pobox : null,
        value.HasNeighborhood ? value.Neighborhood : null,
        value.HasCity ? value.City : null,
        value.HasRegion ? value.Region : null,
        value.HasPostcode ? value.Postcode : null,
        value.HasCountry ? value.Country : null);

    internal Wire.Types.PostalAddress ToProto()
    {
        var value = new Wire.Types.PostalAddress();
        if (Type is { } type) value.Type = type;
        if (Label is not null) value.Label = Label;
        if (Street is not null) value.Street = Street;
        if (Pobox is not null) value.Pobox = Pobox;
        if (Neighborhood is not null) value.Neighborhood = Neighborhood;
        if (City is not null) value.City = City;
        if (Region is not null) value.Region = Region;
        if (Postcode is not null) value.Postcode = Postcode;
        if (Country is not null) value.Country = Country;
        return value;
    }
}

/// <summary>The nickname assigned to the contact in Signal.</summary>
/// <param name="Given">The given nickname.</param>
/// <param name="Family">The family nickname.</param>
public sealed record SharedContactNickname(string? Given = null, string? Family = null)
{
    internal static SharedContactNickname FromProto(Wire.Types.SignalNickname value) => new(
        value.HasGiven ? value.Given : null,
        value.HasFamily ? value.Family : null);

    internal Wire.Types.SignalNickname ToProto()
    {
        var value = new Wire.Types.SignalNickname();
        if (Given is not null) value.Given = Given;
        if (Family is not null) value.Family = Family;
        return value;
    }
}

/// <summary>An avatar associated with a shared contact.</summary>
/// <param name="Attachment">The avatar image.</param>
/// <param name="IsProfile">Whether this is the shared contact's profile avatar.</param>
public sealed record SharedContactAvatar(SignalServiceAttachment? Attachment, bool? IsProfile);

/// <summary>A contact card shared in a Signal message.</summary>
public sealed record SharedContact
{
    /// <summary>The contact's formatted name components.</summary>
    public SharedContactName? Name { get; init; }

    /// <summary>The contact's avatar, if supplied.</summary>
    public SharedContactAvatar? Avatar { get; init; }

    /// <summary>The contact's phone numbers.</summary>
    public IReadOnlyList<SharedContactPhone> Phones { get; init; } = [];

    /// <summary>The contact's email addresses.</summary>
    public IReadOnlyList<SharedContactEmail> Emails { get; init; } = [];

    /// <summary>The contact's postal addresses.</summary>
    public IReadOnlyList<SharedContactPostalAddress> Addresses { get; init; } = [];

    /// <summary>The contact's organization.</summary>
    public string? Organization { get; init; }

    /// <summary>The contact's optional Signal account identity.</summary>
    public Aci? Account { get; init; }

    /// <summary>The optional Signal nickname.</summary>
    public SharedContactNickname? Nickname { get; init; }

    /// <summary>The optional contact note.</summary>
    public string? Note { get; init; }

    /// <summary>Decodes a shared contact, including the contact's optional avatar pointer.</summary>
    public static SharedContact FromProto(Wire value) => new()
    {
        Name = value.Name is null ? null : SharedContactName.FromProto(value.Name),
        Avatar = value.Avatar is null ? null : new(MessageConversions.ParseAttachment(value.Avatar.Avatar_),
            value.Avatar.HasIsProfile ? value.Avatar.IsProfile : null),
        Phones = value.Number.Select(SharedContactPhone.FromProto).ToArray(),
        Emails = value.Email.Select(SharedContactEmail.FromProto).ToArray(),
        Addresses = value.Address.Select(SharedContactPostalAddress.FromProto).ToArray(),
        Organization = value.HasOrganization ? value.Organization : null,
        Account = value.HasAciBinary ? Aci.ParseBinary(value.AciBinary.Span) : null,
        Nickname = value.Nickname is null ? null : SharedContactNickname.FromProto(value.Nickname),
        Note = value.HasNote ? value.Note : null
    };

    /// <summary>Encodes this contact and resolves a local avatar to its attachment pointer.</summary>
    public Wire ToProto(Func<SignalServiceAttachmentStream, SignalServiceAttachmentPointer>? resolve = null)
    {
        var value = new Wire { Name = Name?.ToProto(), Nickname = Nickname?.ToProto() };
        if (Avatar is { } avatar)
        {
            value.Avatar = new Wire.Types.Avatar { Avatar_ = MessageConversions.EncodeAttachment(avatar.Attachment, resolve) };
            if (avatar.IsProfile is { } isProfile)
                value.Avatar.IsProfile = isProfile;
        }
        if (Organization is not null) value.Organization = Organization;
        if (Account is { } account) value.AciBinary = MessageConversions.EncodeAci(account);
        if (Note is not null) value.Note = Note;
        value.Number.Add(Phones.Select(phone => phone.ToProto()));
        value.Email.Add(Emails.Select(email => email.ToProto()));
        value.Address.Add(Addresses.Select(address => address.ToProto()));
        return value;
    }
}
