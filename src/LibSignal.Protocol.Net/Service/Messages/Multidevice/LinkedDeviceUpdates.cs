// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/messages/multidevice/ConfigurationMessage.java,
// RequestMessage.java, StickerPackOperationMessage.java, KeysMessage.kt, VerifiedMessage.java, BlockedListMessage.kt,
// MessageRequestResponseMessage.java and OutgoingPaymentMessage.java (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using Google.Protobuf;
using LibSignal.AccountKeys;
using LibSignal.Core;
using LibSignal.Protocol;
using LibSignal.Service.Proto;

namespace LibSignal.Service.Messages.Multidevice;

/// <summary>Preferences synchronized across linked devices.</summary>
/// <param name="ReadReceipts">Whether read receipts are enabled.</param>
/// <param name="UnidentifiedDeliveryIndicators">Whether sealed sender indicators are enabled.</param>
/// <param name="TypingIndicators">Whether typing notifications are enabled.</param>
/// <param name="LinkPreviews">Whether link previews are enabled.</param>
public sealed record ConfigurationMessage(bool? ReadReceipts, bool? UnidentifiedDeliveryIndicators, bool? TypingIndicators, bool? LinkPreviews)
{
    internal static ConfigurationMessage FromProto(SyncMessage.Types.Configuration value) => new(
        value.HasReadReceipts ? value.ReadReceipts : null,
        value.HasUnidentifiedDeliveryIndicators ? value.UnidentifiedDeliveryIndicators : null,
        value.HasTypingIndicators ? value.TypingIndicators : null,
        value.HasLinkPreviews ? value.LinkPreviews : null);

    internal SyncMessage.Types.Configuration ToProto()
    {
        var value = new SyncMessage.Types.Configuration();
        if (ReadReceipts is { } readReceipts) value.ReadReceipts = readReceipts;
        if (UnidentifiedDeliveryIndicators is { } unidentifiedDeliveryIndicators) value.UnidentifiedDeliveryIndicators = unidentifiedDeliveryIndicators;
        if (TypingIndicators is { } typingIndicators) value.TypingIndicators = typingIndicators;
        if (LinkPreviews is { } linkPreviews) value.LinkPreviews = linkPreviews;
        return value;
    }
}

/// <summary>A linked-device request for current account state.</summary>
/// <param name="Type">The kind of state requested.</param>
public sealed record RequestMessage(SyncMessage.Types.Request.Types.Type? Type)
{
    /// <summary>Whether to deliver the contacts or key request urgently.</summary>
    public bool IsUrgent => Type is SyncMessage.Types.Request.Types.Type.Contacts or SyncMessage.Types.Request.Types.Type.Keys;

    internal static RequestMessage FromProto(SyncMessage.Types.Request value) => new(
        value.HasType ? value.Type : null);

    internal SyncMessage.Types.Request ToProto()
    {
        var value = new SyncMessage.Types.Request();
        if (Type is { } type) value.Type = type;
        return value;
    }
}

/// <summary>A linked-device sticker pack installation or removal.</summary>
/// <param name="PackId">The sticker pack identifier.</param>
/// <param name="PackKey">The sticker pack key.</param>
/// <param name="Type">The sticker pack operation.</param>
public sealed record StickerPackOperationMessage(ByteString? PackId, ByteString? PackKey, SyncMessage.Types.StickerPackOperation.Types.Type? Type)
{
    internal static StickerPackOperationMessage FromProto(SyncMessage.Types.StickerPackOperation value) => new(
        value.HasPackId ? value.PackId : null,
        value.HasPackKey ? value.PackKey : null,
        value.HasType ? value.Type : null);

    internal SyncMessage.Types.StickerPackOperation ToProto()
    {
        var value = new SyncMessage.Types.StickerPackOperation();
        if (PackId is not null) value.PackId = PackId;
        if (PackKey is not null) value.PackKey = PackKey;
        if (Type is { } type) value.Type = type;
        return value;
    }
}

/// <summary>Secret key material shared with another device.</summary>
/// <param name="AccountEntropyPool">The optional account recovery secret.</param>
/// <param name="MediaRootBackupKey">The optional media root backup key.</param>
public sealed record KeysMessage(AccountEntropyPool? AccountEntropyPool, BackupKey? MediaRootBackupKey)
{
    internal static KeysMessage FromProto(SyncMessage.Types.Keys value) =>
        new(value.HasAccountEntropyPool ? AccountEntropyPool.Parse(value.AccountEntropyPool) : null,
            value.HasMediaRootBackupKey ? new BackupKey(value.MediaRootBackupKey.Span) : null);

    internal SyncMessage.Types.Keys ToProto()
    {
        var value = new SyncMessage.Types.Keys();
        if (AccountEntropyPool is not null) value.AccountEntropyPool = AccountEntropyPool.ToString();
        if (MediaRootBackupKey is not null) value.MediaRootBackupKey = ByteString.CopyFrom(MediaRootBackupKey.Serialize());
        return value;
    }
}

/// <summary>An identity key verification update.</summary>
/// <param name="Destination">The account whose identity was checked.</param>
/// <param name="IdentityKey">The optional verified identity key.</param>
/// <param name="State">The new verification state.</param>
/// <param name="Timestamp">The time associated with the outer envelope.</param>
/// <param name="NullMessage">Optional null message bytes carried by the verification payload.</param>
public sealed record VerifiedMessage(Aci Destination, IdentityKey? IdentityKey, Verified.Types.State? State,
    ulong? Timestamp = null, ByteString? NullMessage = null)
{
    internal static VerifiedMessage FromProto(Verified value, ulong? timestamp) => new(
        MessageConversions.RequireAci(value.DestinationAci, value.DestinationAciBinary),
        value.HasIdentityKey ? IdentityKey.Deserialize(value.IdentityKey.Span) : null,
        value.HasState ? value.State : null, timestamp, value.HasNullMessage ? value.NullMessage : null);

    internal Verified ToProto()
    {
        var value = new Verified { DestinationAciBinary = MessageConversions.EncodeAci(Destination) };
        if (IdentityKey is not null) value.IdentityKey = ByteString.CopyFrom(IdentityKey.Serialize());
        if (State is { } state) value.State = state;
        if (NullMessage is not null) value.NullMessage = NullMessage;
        return value;
    }
}

/// <summary>The blocked state of an account or a telephone number.</summary>
/// <param name="Account">The optional account identifier.</param>
/// <param name="E164">The optional telephone number.</param>
/// <param name="BlockedAt">When the block was set, if known.</param>
public sealed record BlockedIndividual(Aci? Account, string? E164, ulong? BlockedAt);

/// <summary>The blocked state of a group.</summary>
/// <param name="GroupId">The group identifier.</param>
/// <param name="BlockedAt">When the block was set, if known.</param>
public sealed record BlockedGroup(ByteString GroupId, ulong? BlockedAt);

/// <summary>The blocked individuals and groups synchronized across devices.</summary>
/// <param name="Individuals">The blocked accounts and phone numbers.</param>
/// <param name="Groups">The blocked groups.</param>
public sealed record BlockedListMessage(IReadOnlyList<BlockedIndividual> Individuals, IReadOnlyList<BlockedGroup> Groups)
{
    internal static BlockedListMessage FromProto(SyncMessage.Types.Blocked value)
    {
        var accounts = new Dictionary<Aci, ulong?>();
        var numbers = new Dictionary<string, ulong?>(StringComparer.Ordinal);
        var groups = new Dictionary<ByteString, ulong?>();
        foreach (var legacy in value.Acis)
            accounts[MessageConversions.RequireAci(legacy, ByteString.Empty)] = null;
        foreach (var legacy in value.AcisBinary)
            accounts[MessageConversions.RequireAci("", legacy)] = null;
        foreach (var legacy in value.Numbers)
            numbers[legacy] = null;
        foreach (var legacy in value.GroupIds)
            groups[legacy] = null;
        foreach (var account in value.BlockedAcis)
            accounts[MessageConversions.RequireAci("", account.AciBinary)] = account.HasTimestamp ? account.Timestamp : null;
        foreach (var number in value.BlockedE164S)
            numbers[number.E164] = number.HasTimestamp ? number.Timestamp : null;
        foreach (var group in value.BlockedGroups)
            groups[group.GroupId] = group.HasTimestamp ? group.Timestamp : null;

        return new(
            [.. accounts.Select(item => new BlockedIndividual(item.Key, null, item.Value)),
                .. numbers.Select(item => new BlockedIndividual(null, item.Key, item.Value))],
            groups.Select(item => new BlockedGroup(item.Key, item.Value)).ToArray());
    }

    internal SyncMessage.Types.Blocked ToProto()
    {
        var value = new SyncMessage.Types.Blocked();
        foreach (var individual in Individuals)
        {
            if (individual.Account is { } aci)
            {
                var account = new SyncMessage.Types.Blocked.Types.BlockedAci { AciBinary = MessageConversions.EncodeAci(aci) };
                if (individual.BlockedAt is { } time) account.Timestamp = time;
                value.AcisBinary.Add(account.AciBinary);
                value.BlockedAcis.Add(account);
            }
            if (individual.E164 is not null)
            {
                var number = new SyncMessage.Types.Blocked.Types.BlockedE164 { E164 = individual.E164 };
                if (individual.BlockedAt is { } time) number.Timestamp = time;
                value.Numbers.Add(number.E164);
                value.BlockedE164S.Add(number);
            }
        }
        foreach (var blocked in Groups)
        {
            var group = new SyncMessage.Types.Blocked.Types.BlockedGroup { GroupId = blocked.GroupId };
            if (blocked.BlockedAt is { } time) group.Timestamp = time;
            value.GroupIds.Add(group.GroupId);
            value.BlockedGroups.Add(group);
        }
        return value;
    }
}

/// <summary>A decision on a message request for an individual or group.</summary>
/// <param name="Person">The optional target account.</param>
/// <param name="GroupId">The optional target group.</param>
/// <param name="Type">The decision.</param>
public sealed record MessageRequestResponseMessage(Aci? Person, ByteString? GroupId,
    SyncMessage.Types.MessageRequestResponse.Types.Type? Type)
{
    internal static MessageRequestResponseMessage FromProto(SyncMessage.Types.MessageRequestResponse value) =>
        new(MessageConversions.ParseAci(value.ThreadAci, value.ThreadAciBinary), value.HasGroupId ? value.GroupId : null,
            value.HasType ? value.Type : null);

    internal SyncMessage.Types.MessageRequestResponse ToProto()
    {
        var value = new SyncMessage.Types.MessageRequestResponse();
        if (Person is { } account) value.ThreadAciBinary = MessageConversions.EncodeAci(account);
        if (GroupId is not null) value.GroupId = GroupId;
        if (Type is { } type) value.Type = type;
        return value;
    }
}

/// <summary>A payment sent on another linked device.</summary>
/// <param name="Recipient">The optional Signal service identity for the recipient.</param>
/// <param name="Note">The optional transaction note.</param>
/// <param name="MobileCoin">The transaction amount, fees, receipt and ledger metadata.</param>
public sealed record OutgoingPaymentMessage(ServiceId? Recipient, string? Note, SyncMessage.Types.OutgoingPayment.Types.MobileCoin? MobileCoin)
{
    internal static OutgoingPaymentMessage FromProto(SyncMessage.Types.OutgoingPayment value) => new(
        ServiceId.Parse(value.RecipientServiceId), value.HasNote ? value.Note : null, value.MobileCoin?.Clone());

    internal SyncMessage.Types.OutgoingPayment ToProto()
    {
        var value = new SyncMessage.Types.OutgoingPayment { MobileCoin = MobileCoin?.Clone() };
        if (Recipient is { } recipient) value.RecipientServiceId = recipient.ToString();
        if (Note is not null) value.Note = Note;
        return value;
    }
}
