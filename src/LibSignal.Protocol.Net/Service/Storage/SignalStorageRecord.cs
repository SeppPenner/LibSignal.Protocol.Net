// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/storage/SignalRecord.kt,
// SignalStorageRecord.kt, StorageRecordConverters.kt, SignalAccountRecord.kt, SignalContactRecord.kt,
// SignalGroupV1Record.kt, SignalGroupV2Record.kt, SignalStoryDistributionListRecord.kt, SignalCallLinkRecord.kt,
// SignalChatFolderRecord.kt, SignalNotificationProfileRecord.kt, SignalInstalledStickerPackRecord.kt,
// SignalHiddenStickerPackRecord.kt and SignalFavoriteStickerRecord.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using Google.Protobuf;
using LibSignal.Service.Proto.Storage;

namespace LibSignal.Service.Storage;

/// <summary>A storage service record paired with its manifest ID.</summary>
/// <param name="Id">The manifest ID for the record.</param>
/// <param name="Proto">The wire record, including fields introduced by newer clients.</param>
public sealed record SignalStorageRecord(StorageId Id, StorageRecord Proto)
{
    /// <summary>Whether this record has no recognized payload.</summary>
    public bool IsUnknown => Proto.RecordCase == StorageRecord.RecordOneofCase.None;

    /// <summary>Creates a placeholder for an opaque manifest ID.</summary>
    public static SignalStorageRecord ForUnknown(StorageId id) => new(id, new StorageRecord());

    /// <summary>Decodes the payload as a typed record, or returns null for an unrecognized payload.</summary>
    public ISignalRecord? GetTypedRecord() => Proto.RecordCase switch
    {
        StorageRecord.RecordOneofCase.Account => new SignalAccountRecord(Id, Proto.Account),
        StorageRecord.RecordOneofCase.Contact => new SignalContactRecord(Id, Proto.Contact),
        StorageRecord.RecordOneofCase.GroupV1 => new SignalGroupV1Record(Id, Proto.GroupV1),
        StorageRecord.RecordOneofCase.GroupV2 => new SignalGroupV2Record(Id, Proto.GroupV2),
        StorageRecord.RecordOneofCase.StoryDistributionList => new SignalStoryDistributionListRecord(Id, Proto.StoryDistributionList),
        StorageRecord.RecordOneofCase.CallLink => new SignalCallLinkRecord(Id, Proto.CallLink),
        StorageRecord.RecordOneofCase.ChatFolder => new SignalChatFolderRecord(Id, Proto.ChatFolder),
        StorageRecord.RecordOneofCase.NotificationProfile => new SignalNotificationProfileRecord(Id, Proto.NotificationProfile),
        StorageRecord.RecordOneofCase.InstalledStickerPack => new SignalInstalledStickerPackRecord(Id, Proto.InstalledStickerPack),
        StorageRecord.RecordOneofCase.HiddenStickerPack => new SignalHiddenStickerPackRecord(Id, Proto.HiddenStickerPack),
        StorageRecord.RecordOneofCase.FavoriteSticker => new SignalFavoriteStickerRecord(Id, Proto.FavoriteSticker),
        _ => null
    };

    /// <summary>Encrypts this record using the key derivation selected by its manifest.</summary>
    public StorageItem Encrypt(StorageKey key, RecordIkm? recordIkm = null) => new()
    {
        Key = Id.Raw,
        Value = ByteString.CopyFrom(SignalStorageCipher.Encrypt(
            recordIkm?.DeriveStorageItemKey(Id.Raw.Span) ?? key.DeriveItemKey(Id.Raw.Span), Proto.ToByteArray()))
    };

    /// <summary>Authenticates and decodes a record using its manifest type and key derivation.</summary>
    public static SignalStorageRecord Decrypt(StorageItem item, int type, StorageKey key, RecordIkm? recordIkm = null)
    {
        byte[] cipherKey = recordIkm?.DeriveStorageItemKey(item.Key.Span) ?? key.DeriveItemKey(item.Key.Span);
        var proto = StorageRecord.Parser.ParseFrom(SignalStorageCipher.Decrypt(cipherKey, item.Value.Span));
        return new(new StorageId(type, item.Key), proto);
    }
}

/// <summary>A typed record in local storage.</summary>
public interface ISignalRecord
{
    /// <summary>The manifest ID for the record.</summary>
    StorageId Id { get; }

    /// <summary>Encodes this record as the corresponding storage record variant.</summary>
    SignalStorageRecord ToStorageRecord();

    /// <summary>Serializes the payload when it contains fields unknown to this client.</summary>
    byte[]? SerializeUnknownFields();
}

/// <summary>A typed protobuf record paired with its manifest ID.</summary>
/// <typeparam name="T">The type of the protobuf payload.</typeparam>
/// <param name="Id">The manifest ID for the record.</param>
/// <param name="Proto">The wire payload.</param>
public abstract record SignalRecord<T>(StorageId Id, T Proto) : ISignalRecord where T : class, IMessage<T>, new()
{
    private static readonly MessageParser<T> Parser = new(() => new T());

    /// <inheritdoc/>
    public abstract SignalStorageRecord ToStorageRecord();

    /// <inheritdoc/>
    public byte[]? SerializeUnknownFields()
    {
        byte[] serialized = Proto.ToByteArray();
        return Parser.WithDiscardUnknownFields(true).ParseFrom(serialized).Equals(Proto) ? null : serialized;
    }

    /// <summary>Describes the protobuf fields and identifier that differ without exposing their values.</summary>
    public string DescribeDiff(ISignalRecord other)
    {
        if (other is not SignalRecord<T> record || GetType() != other.GetType())
            return "Classes are different!";

        var fields = new List<string>();
        if (Id != record.Id)
            fields.Add("id");
        foreach (var field in Proto.Descriptor.Fields.InFieldNumberOrder())
        {
            if (field.HasPresence && field.Accessor.HasValue(Proto) != field.Accessor.HasValue(record.Proto))
            {
                fields.Add(field.Name);
                continue;
            }

            var leftValue = field.Accessor.GetValue(Proto);
            var rightValue = field.Accessor.GetValue(record.Proto);
            if (!Equals(leftValue, rightValue))
                fields.Add(field.Name);
        }
        if (!(SerializeUnknownFields() ?? []).AsSpan().SequenceEqual(record.SerializeUnknownFields() ?? []) &&
            fields.Count == 0)
            fields.Add("unknownFields");

        fields.Sort(StringComparer.Ordinal);
        return fields.Count == 0 ? "All fields match." : "Some fields differ: " + string.Join(", ", fields);
    }

    /// <summary>Creates a mutable protobuf, recovering saved fields when their encoding is valid.</summary>
    public static T NewBuilder(byte[]? serializedUnknowns = null)
    {
        if (serializedUnknowns is null)
            return new T();
        try
        {
            return Parser.ParseFrom(serializedUnknowns);
        }
        catch (InvalidProtocolBufferException)
        {
            return new T();
        }
    }
}

/// <summary>A account record paired with its manifest ID.</summary>
/// <param name="Id">The manifest ID for the record.</param>
/// <param name="Proto">The wire payload.</param>
public sealed record SignalAccountRecord(StorageId Id, AccountRecord Proto) : SignalRecord<AccountRecord>(Id, Proto)
{
    /// <inheritdoc/>
    public override SignalStorageRecord ToStorageRecord() => new(Id, new StorageRecord { Account = Proto });
}

/// <summary>A contact record paired with its manifest ID.</summary>
/// <param name="Id">The manifest ID for the record.</param>
/// <param name="Proto">The wire payload.</param>
public sealed record SignalContactRecord(StorageId Id, ContactRecord Proto) : SignalRecord<ContactRecord>(Id, Proto)
{
    /// <inheritdoc/>
    public override SignalStorageRecord ToStorageRecord() => new(Id, new StorageRecord { Contact = Proto });
}

/// <summary>A group v1 record paired with its manifest ID.</summary>
/// <param name="Id">The manifest ID for the record.</param>
/// <param name="Proto">The wire payload.</param>
public sealed record SignalGroupV1Record(StorageId Id, GroupV1Record Proto) : SignalRecord<GroupV1Record>(Id, Proto)
{
    /// <inheritdoc/>
    public override SignalStorageRecord ToStorageRecord() => new(Id, new StorageRecord { GroupV1 = Proto });
}

/// <summary>A group v2 record paired with its manifest ID.</summary>
/// <param name="Id">The manifest ID for the record.</param>
/// <param name="Proto">The wire payload.</param>
public sealed record SignalGroupV2Record(StorageId Id, GroupV2Record Proto) : SignalRecord<GroupV2Record>(Id, Proto)
{
    /// <inheritdoc/>
    public override SignalStorageRecord ToStorageRecord() => new(Id, new StorageRecord { GroupV2 = Proto });
}

/// <summary>A story distribution list record paired with its manifest ID.</summary>
/// <param name="Id">The manifest ID for the record.</param>
/// <param name="Proto">The wire payload.</param>
public sealed record SignalStoryDistributionListRecord(StorageId Id, StoryDistributionListRecord Proto) : SignalRecord<StoryDistributionListRecord>(Id, Proto)
{
    /// <inheritdoc/>
    public override SignalStorageRecord ToStorageRecord() => new(Id, new StorageRecord { StoryDistributionList = Proto });
}

/// <summary>A call link record paired with its manifest ID.</summary>
/// <param name="Id">The manifest ID for the record.</param>
/// <param name="Proto">The wire payload.</param>
public sealed record SignalCallLinkRecord(StorageId Id, CallLinkRecord Proto) : SignalRecord<CallLinkRecord>(Id, Proto)
{
    /// <inheritdoc/>
    public override SignalStorageRecord ToStorageRecord() => new(Id, new StorageRecord { CallLink = Proto });
}

/// <summary>A chat folder record paired with its manifest ID.</summary>
/// <param name="Id">The manifest ID for the record.</param>
/// <param name="Proto">The wire payload.</param>
public sealed record SignalChatFolderRecord(StorageId Id, ChatFolderRecord Proto) : SignalRecord<ChatFolderRecord>(Id, Proto)
{
    /// <inheritdoc/>
    public override SignalStorageRecord ToStorageRecord() => new(Id, new StorageRecord { ChatFolder = Proto });
}

/// <summary>A notification profile record paired with its manifest ID.</summary>
/// <param name="Id">The manifest ID for the record.</param>
/// <param name="Proto">The wire payload.</param>
public sealed record SignalNotificationProfileRecord(StorageId Id, NotificationProfile Proto) : SignalRecord<NotificationProfile>(Id, Proto)
{
    /// <inheritdoc/>
    public override SignalStorageRecord ToStorageRecord() => new(Id, new StorageRecord { NotificationProfile = Proto });
}

/// <summary>A installed sticker pack record paired with its manifest ID.</summary>
/// <param name="Id">The manifest ID for the record.</param>
/// <param name="Proto">The wire payload.</param>
public sealed record SignalInstalledStickerPackRecord(StorageId Id, InstalledStickerPackRecord Proto) : SignalRecord<InstalledStickerPackRecord>(Id, Proto)
{
    /// <inheritdoc/>
    public override SignalStorageRecord ToStorageRecord() => new(Id, new StorageRecord { InstalledStickerPack = Proto });
}

/// <summary>A hidden sticker pack record paired with its manifest ID.</summary>
/// <param name="Id">The manifest ID for the record.</param>
/// <param name="Proto">The wire payload.</param>
public sealed record SignalHiddenStickerPackRecord(StorageId Id, HiddenStickerPackRecord Proto) : SignalRecord<HiddenStickerPackRecord>(Id, Proto)
{
    /// <inheritdoc/>
    public override SignalStorageRecord ToStorageRecord() => new(Id, new StorageRecord { HiddenStickerPack = Proto });
}

/// <summary>A favorite sticker record paired with its manifest ID.</summary>
/// <param name="Id">The manifest ID for the record.</param>
/// <param name="Proto">The wire payload.</param>
public sealed record SignalFavoriteStickerRecord(StorageId Id, FavoriteStickerRecord Proto) : SignalRecord<FavoriteStickerRecord>(Id, Proto)
{
    /// <inheritdoc/>
    public override SignalStorageRecord ToStorageRecord() => new(Id, new StorageRecord { FavoriteSticker = Proto });
}

/// <summary>Converts a typed protobuf payload and manifest ID into a local storage record.</summary>
public static class StorageRecordConverters
{
    /// <summary>Pairs the payload with its manifest ID.</summary>
    public static SignalAccountRecord ToSignalAccountRecord(this AccountRecord proto, StorageId id) => new(id, proto);

    /// <summary>Pairs the payload with its manifest ID.</summary>
    public static SignalContactRecord ToSignalContactRecord(this ContactRecord proto, StorageId id) => new(id, proto);

    /// <summary>Pairs the payload with its manifest ID.</summary>
    public static SignalGroupV1Record ToSignalGroupV1Record(this GroupV1Record proto, StorageId id) => new(id, proto);

    /// <summary>Pairs the payload with its manifest ID.</summary>
    public static SignalGroupV2Record ToSignalGroupV2Record(this GroupV2Record proto, StorageId id) => new(id, proto);

    /// <summary>Pairs the payload with its manifest ID.</summary>
    public static SignalStoryDistributionListRecord ToSignalStoryDistributionListRecord(this StoryDistributionListRecord proto, StorageId id) => new(id, proto);

    /// <summary>Pairs the payload with its manifest ID.</summary>
    public static SignalCallLinkRecord ToSignalCallLinkRecord(this CallLinkRecord proto, StorageId id) => new(id, proto);

    /// <summary>Pairs the payload with its manifest ID.</summary>
    public static SignalChatFolderRecord ToSignalChatFolderRecord(this ChatFolderRecord proto, StorageId id) => new(id, proto);

    /// <summary>Pairs the payload with its manifest ID.</summary>
    public static SignalNotificationProfileRecord ToSignalNotificationProfileRecord(this NotificationProfile proto, StorageId id) => new(id, proto);

    /// <summary>Pairs the payload with its manifest ID.</summary>
    public static SignalInstalledStickerPackRecord ToSignalInstalledStickerPackRecord(this InstalledStickerPackRecord proto, StorageId id) => new(id, proto);

    /// <summary>Pairs the payload with its manifest ID.</summary>
    public static SignalHiddenStickerPackRecord ToSignalHiddenStickerPackRecord(this HiddenStickerPackRecord proto, StorageId id) => new(id, proto);

    /// <summary>Pairs the payload with its manifest ID.</summary>
    public static SignalFavoriteStickerRecord ToSignalFavoriteStickerRecord(this FavoriteStickerRecord proto, StorageId id) => new(id, proto);
}
