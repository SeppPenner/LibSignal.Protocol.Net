// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup.rs (libsignal v0.110.0).

#nullable enable

using System.Collections.Generic;
using System.Linq;
using LibSignal.MessageBackup.Proto;

namespace LibSignal.MessageBackup.Backup;

internal sealed class BackupState
{
    private readonly object meta;
    private readonly bool keepComparable;
    private readonly StickerRules stickers = new();
    private readonly RecipientRules recipients = new();
    private readonly ChatRules chats;
    private readonly CallRules calls;
    private readonly List<(ulong Id, object Comparable)> adHocCalls = new();
    private readonly PreferenceRules preferences;
    private readonly TimestampWarnings timestampWarnings = new();
    private AccountDataRules? account;

    internal BackupState(BackupInfo header, BackupPurpose purpose, bool keepComparable)
    {
        using var warnings = timestampWarnings.Activate();
        meta = RecordRules.Header(header, purpose);
        this.keepComparable = keepComparable;
        chats = new ChatRules(recipients, header.BackupTimeMs, purpose, keepComparable);
        calls = new CallRules(recipients);
        preferences = new PreferenceRules(recipients);
    }

    internal void Add(Frame frame)
    {
        using var warnings = timestampWarnings.Activate();
        switch (frame.ItemCase)
        {
            case Frame.ItemOneofCase.Account:
                if (account is not null)
                    throw RecordRules.Error("multiple AccountData frames found");
                account = AccountDataRules.Parse(frame.Account);
                break;
            case Frame.ItemOneofCase.Recipient:
                recipients.Add(frame.Recipient);
                chats.RememberSelf(frame.Recipient);
                break;
            case Frame.ItemOneofCase.Chat:
                chats.Add(frame.Chat, account);
                break;
            case Frame.ItemOneofCase.ChatItem:
                chats.Add(frame.ChatItem);
                break;
            case Frame.ItemOneofCase.InstalledStickerPack:
                stickers.Add(frame.InstalledStickerPack, isHidden: false);
                break;
            case Frame.ItemOneofCase.HiddenStickerPack:
                stickers.Add(frame.HiddenStickerPack, isHidden: true);
                break;
            case Frame.ItemOneofCase.FavoriteStickerList:
                stickers.AddFavorites(frame.FavoriteStickerList);
                break;
            case Frame.ItemOneofCase.AdHocCall:
                var call = calls.AdHoc(frame.AdHocCall);
                if (keepComparable)
                    adHocCalls.Add((frame.AdHocCall.CallId, call));
                break;
            case Frame.ItemOneofCase.NotificationProfile:
                preferences.Add(frame.NotificationProfile);
                break;
            case Frame.ItemOneofCase.ChatFolder:
                preferences.Add(frame.ChatFolder);
                break;
            default:
                throw RecordRules.Error($"Frame.item is a oneof but has no value with {RecordRules.UnknownFieldsDescription(frame)}");
        }
    }

    internal string? Complete()
    {
        if (account is null)
            throw new BackupException(BackupError.BackupCompletion, "no AccountData frames found");
        preferences.Complete();
        recipients.CheckDuplicates();
        return keepComparable ? RenderComparable(account) : null;
    }

    internal string RenderComparable(AccountDataRules validatedAccount) => ComparableJson.Serialize(new
    {
        meta,
        account_data = validatedAccount.Comparable,
        recipients = recipients.Sorted.Select(item => item.Comparable),
        chats = chats.ComparableChats,
        ad_hoc_calls = adHocCalls.OrderBy(call => call.Id).Select(call => call.Comparable),
        pinned_chats = chats.PinnedChats,
        sticker_packs = stickers.Installed,
        hidden_sticker_packs = stickers.Hidden,
        favorite_stickers = stickers.Favorites,
        notification_profiles = preferences.Profiles,
        chat_folders = preferences.Folders,
    });
}
