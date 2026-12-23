// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup.rs, rust/message-backup/src/backup/sticker.rs, and
// rust/message-backup/src/backup/favorite_sticker.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using Google.Protobuf;
using LibSignal.MessageBackup.Proto;
using static LibSignal.MessageBackup.Backup.RecordRules;

namespace LibSignal.MessageBackup.Backup;

internal sealed class StickerRules
{
    private readonly Dictionary<string, object> installed = new(StringComparer.Ordinal);
    private readonly Dictionary<string, object> hidden = new(StringComparer.Ordinal);
    private object[]? favorites;

    internal IEnumerable<object[]> Installed => SerializePacks(installed);
    internal IEnumerable<object[]> Hidden => SerializePacks(hidden);
    internal object[] Favorites => favorites ?? [];

    internal void Add(StickerPack pack, bool isHidden)
    {
        if (pack.PackId.Length != 16)
            throw Error("pack ID is invalid");
        var (mine, other) = isHidden ? (hidden, installed) : (installed, hidden);
        string id = Hex(pack.PackId);
        if (other.ContainsKey(id))
            throw Error($"pack {DebugPackId(pack.PackId)} is both installed and hidden");
        if (pack.PackKey.Length != 32)
            throw Error($"for pack {DebugPackId(pack.PackId)}: key is invalid");
        if (!mine.TryAdd(id, new { key = Hex(pack.PackKey), _limit_construction_to_module = (object?)null }))
            throw Error($"multiple sticker packs for ID {DebugPackId(pack.PackId)}");
    }

    internal void AddFavorites(FavoriteStickerList list)
    {
        if (favorites is not null)
            throw Error("multiple FavoriteStickerList frames found");
        var entries = list.FavoriteSticker;
        if (entries.Count > 500)
            throw Error($"{entries.Count} favorite stickers is more than the maximum of 500");

        var seen = new HashSet<(string Pack, uint Sticker)>();
        var validated = new List<(ulong At, string Pack, uint Id, object Comparable)>(entries.Count);
        for (int index = 0; index < entries.Count; index++)
        {
            var entry = entries[index];
            string prefix = $"favorite sticker {index}: ";
            if (entry.PackId.Length != 16)
                throw Error(prefix + "pack ID is invalid");
            if (entry.PackKey.Length != 32)
                throw Error(prefix + "pack key is invalid");
            ulong at = WithContext(prefix, () => Timestamp(entry.FavoritedAtTimestamp, "FavoriteSticker.favoritedAtTimestamp"));
            string packId = Hex(entry.PackId);
            if (!seen.Add((packId, entry.StickerId)))
                throw Error($"sticker {entry.StickerId} from pack {DebugPackId(entry.PackId)} is in the list more than once");
            validated.Add((at, packId, entry.StickerId, new
            {
                pack_id = packId,
                pack_key = Hex(entry.PackKey),
                sticker_id = entry.StickerId,
                favorited_at = at,
                _limit_construction_to_module = (object?)null,
            }));
        }
        favorites = validated.OrderBy(entry => entry.At).ThenBy(entry => entry.Pack, StringComparer.Ordinal)
            .ThenBy(entry => entry.Id).Select(entry => entry.Comparable).ToArray();
    }

    internal static object MessageSticker(Sticker sticker)
    {
        if (sticker.PackId.Length != 16)
            throw Error("pack ID is invalid");
        if (sticker.PackKey.Length != 32)
            throw Error("pack key is invalid");
        var data = sticker.Data ?? throw Error("missing data pointer");
        return new
        {
            pack_id = Hex(sticker.PackId),
            pack_key = Hex(sticker.PackKey),
            sticker_id = sticker.StickerId,
            emoji = sticker.HasEmoji ? sticker.Emoji : null,
            data = WithContext("data pointer: ", () => FilePointerRules.Pointer(data)),
            _limit_construction_to_module = (object?)null,
        };
    }

    private static IEnumerable<object[]> SerializePacks(Dictionary<string, object> entries) =>
        entries.OrderBy(entry => entry.Key, StringComparer.Ordinal).Select(entry => new[] { entry.Key, entry.Value });

    private static string DebugPackId(ByteString id) => $"PackId([{string.Join(", ", id)}])";
}
