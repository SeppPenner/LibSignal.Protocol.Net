// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/messages/SignalServiceStickerManifest.java
// (Signal-Android v8.40.2).

#nullable enable

using System.Collections.Generic;
using System.Linq;
using LibSignal.Service.Proto.Stickers;

namespace LibSignal.Service.Messages;

/// <summary>Metadata for a sticker in a downloaded sticker pack.</summary>
/// <param name="Id">The sticker identifier within its pack.</param>
/// <param name="Emoji">The associated emoji.</param>
/// <param name="ContentType">The sticker media type.</param>
public sealed record SignalServiceStickerInfo(uint? Id, string? Emoji, string? ContentType)
{
    internal static SignalServiceStickerInfo FromProto(Pack.Types.Sticker value) => new(value.HasId ? value.Id : null,
        value.HasEmoji ? value.Emoji : null, value.HasContentType ? value.ContentType : null);

    internal Pack.Types.Sticker ToProto()
    {
        var value = new Pack.Types.Sticker();
        if (Id is { } id) value.Id = id;
        if (Emoji is not null) value.Emoji = Emoji;
        if (ContentType is not null) value.ContentType = ContentType;
        return value;
    }
}

/// <summary>The title, author, cover and contents of a sticker pack.</summary>
/// <param name="Title">The optional pack title.</param>
/// <param name="Author">The optional pack author.</param>
/// <param name="Cover">The optional cover sticker.</param>
/// <param name="Stickers">The stickers in display order.</param>
public sealed record SignalServiceStickerManifest(string? Title, string? Author, SignalServiceStickerInfo? Cover,
    IReadOnlyList<SignalServiceStickerInfo> Stickers)
{
    /// <summary>Converts a decrypted pack manifest.</summary>
    public static SignalServiceStickerManifest FromProto(Pack pack) => new(
        pack.HasTitle ? pack.Title : null, pack.HasAuthor ? pack.Author : null,
        pack.Cover is null ? null : SignalServiceStickerInfo.FromProto(pack.Cover),
        pack.Stickers.Select(SignalServiceStickerInfo.FromProto).ToArray());

    /// <summary>Encodes the pack manifest for the sticker service.</summary>
    public Pack ToProto()
    {
        var value = new Pack { Cover = Cover?.ToProto() };
        if (Title is not null) value.Title = Title;
        if (Author is not null) value.Author = Author;
        value.Stickers.Add(Stickers.Select(sticker => sticker.ToProto()));
        return value;
    }
}
