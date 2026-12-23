// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup/chat/chat_style.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using LibSignal.MessageBackup.Proto;
using static LibSignal.MessageBackup.Backup.RecordRules;

namespace LibSignal.MessageBackup.Backup;

internal static class ChatStyleRules
{
    internal static SortedDictionary<ulong, object> CustomColors(IEnumerable<ChatStyle.Types.CustomChatColor> entries)
    {
        var colors = new SortedDictionary<ulong, object>();
        foreach (var entry in entries)
        {
            object color = entry.ColorCase switch
            {
                ChatStyle.Types.CustomChatColor.ColorOneofCase.Solid => new { Solid = new { color = Opaque(entry.Solid) } },
                ChatStyle.Types.CustomChatColor.ColorOneofCase.Gradient => Gradient(entry.Gradient),
                _ => throw Error($"CustomChatColor.color is a oneof but is empty with {UnknownFieldsDescription(entry)}"),
            };
            if (entry.Id == 0)
                throw Error("0 is not a valid custom color ID");
            if (!colors.TryAdd(entry.Id, color))
                throw Error($"duplicate custom color ID {entry.Id}");
        }
        return colors;
    }

    internal static object Style(ChatStyle style, IReadOnlyDictionary<ulong, object> colors)
    {
        object? wallpaper = style.WallpaperCase switch
        {
            ChatStyle.WallpaperOneofCase.WallpaperPreset when KnownNonzero(style.WallpaperPreset) =>
                new { Preset = new { enum_value = EnumName(style.WallpaperPreset) } },
            ChatStyle.WallpaperOneofCase.WallpaperPreset => throw Error("wallpaper preset was UNKNOWN"),
            ChatStyle.WallpaperOneofCase.WallpaperPhoto =>
                new { Photo = WithContext("wallpaper photo: ", () => FilePointerRules.Pointer(style.WallpaperPhoto)) },
            _ => null,
        };
        object bubbleColor = style.BubbleColorCase switch
        {
            ChatStyle.BubbleColorOneofCase.AutoBubbleColor => "Auto",
            ChatStyle.BubbleColorOneofCase.BubbleColorPreset when KnownNonzero(style.BubbleColorPreset) =>
                new { Preset = new { enum_value = EnumName(style.BubbleColorPreset) } },
            ChatStyle.BubbleColorOneofCase.BubbleColorPreset => throw Error("bubble preset was UNKNOWN"),
            ChatStyle.BubbleColorOneofCase.CustomColorId when colors.TryGetValue(style.CustomColorId, out var color) =>
                new { Custom = color },
            ChatStyle.BubbleColorOneofCase.CustomColorId => throw Error($"referenced unknown custom color ID {style.CustomColorId}"),
            _ => throw Error($"ChatStyle.bubbleColor is a oneof but is empty with {UnknownFieldsDescription(style)}"),
        };
        return new { wallpaper, bubble_color = bubbleColor, dim_wallpaper_in_dark_mode = style.DimWallpaperInDarkMode };
    }

    internal static uint Opaque(uint argb) => argb >> 24 == 255
        ? argb
        : throw Error($"chat color was not opaque (ARGB 0x{argb:X8})");

    private static bool KnownNonzero<T>(T value) where T : struct, Enum =>
        !EqualityComparer<T>.Default.Equals(value, default) && Enum.IsDefined(value);

    private static object Gradient(ChatStyle.Types.Gradient gradient)
    {
        var colors = gradient.Colors;
        var positions = gradient.Positions;
        if (colors.Count != positions.Count)
            throw Error($"found {colors.Count} colors but {positions.Count} positions in gradient");
        if (colors.Count == 0)
            throw Error("found 0 colors and 0 positions in gradient");
        if (colors.Count != 2 || !((positions[0] == 0 && positions[1] == 1) || (positions[0] == 1 && positions[1] == 0)))
            throw Error("only simple gradients from 0.0 to 1.0 are permitted");
        var stops = colors.Zip(positions, (color, position) => new { color = Opaque(color), position })
            .OrderBy(stop => stop.position).ToArray();
        return new { Gradient = new { angle = gradient.Angle, colors = stops } };
    }
}
