// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup/chat/{chat_style,quote,link,reactions,text,sticker_message,contact_message,gift_badge}.rs
// and rust/message-backup/src/backup/{favorite_sticker,sticker}.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Linq;
using System.Text.Json;
using Google.Protobuf;
using LibSignal.MessageBackup.Backup;
using LibSignal.MessageBackup.Proto;
using LibSignal.ZkGroup;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Color = LibSignal.MessageBackup.Proto.ChatStyle.Types.CustomChatColor;

namespace LibSignal.MessageBackup.Tests;

public sealed partial class BackupUpdatePayloadTests
{
    private const ulong ReferenceTimestamp = (2024UL - 1970) * 365 * 24 * 60 * 60 * 1000;

    /// <summary>Validates preset and custom bubble colors and optional wallpapers.</summary>
    [TestMethod]
    [DataRow("valid", null)]
    [DataRow("no wallpaper", null)]
    [DataRow("missing bubble color", "bubbleColor is a oneof but is empty")]
    [DataRow("invalid color ID", "referenced unknown custom color ID 333333333")]
    [DataRow("unknown wallpaper", "wallpaper preset was UNKNOWN")]
    [DataRow("wallpaper photo", null)]
    [DataRow("invalid wallpaper photo", "wallpaper photo: FilePointer.locatorInfo is missing")]
    [DataRow("unknown bubble preset", "bubble preset was UNKNOWN")]
    [DataRow("known custom color", null)]
    public void ChatStyleFields(string variant, string? error)
    {
        var colors = ChatStyleRules.CustomColors([new Color { Id = 333, Solid = 0xff123456 }]);
        var style = new ChatStyle { WallpaperPreset = ChatStyle.Types.WallpaperPreset.GradientAqua,
            AutoBubbleColor = new(), DimWallpaperInDarkMode = true };
        switch (variant)
        {
            case "no wallpaper": style.ClearWallpaper(); break;
            case "missing bubble color": style.ClearBubbleColor(); break;
            case "invalid color ID": style.CustomColorId = 333333333; break;
            case "unknown wallpaper": style.WallpaperPreset = default; break;
            case "wallpaper photo": style.WallpaperPhoto = BackupFixtures.FilePointer(); break;
            case "invalid wallpaper photo": style.WallpaperPhoto = new FilePointer(); break;
            case "unknown bubble preset": style.BubbleColorPreset = default; break;
            case "known custom color": style.CustomColorId = 333; break;
        }
        Check(() => ChatStyleRules.Style(style, colors), error);
        if (variant == "valid")
        {
            var value = JsonSerializer.SerializeToElement(ChatStyleRules.Style(style, colors));
            Assert.AreEqual("GRADIENT_AQUA", value.GetProperty("wallpaper").GetProperty("Preset").GetProperty("enum_value").GetString());
            Assert.AreEqual("Auto", value.GetProperty("bubble_color").GetString());
            Assert.IsTrue(value.GetProperty("dim_wallpaper_in_dark_mode").GetBoolean());
        }
    }

    /// <summary>Checks custom color keys and gradient stop validation.</summary>
    [TestMethod]
    [DataRow("solid", null)]
    [DataRow("gradient", null)]
    [DataRow("uneven", "found 3 colors but 2 positions")]
    [DataRow("empty", "found 0 colors and 0 positions")]
    [DataRow("complex", "only simple gradients")]
    [DataRow("bad position", "only simple gradients")]
    [DataRow("transparent", "chat color was not opaque")]
    [DataRow("duplicate", "duplicate custom color ID 333")]
    [DataRow("zero", "0 is not a valid custom color ID")]
    public void CustomChatColorFields(string variant, string? error)
    {
        var color = new Color { Id = 333, Solid = 0xff123456 };
        switch (variant)
        {
            case "gradient": color.Gradient = new() { Angle = 123, Colors = { 0xff005555, 0xff009999 }, Positions = { 1, 0 } }; break;
            case "uneven": color.Gradient = new() { Colors = { 0xffffffff, 0xffffffff, 0xffffffff }, Positions = { 0, 0 } }; break;
            case "empty": color.Gradient = new(); break;
            case "complex": color.Gradient = new() { Colors = { 0xffffffff, 0xff000000, 0xffffffff }, Positions = { 0, .5f, 1 } }; break;
            case "bad position": color.Gradient = new() { Colors = { 0xffffffff, 0xff000000 }, Positions = { -1, 1 } }; break;
            case "transparent": color.Solid = 0; break;
            case "zero": color.Id = 0; break;
        }
        Check(() => ChatStyleRules.CustomColors(variant == "duplicate" ? [color, color] : [color]), error);
        if (variant == "solid")
        {
            var colors = ChatStyleRules.CustomColors([color]);
            CollectionAssert.AreEqual(new[] { 333uL }, colors.Keys.ToArray());
            var solid = JsonSerializer.SerializeToElement(colors[333]).GetProperty("Solid");
            Assert.AreEqual(0xff123456u, solid.GetProperty("color").GetUInt32());
        }
        if (variant == "gradient")
        {
            var gradient = JsonSerializer.SerializeToElement(ChatStyleRules.CustomColors([color])[333]).GetProperty("Gradient");
            Assert.AreEqual(123u, gradient.GetProperty("angle").GetUInt32());
            Assert.AreEqual(2, gradient.GetProperty("colors").GetArrayLength());
            Assert.AreEqual(0xff009999u, gradient.GetProperty("colors")[0].GetProperty("color").GetUInt32());
            Assert.AreEqual(0f, gradient.GetProperty("colors")[0].GetProperty("position").GetSingle());
            Assert.AreEqual(0xff005555u, gradient.GetProperty("colors")[1].GetProperty("color").GetUInt32());
            Assert.AreEqual(1f, gradient.GetProperty("colors")[1].GetProperty("position").GetSingle());
        }
    }

    /// <summary>Serializes the same custom color map independently of insertion order.</summary>
    [TestMethod]
    public void CustomChatColorsSortById()
    {
        var first = new Color { Id = 2, Solid = 0xff123456 };
        var second = new Color { Id = 10, Solid = 0xff223344 };
        var map = ChatStyleRules.CustomColors([second, first]);
        CollectionAssert.AreEqual(new[] { 2uL, 10uL }, map.Keys.ToArray());
        Assert.AreEqual(JsonSerializer.Serialize(ChatStyleRules.CustomColors([first, second])), JsonSerializer.Serialize(map));
    }

    /// <summary>Validates quote authors, private reply descriptors, timestamps and quoted text boundaries.</summary>
    [TestMethod]
    [DataRow("valid", null)]
    [DataRow("2048 bytes", null)]
    [DataRow("2049 bytes", "body was 2049 bytes (too long to be in a quote)")]
    [DataRow("unknown author", "has unknown author RecipientId(0)")]
    [DataRow("group author", "not a contact or self")]
    [DataRow("deleted author", null)]
    [DataRow("PNI-only author", "has neither an ACI nor an E164")]
    [DataRow("unknown type", "type\" is unknown")]
    [DataRow("missing text and attachments", "NORMAL but has no text or attachments")]
    [DataRow("bad timestamp", "Quote.targetSentTimestamp")]
    [DataRow("unknown private reply", null)]
    [DataRow("false private reply", "unknownPrivateReply is present but false")]
    [DataRow("group private reply", null)]
    [DataRow("unknown private reply group", "private reply group RecipientId(99) not found")]
    [DataRow("contact private reply group", "not a group")]
    [DataRow("deleted private reply group", "not a group")]
    public void QuoteFields(string variant, string? error)
    {
        var quote = new Quote { AuthorId = 1, TargetSentTimestamp = ReferenceTimestamp, Type = Quote.Types.Type.Normal,
            Text = new Text { Body = "test message text", BodyRanges = { new BodyRange { Start = 2, Length = 5, Style = BodyRange.Types.Style.Monospace } } },
            Attachments = { ReferenceQuotedAttachment() } };
        switch (variant)
        {
            case "2048 bytes": quote.Text.Body = new string('a', 2048); break;
            case "2049 bytes": quote.Text.Body = new string('a', 2049); break;
            case "unknown author": quote.AuthorId = 0; break;
            case "group author": quote.AuthorId = 3; break;
            case "deleted author": quote.AuthorId = 6; break;
            case "PNI-only author": quote.AuthorId = 8; break;
            case "unknown type": quote.Type = default; break;
            case "missing text and attachments": quote.Text = null; quote.Attachments.Clear(); break;
            case "bad timestamp": quote.TargetSentTimestamp = TooLate; break;
            case "unknown private reply": quote.UnknownPrivateReply = true; break;
            case "false private reply": quote.UnknownPrivateReply = false; break;
            case "group private reply": quote.PrivateReplyGroupRecipientId = 3; break;
            case "unknown private reply group": quote.PrivateReplyGroupRecipientId = 99; break;
            case "contact private reply group": quote.PrivateReplyGroupRecipientId = 2; break;
            case "deleted private reply group": quote.PrivateReplyGroupRecipientId = 6; break;
        }
        var message = new StandardMessage { Text = new Text { Body = "reply" }, Quote = quote };
        var recipients = ContentRecipients();
        var rules = new MessageRules(recipients);
        if (error is not null)
        {
            Check(() => rules.Standard(message), error);
            return;
        }
        var result = JsonSerializer.SerializeToElement(rules.Standard(message)).GetProperty("Standard").GetProperty("quote");
        Assert.AreEqual("Normal", result.GetProperty("quote_type").GetString());
        Assert.AreEqual(ReferenceTimestamp, result.GetProperty("target_sent_timestamp").GetUInt64());
        Assert.AreEqual(JsonSerializer.Serialize(recipients.Find(quote.AuthorId)!.Comparable), result.GetProperty("author").GetRawText());
        Assert.AreEqual(quote.Text!.Body, result.GetProperty("text").GetProperty("text").GetString());
        var range = result.GetProperty("text").GetProperty("ranges").EnumerateArray().Single();
        Assert.AreEqual(2U, range.GetProperty("start").GetUInt32());
        Assert.AreEqual(5U, range.GetProperty("length").GetUInt32());
        Assert.AreEqual("MONOSPACE", range.GetProperty("effect").GetProperty("Style").GetString());
        var thumbnail = result.GetProperty("attachments").EnumerateArray().Single();
        Assert.AreEqual("video/mpeg", thumbnail.GetProperty("content_type").GetString());
        Assert.AreEqual("test.mpg", thumbnail.GetProperty("file_name").GetString());
        var descriptor = result.GetProperty("private_reply");
        if (variant == "unknown private reply")
            Assert.AreEqual("UnknownGroup", descriptor.GetString());
        else if (variant == "group private reply")
            Assert.AreEqual(JsonSerializer.Serialize(recipients.Find(3)!.Comparable), descriptor.GetProperty("Group").GetRawText());
        else
            Assert.AreEqual(JsonValueKind.Null, descriptor.ValueKind);
    }

    /// <summary>Preserves optional quote attachment strings and checks thumbnail pointers and flags.</summary>
    [TestMethod]
    [DataRow("valid", null)]
    [DataRow("no content type", null)]
    [DataRow("empty content type", null)]
    [DataRow("no filename", null)]
    [DataRow("empty filename", null)]
    [DataRow("no thumbnail", null)]
    [DataRow("invalid thumbnail", "attachment thumbnail: missing file pointer")]
    [DataRow("borderless thumbnail", null)]
    [DataRow("voice thumbnail", "attachment thumbnail cannot have flag VOICE_MESSAGE")]
    public void QuoteAttachments(string variant, string? error)
    {
        var attachment = ReferenceQuotedAttachment();
        switch (variant)
        {
            case "no content type": attachment.ClearContentType(); break;
            case "empty content type": attachment.ContentType = ""; break;
            case "no filename": attachment.ClearFileName(); break;
            case "empty filename": attachment.FileName = ""; break;
            case "no thumbnail": attachment.Thumbnail = null; break;
            case "invalid thumbnail": attachment.Thumbnail = new MessageAttachment(); break;
            case "borderless thumbnail": attachment.Thumbnail.Flag = MessageAttachment.Types.Flag.Borderless; break;
            case "voice thumbnail": attachment.Thumbnail.Flag = MessageAttachment.Types.Flag.VoiceMessage; break;
        }
        var quote = new Quote { AuthorId = 2, Type = Quote.Types.Type.Normal, Attachments = { attachment } };
        var message = new StandardMessage { Text = new Text { Body = "reply" }, Quote = quote };
        var rules = new MessageRules(Recipients());
        Check(() => rules.Standard(message), error);
        if (error is null)
        {
            var item = JsonSerializer.SerializeToElement(rules.Standard(message)).GetProperty("Standard").GetProperty("quote")
                .GetProperty("attachments")[0];
            Assert.AreEqual(attachment.HasContentType ? attachment.ContentType : null, item.GetProperty("content_type").GetString());
            Assert.AreEqual(attachment.HasFileName ? attachment.FileName : null, item.GetProperty("file_name").GetString());
            var thumbnail = item.GetProperty("thumbnail");
            if (variant == "no thumbnail")
                Assert.AreEqual(JsonValueKind.Null, thumbnail.ValueKind);
            else
            {
                Assert.AreEqual(variant == "borderless thumbnail" ? "BORDERLESS" : "NONE", thumbnail.GetProperty("flag").GetString());
                Assert.AreEqual(new Guid("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"), thumbnail.GetProperty("client_uuid").GetGuid());
                Assert.AreEqual("Invalid", thumbnail.GetProperty("pointer").GetProperty("locator_info").GetString());
            }
        }
    }

    private static Quote.Types.QuotedAttachment ReferenceQuotedAttachment() => new()
    {
        ContentType = "video/mpeg",
        FileName = "test.mpg",
        Thumbnail = new MessageAttachment
        {
            ClientUuid = ByteString.CopyFrom(Convert.FromHexString("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")),
            Pointer = new FilePointer { LocatorInfo = new() },
        },
    };

    /// <summary>Validates link previews and preserves empty optional strings.</summary>
    [TestMethod]
    [DataRow("valid", null)]
    [DataRow("no URL", "missing url")]
    [DataRow("no title", null)]
    [DataRow("empty title", null)]
    [DataRow("no image", null)]
    [DataRow("invalid image", "image: FilePointer.locatorInfo is missing")]
    [DataRow("no description", null)]
    [DataRow("empty description", null)]
    [DataRow("bad date", "LinkPreview.date")]
    public void LinkPreviews(string variant, string? error)
    {
        var preview = new LinkPreview { Url = "https://signal.org", Title = "Signal", Description = "Speak Freely",
            Date = ReferenceTimestamp, Image = BackupFixtures.FilePointer() };
        switch (variant)
        {
            case "no URL": preview.Url = ""; break;
            case "no title": preview.ClearTitle(); break;
            case "empty title": preview.Title = ""; break;
            case "no image": preview.Image = null; break;
            case "invalid image": preview.Image = new FilePointer(); break;
            case "no description": preview.ClearDescription(); break;
            case "empty description": preview.Description = ""; break;
            case "bad date": preview.Date = TooLate; break;
        }
        var message = new StandardMessage { Text = new Text { Body = "body" }, LinkPreview = { preview } };
        var rules = new MessageRules(Recipients());
        Check(() => rules.Standard(message), error);
        if (error is null)
        {
            var item = JsonSerializer.SerializeToElement(rules.Standard(message)).GetProperty("Standard").GetProperty("link_previews")[0];
            Assert.AreEqual(preview.Url, item.GetProperty("url").GetString());
            Assert.AreEqual(ReferenceTimestamp, item.GetProperty("date").GetUInt64());
            Assert.AreEqual(preview.HasTitle ? preview.Title : null, item.GetProperty("title").GetString());
            Assert.AreEqual(preview.HasDescription ? preview.Description : null, item.GetProperty("description").GetString());
            var image = item.GetProperty("image");
            if (preview.Image is null)
                Assert.AreEqual(JsonValueKind.Null, image.ValueKind);
            else
                Assert.AreEqual("test.jpg", image.GetProperty("file_name").GetString());
        }
    }

    /// <summary>Checks reaction authors, timestamps, order and uniqueness.</summary>
    [TestMethod]
    [DataRow(1, false, false, null)]
    [DataRow(99, false, false, "unknown author")]
    [DataRow(3, false, false, "not a contact or self")]
    [DataRow(6, false, false, "not a contact or self")]
    [DataRow(8, false, false, "has neither an ACI nor an E164")]
    [DataRow(2, true, false, "Reaction.sentTimestamp")]
    [DataRow(1, false, true, "multiple reactions from RecipientId(1)")]
    public void ReactionFields(int author, bool badTimestamp, bool duplicate, string? error)
    {
        var reaction = new Reaction { Emoji = "📲", SortOrder = 3, AuthorId = (ulong)author,
            SentTimestamp = badTimestamp ? TooLate : ReferenceTimestamp };
        object Parse() => new MessageRules(ContentRecipients()).Reactions(duplicate ? [reaction, reaction] : [reaction]);
        Check(Parse, error);
        if (error is null)
        {
            var value = JsonSerializer.SerializeToElement(Parse()).GetProperty("reactions")[0];
            Assert.AreEqual("📲", value.GetProperty("emoji").GetString());
            Assert.AreEqual(ReferenceTimestamp, value.GetProperty("sent_timestamp").GetUInt64());
            Assert.IsTrue(value.GetProperty("author").TryGetProperty("Self_", out _));
            Assert.AreEqual(JsonValueKind.Null, value.GetProperty("_limit_construction_to_module").ValueKind);
        }
    }

    /// <summary>Accepts equal sort ranks from different reaction authors.</summary>
    [TestMethod]
    public void ReactionsAcceptTiedRanks()
    {
        var first = new Reaction { AuthorId = 1, SentTimestamp = ReferenceTimestamp, Emoji = "📲", SortOrder = 3 };
        var second = first.Clone();
        second.AuthorId = 2;
        var result = JsonSerializer.SerializeToElement(new MessageRules(Recipients()).Reactions([second, first]));
        var values = result.GetProperty("reactions");
        Assert.AreEqual(2, values.GetArrayLength());
        Assert.IsTrue(values[0].GetProperty("author").TryGetProperty("Self_", out _));
        Assert.IsTrue(values[1].GetProperty("author").TryGetProperty("Contact", out _));
    }

    /// <summary>Serializes reactions in sort order independently of their protobuf order.</summary>
    [TestMethod]
    public void ReactionsSerializeInOrder()
    {
        var rules = new MessageRules(Recipients());
        Reaction first = new() { AuthorId = 1, SentTimestamp = ReferenceTimestamp, Emoji = "📲", SortOrder = 10 };
        Reaction second = new() { AuthorId = 2, SentTimestamp = ReferenceTimestamp + 1000, Emoji = "📲", SortOrder = 20 };
        var baseline = JsonSerializer.SerializeToElement(rules.Reactions([first, second]));
        Assert.AreEqual(ReferenceTimestamp, baseline.GetProperty("reactions")[0].GetProperty("sent_timestamp").GetUInt64());
        first.SortOrder = 100;
        second.SortOrder = 200;
        Assert.AreEqual(baseline.GetRawText(), JsonSerializer.Serialize(rules.Reactions([second, first])));
    }

    /// <summary>Validates text bounds and the associated values of body ranges.</summary>
    [TestMethod]
    [DataRow("valid", null)]
    [DataRow("empty", "body was empty")]
    [DataRow("maximum bytes", null)]
    [DataRow("over maximum", "body was 131073 bytes")]
    [DataRow("missing effect", "associatedValue is a oneof but has no value, with no unknown fields")]
    [DataRow("invalid mention", "mention had invalid ACI")]
    [DataRow("valid mention", null)]
    public void TextBodyRanges(string variant, string? error)
    {
        var text = new Text { Body = "test message text", BodyRanges = { new BodyRange { Start = 2, Length = 5,
            Style = BodyRange.Types.Style.Monospace } } };
        switch (variant)
        {
            case "empty": text.Body = ""; break;
            case "maximum bytes": text.Body = new string('x', 128 * 1024); break;
            case "over maximum": text.Body = new string('x', 128 * 1024 + 1); break;
            case "missing effect": text.BodyRanges.Add(new BodyRange()); break;
            case "invalid mention": text.BodyRanges.Add(new BodyRange { MentionAci = ByteString.Empty }); break;
            case "valid mention": text.BodyRanges.Add(new BodyRange { MentionAci = ByteString.CopyFrom(Convert.FromHexString("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")) }); break;
        }
        if (error is not null)
        {
            Check(() => MessageRules.Body(text), error);
            return;
        }
        var result = JsonSerializer.SerializeToElement(MessageRules.Body(text));
        Assert.AreEqual(text.Body, result.GetProperty("text").GetString());
        var ranges = result.GetProperty("ranges");
        bool hasMention = variant == "valid mention";
        Assert.AreEqual(hasMention ? 2 : 1, ranges.GetArrayLength());
        var styled = ranges[hasMention ? 1 : 0];
        Assert.AreEqual(2U, styled.GetProperty("start").GetUInt32());
        Assert.AreEqual(5U, styled.GetProperty("length").GetUInt32());
        Assert.AreEqual("MONOSPACE", styled.GetProperty("effect").GetProperty("Style").GetString());
        if (hasMention)
            Assert.AreEqual(new Guid("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"), ranges[0].GetProperty("effect").GetProperty("MentionAci").GetGuid());
    }

    /// <summary>Produces equal comparable text for ranges supplied in a different order.</summary>
    [TestMethod]
    public void TextRangesSerializeInOrder()
    {
        var first = new BodyRange { Start = 2, Length = 5, Style = BodyRange.Types.Style.Monospace };
        var second = new BodyRange { Start = 10, Length = 2, Style = BodyRange.Types.Style.Bold };
        var result = JsonSerializer.SerializeToElement(MessageRules.Body(new Text { Body = "test message text", BodyRanges = { second, first } }));
        Assert.AreEqual(2u, result.GetProperty("ranges")[0].GetProperty("start").GetUInt32());
        Assert.AreEqual(JsonSerializer.Serialize(MessageRules.Body(new Text { Body = "test message text", BodyRanges = { first, second } })),
            result.GetRawText());
    }

    /// <summary>Validates sticker pack identifiers, keys, data pointers and reactions.</summary>
    [TestMethod]
    [DataRow("valid", null)]
    [DataRow("empty reactions", null)]
    [DataRow("invalid reaction", "emoji\" is an empty string")]
    [DataRow("missing sticker", "has no sticker")]
    [DataRow("invalid key", "pack key is invalid")]
    [DataRow("missing key", "pack key is invalid")]
    [DataRow("invalid pack ID", "pack ID is invalid")]
    [DataRow("unknown sticker ID", null)]
    [DataRow("unknown pack ID", null)]
    [DataRow("no pointer", "missing data pointer")]
    [DataRow("invalid pointer", "data pointer: FilePointer.locatorInfo is missing")]
    public void StickerMessageFields(string variant, string? error)
    {
        var sticker = new Sticker { PackId = ByteString.CopyFrom(Enumerable.Repeat((byte)0x22, 16).ToArray()),
            PackKey = ByteString.CopyFrom(Enumerable.Repeat((byte)0x11, 32).ToArray()), StickerId = 9988, Data = new FilePointer { LocatorInfo = new() } };
        var message = new StickerMessage { Sticker = sticker, Reactions = { MakeReaction() } };
        switch (variant)
        {
            case "empty reactions": message.Reactions.Clear(); break;
            case "invalid reaction": message.Reactions.Add(new Reaction()); break;
            case "missing sticker": message.Sticker = null; break;
            case "invalid key": sticker.PackKey = ByteString.CopyFrom(Enumerable.Repeat((byte)0xaa, 45).ToArray()); break;
            case "missing key": sticker.PackKey = ByteString.Empty; break;
            case "invalid pack ID": sticker.PackId = ByteString.CopyFrom(new byte[] { 123, 123, 123 }); break;
            case "unknown sticker ID": sticker.StickerId = 555555; break;
            case "unknown pack ID": sticker.PackId = ByteString.CopyFrom(Enumerable.Repeat((byte)0xff, 16).ToArray()); break;
            case "no pointer": sticker.Data = null; break;
            case "invalid pointer": sticker.Data = new FilePointer(); break;
        }
        var rules = new MessageRules(Recipients());
        if (error is not null)
        {
            Check(() => rules.Sticker(message), error);
            return;
        }
        var item = JsonSerializer.SerializeToElement(rules.Sticker(message)).GetProperty("Sticker");
        var parsed = item.GetProperty("sticker");
        Assert.AreEqual(new string(variant == "unknown pack ID" ? 'f' : '2', 32), parsed.GetProperty("pack_id").GetString());
        Assert.AreEqual(new string('1', 64), parsed.GetProperty("pack_key").GetString());
        Assert.AreEqual(variant == "unknown sticker ID" ? 555555U : 9988U, parsed.GetProperty("sticker_id").GetUInt32());
        Assert.AreEqual(JsonValueKind.Null, parsed.GetProperty("emoji").ValueKind);
        var pointer = parsed.GetProperty("data");
        Assert.AreEqual("Invalid", pointer.GetProperty("locator_info").GetString());
        Assert.IsTrue(pointer.EnumerateObject().Where(field => field.Name != "locator_info").All(field => field.Value.ValueKind == JsonValueKind.Null));
        Assert.AreEqual(message.Reactions.Count, item.GetProperty("reactions").GetProperty("reactions").GetArrayLength());
    }

    /// <summary>Checks key validation for installed and hidden sticker packs.</summary>
    [TestMethod]
    [DataRow(32, false)]
    [DataRow(32, true)]
    [DataRow(45, false)]
    [DataRow(0, false)]
    public void StickerPackKeys(int length, bool hidden)
    {
        var rules = new StickerRules();
        var pack = new StickerPack { PackId = ByteString.CopyFrom(Enumerable.Repeat((byte)0x22, 16).ToArray()),
            PackKey = ByteString.CopyFrom(Enumerable.Repeat(length == 32 ? (byte)0x11 : (byte)0xaa, length).ToArray()) };
        if (length == 32)
        {
            rules.Add(pack, hidden);
            var stored = JsonSerializer.SerializeToElement((hidden ? rules.Hidden : rules.Installed).Single());
            Assert.AreEqual(new string('2', 32), stored[0].GetString());
            Assert.AreEqual(new string('1', 64), stored[1].GetProperty("key").GetString());
        }
        else
        {
            var error = Assert.ThrowsExactly<BackupException>(() => rules.Add(pack, hidden));
            Assert.AreEqual(BackupError.BackupValidation, error.Error);
            StringAssert.Contains(error.Message, "key is invalid");
        }
    }

    /// <summary>Checks favorite sticker limits, identity and canonical order.</summary>
    [TestMethod]
    [DataRow("valid", null)]
    [DataRow("empty", null)]
    [DataRow("zero sticker ID", null)]
    [DataRow("at limit", null)]
    [DataRow("over limit", "501 favorite stickers is more than the maximum of 500")]
    [DataRow("check limit first", "501 favorite stickers is more than the maximum of 500")]
    [DataRow("duplicate", "sticker 1 from pack PackId([34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34]) is in the list more than once")]
    [DataRow("same sticker different pack", null)]
    [DataRow("invalid ID", "favorite sticker 1: pack ID is invalid")]
    [DataRow("missing ID", "favorite sticker 1: pack ID is invalid")]
    [DataRow("invalid key", "favorite sticker 1: pack key is invalid")]
    [DataRow("missing key", "favorite sticker 1: pack key is invalid")]
    [DataRow("invalid time", "FavoriteSticker.favoritedAtTimestamp")]
    public void FavoriteStickerFields(string variant, string? error)
    {
        var rules = new StickerRules();
        var list = new FavoriteStickerList();
        const ulong favored = 1_700_000_000_000;
        static FavoriteStickerList.Types.FavoriteSticker Make(uint id) => new()
        {
            PackId = ByteString.CopyFrom(Enumerable.Repeat((byte)0x22, 16).ToArray()),
            PackKey = ByteString.CopyFrom(Enumerable.Repeat((byte)0x11, 32).ToArray()), StickerId = id, FavoritedAtTimestamp = favored,
        };
        if (variant is "at limit" or "over limit" or "check limit first")
        {
            int count = variant == "at limit" ? 500 : 501;
            list.FavoriteSticker.AddRange(Enumerable.Range(0, count).Select(i => Make((uint)i)));
            if (variant == "check limit first")
                foreach (var sticker in list.FavoriteSticker)
                {
                    sticker.PackId = ByteString.Empty;
                    sticker.StickerId = 9988;
                }
        }
        else if (variant != "empty")
        {
            var first = Make(1);
            var second = Make(2);
            list.FavoriteSticker.AddRange([first, second]);
            switch (variant)
            {
                case "duplicate":
                    var duplicate = Make(1);
                    duplicate.PackKey = ByteString.CopyFrom(Enumerable.Repeat((byte)0x44, 32).ToArray());
                    list.FavoriteSticker.Add(duplicate);
                    break;
                case "same sticker different pack":
                    var independent = Make(1);
                    independent.PackId = ByteString.CopyFrom(Enumerable.Repeat((byte)0x33, 16).ToArray());
                    list.FavoriteSticker.Add(independent);
                    break;
                case "zero sticker ID": first.StickerId = 0; break;
                case "invalid ID": second.PackId = ByteString.CopyFrom(new byte[] { 123, 123, 123 }); break;
                case "missing ID": second.PackId = ByteString.Empty; break;
                case "invalid key": second.PackKey = ByteString.CopyFrom(Enumerable.Repeat((byte)0xaa, 45).ToArray()); break;
                case "missing key": second.PackKey = ByteString.Empty; break;
                case "invalid time": second.FavoritedAtTimestamp = TooLate; break;
            }
        }
        if (error is null)
        {
            rules.AddFavorites(list);
            Assert.AreEqual(list.FavoriteSticker.Count, rules.Favorites.Length);
            if (variant is "valid" or "zero sticker ID" or "same sticker different pack")
            {
                var canonical = JsonSerializer.SerializeToElement(rules.Favorites);
                Assert.AreEqual(variant == "zero sticker ID" ? 0u : 1u, canonical[0].GetProperty("sticker_id").GetUInt32());
                Assert.AreEqual(2u, canonical[1].GetProperty("sticker_id").GetUInt32());
                if (variant == "same sticker different pack")
                    Assert.AreEqual(1u, canonical[2].GetProperty("sticker_id").GetUInt32());
                foreach (var sticker in canonical.EnumerateArray())
                    Assert.AreEqual(favored, sticker.GetProperty("favorited_at").GetUInt64());
            }
        }
        else
        {
            var failure = Assert.ThrowsExactly<BackupException>(() => rules.AddFavorites(list));
            Assert.AreEqual(BackupError.BackupValidation, failure.Error);
            StringAssert.Contains(failure.Message, error);
        }
    }

    /// <summary>Validates the fields in a shared contact and its optional avatar.</summary>
    [TestMethod]
    [DataRow("valid", null)]
    [DataRow("no reactions", null)]
    [DataRow("invalid reaction", "emoji\" is an empty string")]
    [DataRow("no attachment", "without attachment")]
    [DataRow("avatar", null)]
    [DataRow("invalid avatar", "avatar: FilePointer.locatorInfo is missing")]
    [DataRow("empty name", "Name is present but empty")]
    [DataRow("empty phone", "HOME phone number missing value")]
    [DataRow("no phone label", null)]
    [DataRow("empty email", "HOME email missing value")]
    [DataRow("no email label", null)]
    [DataRow("empty address", "HOME address is empty")]
    [DataRow("nickname", null)]
    [DataRow("given nickname", null)]
    [DataRow("empty nickname", "nickname is present but empty")]
    [DataRow("valid ACI", null)]
    [DataRow("invalid ACI", "aci is present but invalid")]
    public void ContactMessageAttachments(string variant, string? error)
    {
        var contact = new ContactAttachment();
        var reaction = new Reaction { Emoji = "📲", SortOrder = 3, AuthorId = 1, SentTimestamp = ReferenceTimestamp };
        var message = new ContactMessage { Contact = contact, Reactions = { reaction } };
        switch (variant)
        {
            case "no reactions": message.Reactions.Clear(); break;
            case "invalid reaction": message.Reactions.Add(new Reaction()); break;
            case "no attachment": message.Contact = null; break;
            case "avatar": contact.Avatar = BackupFixtures.FilePointer(); break;
            case "invalid avatar": contact.Avatar = new FilePointer(); break;
            case "empty name": contact.Name = new(); break;
            case "empty phone":
            case "no phone label":
                contact.Number.Add(new ContactAttachment.Types.Phone { Type = ContactAttachment.Types.Phone.Types.Type.Home,
                    Value = variant == "empty phone" ? "" : "unvalidated" });
                break;
            case "empty email":
            case "no email label":
                contact.Email.Add(new ContactAttachment.Types.Email { Type = ContactAttachment.Types.Email.Types.Type.Home,
                    Value = variant == "empty email" ? "" : "unvalidated" });
                break;
            case "empty address": contact.Address.Add(new ContactAttachment.Types.PostalAddress { Type = ContactAttachment.Types.PostalAddress.Types.Type.Home }); break;
            case "nickname": contact.Nickname = new() { Given = "GivenNickName", Family = "FamilyNickName" }; break;
            case "given nickname": contact.Nickname = new() { Given = "GivenNickName" }; break;
            case "empty nickname": contact.Nickname = new(); break;
            case "valid ACI": contact.Aci = ByteString.CopyFrom(Enumerable.Repeat((byte)0xaa, 16).ToArray()); break;
            case "invalid ACI": contact.Aci = ByteString.CopyFrom(Enumerable.Repeat((byte)0xaa, 15).ToArray()); break;
        }
        var rules = new MessageRules(Recipients());
        Check(() => rules.Contact(message), error);
        if (error is not null)
            return;

        var result = JsonSerializer.SerializeToElement(rules.Contact(message)).GetProperty("Contact");
        var shared = result.GetProperty("contact");
        var reactions = result.GetProperty("reactions").GetProperty("reactions");
        Assert.AreEqual(message.Reactions.Count, reactions.GetArrayLength());
        if (variant == "valid")
        {
            Assert.AreEqual(JsonValueKind.Null, shared.GetProperty("name").ValueKind);
            Assert.AreEqual(JsonValueKind.Null, shared.GetProperty("avatar").ValueKind);
            Assert.AreEqual(JsonValueKind.Null, shared.GetProperty("aci").ValueKind);
            Assert.AreEqual(JsonValueKind.Null, shared.GetProperty("nickname").ValueKind);
            Assert.AreEqual(0, shared.GetProperty("number").GetArrayLength());
            Assert.AreEqual(0, shared.GetProperty("email").GetArrayLength());
            Assert.AreEqual(0, shared.GetProperty("address").GetArrayLength());
            Assert.AreEqual("", shared.GetProperty("organization").GetString());
            Assert.AreEqual("", shared.GetProperty("note").GetString());
            Assert.AreEqual(JsonValueKind.Null, result.GetProperty("_limit_construction_to_module").ValueKind);
            Assert.AreEqual("📲", reactions[0].GetProperty("emoji").GetString());
            Assert.AreEqual(ReferenceTimestamp, reactions[0].GetProperty("sent_timestamp").GetUInt64());
            Assert.IsTrue(reactions[0].GetProperty("author").TryGetProperty("Self_", out _));
        }
    }

    /// <summary>Distinguishes gift badge presentation states and decodes the recorded receipt fields.</summary>
    [TestMethod]
    [DataRow(GiftBadge.Types.State.Redeemed, true, null)]
    [DataRow(GiftBadge.Types.State.Redeemed, false, "receipt credential presentation failed to deserialize")]
    [DataRow(GiftBadge.Types.State.Failed, true, "state was FAILED but presentation was non-empty")]
    [DataRow(GiftBadge.Types.State.Failed, false, null)]
    public void GiftBadgePresentation(GiftBadge.Types.State state, bool present, string? error)
    {
        byte[] randomness = Enumerable.Repeat((byte)33, 32).ToArray();
        byte[] serial = Enumerable.Repeat((byte)59, 16).ToArray();
        const ulong Expiration = 123456789uL * 86400;
        var server = ServerSecretParams.Generate(randomness);
        var parameters = server.GetPublicParams();
        var context = ReceiptCredentialRequestContext.Create(serial, randomness);
        var issued = context.Request.Issue(server, Expiration, 6, randomness);
        byte[] presentation = context.Receive(parameters, issued).Present(parameters, randomness).Serialize();
        var badge = new GiftBadge { State = state, ReceiptCredentialPresentation = present ? ByteString.CopyFrom(presentation) : ByteString.Empty };
        Check(() => GiftBadgeRules.Parse(badge), error);
        if (state == GiftBadge.Types.State.Redeemed && present)
        {
            var valid = JsonSerializer.SerializeToElement(GiftBadgeRules.Parse(badge)).GetProperty("GiftBadge").GetProperty("Valid");
            Assert.AreEqual("Redeemed", valid.GetProperty("state").GetString());
            var receipt = valid.GetProperty("receipt_credential_presentation");
            Assert.AreEqual(Expiration, receipt.GetProperty("receipt_expiration_time").GetUInt64());
            Assert.AreEqual(6uL, receipt.GetProperty("receipt_level").GetUInt64());
            Assert.AreEqual(presentation[0], receipt.GetProperty("reserved").GetByte());
            CollectionAssert.AreEqual(serial, ReceiptBytes(receipt.GetProperty("receipt_serial_bytes")));
            var proof = receipt.GetProperty("proof");
            int offset = 1;
            foreach (string point in new[] { "C_x0", "C_x1", "C_y1", "C_y2", "C_V" })
            {
                CollectionAssert.AreEqual(presentation.AsSpan(offset, 32).ToArray(), ReceiptBytes(proof.GetProperty(point)));
                offset += 32;
            }
            int proofLength = checked((int)BinaryPrimitives.ReadUInt64LittleEndian(presentation.AsSpan(offset)));
            CollectionAssert.AreEqual(presentation.AsSpan(offset + sizeof(ulong), proofLength).ToArray(),
                ReceiptBytes(proof.GetProperty("poksho_proof")));
        }
    }

    private static byte[] ReceiptBytes(JsonElement element) => element.EnumerateArray().Select(value => value.GetByte()).ToArray();

    private static RecipientRules ContentRecipients()
    {
        var recipients = Recipients();
        recipients.Add(new Recipient { Id = 8, Contact = new Contact { Pni = ByteString.CopyFrom(new byte[16]), Registered = new() } });
        return recipients;
    }
}
