// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup/{chat_folder,notification_profile,serialize,time}.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using Google.Protobuf;
using LibSignal.MessageBackup.Backup;
using LibSignal.MessageBackup.Proto;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Day = LibSignal.MessageBackup.Proto.NotificationProfile.Types.DayOfWeek;

namespace LibSignal.MessageBackup.Tests;

public sealed partial class BackupUpdatePayloadTests
{
    /// <summary>Validates custom folder fields and included or excluded recipient kinds.</summary>
    [TestMethod]
    [DataRow("valid", null)]
    [DataRow("no name", "missing name")]
    [DataRow("no exclusions", null)]
    [DataRow("exclude group", null)]
    [DataRow("exclude self", null)]
    [DataRow("exclude call link", "excluded member RecipientId(4)")]
    [DataRow("duplicate exclusion", "appears multiple times")]
    [DataRow("unknown exclusion", "excluded member RecipientId(99) is unknown")]
    [DataRow("explicit group", null)]
    [DataRow("duplicate inclusion", "included member RecipientId(3) appears multiple times")]
    [DataRow("disable default groups", null)]
    [DataRow("disable all defaults", null)]
    [DataRow("unknown inclusion", "included member RecipientId(99) is unknown")]
    [DataRow("include call link", "included member RecipientId(4)")]
    [DataRow("include and exclude", "in both the included and excluded lists")]
    [DataRow("include group", null)]
    [DataRow("include release notes", null)]
    [DataRow("exclude release notes", null)]
    [DataRow("include deleted", "included member RecipientId(6)")]
    [DataRow("exclude deleted", "excluded member RecipientId(6)")]
    [DataRow("no id", "missing id for folder")]
    [DataRow("invalid id", "id is invalid (not 16 bytes)")]
    public void CustomChatFolders(string variant, string? error)
    {
        var folder = new ChatFolder { FolderType = ChatFolder.Types.FolderType.Custom, Name = "Test", ShowMutedChats = true,
            IncludeAllIndividualChats = true, IncludeAllGroupChats = true, Id = ByteString.CopyFrom(Enumerable.Repeat((byte)0xa1, 16).ToArray()),
            ExcludedRecipientIds = { 2uL } };
        switch (variant)
        {
            case "no name": folder.Name = ""; break;
            case "no exclusions": folder.ExcludedRecipientIds.Clear(); break;
            case "exclude group": folder.ExcludedRecipientIds.Add(3); break;
            case "exclude self": folder.ExcludedRecipientIds.Add(1); break;
            case "exclude call link": folder.ExcludedRecipientIds.Add(4); break;
            case "duplicate exclusion": folder.ExcludedRecipientIds.Add(2); break;
            case "unknown exclusion": folder.ExcludedRecipientIds.Add(99); break;
            case "explicit group": folder.IncludeAllGroupChats = false; folder.IncludedRecipientIds.Add(3); break;
            case "duplicate inclusion": folder.IncludeAllGroupChats = false; folder.IncludedRecipientIds.Add([3UL, 3UL]); break;
            case "disable default groups": folder.IncludeAllGroupChats = false; break;
            case "disable all defaults": folder.IncludeAllGroupChats = folder.IncludeAllIndividualChats = false; break;
            case "unknown inclusion": folder.IncludedRecipientIds.Add(99); break;
            case "include call link": folder.IncludedRecipientIds.Add(4); break;
            case "include and exclude": folder.IncludedRecipientIds.Add(2); break;
            case "include group": folder.IncludedRecipientIds.Add(3); break;
            case "include release notes": folder.IncludedRecipientIds.Add(5); break;
            case "exclude release notes": folder.ExcludedRecipientIds.Add(5); break;
            case "include deleted": folder.IncludedRecipientIds.Add(6); break;
            case "exclude deleted": folder.ExcludedRecipientIds.Add(6); break;
            case "no id": folder.Id = ByteString.Empty; break;
            case "invalid id": folder.Id = ByteString.CopyFrom(new byte[15]); break;
        }
        var recipients = Recipients();
        var rules = new PreferenceRules(recipients);
        object Parse()
        {
            rules.Add(folder);
            return rules.Folders.Single();
        }
        if (error is not null)
        {
            Check(Parse, error);
            return;
        }
        var custom = JsonSerializer.SerializeToElement(Parse()).GetProperty("Custom");
        Assert.AreEqual("Test", custom.GetProperty("name").GetString());
        Assert.IsFalse(custom.GetProperty("show_only_unread").GetBoolean());
        Assert.IsTrue(custom.GetProperty("show_muted_chats").GetBoolean());
        Assert.AreEqual(folder.IncludeAllIndividualChats, custom.GetProperty("include_all_individual_chats").GetBoolean());
        Assert.AreEqual(folder.IncludeAllGroupChats, custom.GetProperty("include_all_group_chats").GetBoolean());
        CollectionAssert.AreEqual(Enumerable.Repeat(0xa1, 16).ToArray(),
            custom.GetProperty("id").EnumerateArray().Select(value => value.GetInt32()).ToArray());
        CheckMembers("included_recipients", folder.IncludedRecipientIds);
        CheckMembers("excluded_recipients", folder.ExcludedRecipientIds);

        void CheckMembers(string property, IEnumerable<ulong> ids)
        {
            string[] expected = ids.Select(id => JsonSerializer.Serialize(recipients.Find(id)!.Comparable)).Order().ToArray();
            string[] actual = custom.GetProperty(property).EnumerateArray().Select(member => member.GetRawText()).Order().ToArray();
            CollectionAssert.AreEqual(expected, actual);
        }
    }

    /// <summary>Validates the required settings for the All Chats folder.</summary>
    [TestMethod]
    [DataRow("valid", null)]
    [DataRow("named", "ALL folder name must be empty")]
    [DataRow("only unread", "ALL folder must not only show unread")]
    [DataRow("hide muted", "ALL folder must show muted chats")]
    [DataRow("hide individual", "ALL folder must include individual chats")]
    [DataRow("hide groups", "ALL folder must include group chats")]
    [DataRow("has include", "ALL folder must not have specific includes")]
    [DataRow("has exclude", "ALL folder must not exclude chats")]
    [DataRow("no ID", "missing id for folder")]
    [DataRow("bad ID", "id is invalid (not 16 bytes)")]
    public void AllChatsFolder(string variant, string? error)
    {
        var folder = new ChatFolder { FolderType = ChatFolder.Types.FolderType.All, ShowMutedChats = true,
            IncludeAllIndividualChats = true, IncludeAllGroupChats = true, Id = ByteString.CopyFrom(Enumerable.Repeat((byte)0xa2, 16).ToArray()) };
        switch (variant)
        {
            case "named": folder.Name = "Test"; break;
            case "only unread": folder.ShowOnlyUnread = true; break;
            case "hide muted": folder.ShowMutedChats = false; break;
            case "hide individual": folder.IncludeAllIndividualChats = false; break;
            case "hide groups": folder.IncludeAllGroupChats = false; break;
            case "has include": folder.IncludedRecipientIds.Add(9999); break;
            case "has exclude": folder.ExcludedRecipientIds.Add(9999); break;
            case "no ID": folder.Id = ByteString.Empty; break;
            case "bad ID": folder.Id = ByteString.CopyFrom(new byte[15]); break;
        }
        var rules = new PreferenceRules(Recipients());
        if (error is null)
        {
            rules.Add(folder);
            rules.Complete();
            Assert.AreEqual("All", rules.Folders.Single());
        }
        else
            StringAssert.Contains(Assert.ThrowsExactly<BackupException>(() => rules.Add(folder)).Message, error);
    }

    /// <summary>Requires one All Chats folder when folders are present in either validation mode.</summary>
    [TestMethod]
    [DataRow(false, 0)]
    [DataRow(false, 1)]
    [DataRow(false, 2)]
    [DataRow(true, 0)]
    [DataRow(true, 1)]
    [DataRow(true, 2)]
    public void AllChatsFolderCompletion(bool keepComparable, int allCount)
    {
        var state = new BackupState(new BackupInfo { MediaRootBackupKey = ByteString.CopyFrom(new byte[32]) },
            BackupPurpose.RemoteBackup, keepComparable);
        state.Add(new Frame { Account = BackupAccountPermutationTests.MakeAccount() });
        if (allCount == 0)
        {
            state.Add(new Frame { Recipient = new Recipient { Id = 123_456_789, Contact = new Contact
            { Aci = ByteString.CopyFrom(Enumerable.Repeat((byte)0xaa, 16).ToArray()), Registered = new() } } });
            state.Add(new Frame { ChatFolder = new ChatFolder
            {
                FolderType = ChatFolder.Types.FolderType.Custom, Name = "Test",
                Id = ByteString.CopyFrom(Enumerable.Repeat((byte)0xa1, 16).ToArray()),
                ShowMutedChats = true, IncludeAllIndividualChats = true, IncludeAllGroupChats = true,
                ExcludedRecipientIds = { 123_456_789 },
            } });
        }
        if (allCount == 1)
            state.Add(new Frame { Recipient = new Recipient { Id = 1_111_111_111, Self = new Self() } });
        for (int i = 0; i < allCount; i++)
        {
            state.Add(new Frame { ChatFolder = new ChatFolder
            {
                FolderType = ChatFolder.Types.FolderType.All, ShowMutedChats = true, IncludeAllIndividualChats = true,
                IncludeAllGroupChats = true, Id = ByteString.CopyFrom(Enumerable.Repeat((byte)0xa2, 16).ToArray()),
            } });
        }
        if (allCount == 1)
            Assert.AreEqual(keepComparable, state.Complete() is not null);
        else
        {
            var failure = Assert.ThrowsExactly<BackupException>(() => state.Complete());
            Assert.AreEqual(BackupError.BackupCompletion, failure.Error);
            Assert.AreEqual(allCount == 0 ? "no ALL ChatFolder found" : "multiple ALL ChatFolders found", failure.Message);
        }
    }

    /// <summary>Rejects repeated pack IDs and prioritizes membership conflicts over invalid keys.</summary>
    [TestMethod]
    [DataRow(false, false, false)]
    [DataRow(true, true, false)]
    [DataRow(false, true, false)]
    [DataRow(true, false, false)]
    [DataRow(false, true, true)]
    [DataRow(true, false, true)]
    public void StickerPackConflicts(bool firstHidden, bool secondHidden, bool badKey)
    {
        var rules = new StickerRules();
        var pack = new StickerPack
        {
            PackId = ByteString.CopyFrom(Enumerable.Repeat((byte)0x22, 16).ToArray()),
            PackKey = ByteString.CopyFrom(Enumerable.Repeat((byte)0x11, 32).ToArray()),
        };
        rules.Add(pack, firstHidden);
        var second = pack.Clone();
        if (badKey)
            second.PackKey = ByteString.Empty;
        var error = Assert.ThrowsExactly<BackupException>(() => rules.Add(second, secondHidden));
        const string id = "PackId([34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34])";
        Assert.AreEqual(BackupError.BackupValidation, error.Error);
        Assert.AreEqual(firstHidden == secondHidden ? $"multiple sticker packs for ID {id}" : $"pack {id} is both installed and hidden", error.Message);
    }

    /// <summary>Checks notification profile identifiers, times, weekdays and allowed members.</summary>
    [TestMethod]
    [DataRow("valid", null)]
    [DataRow("no name", "missing name")]
    [DataRow("emoji", null)]
    [DataRow("empty emoji", "emoji is present but empty")]
    [DataRow("transparent", "color was not opaque (ARGB 0x00000000)")]
    [DataRow("midnight", null)]
    [DataRow("2400", "invalid 24-hour clock time 2400")]
    [DataRow("5000", "invalid 24-hour clock time 5000")]
    [DataRow("start minutes", "invalid 24-hour clock time 1170")]
    [DataRow("end minutes", "invalid 24-hour clock time 1170")]
    [DataRow("no weekdays", null)]
    [DataRow("invalid weekday", "invalid day of week value 0")]
    [DataRow("duplicate weekday", "Monday appears twice")]
    [DataRow("no members", null)]
    [DataRow("self member", "member RecipientId(1)")]
    [DataRow("deleted member", "member RecipientId(6)")]
    [DataRow("duplicate member", "appears multiple times")]
    [DataRow("unknown member", "member RecipientId(1000) is unknown")]
    [DataRow("invalid timestamp", "NotificationProfile.createdAtMs")]
    [DataRow("no ID", "missing id for profile")]
    [DataRow("bad ID", "id is invalid (not 16 bytes)")]
    public void NotificationProfileFields(string variant, string? error)
    {
        var profile = new NotificationProfile { Name = "Test", Color = 0xffff0000, CreatedAtMs = ReferenceTimestamp,
            AllowAllCalls = true, AllowAllMentions = true, ScheduleEnabled = true, ScheduleStartTime = 1320, ScheduleEndTime = 1320,
            Id = ByteString.CopyFrom(Enumerable.Repeat((byte)0xa1, 16).ToArray()),
            ScheduleDaysEnabled = { Day.Wednesday, Day.Monday }, AllowedMembers = { 2uL } };
        switch (variant)
        {
            case "no name": profile.Name = ""; break;
            case "emoji": profile.Emoji = "⭕️"; break;
            case "empty emoji": profile.Emoji = ""; break;
            case "transparent": profile.Color = 0; break;
            case "midnight": profile.ScheduleStartTime = 0; break;
            case "2400": profile.ScheduleStartTime = 2400; break;
            case "5000": profile.ScheduleStartTime = 5000; break;
            case "start minutes": profile.ScheduleStartTime = 1170; break;
            case "end minutes": profile.ScheduleEndTime = 1170; break;
            case "no weekdays": profile.ScheduleDaysEnabled.Clear(); break;
            case "invalid weekday": profile.ScheduleDaysEnabled[1] = default; break;
            case "duplicate weekday": profile.ScheduleDaysEnabled.Add(Day.Monday); break;
            case "no members": profile.AllowedMembers.Clear(); break;
            case "self member": profile.AllowedMembers[0] = 1; break;
            case "deleted member": profile.AllowedMembers[0] = 6; break;
            case "duplicate member": profile.AllowedMembers.Add(2); break;
            case "unknown member": profile.AllowedMembers[0] = 1000; break;
            case "invalid timestamp": profile.CreatedAtMs = TooLate; break;
            case "no ID": profile.Id = ByteString.Empty; break;
            case "bad ID": profile.Id = ByteString.CopyFrom(Enumerable.Repeat((byte)0xa1, 15).ToArray()); break;
        }
        var recipients = Recipients();
        var rules = new PreferenceRules(recipients);
        object Parse()
        {
            rules.Add(profile);
            return rules.Profiles.Single();
        }
        if (error is not null)
        {
            Check(Parse, error);
            return;
        }
        var result = JsonSerializer.SerializeToElement(Parse());
        Assert.AreEqual("Test", result.GetProperty("name").GetString());
        Assert.AreEqual(variant == "emoji" ? "⭕️" : null, result.GetProperty("emoji").GetString());
        Assert.AreEqual(0xffff0000U, result.GetProperty("color").GetUInt32());
        Assert.AreEqual(ReferenceTimestamp, result.GetProperty("created_at").GetUInt64());
        Assert.IsTrue(result.GetProperty("allow_all_calls").GetBoolean());
        Assert.IsTrue(result.GetProperty("allow_all_mentions").GetBoolean());
        Assert.IsTrue(result.GetProperty("enabled").GetBoolean());
        Assert.AreEqual(variant == "midnight" ? 0U : 1320U, result.GetProperty("start_time").GetUInt32());
        Assert.AreEqual(1320U, result.GetProperty("end_time").GetUInt32());
        CollectionAssert.AreEqual(variant == "no weekdays" ? Array.Empty<string>() : new[] { "Monday", "Wednesday" },
            result.GetProperty("days_enabled").EnumerateArray().Select(day => day.GetString()).ToArray());
        string[] members = result.GetProperty("allowed_members").EnumerateArray().Select(member => member.GetRawText()).ToArray();
        CollectionAssert.AreEqual(variant == "no members" ? Array.Empty<string>() : new[] { JsonSerializer.Serialize(recipients.Find(2)!.Comparable) }, members);
        CollectionAssert.AreEqual(Enumerable.Repeat(0xa1, 16).ToArray(),
            result.GetProperty("id").EnumerateArray().Select(value => value.GetInt32()).ToArray());
    }

    /// <summary>Checks fixed and contemporary timestamps in milliseconds and commonly confused units.</summary>
    [TestMethod]
    [DataRow(false, 0)]
    [DataRow(true, 0)]
    [DataRow(false, 1)]
    [DataRow(true, 1)]
    [DataRow(false, 2)]
    [DataRow(true, 2)]
    public void ReferenceTimestampUnits(bool contemporary, int unit)
    {
        ulong time = contemporary ? (ulong)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() : ReferenceTimestamp;
        ulong supplied = unit switch { 1 => time / 1000, 2 => time * 1000, _ => time };
        string field = unit == 0 ? "test_field" : "allegedly milliseconds";
        var warnings = new List<string>();
        using var scope = new TimestampWarnings(warnings.Add).Activate();
        Assert.AreEqual(supplied, RecordRules.Timestamp(supplied, field));
        if (unit == 0)
            Assert.HasCount(0, warnings);
        else
        {
            string direction = unit == 1 ? "past" : "future";
            Assert.AreEqual($"timestamp {field} value {supplied} is far in the {direction}", warnings.Single());
        }
    }

    /// <summary>Reports unusual timestamp units while retaining valid values and rejecting hard overflow.</summary>
    [TestMethod]
    [DataRow(0uL, "unexpectedly zero", false)]
    [DataRow(1_715_636_551uL, "far in the past", false)]
    [DataRow(1_715_636_551_000uL, null, false)]
    [DataRow(1_800_000_000_000uL, null, false)]
    [DataRow(1_715_636_551_000_000uL, "far in the future", false)]
    [DataRow(8_640_000_000_000_000uL, "far in the future", false)]
    [DataRow(TooLate, null, true)]
    [DataRow(9223372036854775807uL, null, true)]
    [DataRow(ulong.MaxValue, null, true)]
    public void TimestampUnits(ulong value, string? expected, bool invalid)
    {
        var warnings = new List<string>();
        var tracker = new TimestampWarnings(warnings.Add);
        using var scope = tracker.Activate();
        if (invalid)
        {
            var failure = Assert.ThrowsExactly<BackupException>(() => RecordRules.Timestamp(value, "test"));
            Assert.AreEqual(BackupError.BackupValidation, failure.Error);
            Assert.AreEqual($"Timestamp {value} for 'test' was too far in the future", failure.Message);
        }
        else
            Assert.AreEqual(value, RecordRules.Timestamp(value, "time"));
        if (expected is null)
            Assert.HasCount(0, warnings);
        else
        {
            Assert.HasCount(1, warnings);
            StringAssert.Contains(warnings[0], "timestamp time");
            StringAssert.EndsWith(warnings[0], expected);
        }
    }

    /// <summary>Suppresses repeated timestamp warnings per source and restores the enclosing backup scope.</summary>
    [TestMethod]
    public void TimestampWarningSuppression()
    {
        var warnings = new List<string>();
        var other = new List<string>();
        using var scope = new TimestampWarnings(warnings.Add).Activate();
        for (int i = 0; i < 10; i++)
        {
            if (i == 6)
            {
                using var nested = new TimestampWarnings(other.Add).Activate();
                _ = RecordRules.Timestamp(0, "field");
            }
            _ = RecordRules.Timestamp(0, "field");
        }
        Assert.HasCount(5, warnings);
        StringAssert.EndsWith(warnings[4], "(further warnings will be suppressed)");
        Assert.HasCount(1, other);
    }

    /// <summary>Canonicalizes the original renumbered chats while preserving global item order.</summary>
    [TestMethod]
    public void ComparableBackupOrder()
    {
        Frame account = new() { Account = BackupAccountPermutationTests.MakeAccount() };
        Frame[] first = Renumber(false);
        Frame[] second = Renumber(true);
        Assert.AreEqual(Canonical([account, .. first]), Canonical([account, .. second]));

        Frame[] common = [account, Self(10), Contact(100, "first", 1), Chat(1, 100), Contact(101, "second", 2), Chat(2, 101)];
        Frame[] messages = [Message(1, 100, "first message"), Message(2, 101, "second message")];
        Assert.AreNotEqual(Canonical([.. common, .. messages]), Canonical([.. common, .. messages.Reverse()]));

        static Frame[] Renumber(bool reverse)
        {
            ulong Number(ulong id) => reverse ? 1000 - id : id;
            ulong firstId = Number(100);
            ulong secondId = Number(101);
            ulong groupId = Number(102);
            Frame first = Contact(firstId, "first", 1);
            Frame second = Contact(secondId, "second", 2);
            Frame group = new() { Recipient = new Recipient { Id = groupId, Group = new Group
            { MasterKey = ByteString.CopyFrom(Enumerable.Repeat((byte)0x47, 32).ToArray()), Snapshot = new() } } };
            Frame firstChat = Chat(Number(1), firstId);
            Frame secondChat = Chat(Number(2), secondId);
            Frame groupChat = Chat(Number(3), groupId);
            Frame self = Self(Number(10));
            Frame firstMessage = Message(Number(1), firstId, "first message");
            Frame secondMessage = Message(Number(2), secondId, "second message");
            Frame groupMessage = Message(Number(3), firstId, "third message");
            return reverse
                ? [second, first, group, groupChat, secondChat, firstChat, self, firstMessage, secondMessage, groupMessage]
                : [self, first, firstChat, firstMessage, second, secondChat, secondMessage, group, groupChat, groupMessage];
        }

        static Frame Contact(ulong id, string name, byte marker) => new() { Recipient = new Recipient { Id = id, Contact = new Contact
        { Aci = ByteString.CopyFrom(Enumerable.Repeat(marker, 16).ToArray()), ProfileGivenName = name, Registered = new() } } };

        static Frame Chat(ulong id, ulong recipient) => new() { Chat = new Chat { Id = id, RecipientId = recipient } };

        static Frame Message(ulong chatId, ulong author, string body) => new() { ChatItem = new ChatItem
        {
            ChatId = chatId, AuthorId = author, Incoming = new(),
            StandardMessage = new StandardMessage { Text = new Text { Body = body } },
        } };
    }

    /// <summary>Canonicalizes favorites by time, pack and sticker and treats an empty list as absent.</summary>
    [TestMethod]
    public void ComparableFavoriteStickerOrder()
    {
        const ulong time = 1_700_000_000_000;
        Frame[] baseline = [new() { Account = BackupAccountPermutationTests.MakeAccount() }, Self(10)];
        string CanonicalList(params FavoriteStickerList.Types.FavoriteSticker[] entries) => Canonical(
            [.. baseline, new Frame { FavoriteStickerList = new FavoriteStickerList { FavoriteSticker = { entries } } }]);

        string during = CanonicalList(Sticker(0x22, 1, time + 1000), Sticker(0x22, 2, time));
        Assert.AreEqual(during, CanonicalList(Sticker(0x22, 2, time), Sticker(0x22, 1, time + 1000)));
        AssertOrder(during, [2, 1]);
        string tied = CanonicalList(Sticker(0x22, 1, time), Sticker(0x22, 2, time));
        Assert.AreEqual(tied, CanonicalList(Sticker(0x22, 2, time), Sticker(0x22, 1, time)));
        AssertOrder(tied, [1, 2]);
        string separatePacks = CanonicalList(Sticker(0x22, 1, time), Sticker(0x33, 1, time));
        Assert.AreEqual(separatePacks, CanonicalList(Sticker(0x33, 1, time), Sticker(0x22, 1, time)));
        using var packOrder = JsonDocument.Parse(separatePacks);
        CollectionAssert.AreEqual(new[] { new string('2', 32), new string('3', 32) },
            packOrder.RootElement.GetProperty("favorite_stickers").EnumerateArray()
                .Select(sticker => sticker.GetProperty("pack_id").GetString()).ToArray());
        Assert.AreNotEqual(tied, Canonical(baseline));
        Assert.AreEqual(Canonical(baseline), CanonicalList());

        static FavoriteStickerList.Types.FavoriteSticker Sticker(byte pack, uint id, ulong at) => new()
        {
            PackId = ByteString.CopyFrom(Enumerable.Repeat(pack, 16).ToArray()),
            PackKey = ByteString.CopyFrom(Enumerable.Repeat((byte)0x11, 32).ToArray()), StickerId = id, FavoritedAtTimestamp = at,
        };

        static void AssertOrder(string canonical, uint[] expected)
        {
            using var data = JsonDocument.Parse(canonical);
            CollectionAssert.AreEqual(expected, data.RootElement.GetProperty("favorite_stickers").EnumerateArray()
                .Select(sticker => sticker.GetProperty("sticker_id").GetUInt32()).ToArray());
        }
    }

    private static Frame Self(ulong id) => new() { Recipient = new Recipient { Id = id, Self = new Self() } };

    private static string Canonical(Frame[] frames)
    {
        var header = new BackupInfo { MediaRootBackupKey = ByteString.CopyFrom(new byte[32]) };
        using var source = new MemoryStream();
        BackupFrames.Write(source, header, frames);
        source.Position = 0;
        return ComparableBackup.Read(source, BackupPurpose.RemoteBackup).Json;
    }
}
