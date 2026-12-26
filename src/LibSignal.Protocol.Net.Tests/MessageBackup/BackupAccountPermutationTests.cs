// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup/account_data.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using Google.Protobuf;
using LibSignal.MessageBackup.Backup;
using LibSignal.MessageBackup.Proto;
using LibSignal.ZkGroup;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Data = LibSignal.MessageBackup.Proto.AccountData.Types;
using Download = LibSignal.MessageBackup.Proto.AccountData.Types.AutoDownloadSettings.Types.AutoDownloadOption;

namespace LibSignal.MessageBackup.Tests;

/// <summary>Exercises account settings, subscription state, usernames and avatar URLs.</summary>
[TestClass]
public sealed class BackupAccountPermutationTests
{
    /// <summary>Enumerates changes to the upstream valid account fixture.</summary>
    public static IEnumerable<(string Name, Action<AccountData> Modify, string? Error)> AccountCases()
    {
        yield return ("empty profile key", account => account.ProfileKey = ByteString.Empty, "profile key was invalid");
        yield return ("invalid username", account => account.Username = "invalid", "invalid username");
        yield return ("no username", account => { account.ClearUsername(); account.UsernameLink = null; }, null);
        yield return ("no link", account => account.UsernameLink = null, null);
        yield return ("unknown username link color", account => account.UsernameLink.Color = default, null);
        yield return ("username link only", account => account.ClearUsername(), "username link is present without username");
        yield return ("missing settings", account => account.AccountSettings = null, "no account settings found");
        yield return ("short subscriber ID", account => account.BackupsSubscriberData.SubscriberId = ByteString.CopyFrom([123]),
            "subscriber ID should have 32 bytes but had 1");
        yield return ("empty subscriber ID", account => account.BackupsSubscriberData.SubscriberId = ByteString.Empty,
            "subscriber ID should have 32 bytes but had 0");
        yield return ("missing subscription ID", account => account.BackupsSubscriberData.ClearIapSubscriptionId(),
            "missing IAP subscription ID");
        yield return ("no subscriptions", account => account.BackupsSubscriberData = null, null);
        yield return ("missing currency", account => account.DonationSubscriberData = new Data.SubscriberData
        {
            SubscriberId = Bytes(55, 32),
        }, "subscriber ID was present but not the currency code");
        yield return ("missing custom color", account => account.AccountSettings.CustomChatColors.Clear(),
            "referenced unknown custom color ID 333");
        yield return ("unknown tier", account => account.AccountSettings.BackupTier = 999, "unknown backup tier value: 999");
        yield return ("no tier or subscription", account =>
        {
            account.AccountSettings.ClearBackupTier();
            account.BackupsSubscriberData = null;
        }, null);
        yield return ("free tier with subscription", account => account.AccountSettings.BackupTier = (ulong)BackupLevel.Free, null);
        yield return ("disabled tier with subscription", account => account.AccountSettings.ClearBackupTier(), null);
        yield return ("optimize free tier", account =>
        {
            account.AccountSettings.OptimizeOnDeviceStorage = true;
            account.AccountSettings.BackupTier = (ulong)BackupLevel.Free;
            account.BackupsSubscriberData = null;
        }, "optimize on device storage is enabled without paid tier");
        yield return ("optimize disabled tier", account =>
        {
            account.AccountSettings.OptimizeOnDeviceStorage = true;
            account.AccountSettings.ClearBackupTier();
            account.BackupsSubscriberData = null;
        }, "optimize on device storage is enabled without paid tier");
        yield return ("optimize paid tier", account => account.AccountSettings.OptimizeOnDeviceStorage = true, null);
        yield return ("count unread chats", account => account.AccountSettings.UnreadBadgeType =
            Data.AccountSettings.Types.UnreadBadgeType.UnreadChats, null);
        yield return ("unknown unread badge type", account => account.AccountSettings.UnreadBadgeType = default, null);
        yield return ("free tier without optimization or subscription", account =>
        {
            account.AccountSettings.BackupTier = (ulong)BackupLevel.Free;
            account.BackupsSubscriberData = null;
        }, null);
        yield return ("iOS settings absent", account => account.IosSpecificSettings = null, null);
        yield return ("iOS settings present", account => account.IosSpecificSettings = new() { IsSystemCallLogEnabled = true }, null);
        yield return ("Android settings absent", account => account.AndroidSpecificSettings = null, null);
        yield return ("Android settings present", account => account.AndroidSpecificSettings = MakeAndroidSettings(), null);
        yield return ("empty avatar URL", account => account.AvatarUrl = "", null);
        yield return ("relative avatar URL", account => account.AvatarUrl = "profiles/avatarUrl", "does not start with http:// or https://");
    }

    /// <summary>Compares the valid account fixture's retained fields and default values.</summary>
    [TestMethod]
    public void ValidAccountProjection()
    {
        JsonElement account = JsonSerializer.SerializeToElement(AccountDataRules.Parse(MakeAccount()).Comparable);
        Assert.AreEqual(new string('a', 64), account.GetProperty("profile_key").GetString());
        Assert.AreEqual("profiles/avatarUrlPath", account.GetProperty("avatar_url_path").GetString());
        Assert.AreEqual("https://cdn.signal.org/profiles/avatarUrl", account.GetProperty("avatar_url").GetString());
        foreach (string field in new[] { "given_name", "family_name", "svr_pin", "bio_text", "bio_emoji" })
            Assert.AreEqual("", account.GetProperty(field).GetString(), field);
        Assert.AreEqual(JsonValueKind.Null, account.GetProperty("donation_subscription").ValueKind);

        JsonElement username = account.GetProperty("username");
        Assert.AreEqual("abc.123", username.GetProperty("username").GetString());
        JsonElement link = username.GetProperty("link");
        Assert.AreEqual("BLUE", link.GetProperty("color").GetString());
        Assert.AreEqual(string.Concat(Enumerable.Repeat("0c", 32)), link.GetProperty("entropy").GetString());
        Assert.AreEqual("0a0a0a0a-0a0a-0a0a-0a0a-0a0a0a0a0a0a", link.GetProperty("server_id").GetString());
        JsonElement backup = account.GetProperty("backup_subscription");
        Assert.AreEqual(string.Concat(Enumerable.Repeat("37", 32)), backup.GetProperty("subscriber_id").GetString());
        Assert.AreEqual(5UL, backup.GetProperty("subscription_id").GetProperty("IosAppStoreOriginalTransactionId").GetUInt64());

        var settings = account.GetProperty("account_settings");
        Assert.AreEqual("WithEverybody", settings.GetProperty("phone_number_sharing").GetString());
        Assert.AreEqual((ulong)BackupLevel.Paid, settings.GetProperty("backup_level").GetUInt64());
        Assert.AreEqual("System", settings.GetProperty("app_theme").GetString());
        Assert.AreEqual("Standard", settings.GetProperty("default_sent_media_quality").GetString());
        Assert.AreEqual("MobileDataOnly", settings.GetProperty("calls_use_less_data_setting").GetString());
        Assert.AreEqual("UnreadMessages", settings.GetProperty("unread_badge_type").GetString());
        Assert.AreEqual(2_520_000UL, settings.GetProperty("screen_lock_timeout").GetUInt64());
        Assert.AreEqual(0, settings.GetProperty("preferred_reaction_emoji").GetArrayLength());
        foreach (string field in new[] { "read_receipts", "sealed_sender_indicators", "typing_indicators", "link_previews",
            "not_discoverable_by_phone_number", "prefer_contact_avatars", "display_badges_on_profile", "keep_muted_chats_archived",
            "has_set_my_stories_privacy", "has_viewed_onboarding_story", "stories_disabled", "has_seen_group_story_education_sheet",
            "has_completed_username_onboarding", "optimize_on_device_storage", "allow_sealed_sender_from_anyone",
            "allow_automatic_key_verification", "has_seen_admin_delete_education_dialog" })
            Assert.IsFalse(settings.GetProperty(field).GetBoolean(), field);
        foreach (string field in new[] { "story_view_receipts_enabled", "universal_expire_timer", "pin_reminders",
            "include_muted_chats_in_badge", "reaction_notifications", "notify_for_calls_if_muted", "notify_for_mentions_if_muted",
            "notify_for_replies_if_muted", "show_unread_reminders", "notify_when_contact_joins" })
            Assert.AreEqual(JsonValueKind.Null, settings.GetProperty(field).ValueKind, field);

        JsonElement custom = settings.GetProperty("custom_chat_colors").GetProperty("333");
        Assert.AreEqual(0xff123456U, custom.GetProperty("Solid").GetProperty("color").GetUInt32());
        JsonElement style = settings.GetProperty("default_chat_style");
        Assert.AreEqual(JsonValueKind.Null, style.GetProperty("wallpaper").ValueKind);
        Assert.AreEqual(custom.GetRawText(), style.GetProperty("bubble_color").GetProperty("Custom").GetRawText());
        Assert.IsTrue(style.GetProperty("dim_wallpaper_in_dark_mode").GetBoolean());

        JsonElement download = settings.GetProperty("auto_download_settings");
        Assert.AreEqual("Never", download.GetProperty("images").GetString());
        Assert.AreEqual("Never", download.GetProperty("audio").GetString());
        Assert.AreEqual("Wifi", download.GetProperty("video").GetString());
        Assert.AreEqual("WifiAndCellular", download.GetProperty("documents").GetString());
        Assert.IsTrue(download.GetProperty("auto_download_large_files").GetBoolean());
        JsonElement android = account.GetProperty("android_specific_settings");
        Assert.IsTrue(android.GetProperty("use_system_emoji").GetBoolean());
        Assert.IsFalse(android.GetProperty("screenshot_security").GetBoolean());
        Assert.AreEqual("Compact", android.GetProperty("navigation_bar_size").GetString());
        Assert.IsTrue(account.GetProperty("ios_specific_settings").GetProperty("is_system_call_log_enabled").GetBoolean());
    }

    /// <summary>Checks account validation using the corresponding upstream mutation.</summary>
    [TestMethod]
    [DynamicData(nameof(AccountCases))]
    public void AccountDataVariants(string name, Action<AccountData> modify, string? expected)
    {
        AccountData account = MakeAccount();
        modify(account);
        if (expected is not null)
        {
            BackupException error = Assert.ThrowsExactly<BackupException>(() => AccountDataRules.Parse(account), name);
            Assert.AreEqual(BackupError.BackupValidation, error.Error);
            StringAssert.Contains(error.Message, expected);
            return;
        }

        JsonElement data = JsonSerializer.SerializeToElement(AccountDataRules.Parse(account).Comparable);
        Assert.AreEqual(account.HasUsername, data.GetProperty("username").ValueKind != JsonValueKind.Null, name);
        Assert.AreEqual(account.BackupsSubscriberData is not null, data.GetProperty("backup_subscription").ValueKind != JsonValueKind.Null, name);
        Assert.AreEqual(account.IosSpecificSettings is not null, data.GetProperty("ios_specific_settings").ValueKind != JsonValueKind.Null, name);
        Assert.AreEqual(account.AndroidSpecificSettings is not null, data.GetProperty("android_specific_settings").ValueKind != JsonValueKind.Null, name);
        Assert.AreEqual(account.AvatarUrl, data.GetProperty("avatar_url").GetString(), name);
        JsonElement settings = data.GetProperty("account_settings");
        Assert.AreEqual(account.AccountSettings.OptimizeOnDeviceStorage, settings.GetProperty("optimize_on_device_storage").GetBoolean(), name);
        Assert.AreEqual(account.AccountSettings.UnreadBadgeType == Data.AccountSettings.Types.UnreadBadgeType.UnreadChats
            ? "UnreadChats" : "UnreadMessages", settings.GetProperty("unread_badge_type").GetString(), name);
    }

    /// <summary>Checks the account fixture's serialized values and the canonical custom color order.</summary>
    [TestMethod]
    public void ComparableAccountData()
    {
        AccountData account = MakeAccount();
        account.AccountSettings.CustomChatColors.Add(new ChatStyle.Types.CustomChatColor { Id = 12345, Solid = 0xffaa3377 });
        JsonElement first = JsonSerializer.SerializeToElement(AccountDataRules.Parse(account).Comparable);
        var saved = account.AccountSettings.CustomChatColors[0];
        account.AccountSettings.CustomChatColors.RemoveAt(0);
        account.AccountSettings.CustomChatColors.Add(saved);
        JsonElement second = JsonSerializer.SerializeToElement(AccountDataRules.Parse(account).Comparable);
        Assert.AreEqual(first.GetRawText(), second.GetRawText());
        var settings = first.GetProperty("account_settings");
        Assert.AreEqual("WithEverybody", settings.GetProperty("phone_number_sharing").GetString());
        Assert.AreEqual((ulong)BackupLevel.Paid, settings.GetProperty("backup_level").GetUInt64());
        Assert.AreEqual(42UL * 60000, settings.GetProperty("screen_lock_timeout").GetUInt64());
        CollectionAssert.AreEqual(new[] { "333", "12345" }, settings.GetProperty("custom_chat_colors").EnumerateObject()
            .Select(property => property.Name).ToArray());
        Assert.AreEqual(5UL, first.GetProperty("backup_subscription").GetProperty("subscription_id")
            .GetProperty("IosAppStoreOriginalTransactionId").GetUInt64());
        Assert.AreEqual("abc.123", first.GetProperty("username").GetProperty("username").GetString());
    }

    /// <summary>Checks the upstream URL syntax, authorization and path cases.</summary>
    [TestMethod]
    [DataRow("https://cdn.signal.org/profiles/abc", null)]
    [DataRow("http://cdn.signal.org/profiles/abc", null)]
    [DataRow("https://cdn.signal.org/profiles/abc?x=1", null)]
    [DataRow("", "does not start with")]
    [DataRow("https://cdn.signal.org/profiles/é", "contains non-ASCII")]
    [DataRow("profiles/abc", "does not start with")]
    [DataRow("/profiles/abc", "does not start with")]
    [DataRow("cdn.signal.org", "does not start with")]
    [DataRow("ftp://cdn.signal.org/profiles/abc", "does not start with")]
    [DataRow("ftp://cdn.signal.org/profiles/é", "does not start with")]
    [DataRow("HTTPS://cdn.signal.org/profiles/abc", "does not start with")]
    [DataRow("https://cdn.signal.org/profiles/../abc", "contains '../' or '/..'")]
    [DataRow("https://cdn.signal.org/a b", "is not a valid URL")]
    [DataRow("https:///profiles/abc", "is not a valid URL")]
    [DataRow("https://:443/profiles/abc", "has no host")]
    [DataRow("https://user@:443/profiles/abc", "has no host")]
    [DataRow("https://user@cdn.signal.org/profiles/abc", "has a user name or a port")]
    [DataRow("https://@cdn.signal.org/profiles/abc", "has a user name or a port")]
    [DataRow("https://user:pw@cdn.signal.org/profiles/abc", "has a user name or a port")]
    [DataRow("https://cdn.signal.org:443/profiles/abc", "has a user name or a port")]
    [DataRow("https://cdn.signal.org:99999/profiles/abc", "has a user name or a port")]
    [DataRow("https://cdn.signal.org:invalid/profiles/abc", "has a user name or a port")]
    [DataRow("https://cdn.signal.org:/profiles/abc", "has a user name or a port")]
    [DataRow("https://[::1]/profiles/abc", null)]
    [DataRow("https://[::1]:443/profiles/abc", "has a user name or a port")]
    [DataRow("https://cdn.signal.org", "has no path")]
    [DataRow("https://cdn.signal.org/", "has no path")]
    [DataRow("https://cdn.signal.org?x=1", "has no path")]
    [DataRow("https://cdn.signal.org/?x=1", "has no path")]
    public void AvatarUrl(string input, string? expected)
    {
        if (expected is null)
            AccountDataRules.CheckAvatarUrl(input);
        else
            StringAssert.Contains(Assert.ThrowsExactly<BackupException>(() => AccountDataRules.CheckAvatarUrl(input)).Message, expected);
    }

    internal static AccountData MakeAccount() => new()
    {
        ProfileKey = Bytes(0xaa, 32),
        Username = "abc.123",
        UsernameLink = new Data.UsernameLink { Color = Data.UsernameLink.Types.Color.Blue, Entropy = Bytes(12, 32), ServerId = Bytes(10, 16) },
        BackupsSubscriberData = new Data.IAPSubscriberData { SubscriberId = Bytes(55, 32), OriginalTransactionId = 5 },
        AccountSettings = new Data.AccountSettings
        {
            PhoneNumberSharingMode = Data.PhoneNumberSharingMode.Everybody,
            CustomChatColors = { new ChatStyle.Types.CustomChatColor { Id = 333, Solid = 0xff123456 } },
            DefaultChatStyle = new ChatStyle { CustomColorId = 333, DimWallpaperInDarkMode = true },
            BackupTier = (ulong)BackupLevel.Paid,
            AutoDownloadSettings = new Data.AutoDownloadSettings
            {
                Images = Download.Never, Audio = Download.Never, Video = Download.Wifi, Documents = Download.WifiAndCellular,
                AutoDownloadLargeFiles = true,
            },
            ScreenLockTimeoutMinutes = 42,
            DefaultSentMediaQuality = Data.SentMediaQuality.Standard,
            AppTheme = Data.AppTheme.System,
            CallsUseLessDataSetting = Data.CallsUseLessDataSetting.MobileDataOnly,
            UnreadBadgeType = Data.AccountSettings.Types.UnreadBadgeType.UnreadMessages,
        },
        AndroidSpecificSettings = MakeAndroidSettings(),
        IosSpecificSettings = new Data.IOSSpecificSettings { IsSystemCallLogEnabled = true },
        AvatarUrlPath = "profiles/avatarUrlPath",
        AvatarUrl = "https://cdn.signal.org/profiles/avatarUrl",
    };

    private static Data.AndroidSpecificSettings MakeAndroidSettings() => new()
    {
        UseSystemEmoji = true,
        NavigationBarSize = Data.AndroidSpecificSettings.Types.NavigationBarSize.Compact,
    };

    private static ByteString Bytes(byte value, int count) => ByteString.CopyFrom(Enumerable.Repeat(value, count).ToArray());
}
