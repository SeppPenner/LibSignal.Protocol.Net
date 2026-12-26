// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup/account_data.rs and rust/core/src/uri.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using LibSignal.MessageBackup.Proto;
using LibSignal.Usernames;
using LibSignal.ZkGroup;
using static LibSignal.MessageBackup.Backup.RecordRules;
using Data = LibSignal.MessageBackup.Proto.AccountData.Types;

namespace LibSignal.MessageBackup.Backup;

internal sealed class AccountDataRules
{
    private AccountDataRules(object comparable, IReadOnlyDictionary<ulong, object> colors)
    {
        Comparable = comparable;
        Colors = colors;
    }

    internal object Comparable { get; }
    internal IReadOnlyDictionary<ulong, object> Colors { get; }

    internal static AccountDataRules Parse(AccountData account) =>
        WithContext("AccountData error: ", () => ParseAccount(account));

    private static AccountDataRules ParseAccount(AccountData account)
    {
        if (account.ProfileKey.Length != 32)
            throw Error("profile key was invalid");

        var username = ParseUsername(account);
        var settings = account.AccountSettings ?? throw Error("no account settings found");
        var (settingsJson, colors) = Settings(settings);
        var donation = Donation(account.DonationSubscriberData);
        var subscription = Subscription(account.BackupsSubscriberData);
        var android = account.AndroidSpecificSettings is { } androidSettings ? Android(androidSettings) : null;
        var ios = account.IosSpecificSettings is { } iosSettings
            ? new { is_system_call_log_enabled = iosSettings.IsSystemCallLogEnabled } : null;
        if (account.AvatarUrl.Length != 0)
            CheckAvatarUrl(account.AvatarUrl);

        return new AccountDataRules(new
        {
            profile_key = Hex(account.ProfileKey),
            username,
            given_name = account.GivenName,
            family_name = account.FamilyName,
            account_settings = settingsJson,
            avatar_url_path = account.AvatarUrlPath,
            avatar_url = account.AvatarUrl,
            donation_subscription = donation,
            backup_subscription = subscription,
            svr_pin = account.SvrPin,
            android_specific_settings = android,
            ios_specific_settings = ios,
            bio_text = account.BioText,
            bio_emoji = account.BioEmoji,
        }, colors);
    }

    private static object? ParseUsername(AccountData account)
    {
        if (!account.HasUsername)
        {
            if (account.UsernameLink is not null)
                throw Error("username link is present without username");
            return null;
        }

        Username username;
        try
        {
            username = Username.Parse(account.Username);
        }
        catch (UsernameFormatException error)
        {
            throw new BackupException(BackupError.BackupValidation, "invalid username", error);
        }

        object? link = null;
        if (account.UsernameLink is { } input)
        {
            if (input.Entropy.Length != 32)
                throw Error($"username entropy should have been 32 bytes but was {input.Entropy.Length}");
            if (input.ServerId.Length != 16)
                throw Error($"username server ID should be a UUID but was {input.ServerId.Length} bytes");
            link = new { color = EnumName(input.Color), entropy = Hex(input.Entropy), server_id = Uuid(input.ServerId) };
        }
        return new { username = username.ToString(), link };
    }

    private static object? Donation(Data.SubscriberData? input)
    {
        if (input is null)
            return null;
        if (input.SubscriberId.Length != 32)
            throw Error($"donation subscription: subscriber ID should have 32 bytes but had {input.SubscriberId.Length}");
        if (input.CurrencyCode.Length == 0)
            throw Error("donation subscription: subscriber ID was present but not the currency code");
        return new { subscriber_id = Hex(input.SubscriberId), currency_code = input.CurrencyCode, manually_canceled = input.ManuallyCancelled };
    }

    private static object? Subscription(Data.IAPSubscriberData? input)
    {
        if (input is null)
            return null;
        if (input.SubscriberId.Length != 32)
            throw Error($"backups subscription: subscriber ID should have 32 bytes but had {input.SubscriberId.Length}");
        object subscriptionId = input.IapSubscriptionIdCase switch
        {
            Data.IAPSubscriberData.IapSubscriptionIdOneofCase.PurchaseToken when input.PurchaseToken.Length != 0 =>
                new { PlayStorePurchaseToken = input.PurchaseToken },
            Data.IAPSubscriberData.IapSubscriptionIdOneofCase.OriginalTransactionId =>
                new { IosAppStoreOriginalTransactionId = input.OriginalTransactionId },
            _ => throw Error("backups subscription: missing IAP subscription ID"),
        };
        return new { subscriber_id = Hex(input.SubscriberId), subscription_id = subscriptionId };
    }

    private static (object Settings, IReadOnlyDictionary<ulong, object> Colors) Settings(Data.AccountSettings input)
    {
        string phoneSharing = input.PhoneNumberSharingMode switch
        {
            Data.PhoneNumberSharingMode.Everybody => "WithEverybody",
            Data.PhoneNumberSharingMode.Nobody => "WithNobody",
            _ => throw Error("account settings phone number sharing mode is UNKNOWN"),
        };
        var colors = WithContext("chat style: ", () => ChatStyleRules.CustomColors(input.CustomChatColors));
        var defaultStyle = input.DefaultChatStyle is { } style ? WithContext("chat style: ", () => ChatStyleRules.Style(style, colors)) : null;

        BackupLevel? backupLevel = input.HasBackupTier ? input.BackupTier switch
        {
            (ulong)BackupLevel.Free => BackupLevel.Free,
            (ulong)BackupLevel.Paid => BackupLevel.Paid,
            _ => throw Error($"unknown backup tier value: {input.BackupTier}"),
        } : null;
        if (input.OptimizeOnDeviceStorage && backupLevel != BackupLevel.Paid)
            throw Error("optimize on device storage is enabled without paid tier");

        var autoDownload = input.AutoDownloadSettings is { } auto ? AutoDownload(auto) : null;
        var mediaQuality = Nonzero(input.DefaultSentMediaQuality, "default sent media quality");
        var appTheme = Nonzero(input.AppTheme, "app theme");
        var dataSetting = Nonzero(input.CallsUseLessDataSetting, "calls use less data setting");
        return (new
        {
            phone_number_sharing = phoneSharing,
            read_receipts = input.ReadReceipts,
            sealed_sender_indicators = input.SealedSenderIndicators,
            typing_indicators = input.TypingIndicators,
            link_previews = input.LinkPreviews,
            not_discoverable_by_phone_number = input.NotDiscoverableByPhoneNumber,
            prefer_contact_avatars = input.PreferContactAvatars,
            display_badges_on_profile = input.DisplayBadgesOnProfile,
            keep_muted_chats_archived = input.KeepMutedChatsArchived,
            has_set_my_stories_privacy = input.HasSetMyStoriesPrivacy,
            has_viewed_onboarding_story = input.HasViewedOnboardingStory,
            stories_disabled = input.StoriesDisabled,
            story_view_receipts_enabled = input.HasStoryViewReceiptsEnabled ? input.StoryViewReceiptsEnabled : (bool?)null,
            has_seen_group_story_education_sheet = input.HasSeenGroupStoryEducationSheet,
            has_completed_username_onboarding = input.HasCompletedUsernameOnboarding,
            universal_expire_timer = input.UniversalExpireTimerSeconds != 0 ? 1000UL * input.UniversalExpireTimerSeconds : (ulong?)null,
            preferred_reaction_emoji = input.PreferredReactionEmoji,
            default_chat_style = defaultStyle,
            custom_chat_colors = colors,
            optimize_on_device_storage = input.OptimizeOnDeviceStorage,
            backup_level = (ulong?)backupLevel,
            default_sent_media_quality = mediaQuality,
            auto_download_settings = autoDownload,
            screen_lock_timeout = input.HasScreenLockTimeoutMinutes ? 60000UL * input.ScreenLockTimeoutMinutes : (ulong?)null,
            pin_reminders = input.HasPinReminders ? input.PinReminders : (bool?)null,
            app_theme = appTheme,
            calls_use_less_data_setting = dataSetting,
            allow_sealed_sender_from_anyone = input.AllowSealedSenderFromAnyone,
            allow_automatic_key_verification = input.AllowAutomaticKeyVerification,
            has_seen_admin_delete_education_dialog = input.HasSeenAdminDeleteEducationDialog,
            unread_badge_type = input.UnreadBadgeType == Data.AccountSettings.Types.UnreadBadgeType.UnreadChats ? "UnreadChats" : "UnreadMessages",
            include_muted_chats_in_badge = input.HasIncludeMutedChatsInBadge ? input.IncludeMutedChatsInBadge : (bool?)null,
            reaction_notifications = input.HasReactionNotifications ? input.ReactionNotifications : (bool?)null,
            notify_for_calls_if_muted = input.HasNotifyForCallsIfMuted ? input.NotifyForCallsIfMuted : (bool?)null,
            notify_for_mentions_if_muted = input.HasNotifyForMentionsIfMuted ? input.NotifyForMentionsIfMuted : (bool?)null,
            notify_for_replies_if_muted = input.HasNotifyForRepliesIfMuted ? input.NotifyForRepliesIfMuted : (bool?)null,
            show_unread_reminders = input.HasShowUnreadReminders ? input.ShowUnreadReminders : (bool?)null,
            notify_when_contact_joins = input.HasNotifyWhenContactJoins ? input.NotifyWhenContactJoins : (bool?)null,
        }, colors);
    }

    private static object Android(Data.AndroidSpecificSettings input) => new
    {
        use_system_emoji = input.UseSystemEmoji,
        screenshot_security = input.ScreenshotSecurity,
        navigation_bar_size = Nonzero(input.NavigationBarSize, "navigation bar size in Android specific settings"),
    };

    private static object AutoDownload(Data.AutoDownloadSettings input) => new
    {
        images = Nonzero(input.Images, "auto download option"),
        audio = Nonzero(input.Audio, "auto download option"),
        video = Nonzero(input.Video, "auto download option"),
        documents = Nonzero(input.Documents, "auto download option"),
        auto_download_large_files = input.AutoDownloadLargeFiles,
    };

    private static string Nonzero<T>(T value, string field) where T : struct, Enum =>
        !EqualityComparer<T>.Default.Equals(value, default) && Enum.IsDefined(value)
            ? value.ToString() : throw Error($"{field} is UNKNOWN");

    internal static void CheckAvatarUrl(string url)
    {
        if (!url.StartsWith("http://", StringComparison.Ordinal) && !url.StartsWith("https://", StringComparison.Ordinal))
            throw Error("avatar URL does not start with http:// or https://");
        if (!url.All(char.IsAscii))
            throw Error("avatar URL contains non-ASCII characters");
        string decoded = Uri.UnescapeDataString(url);
        if (decoded.Contains("../", StringComparison.Ordinal) || decoded.Contains("/..", StringComparison.Ordinal))
            throw Error("avatar URL contains '../' or '/..', maybe percent-encoded");
        if (url.Any(character => char.IsControl(character) || character is ' ' or '\\'))
            throw Error("avatar URL is not a valid URL");

        var authorityAndPath = url.AsSpan(url.IndexOf("://", StringComparison.Ordinal) + 3);
        int authorityEnd = authorityAndPath.IndexOfAny('/', '?', '#');
        var authority = authorityEnd >= 0 ? authorityAndPath[..authorityEnd] : authorityAndPath;
        int userInfoEnd = authority.LastIndexOf('@');
        var hostAndPort = authority[(userInfoEnd + 1)..];
        if (!hostAndPort.IsEmpty && hostAndPort[0] == ':')
            throw Error("avatar URL has no host");
        // The Rust URI parser accepts a raw port string even when the port is out of range.
        int hostEnd = authority.IndexOf(':');
        if (authority.StartsWith("["))
        {
            int closingBracket = authority.IndexOf(']');
            hostEnd = closingBracket >= 0 && closingBracket + 1 < authority.Length ? closingBracket + 1 : -1;
        }
        if (authority.Contains('@') || hostEnd >= 0)
            throw Error("avatar URL has a user name or a port");
        if (!Uri.TryCreate(url, UriKind.Absolute, out _))
            throw Error("avatar URL is not a valid URL");
        var path = authorityEnd < 0 ? ReadOnlySpan<char>.Empty : authorityAndPath[authorityEnd..];
        int pathEnd = path.IndexOfAny('?', '#');
        if (pathEnd >= 0)
            path = path[..pathEnd];
        if (path.IsEmpty || path.SequenceEqual("/"))
            throw Error("avatar URL has no path");
    }
}
