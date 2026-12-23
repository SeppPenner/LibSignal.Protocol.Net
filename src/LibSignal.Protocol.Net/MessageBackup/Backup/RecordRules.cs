// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup.rs, rust/message-backup/src/backup/time.rs, and
// rust/message-backup/src/backup/serialize.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Globalization;
using System.Reflection;
using System.Runtime.CompilerServices;
using Google.Protobuf;
using Google.Protobuf.Reflection;
using LibSignal.MessageBackup.Proto;

namespace LibSignal.MessageBackup.Backup;

internal static class RecordRules
{
    internal static BackupException Error(string message) => new(BackupError.BackupValidation, message);

    internal static T WithContext<T>(string prefix, Func<T> validate)
    {
        try
        {
            return validate();
        }
        catch (BackupException error) when (error.Error == BackupError.BackupValidation)
        {
            throw new BackupException(error.Error, prefix + error.Message, error);
        }
    }

    internal static string Hex(ByteString bytes) => Convert.ToHexStringLower(bytes.Span);

    internal static Guid Uuid(ByteString bytes) => new(bytes.Span, bigEndian: true);

    internal static string EnumName<T>(T value, T fallback = default) where T : struct, Enum =>
        OriginalName(value) ?? OriginalName(fallback)!;

    private static string? OriginalName<T>(T value) where T : struct, Enum =>
        typeof(T).GetField(value.ToString())?.GetCustomAttribute<OriginalNameAttribute>()?.Name;

    internal static ulong Timestamp(ulong milliseconds, string field, [CallerFilePath] string file = "", [CallerLineNumber] int line = 0)
    {
        const ulong maximumMillis = 8_640_000_000_000_000;
        if (milliseconds > maximumMillis)
            throw Error($"Timestamp {milliseconds} for '{field}' was too far in the future");
        TimestampWarnings.Report(milliseconds, field, file, line);
        return milliseconds;
    }

    internal static object Header(BackupInfo info, BackupPurpose purpose)
    {
        if (info.MediaRootBackupKey.Length != 32)
            throw Error($"BackupInfo error: invalid mediaRootBackupKey (expected 32 bytes, got {info.MediaRootBackupKey.Length})");
        WithContext("BackupInfo error: ", () => Timestamp(info.BackupTimeMs, "BackupInfo.backupTimeMs"));
        return new
        {
            version = info.Version,
            media_root_backup_key = Hex(info.MediaRootBackupKey),
            first_app_version = info.FirstAppVersion,
            purpose = purpose.ToString(),
        };
    }

    internal static string UnknownFieldsDescription(IMessage message) =>
        UnknownBackupField.HasOwnFields(message) ? "unknown fields" : "no unknown fields";

    internal static string Display(float number)
    {
        if (float.IsPositiveInfinity(number))
            return "inf";
        if (float.IsNegativeInfinity(number))
            return "-inf";
        return number.ToString(CultureInfo.InvariantCulture);
    }
}
