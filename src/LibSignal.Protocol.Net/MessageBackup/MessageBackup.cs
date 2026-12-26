// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/lib.rs and rust/bridge/shared/src/message_backup.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;

namespace LibSignal.MessageBackup;

/// <summary>Reports the validation outcome of a Signal message backup.</summary>
public sealed class BackupValidationResult
{
    internal BackupValidationResult(BackupException? error, IReadOnlyList<UnknownBackupField> unknownFields)
    {
        Error = error;
        UnknownFields = unknownFields;
    }

    /// <summary>Gets whether validation completed successfully.</summary>
    public bool IsValid => Error is null;

    /// <summary>Gets the validation error, if any.</summary>
    public BackupException? Error { get; }

    /// <summary>Gets the protobuf fields or enumeration values unrecognized during validation.</summary>
    public IReadOnlyList<UnknownBackupField> UnknownFields { get; }
}

/// <summary>Validates Signal message backups for the specified purpose.</summary>
public static class MessageBackup
{
    /// <summary>Authenticates and validates an encrypted message backup.</summary>
    public static BackupValidationResult Validate(ReadOnlySpan<byte> container, MessageBackupKey key, BackupPurpose purpose)
    {
        try
        {
            using var frames = BackupContainer.Open(container, key);
            return ValidateUnencrypted(frames, purpose);
        }
        catch (BackupException error)
        {
            return new BackupValidationResult(error, error.UnknownFields);
        }
    }

    /// <summary>Authenticates and validates an encrypted backup from the current stream position to EOF. Leaves the stream open.</summary>
    public static BackupValidationResult Validate(Stream container, MessageBackupKey key, BackupPurpose purpose)
    {
        try
        {
            using var frames = BackupContainer.Open(container, key);
            return ValidateUnencrypted(frames, purpose);
        }
        catch (BackupException error)
        {
            return new BackupValidationResult(error, error.UnknownFields);
        }
    }

    /// <summary>Validates an unencrypted stream of length-delimited protobuf records. Leaves the stream open.</summary>
    public static BackupValidationResult ValidateUnencrypted(Stream frames, BackupPurpose purpose)
    {
        try
        {
            var (_, unknown) = ComparableBackup.ReadCore(frames, purpose, keepComparable: false);
            return new BackupValidationResult(null, unknown);
        }
        catch (BackupException error)
        {
            return new BackupValidationResult(error, error.UnknownFields);
        }
    }
}
