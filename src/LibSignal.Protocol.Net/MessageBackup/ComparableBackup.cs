// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/lib.rs, rust/message-backup/src/backup.rs,
// and rust/message-backup/src/backup/serialize.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using LibSignal.MessageBackup.Backup;

namespace LibSignal.MessageBackup;

/// <summary>Holds the canonical JSON and unknown field diagnostics for a comparable backup.</summary>
public sealed class ComparableBackup
{
    private ComparableBackup(string json, IReadOnlyList<UnknownBackupField> unknownFields)
    {
        Json = json;
        UnknownFields = unknownFields;
    }

    /// <summary>Gets the canonical JSON used to compare the contents of backups.</summary>
    public string Json { get; }

    /// <summary>Gets protobuf fields and enumeration values that are absent from the canonical JSON.</summary>
    public IReadOnlyList<UnknownBackupField> UnknownFields { get; }

    /// <summary>Validates an unencrypted backup stream and produces its canonical JSON. Leaves the source open.</summary>
    public static ComparableBackup Read(Stream source, BackupPurpose purpose)
    {
        var (json, unknown) = ReadCore(source, purpose, keepComparable: true);
        return new ComparableBackup(json!, unknown);
    }

    internal static (string? Json, IReadOnlyList<UnknownBackupField> Unknown) ReadCore(
        Stream source, BackupPurpose purpose, bool keepComparable)
    {
        ArgumentNullException.ThrowIfNull(source);
        if (!Enum.IsDefined(purpose))
            throw new ArgumentOutOfRangeException(nameof(purpose));

        var header = BackupFrames.ReadHeader(source);
        var unknown = new List<UnknownBackupField>(UnknownBackupField.Collect(header, 0));
        int headerUnknownCount = unknown.Count;
        bool readAllFrames = false;
        try
        {
            var backup = new BackupState(header, purpose, keepComparable);
            ulong frameIndex = 0;
            foreach (var frame in BackupFrames.ReadFrames(source))
            {
                unknown.AddRange(UnknownBackupField.Collect(frame, ++frameIndex));
                backup.Add(frame);
            }

            readAllFrames = true;
            return (backup.Complete(), unknown.AsReadOnly());
        }
        catch (BackupException error)
        {
            if (!readAllFrames)
                unknown.RemoveRange(headerUnknownCount, unknown.Count - headerUnknownCount);
            error.UnknownFields = unknown.AsReadOnly();
            throw;
        }
    }
}
