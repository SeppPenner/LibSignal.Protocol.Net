// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup.rs (libsignal v0.110.0).

#nullable enable

namespace LibSignal.MessageBackup;

/// <summary>Specifies the intended use of a Signal message backup.</summary>
public enum BackupPurpose : byte
{
    /// <summary>The backup is intended for immediate transfer to another device.</summary>
    DeviceTransfer = 0,

    /// <summary>The backup is intended for remote storage and later restoration.</summary>
    RemoteBackup = 1,

    /// <summary>The backup is intended for human-readable export.</summary>
    TakeoutExport = 2,
}
