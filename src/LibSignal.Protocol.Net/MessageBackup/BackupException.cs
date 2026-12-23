// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/lib.rs and rust/message-backup/src/frame.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;

namespace LibSignal.MessageBackup;

/// <summary>The stage of reading a backup that returned an error.</summary>
public enum BackupError
{
    /// <summary>The backup frames could not be read.</summary>
    Parse,

    /// <summary>The backup did not contain a header frame.</summary>
    NoFrames,

    /// <summary>A frame could not be decoded as protobuf.</summary>
    InvalidProtobuf,

    /// <summary>The encrypted payload failed HMAC verification.</summary>
    InvalidHmac,

    /// <summary>Required unencrypted metadata is missing.</summary>
    MissingMetadataField,

    /// <summary>Unencrypted metadata has a field of an invalid length.</summary>
    InvalidMetadataFieldLength,

    /// <summary>Unencrypted metadata has more than two forward secrecy pairs.</summary>
    TooManyForwardSecrecyPairs,

    /// <summary>A decoded frame failed validation.</summary>
    BackupValidation,

    /// <summary>The complete sequence of frames failed validation.</summary>
    BackupCompletion,
}

/// <summary>Reports a failure while reading or validating a message backup.</summary>
public sealed class BackupException : Exception
{
    internal BackupException(BackupError error, string message, Exception? inner = null) : base(message, inner) =>
        Error = error;

    /// <summary>The stage that reported the failure.</summary>
    public BackupError Error { get; }

    /// <summary>Unknown field diagnostics available when this failure was reported.</summary>
    public IReadOnlyList<UnknownBackupField> UnknownFields { get; internal set; } = Array.Empty<UnknownBackupField>();
}
