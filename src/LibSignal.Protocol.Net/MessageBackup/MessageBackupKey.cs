// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/key.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using LibSignal.AccountKeys;
using LibSignal.Core;

namespace LibSignal.MessageBackup;

/// <summary>Authentication and encryption keys for a message backup container.</summary>
public sealed class MessageBackupKey
{
    private readonly byte[] hmacKey;
    private readonly byte[] aesKey;

    /// <summary>The length of each component key in bytes.</summary>
    public const int ComponentLength = 32;

    /// <summary>The length of a forward secrecy token in bytes.</summary>
    public const int ForwardSecrecyTokenLength = 32;

    /// <summary>Creates a key from its raw HMAC and AES components.</summary>
    public MessageBackupKey(ReadOnlySpan<byte> hmacKey, ReadOnlySpan<byte> aesKey)
    {
        if (hmacKey.Length != ComponentLength)
            throw new ArgumentException("Expected a 32-byte HMAC key.", nameof(hmacKey));
        if (aesKey.Length != ComponentLength)
            throw new ArgumentException("Expected a 32-byte AES key.", nameof(aesKey));
        this.hmacKey = hmacKey.ToArray();
        this.aesKey = aesKey.ToArray();
    }

    /// <summary>Returns a copy of the HMAC-SHA256 key.</summary>
    public byte[] HmacKey => (byte[])hmacKey.Clone();

    /// <summary>Returns a copy of the AES-256-CBC key.</summary>
    public byte[] AesKey => (byte[])aesKey.Clone();

    internal ReadOnlySpan<byte> HmacKeyBytes => hmacKey;
    internal ReadOnlySpan<byte> AesKeyBytes => aesKey;

    /// <summary>Derives a backup container key for the account identified by <paramref name="aci"/>.</summary>
    public static MessageBackupKey Derive(AccountEntropyPool entropy, Aci aci, ReadOnlySpan<byte> forwardSecrecyToken = default)
    {
        ArgumentNullException.ThrowIfNull(entropy);
        var root = entropy.DeriveBackupKey();
        return Derive(root, root.DeriveBackupId(aci), forwardSecrecyToken);
    }

    /// <summary>Derives a backup container key from a version-one backup root key and backup ID.</summary>
    public static MessageBackupKey Derive(BackupKey backupKey, ReadOnlySpan<byte> backupId, ReadOnlySpan<byte> forwardSecrecyToken = default)
    {
        ArgumentNullException.ThrowIfNull(backupKey);
        if (backupId.Length != BackupKey.BackupIdLength)
            throw new ArgumentException("Expected a 16-byte backup ID.", nameof(backupId));
        if (forwardSecrecyToken.Length is not (0 or ForwardSecrecyTokenLength))
            throw new ArgumentException("Expected a 32-byte forward secrecy token.", nameof(forwardSecrecyToken));

        var label = forwardSecrecyToken.IsEmpty
            ? "20241007_SIGNAL_BACKUP_ENCRYPT_MESSAGE_BACKUP:"u8
            : "20250708_SIGNAL_BACKUP_ENCRYPT_MESSAGE_BACKUP:"u8;
        var root = backupKey.Serialize();
        Span<byte> components = stackalloc byte[ComponentLength * 2];
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, root, components, forwardSecrecyToken, [.. label, .. backupId]);
            return new MessageBackupKey(components[..ComponentLength], components[ComponentLength..]);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(root);
            CryptographicOperations.ZeroMemory(components);
        }
    }
}
