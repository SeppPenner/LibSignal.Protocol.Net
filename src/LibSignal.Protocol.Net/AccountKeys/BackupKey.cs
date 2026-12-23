// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/account-keys/src/backup.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using System.Text;
using LibSignal.Core;

namespace LibSignal.AccountKeys;

/// <summary>A version-one root key for Signal backups and their media.</summary>
public sealed class BackupKey
{
    private readonly byte[] key;

    /// <summary>The length of the raw backup key in bytes.</summary>
    public const int Length = 32;

    /// <summary>The length of a backup ID in bytes.</summary>
    public const int BackupIdLength = 16;

    /// <summary>The length of a media ID in bytes.</summary>
    public const int MediaIdLength = 15;

    /// <summary>Wraps a raw 32-byte backup key.</summary>
    public BackupKey(ReadOnlySpan<byte> key)
    {
        if (key.Length != Length)
            throw new ArgumentException("Expected a 32-byte backup key.", nameof(key));
        this.key = key.ToArray();
    }

    /// <summary>Returns a copy of the raw backup key.</summary>
    public byte[] Serialize() => (byte[])key.Clone();

    /// <summary>Derives the backup ID associated with an account identifier.</summary>
    public byte[] DeriveBackupId(Aci aci) => Derive(BackupIdLength, "20241024_SIGNAL_BACKUP_ID:"u8, aci.ToBinary());

    /// <summary>Derives the Curve25519 private key associated with an account identifier.</summary>
    public PrivateKey DeriveEcKey(Aci aci)
    {
        byte[] bytes = Derive(32, "20241024_SIGNAL_BACKUP_ID_KEYPAIR:"u8, aci.ToBinary());
        try
        {
            return PrivateKey.Deserialize(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <summary>Derives the key used for local backup metadata.</summary>
    public byte[] DeriveLocalBackupMetadataKey() => Derive(32, "20241011_SIGNAL_LOCAL_BACKUP_METADATA_KEY"u8);

    /// <summary>Derives the identifier for a named media item.</summary>
    public byte[] DeriveMediaId(string mediaName) =>
        Derive(MediaIdLength, "20241007_SIGNAL_BACKUP_MEDIA_ID:"u8, Encoding.UTF8.GetBytes(mediaName));

    /// <summary>Derives 64 bytes of media encryption key material.</summary>
    public byte[] DeriveMediaEncryptionKeyData(ReadOnlySpan<byte> mediaId) =>
        DeriveMediaKeyData("20241007_SIGNAL_BACKUP_ENCRYPT_MEDIA:"u8, mediaId);

    /// <summary>Derives 64 bytes of thumbnail transit encryption key material.</summary>
    public byte[] DeriveThumbnailTransitEncryptionKeyData(ReadOnlySpan<byte> mediaId) =>
        DeriveMediaKeyData("20241030_SIGNAL_BACKUP_ENCRYPT_THUMBNAIL:"u8, mediaId);

    /// <summary>Derives the password protecting a backup forward secrecy token.</summary>
    public byte[] DeriveForwardSecrecyPassword(ReadOnlySpan<byte> salt) =>
        Derive(32, "Signal Message Backup 20250627:SVR PIN"u8, salt: salt);

    /// <summary>Derives the cipher and authentication keys for a backup forward secrecy token.</summary>
    public (byte[] CipherKey, byte[] HmacKey) DeriveForwardSecrecyEncryptionKey(ReadOnlySpan<byte> salt)
    {
        var bytes = Derive(64, "Signal Message Backup 20250627:BackupForwardSecrecyToken Encryption Key"u8, salt: salt);
        var result = (bytes[..32], bytes[32..]);
        CryptographicOperations.ZeroMemory(bytes);
        return result;
    }

    private byte[] DeriveMediaKeyData(ReadOnlySpan<byte> label, ReadOnlySpan<byte> mediaId)
    {
        if (mediaId.Length != MediaIdLength)
            throw new ArgumentException("Expected a 15-byte media ID.", nameof(mediaId));
        return Derive(64, label, mediaId);
    }

    private byte[] Derive(int length, ReadOnlySpan<byte> label, ReadOnlySpan<byte> context = default, ReadOnlySpan<byte> salt = default)
    {
        var result = new byte[length];
        if (context.IsEmpty)
            HKDF.DeriveKey(HashAlgorithmName.SHA256, key, result, salt, label);
        else
            HKDF.DeriveKey(HashAlgorithmName.SHA256, key, result, salt, [.. label, .. context]);
        return result;
    }
}
