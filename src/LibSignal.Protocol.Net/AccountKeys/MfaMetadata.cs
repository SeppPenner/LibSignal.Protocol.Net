// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/account-keys/src/mfa_metadata.rs and rust/account-keys/src/proto/mfa_metadata.proto (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using System.Text;
using Google.Protobuf;

namespace LibSignal.AccountKeys;

/// <summary>A caller-owned name and creation time attached to an MFA key.</summary>
public sealed class MfaMetadata
{
    internal static readonly UTF8Encoding Utf8 = new(false, true);

    /// <summary>The maximum UTF-8 byte length of a key name.</summary>
    public const int MaximumNameLength = 98;

    /// <summary>Creates metadata with a UTF-8 name and a Unix timestamp in milliseconds.</summary>
    public MfaMetadata(string name, ulong createdAtMilliseconds)
    {
        ArgumentNullException.ThrowIfNull(name);
        if (name.Contains('\0') || Utf8.GetByteCount(name) > MaximumNameLength)
            throw new ArgumentException("The name must fit in 98 UTF-8 bytes and contain no null character.", nameof(name));
        Name = name;
        CreatedAtMilliseconds = createdAtMilliseconds;
    }

    /// <summary>The key name.</summary>
    public string Name { get; }

    /// <summary>The creation time in Unix epoch milliseconds.</summary>
    public ulong CreatedAtMilliseconds { get; }

    /// <summary>Encrypts metadata with a fresh IV, storing the timestamp in whole seconds.</summary>
    public EncryptedMfaMetadata Encrypt(SvrKey key) => Encrypt(key, RandomNumberGenerator.GetBytes(16));

    internal EncryptedMfaMetadata Encrypt(SvrKey key, ReadOnlySpan<byte> iv)
    {
        var padded = new byte[EncryptedMfaMetadata.PaddedLength];
        var output = new CodedOutputStream(padded);
        ulong seconds = CreatedAtMilliseconds / 1000;
        if (seconds != 0)
        {
            output.WriteTag(1, WireFormat.WireType.Varint);
            output.WriteUInt64(seconds);
        }
        if (Name.Length != 0)
        {
            output.WriteTag(2, WireFormat.WireType.LengthDelimited);
            output.WriteString(Name);
        }
        int padding = output.SpaceLeft;
        padded.AsSpan(padded.Length - padding).Fill((byte)padding);

        var (cipherKey, hmacKey) = key.DeriveMfaMetadataKeys();
        try
        {
            var bytes = new byte[EncryptedMfaMetadata.Length];
            iv.CopyTo(bytes);
            using var aes = Aes.Create();
            aes.Key = cipherKey;
            aes.EncryptCbc(padded, iv, bytes.AsSpan(16, padded.Length), PaddingMode.None);
            HMACSHA256.HashData(hmacKey, bytes.AsSpan(0, 16 + padded.Length), bytes.AsSpan(16 + padded.Length));
            return new(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(padded);
            CryptographicOperations.ZeroMemory(cipherKey);
            CryptographicOperations.ZeroMemory(hmacKey);
        }
    }
}

/// <summary>Fixed-length encrypted metadata attached to an MFA key.</summary>
public sealed class EncryptedMfaMetadata
{
    private readonly byte[] bytes;
    internal const int PaddedLength = 112;

    /// <summary>The length of the encrypted metadata, including IV and MAC.</summary>
    public const int Length = 160;

    /// <summary>Reads a 160-byte encrypted metadata value.</summary>
    public EncryptedMfaMetadata(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != Length)
            throw new ArgumentException("Expected 160 bytes of encrypted MFA metadata.", nameof(bytes));
        this.bytes = bytes.ToArray();
    }

    /// <summary>Returns the encrypted metadata as bytes for storage.</summary>
    public byte[] Serialize() => (byte[])bytes.Clone();

    /// <summary>Authenticates and decrypts metadata using the account's SVR key.</summary>
    public MfaMetadata Decrypt(SvrKey key)
    {
        var (cipherKey, hmacKey) = key.DeriveMfaMetadataKeys();
        var padded = new byte[PaddedLength];
        try
        {
            Span<byte> expectedMac = stackalloc byte[32];
            HMACSHA256.HashData(hmacKey, bytes.AsSpan(0, 16 + PaddedLength), expectedMac);
            if (!CryptographicOperations.FixedTimeEquals(expectedMac, bytes.AsSpan(16 + PaddedLength)))
                throw new CryptographicException("Invalid MFA metadata authentication tag.");

            using var aes = Aes.Create();
            aes.Key = cipherKey;
            aes.DecryptCbc(bytes.AsSpan(16, PaddedLength), bytes.AsSpan(0, 16), padded, PaddingMode.None);
            int padding = padded[^1];
            if (padding is < 1 or > PaddedLength || padded.AsSpan(PaddedLength - padding).ContainsAnyExcept((byte)padding))
                throw new CryptographicException("Invalid MFA metadata padding.");
            return Parse(padded, PaddedLength - padding);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(padded);
            CryptographicOperations.ZeroMemory(cipherKey);
            CryptographicOperations.ZeroMemory(hmacKey);
        }
    }

    private static MfaMetadata Parse(byte[] bytes, int length)
    {
        try
        {
            var input = new CodedInputStream(bytes, 0, length);
            string name = string.Empty;
            ulong seconds = 0;
            uint tag;
            while ((tag = input.ReadTag()) != 0)
            {
                switch (tag)
                {
                    case 8: seconds = input.ReadUInt64(); break;
                    case 18: name = MfaMetadata.Utf8.GetString(input.ReadBytes().Span); break;
                    default: input.SkipLastField(); break;
                }
            }

            return new(name, checked(seconds * 1000));
        }
        catch (Exception e) when (e is InvalidProtocolBufferException or ArgumentException or OverflowException)
        {
            throw new CryptographicException("Invalid MFA metadata plaintext.", e);
        }
    }
}
