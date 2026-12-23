// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/crypto/ProfileCipher.java (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using LibSignal.Crypto;
using LibSignal.ZkGroup;

namespace LibSignal.Service.Crypto;

/// <summary>Encrypts and decrypts the legacy Signal profile fields.</summary>
public sealed class ProfileCipher
{
    /// <summary>The largest padded name length in bytes.</summary>
    public const int MaxPossibleNameLength = 257;

    /// <summary>The largest padded about field length in bytes.</summary>
    public const int MaxPossibleAboutLength = 512;

    /// <summary>The padded about emoji length in bytes.</summary>
    public const int EmojiPaddedLength = 32;

    /// <summary>The combined nonce and tag length.</summary>
    public const int EncryptionOverhead = Aes256Gcm.NonceSize + Aes256Gcm.TagSize;

    /// <summary>The encoded size of the payment address field.</summary>
    public const int PaymentsAddressBase64FieldSize = 776;

    /// <summary>The padded payment address size, including its length prefix.</summary>
    public const int PaymentsAddressContentSize = PaymentsAddressBase64FieldSize * 6 / 8 - EncryptionOverhead;

    private readonly ProfileKey key;

    /// <summary>Creates a cipher using the account's profile key.</summary>
    public ProfileCipher(ProfileKey key) => this.key = key ?? throw new ArgumentNullException(nameof(key));

    /// <summary>Zero-pads and encrypts a field, prefixing the nonce and suffixing the tag.</summary>
    public byte[] Encrypt(ReadOnlySpan<byte> input, int paddedLength)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(paddedLength, input.Length);
        var padded = new byte[paddedLength];
        input.CopyTo(padded);
        try
        {
            byte[] nonce = RandomNumberGenerator.GetBytes(Aes256Gcm.NonceSize);
            var (ciphertext, tag) = Aes256Gcm.Encrypt(padded, key.Serialize(), nonce);
            return [.. nonce, .. ciphertext, .. tag];
        }
        finally
        {
            CryptographicOperations.ZeroMemory(padded);
        }
    }

    /// <summary>Authenticates and decrypts a field, retaining its zero padding.</summary>
    public byte[] Decrypt(ReadOnlySpan<byte> input)
    {
        if (input.Length <= EncryptionOverhead)
            throw new CryptographicException("Encrypted profile field is too short.");
        return DecryptPayload(input, key);
    }

    internal static byte[] DecryptPayload(ReadOnlySpan<byte> input, ProfileKey key)
    {
        if (input.Length < EncryptionOverhead)
            throw new CryptographicException("Encrypted profile payload is too short.");
        return Aes256Gcm.Decrypt(input[Aes256Gcm.NonceSize..^Aes256Gcm.TagSize], key.Serialize(),
            input[..Aes256Gcm.NonceSize], input[^Aes256Gcm.TagSize..]);
    }

    /// <summary>Encrypts a UTF-8 field after zero-padding it to the given byte length.</summary>
    public byte[] EncryptString(string input, int paddedLength) => Encrypt(Encoding.UTF8.GetBytes(input), paddedLength);

    /// <summary>Decodes a UTF-8 field after removing trailing zero padding.</summary>
    public string DecryptString(ReadOnlySpan<byte> input)
    {
        ReadOnlySpan<byte> plaintext = Decrypt(input);
        return Encoding.UTF8.GetString(plaintext.TrimEnd((byte)0));
    }

    /// <summary>Encrypts a Boolean as a single byte.</summary>
    public byte[] EncryptBoolean(bool input) => Encrypt([input ? (byte)1 : (byte)0], 1);

    /// <summary>Decrypts an optional Boolean field.</summary>
    public bool? DecryptBoolean(byte[]? input) => input is null ? null : Decrypt(input)[0] != 0;

    /// <summary>Encrypts a field with a four-byte little-endian length and trailing zero padding.</summary>
    public byte[] EncryptWithLength(ReadOnlySpan<byte> input, int paddedLength)
    {
        byte[] content = new byte[checked(sizeof(int) + input.Length)];
        BinaryPrimitives.WriteInt32LittleEndian(content, input.Length);
        input.CopyTo(content.AsSpan(sizeof(int)));
        return Encrypt(content, paddedLength);
    }

    /// <summary>Decrypts a length-prefixed field and returns the indicated bytes.</summary>
    public byte[] DecryptWithLength(ReadOnlySpan<byte> input)
    {
        byte[] content = Decrypt(input);
        if (!BinaryPrimitives.TryReadInt32LittleEndian(content, out int length) ||
            length < 0 || length > content.Length - sizeof(int))
            throw new InvalidDataException("Invalid profile field length.");
        return content.AsSpan(sizeof(int), length).ToArray();
    }

    /// <summary>Encrypts a name into its UTF-8 size bucket.</summary>
    public byte[] EncryptName(string name) => EncryptString(name, GetTargetNameLength(name));

    /// <summary>Encrypts an about field into its UTF-8 size bucket.</summary>
    public byte[] EncryptAbout(string about) => EncryptString(about, GetTargetAboutLength(about));

    /// <summary>Encrypts an about emoji into the fixed size bucket.</summary>
    public byte[] EncryptEmoji(string emoji) => EncryptString(emoji, EmojiPaddedLength);

    /// <summary>Encrypts a serialized payment address into the fixed size bucket.</summary>
    public byte[] EncryptPaymentAddress(ReadOnlySpan<byte> address) => EncryptWithLength(address, PaymentsAddressContentSize);

    /// <summary>Checks an unidentified access verifier against this profile key.</summary>
    public bool VerifyUnidentifiedAccess(ReadOnlySpan<byte> verifier)
    {
        if (verifier.Length != 32)
            return false;
        Span<byte> zeros = stackalloc byte[32];
        zeros.Clear();
        return CryptographicOperations.FixedTimeEquals(verifier, HMACSHA256.HashData(key.DeriveAccessKey().AsSpan(), zeros));
    }

    /// <summary>Returns the target padding bucket for a profile name.</summary>
    public static int GetTargetNameLength(string name) => Encoding.UTF8.GetByteCount(name) <= 53 ? 53 : MaxPossibleNameLength;

    /// <summary>Returns the target padding bucket for an about field.</summary>
    public static int GetTargetAboutLength(string about) => Encoding.UTF8.GetByteCount(about) switch
    {
        <= 128 => 128,
        < 254 => 254,
        _ => MaxPossibleAboutLength
    };
}
