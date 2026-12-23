// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/usernames/src/username_links.rs, rust/usernames/src/constants.rs and rust/usernames/src/proto/username.proto (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using System.Text;
using Google.Protobuf;
using LibSignal.Crypto;

namespace LibSignal.Usernames;

/// <summary>The entropy and authenticated ciphertext stored for a username link.</summary>
public sealed class UsernameLink
{
    private static readonly UTF8Encoding Utf8 = new(false, true);
    private readonly byte[] entropy;
    private readonly byte[] encryptedUsername;

    /// <summary>The length of username link entropy in bytes.</summary>
    public const int EntropySize = 32;

    /// <summary>Wraps the link entropy and the encrypted username returned by the service.</summary>
    public UsernameLink(ReadOnlySpan<byte> entropy, ReadOnlySpan<byte> encryptedUsername)
    {
        if (entropy.Length != EntropySize)
            throw new ArgumentException("Expected 32 bytes of username link entropy.", nameof(entropy));
        this.entropy = entropy.ToArray();
        this.encryptedUsername = encryptedUsername.ToArray();
    }

    /// <summary>Returns a copy of the secret link entropy.</summary>
    public byte[] GetEntropy() => (byte[])entropy.Clone();

    /// <summary>Returns a copy of the ciphertext sent to the service.</summary>
    public byte[] GetEncryptedUsername() => (byte[])encryptedUsername.Clone();

    /// <summary>Encrypts a username with a fresh IV, optionally reusing the entropy of an existing link.</summary>
    public static UsernameLink Create(string username, ReadOnlySpan<byte> previousEntropy = default)
    {
        Span<byte> iv = stackalloc byte[16];
        RandomNumberGenerator.Fill(iv);
        return Create(username, previousEntropy.IsEmpty ? RandomNumberGenerator.GetBytes(EntropySize) : previousEntropy, iv);
    }

    /// <summary>Encrypts a username with the given entropy and a fresh 16-byte IV supplied by the caller.</summary>
    public static UsernameLink Create(string username, ReadOnlySpan<byte> entropy, ReadOnlySpan<byte> iv)
    {
        ArgumentNullException.ThrowIfNull(username);
        if (entropy.Length != EntropySize)
            throw new ArgumentException("Expected 32 bytes of username link entropy.", nameof(entropy));
        if (iv.Length != 16)
            throw new ArgumentException("Expected a 16-byte IV.", nameof(iv));

        int length = Utf8.GetByteCount(username);
        if (length >= 64)
            throw new ArgumentException("The username is too long to store in a link.", nameof(username));
        int padding = Math.Max(0, 48 - length);
        int encodedLength = (length == 0 ? 0 : 2 + length) + (padding == 0 ? 0 : 2 + padding);
        if (encodedLength >= 64)
            throw new ArgumentException("The username is too long to store in a link.", nameof(username));

        var plaintext = new byte[encodedLength];
        var output = new CodedOutputStream(plaintext);
        if (length != 0)
        {
            output.WriteTag(1, WireFormat.WireType.LengthDelimited);
            output.WriteString(username);
        }
        if (padding != 0)
        {
            output.WriteTag(2, WireFormat.WireType.LengthDelimited);
            output.WriteBytes(ByteString.CopyFrom(new byte[padding]));
        }

        Span<byte> aesKey = stackalloc byte[32];
        Span<byte> macKey = stackalloc byte[32];
        DeriveKeys(entropy, aesKey, macKey);
        try
        {
            byte[] ciphertext = Aes256Cbc.Encrypt(plaintext, aesKey, iv);
            var result = new byte[16 + ciphertext.Length + 32];
            iv.CopyTo(result);
            ciphertext.CopyTo(result, 16);
            HMACSHA256.HashData(macKey, result.AsSpan(0, 16 + ciphertext.Length), result.AsSpan(16 + ciphertext.Length));
            return new(entropy, result);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
            CryptographicOperations.ZeroMemory(aesKey);
            CryptographicOperations.ZeroMemory(macKey);
        }
    }

    /// <summary>Authenticates and decrypts the username link.</summary>
    public string Decrypt()
    {
        if (encryptedUsername.Length <= 48)
            throw new CryptographicException("Truncated username link ciphertext.");
        var payload = encryptedUsername.AsSpan(0, encryptedUsername.Length - 32);
        var mac = encryptedUsername.AsSpan(payload.Length);

        Span<byte> aesKey = stackalloc byte[32];
        Span<byte> macKey = stackalloc byte[32];
        DeriveKeys(entropy, aesKey, macKey);
        try
        {
            Span<byte> expected = stackalloc byte[32];
            HMACSHA256.HashData(macKey, payload, expected);
            if (!CryptographicOperations.FixedTimeEquals(mac, expected))
                throw new CryptographicException("Invalid username link authentication tag.");

            var plaintext = Aes256Cbc.Decrypt(payload[16..], aesKey, payload[..16]);
            try
            {
                return ParsePlaintext(plaintext);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(aesKey);
            CryptographicOperations.ZeroMemory(macKey);
        }
    }

    private static string ParsePlaintext(byte[] plaintext)
    {
        try
        {
            var input = new CodedInputStream(plaintext);
            string username = string.Empty;
            uint tag;
            while ((tag = input.ReadTag()) != 0)
            {
                switch (tag)
                {
                    case 10: username = Utf8.GetString(input.ReadBytes().Span); break;
                    case 18: _ = input.ReadBytes(); break;
                    default:
                        if (WireFormat.GetTagFieldNumber(tag) is 1 or 2)
                            throw new CryptographicException("Invalid username link field encoding.");
                        input.SkipLastField();
                        break;
                }
            }
            return username;
        }
        catch (Exception e) when (e is InvalidProtocolBufferException or DecoderFallbackException)
        {
            throw new CryptographicException("Invalid username link plaintext.", e);
        }
    }

    private static void DeriveKeys(ReadOnlySpan<byte> entropy, Span<byte> aesKey, Span<byte> macKey)
    {
        HKDF.DeriveKey(HashAlgorithmName.SHA256, entropy, aesKey, default, "Signal Username Link Encryption Key"u8);
        HKDF.DeriveKey(HashAlgorithmName.SHA256, entropy, macKey, default, "Signal Username Link Authentication Key"u8);
    }
}
