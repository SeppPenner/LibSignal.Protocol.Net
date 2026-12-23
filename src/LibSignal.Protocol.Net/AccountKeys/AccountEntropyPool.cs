// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/account-keys/src/lib.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using System.Text;

namespace LibSignal.AccountKeys;

/// <summary>The 64-character recovery secret from which Signal derives account keys.</summary>
public sealed class AccountEntropyPool
{
    private readonly byte[] entropy;

    /// <summary>The number of ASCII characters in an account entropy pool.</summary>
    public const int Length = 64;

    private AccountEntropyPool(byte[] entropy) => this.entropy = entropy;

    /// <summary>Generates an entropy pool with the system CSPRNG.</summary>
    public static AccountEntropyPool Generate()
    {
        var alphabet = "0123456789abcdefghijklmnopqrstuvwxyz"u8;
        var bytes = new byte[Length];
        for (int i = 0; i < bytes.Length; i++)
            bytes[i] = alphabet[RandomNumberGenerator.GetInt32(alphabet.Length)];
        return new(bytes);
    }

    /// <summary>Parses an entropy pool consisting of ASCII digits and lowercase ASCII letters.</summary>
    public static AccountEntropyPool Parse(ReadOnlySpan<char> text)
    {
        if (text.Length != Length)
            throw new FormatException("Expected 64 characters in the account entropy pool.");
        foreach (char character in text)
        {
            if (character is not (>= '0' and <= '9') and not (>= 'a' and <= 'z'))
                throw new FormatException("Account entropy pool contains a character outside its alphabet.");
        }

        var bytes = new byte[Length];
        Encoding.ASCII.GetBytes(text, bytes);
        return new(bytes);
    }

    /// <summary>Derives the account's Secure Value Recovery key, historically called the master key.</summary>
    public SvrKey DeriveSvrKey() => new(Derive("20240801_SIGNAL_SVR_MASTER_KEY"u8));

    /// <summary>Derives the version-one backup root key.</summary>
    public BackupKey DeriveBackupKey() => new(Derive("20240801_SIGNAL_BACKUP_KEY"u8));

    /// <summary>Returns the sensitive 64-character recovery secret.</summary>
    public override string ToString() => Encoding.ASCII.GetString(entropy);

    private byte[] Derive(ReadOnlySpan<byte> info)
    {
        var result = new byte[32];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, entropy, result, default, info);
        return result;
    }
}
