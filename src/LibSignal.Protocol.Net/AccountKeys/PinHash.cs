// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/account-keys/src/hash.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;

namespace LibSignal.AccountKeys;

/// <summary>Key material derived from a normalized PIN for Secure Value Recovery.</summary>
public sealed class PinHash
{
    private readonly byte[] encryptionKey;
    private readonly byte[] accessKey;

    internal PinHash(ReadOnlySpan<byte> encryptionKey, ReadOnlySpan<byte> accessKey) =>
        (this.encryptionKey, this.accessKey) = (encryptionKey.ToArray(), accessKey.ToArray());

    /// <summary>Returns the key used to protect the master key.</summary>
    public byte[] GetEncryptionKey() => (byte[])encryptionKey.Clone();

    /// <summary>Returns the access key sent to Secure Value Recovery.</summary>
    public byte[] GetAccessKey() => (byte[])accessKey.Clone();

    /// <summary>Hashes a normalized UTF-8 PIN and a 32-byte salt using the SVR Argon2id parameters.</summary>
    public static PinHash Create(ReadOnlySpan<byte> pin, ReadOnlySpan<byte> salt)
    {
        if (salt.Length != 32)
            throw new ArgumentException("Expected a 32-byte PIN salt.", nameof(salt));
        byte[] output = Argon2(pin, salt, Argon2Parameters.Argon2id, 0x13, 16 * 1024, 32, 1, 64);
        try
        {
            return new(output.AsSpan(0, 32), output.AsSpan(32));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(output);
        }
    }

    /// <summary>Derives an SVR2 PIN salt from the service username and attested group ID.</summary>
    public static byte[] MakeSalt(string username, ulong groupId)
    {
        Span<byte> group = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(group, groupId);
        var salt = new byte[32];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, Encoding.UTF8.GetBytes(username), salt, group, default);
        return salt;
    }

    /// <summary>Encrypts and authenticates a master key for storage in SVR2.</summary>
    public byte[] EncodeMasterKey(SvrKey masterKey)
    {
        var plaintext = masterKey.Serialize();
        var output = new byte[48];
        try
        {
            ComputeIv(plaintext, output.AsSpan(0, 16));
            Transform(output.AsSpan(0, 16), plaintext, output.AsSpan(16));
            return output;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    /// <summary>Authenticates and decrypts an SVR2 blob, returning null when authentication fails.</summary>
    public SvrKey? DecodeMasterKey(ReadOnlySpan<byte> encrypted)
    {
        if (encrypted.Length != 48)
            throw new ArgumentException("Expected a 48-byte encrypted master key.", nameof(encrypted));

        Span<byte> plaintext = stackalloc byte[32];
        Span<byte> expectedIv = stackalloc byte[16];
        Transform(encrypted[..16], encrypted[16..], plaintext);
        ComputeIv(plaintext, expectedIv);
        try
        {
            return CryptographicOperations.FixedTimeEquals(encrypted[..16], expectedIv) ? new(plaintext) : null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    /// <summary>Creates a PHC-encoded local hash of a normalized UTF-8 PIN.</summary>
    public static string LocalHash(ReadOnlySpan<byte> pin) => LocalHash(pin, RandomNumberGenerator.GetBytes(16));

    internal static string LocalHash(ReadOnlySpan<byte> pin, ReadOnlySpan<byte> salt)
    {
        var hash = Argon2(pin, salt, Argon2Parameters.Argon2i, 0x13, 512, 64, 1, 32);
        return $"$argon2i$v=19$m=512,t=64,p=1${Convert.ToBase64String(salt).TrimEnd('=')}${Convert.ToBase64String(hash).TrimEnd('=')}";
    }

    /// <summary>Verifies a normalized UTF-8 PIN against a local PHC string.</summary>
    public static bool VerifyLocalHash(string encoded, ReadOnlySpan<byte> pin)
    {
        ArgumentNullException.ThrowIfNull(encoded);
        string[] fields = encoded.Split('$');
        if (fields.Length is < 4 or > 6 || fields[0].Length != 0)
            throw new FormatException("Invalid Argon2 PHC string.");

        int type = fields[1] switch
        {
            "argon2i" => Argon2Parameters.Argon2i,
            "argon2id" => Argon2Parameters.Argon2id,
            "argon2d" => Argon2Parameters.Argon2d,
            _ => -1,
        };
        if (type < 0)
            return false;

        int version = Argon2Parameters.Version13;
        int parameterField = 2;
        int saltField = fields.Length - 2;
        if (fields[parameterField].StartsWith("v=", StringComparison.Ordinal))
        {
            if (!ParseNumber(fields[parameterField].AsSpan(2), out version) ||
                (version != Argon2Parameters.Version10 && version != Argon2Parameters.Version13))
                return false;
            parameterField++;
        }
        if (saltField - parameterField is < 0 or > 1)
            throw new FormatException("Invalid Argon2 PHC string.");

        int? memory = null, iterations = null, lanes = null;
        if (parameterField < saltField)
        {
            foreach (var parameter in fields[parameterField].Split(','))
            {
                if (parameter.Length < 3 || parameter[1] != '=' ||
                    !ParseNumber(parameter.AsSpan(2), out int value) || value <= 0)
                    return false;
                switch (parameter[0])
                {
                    case 'm' when memory is null: memory = value; break;
                    case 't' when iterations is null: iterations = value; break;
                    case 'p' when lanes is null: lanes = value; break;
                    default: return false;
                }
            }
        }

        // Defaults from the pinned Rust Argon2 ParamsBuilder.
        int memoryCost = memory ?? 19 * 1024;
        int timeCost = iterations ?? 2;
        int parallelism = lanes ?? 1;
        var salt = DecodeBase64(fields[saltField]);
        var hash = DecodeBase64(fields[saltField + 1]);
        if (parallelism > 0xffffff || memoryCost < 8 * parallelism ||
            salt.Length is < 8 or > 48 || hash.Length is < 10 or > 64)
            return false;
        var actual = Argon2(pin, salt, type, version, memoryCost, timeCost, parallelism, hash.Length);
        try
        {
            return CryptographicOperations.FixedTimeEquals(hash, actual);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(actual);
        }
    }

    private static bool ParseNumber(ReadOnlySpan<char> value, out int decoded) =>
        int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out decoded);

    private static byte[] DecodeBase64(string text)
    {
        byte[] result = Convert.FromBase64String(text.PadRight((text.Length + 3) & ~3, '='));
        if (!string.Equals(text, Convert.ToBase64String(result).TrimEnd('='), StringComparison.Ordinal))
            throw new FormatException("Invalid PHC base64 encoding.");
        return result;
    }

    private void ComputeIv(ReadOnlySpan<byte> plaintext, Span<byte> iv)
    {
        Span<byte> auth = stackalloc byte[32];
        Span<byte> mac = stackalloc byte[32];
        HMACSHA256.HashData(encryptionKey, "auth"u8, auth);
        HMACSHA256.HashData(auth, plaintext, mac);
        mac[..16].CopyTo(iv);
        CryptographicOperations.ZeroMemory(auth);
        CryptographicOperations.ZeroMemory(mac);
    }

    private void Transform(ReadOnlySpan<byte> iv, ReadOnlySpan<byte> input, Span<byte> output)
    {
        Span<byte> enc = stackalloc byte[32];
        HMACSHA256.HashData(encryptionKey, "enc"u8, enc);
        HMACSHA256.HashData(enc, iv, output);
        for (int i = 0; i < output.Length; i++)
            output[i] ^= input[i];
        CryptographicOperations.ZeroMemory(enc);
    }

    private static byte[] Argon2(ReadOnlySpan<byte> pin, ReadOnlySpan<byte> salt, int type, int version,
        int memory, int iterations, int lanes, int length)
    {
        var parameters = new Argon2Parameters.Builder(type).WithVersion(version).WithMemoryAsKB(memory)
            .WithIterations(iterations).WithParallelism(lanes).WithSalt(salt.ToArray()).Build();
        var generator = new Argon2BytesGenerator();
        generator.Init(parameters);
        var input = pin.ToArray();
        var result = new byte[length];
        try
        {
            generator.GenerateBytes(input, result);
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
        }
    }
}
