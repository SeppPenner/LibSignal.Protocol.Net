// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/crypto/ProfileCipherInputStream.java
// and ProfileCipherOutputStream.java (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Buffers;
using System.IO;
using System.Security.Cryptography;
using LibSignal.Crypto;
using LibSignal.ZkGroup;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace LibSignal.Service.Crypto;

/// <summary>Encrypts an avatar as a nonce followed by AES-GCM ciphertext and tag.</summary>
public sealed class ProfileCipherOutputStream : DigestingOutputStream
{
    private readonly GcmBlockCipher cipher = new(new AesEngine());

    /// <summary>Starts encrypting an avatar with a fresh random nonce.</summary>
    public ProfileCipherOutputStream(Stream output, ProfileKey key, bool leaveOpen = false) : base(output, leaveOpen)
    {
        ArgumentNullException.ThrowIfNull(key);
        byte[] nonce = RandomNumberGenerator.GetBytes(Aes256Gcm.NonceSize);
        cipher.Init(true, new AeadParameters(new KeyParameter(key.Serialize()), Aes256Gcm.TagSize * 8, nonce));
        WriteTransmitted(nonce);
    }

    /// <summary>Returns the encrypted avatar length for a given plaintext length.</summary>
    public static long GetCiphertextLength(long plaintextLength)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(plaintextLength);
        return checked(plaintextLength + ProfileCipher.EncryptionOverhead);
    }

    /// <inheritdoc/>
    protected override void WriteCore(ReadOnlySpan<byte> buffer)
    {
        byte[] ciphertext = ArrayPool<byte>.Shared.Rent(cipher.GetUpdateOutputSize(buffer.Length));
        try
        {
            int count = cipher.ProcessBytes(buffer, ciphertext.AsSpan());
            WriteTransmitted(ciphertext.AsSpan(0, count));
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(ciphertext);
        }
    }

    /// <inheritdoc/>
    protected override void Finish()
    {
        Span<byte> tail = stackalloc byte[2 * Aes256Gcm.TagSize];
        int count = cipher.DoFinal(tail);
        WriteTransmitted(tail[..count]);
    }
}

/// <summary>Opens an encrypted avatar after authenticating the complete input.</summary>
public sealed class ProfileCipherInputStream : MemoryStream
{
    /// <summary>Reads and authenticates an avatar before allowing any plaintext reads.</summary>
    public ProfileCipherInputStream(Stream input, ProfileKey key, bool leaveOpen = false)
        : base(Authenticate(input, key, leaveOpen), writable: false) { }

    private static byte[] Authenticate(Stream input, ProfileKey key, bool leaveOpen)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(key);
        try
        {
            using var encrypted = new MemoryStream();
            input.CopyTo(encrypted);
            return ProfileCipher.DecryptPayload(encrypted.GetBuffer().AsSpan(0, (int)encrypted.Length), key);
        }
        catch (CryptographicException ex)
        {
            throw new IOException("Avatar authentication failed.", ex);
        }
        finally
        {
            if (!leaveOpen)
                input.Dispose();
        }
    }
}
