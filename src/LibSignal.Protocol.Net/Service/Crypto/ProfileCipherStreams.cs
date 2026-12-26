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
using Org.BouncyCastle.Crypto;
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
        const int bufferSize = 8192;
        using var plaintext = new MemoryStream();
        byte[] ciphertext = ArrayPool<byte>.Shared.Rent(bufferSize);
        byte[] decrypted = ArrayPool<byte>.Shared.Rent(bufferSize + 2 * Aes256Gcm.TagSize);
        try
        {
            var source = new ProfileAvatarCiphertextReader(input);
            var cipher = new GcmBlockCipher(new AesEngine());
            cipher.Init(false, new AeadParameters(new KeyParameter(key.Serialize()), Aes256Gcm.TagSize * 8, source.Nonce));
            int read;
            while ((read = source.Read(ciphertext.AsSpan(0, bufferSize))) != 0)
            {
                int clearLength = cipher.ProcessBytes(ciphertext.AsSpan(0, read), decrypted.AsSpan());
                plaintext.Write(decrypted.AsSpan(0, clearLength));
            }

            int tail = cipher.ProcessBytes(source.Tag, decrypted.AsSpan());
            tail += cipher.DoFinal(decrypted.AsSpan(tail));
            plaintext.Write(decrypted.AsSpan(0, tail));
            return plaintext.ToArray();
        }
        catch (Exception ex) when (ex is InvalidCipherTextException or CryptographicException or EndOfStreamException)
        {
            throw new IOException("Avatar authentication failed.", ex);
        }
        finally
        {
            if (plaintext.TryGetBuffer(out ArraySegment<byte> buffer))
                CryptographicOperations.ZeroMemory(buffer.AsSpan());
            ArrayPool<byte>.Shared.Return(ciphertext);
            ArrayPool<byte>.Shared.Return(decrypted, clearArray: true);
            if (!leaveOpen)
                input.Dispose();
        }
    }
}

internal sealed class ProfileAvatarCiphertextReader
{
    private readonly Stream input;
    private byte[] tag = new byte[Aes256Gcm.TagSize];
    private byte[] nextTag = new byte[Aes256Gcm.TagSize];

    internal ProfileAvatarCiphertextReader(Stream input)
    {
        this.input = input;
        Nonce = new byte[Aes256Gcm.NonceSize];
        input.ReadExactly(Nonce);
        input.ReadExactly(tag);
    }

    internal byte[] Nonce { get; }
    internal ReadOnlySpan<byte> Tag => tag;

    internal int Read(Span<byte> buffer)
    {
        int read = input.Read(buffer);
        if (read == 0)
            return 0;

        Span<byte> data = buffer[..read];
        if (read < Aes256Gcm.TagSize)
        {
            tag.AsSpan(read).CopyTo(nextTag);
            data.CopyTo(nextTag.AsSpan(Aes256Gcm.TagSize - read));
            tag.AsSpan(0, read).CopyTo(data);
        }
        else
        {
            data[^Aes256Gcm.TagSize..].CopyTo(nextTag);
            data[..^Aes256Gcm.TagSize].CopyTo(data[Aes256Gcm.TagSize..]);
            tag.CopyTo(data);
        }
        (tag, nextTag) = (nextTag, tag);
        return read;
    }
}
