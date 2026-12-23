// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/attest/src/client_connection.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using LibSignal.Attest.Noise;

namespace LibSignal.Attest;

/// <summary>Wraps application messages using the transport keys from a completed enclave handshake.</summary>
public sealed class ClientConnection : IDisposable
{
    /// <summary>The maximum ciphertext size in bytes for one Noise transport packet.</summary>
    public const int MaxPacketSize = 65535;

    /// <summary>The maximum plaintext size in bytes for one Noise transport packet.</summary>
    public const int MaxPayloadSize = MaxPacketSize - NoiseCipherState.TagSize;

    private readonly byte[] handshakeHash;
    private readonly NoiseCipherState sending;
    private readonly NoiseCipherState receiving;
    private readonly object gate = new();
    private bool disposed;

    internal ClientConnection(ReadOnlySpan<byte> handshakeHash, ReadOnlySpan<byte> sendKey, ReadOnlySpan<byte> receiveKey)
    {
        this.handshakeHash = handshakeHash.ToArray();
        sending = new NoiseCipherState(sendKey);
        receiving = new NoiseCipherState(receiveKey);
    }

    /// <summary>Returns the Noise transcript hash for channel binding.</summary>
    public byte[] GetHandshakeHash() => (byte[])handshakeHash.Clone();

    /// <summary>Encrypts a message in one or more Noise transport packets.</summary>
    public byte[] Send(ReadOnlySpan<byte> plaintext)
    {
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            int packets = Math.DivRem(plaintext.Length, MaxPayloadSize, out int remainder);
            if (remainder != 0)
                packets++;
            byte[] ciphertext = new byte[checked(plaintext.Length + packets * NoiseCipherState.TagSize)];
            int offset = 0;
            while (!plaintext.IsEmpty)
            {
                int length = Math.Min(plaintext.Length, MaxPayloadSize);
                offset += sending.Encrypt(plaintext[..length], ciphertext.AsSpan(offset));
                plaintext = plaintext[length..];
            }
            return ciphertext;
        }
    }

    /// <summary>Authenticates and decrypts one message from a sequence of Noise transport packets.</summary>
    public byte[] Receive(ReadOnlySpan<byte> ciphertext)
    {
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (ciphertext.IsEmpty)
                return [];
            int packets = Math.DivRem(ciphertext.Length, MaxPacketSize, out int remainder);
            if (remainder is > 0 and < NoiseCipherState.TagSize)
                throw new CryptographicException("Truncated Noise transport packet.");
            if (remainder != 0)
                packets++;
            byte[] plaintext = new byte[ciphertext.Length - packets * NoiseCipherState.TagSize];
            int offset = 0;
            try
            {
                while (!ciphertext.IsEmpty)
                {
                    int length = Math.Min(ciphertext.Length, MaxPacketSize);
                    offset += receiving.Decrypt(ciphertext[..length], plaintext.AsSpan(offset));
                    ciphertext = ciphertext[length..];
                }
                return plaintext;
            }
            catch
            {
                CryptographicOperations.ZeroMemory(plaintext);
                if (offset > 0)
                    Dispose();
                throw;
            }
        }
    }

    /// <summary>Releases both directions of the Noise transport state.</summary>
    public void Dispose()
    {
        lock (gate)
        {
            if (disposed)
                return;
            sending.Dispose();
            receiving.Dispose();
            disposed = true;
        }
    }
}
