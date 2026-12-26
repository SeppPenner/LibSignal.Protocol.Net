// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/attest/src/client_connection.rs and rust/attest/src/snow_resolver.rs (libsignal v0.110.0).
// NK and NKhfs token ordering follows snow 0.10.3 src/params/patterns.rs and src/handshakestate.rs.

#nullable enable

using System;
using System.Security.Cryptography;
using LibSignal.Core;
using LibSignal.Crypto.MlKem;

namespace LibSignal.Attest.Noise;

internal enum NoisePattern
{
    Nk,
    NkHfs,
    NkBlake2b,
}

internal sealed class NoiseHandshake : IDisposable
{
    private const int DhSize = 32;
    private readonly NoiseSymmetricState state;
    private readonly bool initiator;
    private readonly bool hybrid;
    private readonly byte[] staticKey;
    private readonly byte[] ephemeral;
    private byte[] peerEphemeral = [];
    private byte[] kemKey = [];
    private int step;
    private bool disposed;

    internal NoiseHandshake(NoisePattern pattern, bool initiator, ReadOnlySpan<byte> staticKey,
        ReadOnlySpan<byte> prologue = default, ReadOnlySpan<byte> fixedEphemeral = default)
    {
        if (staticKey.Length != DhSize)
            throw new ArgumentException("Noise static keys must be 32 bytes.", nameof(staticKey));
        if (!fixedEphemeral.IsEmpty && fixedEphemeral.Length != DhSize)
            throw new ArgumentException("Noise ephemeral keys must be 32 bytes.", nameof(fixedEphemeral));

        ReadOnlySpan<byte> protocol = pattern switch
        {
            NoisePattern.Nk => "Noise_NK_25519_ChaChaPoly_SHA256"u8,
            NoisePattern.NkHfs => "Noise_NKhfs_25519+Kyber1024_ChaChaPoly_SHA256"u8,
            NoisePattern.NkBlake2b => "Noise_NK_25519_ChaChaPoly_BLAKE2b"u8,
            _ => throw new ArgumentOutOfRangeException(nameof(pattern)),
        };
        this.initiator = initiator;
        hybrid = pattern == NoisePattern.NkHfs;
        this.staticKey = staticKey.ToArray();
        ephemeral = fixedEphemeral.IsEmpty ? RandomNumberGenerator.GetBytes(DhSize) : fixedEphemeral.ToArray();
        Clamp(ephemeral);
        if (!initiator)
            Clamp(this.staticKey);
        state = new NoiseSymmetricState(protocol, pattern == NoisePattern.NkBlake2b);
        state.MixHash(prologue);
        state.MixHash(initiator ? this.staticKey : CurvePrimitives.DerivePublicKey(this.staticKey));
    }

    internal byte[] Write(ReadOnlySpan<byte> payload, ReadOnlySpan<byte> fixedKemSeed = default)
    {
        RequireStep(initiator ? 0 : 1);
        int kemLength = KemFieldSize;
        int overhead = DhSize + kemLength + NoiseCipherState.TagSize;
        if (payload.Length > ClientConnection.MaxPacketSize - overhead)
            throw new CryptographicException("Noise handshake payload is too large.");

        try
        {
            byte[] message = new byte[overhead + payload.Length];
            byte[] publicEphemeral = CurvePrimitives.DerivePublicKey(ephemeral);
            publicEphemeral.CopyTo(message, 0);
            state.MixHash(publicEphemeral);
            MixDh(ephemeral, initiator ? staticKey : peerEphemeral);
            if (hybrid)
            {
                if (initiator)
                {
                    // The protocol name retains Kyber1024. The libsignal resolver uses ML-KEM-1024.
                    (byte[] publicKemKey, kemKey) = fixedKemSeed.IsEmpty ? MlKem.MlKem1024.GenerateKeyPair()
                        : MlKem.MlKem1024.GenerateKeyPair(fixedKemSeed);
                    state.EncryptAndHash(publicKemKey, message.AsSpan(DhSize, kemLength));
                }
                else
                {
                    (byte[] ciphertext, byte[] secret) = MlKem.MlKem1024.Encapsulate(kemKey);
                    state.EncryptAndHash(ciphertext, message.AsSpan(DhSize, kemLength));
                    state.MixKey(secret);
                }
            }
            state.EncryptAndHash(payload, message.AsSpan(DhSize + kemLength));
            step++;
            return message;
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    internal byte[] Read(ReadOnlySpan<byte> message)
    {
        RequireStep(initiator ? 1 : 0);
        int kemLength = KemFieldSize;
        int overhead = DhSize + kemLength + NoiseCipherState.TagSize;
        if (message.Length < overhead || message.Length > ClientConnection.MaxPacketSize)
            throw new CryptographicException("Invalid Noise handshake message length.");

        try
        {
            peerEphemeral = message[..DhSize].ToArray();
            state.MixHash(peerEphemeral);
            MixDh(initiator ? ephemeral : staticKey, peerEphemeral);
            if (hybrid)
            {
                ReadOnlySpan<byte> encryptedKem = message.Slice(DhSize, kemLength);
                if (initiator)
                {
                    Span<byte> ciphertext = stackalloc byte[MlKem.MlKem1024.CiphertextSize];
                    state.DecryptAndHash(encryptedKem, ciphertext);
                    state.MixKey(MlKem.MlKem1024.Decapsulate(kemKey, ciphertext));
                }
                else
                {
                    kemKey = new byte[MlKem.MlKem1024.PublicKeySize];
                    state.DecryptAndHash(encryptedKem, kemKey);
                }
            }
            byte[] payload = new byte[message.Length - overhead];
            state.DecryptAndHash(message[(DhSize + kemLength)..], payload);
            step++;
            return payload;
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    internal ClientConnection Complete()
    {
        RequireStep(2);
        try
        {
            return state.Split(initiator);
        }
        finally
        {
            Dispose();
        }
    }

    private int KemFieldSize => !hybrid ? 0 : NoiseCipherState.TagSize +
        (step == 0 ? MlKem.MlKem1024.PublicKeySize : MlKem.MlKem1024.CiphertextSize);

    private void MixDh(byte[] local, byte[] peer)
    {
        byte[] secret = CurvePrimitives.Agree(local, peer);
        Span<byte> zero = stackalloc byte[DhSize];
        zero.Clear();
        if (CryptographicOperations.FixedTimeEquals(secret, zero))
            throw new CryptographicException("Noise X25519 agreement failed.");
        state.MixKey(secret);
    }

    private static void Clamp(Span<byte> scalar)
    {
        scalar[0] &= 248;
        scalar[31] &= 127;
        scalar[31] |= 64;
    }

    private void RequireStep(int expected)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (expected != step)
            throw new InvalidOperationException("The Noise handshake is not ready for this operation.");
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        if (disposed)
            return;
        state.Dispose();
        CryptographicOperations.ZeroMemory(staticKey);
        CryptographicOperations.ZeroMemory(ephemeral);
        CryptographicOperations.ZeroMemory(kemKey);
        disposed = true;
    }
}
