// Copyright 2020-2021 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/core/src/curve/curve25519.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using LibSignal.Crypto.Ristretto;

namespace LibSignal.Core;

internal static class CurvePrimitives
{
    private static readonly byte[] SignaturePrefix = Convert.FromHexString(
        "FEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF");

    internal static byte[] DerivePublicKey(byte[] privateKey)
    {
        Span<byte> clamped = stackalloc byte[32];
        privateKey.CopyTo(clamped);
        Scalar.ClampInteger(clamped);
        var scalar = Scalar.FromBytesModOrder(clamped);
        CryptographicOperations.ZeroMemory(clamped);
        byte[] publicKey = new byte[32];
        EdwardsPoint.MultiplyBase(scalar).WriteMontgomery(publicKey);
        return publicKey;
    }

    internal static byte[] Agree(byte[] privateKey, byte[] publicKey)
    {
        byte[] shared = new byte[32];
        MontgomeryPoint.MultiplyClamped(privateKey, publicKey, shared);
        return shared;
    }

    internal static byte[] Sign(byte[] key, IEnumerable<ReadOnlyMemory<byte>> message, RandomNumberGenerator? random)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
        Span<byte> randomness = stackalloc byte[64];
        Span<byte> digest = stackalloc byte[64];
        try
        {
            if (random is null)
                RandomNumberGenerator.Fill(randomness);
            else
                random.GetBytes(randomness);

            hash.AppendData(SignaturePrefix);
            hash.AppendData(key);
            AppendMessage(hash, message);
            hash.AppendData(randomness);
            hash.GetHashAndReset(digest);

            var nonce = Scalar.FromBytesModOrderWide(digest);
            var secret = Scalar.FromBytesModOrder(key);
            byte[] signature = new byte[64];
            EdwardsPoint.MultiplyBase(nonce).Compress(signature.AsSpan(0, 32));
            Span<byte> edwardsKey = stackalloc byte[32];
            EdwardsPoint.MultiplyBase(secret).Compress(edwardsKey);
            var challenge = GetChallenge(hash, signature.AsSpan(0, 32), edwardsKey, message);
            (challenge * secret + nonce).WriteBytes(signature.AsSpan(32));
            signature[63] |= (byte)(edwardsKey[31] & 0x80);
            return signature;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(randomness);
            CryptographicOperations.ZeroMemory(digest);
        }
    }

    internal static bool Verify(byte[] key, IEnumerable<ReadOnlyMemory<byte>> message, ReadOnlySpan<byte> signature)
    {
        if (signature.Length != 64 || (signature[63] & 0x60) != 0 ||
            !MontgomeryPoint.TryToEdwardsVartime(key, signature[63] >> 7, out var point))
            return false;

        Span<byte> edwardsKey = stackalloc byte[32];
        point.CompressAffine(edwardsKey);
        Span<byte> scalar = stackalloc byte[32];
        signature[32..].CopyTo(scalar);
        scalar[31] &= 0x7F;
        var response = Scalar.FromBytesModOrder(scalar);

        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
        var challenge = GetChallenge(hash, signature[..32], edwardsKey, message);
        var commitment = EdwardsPoint.DoubleScalarMultiplyBaseVartime(challenge, point.Negate(), response);
        Span<byte> encoded = stackalloc byte[32];
        commitment.Compress(encoded);
        return CryptographicOperations.FixedTimeEquals(encoded, signature[..32]);
    }

    internal static bool IsCanonical(byte[] key)
    {
        if ((key[31] & 0x80) != 0 ||
            (key[31] == 0x7F && key[0] >= 0xED && !key.AsSpan(1, 30).ContainsAnyExcept((byte)0xFF)))
            return false;

        return MontgomeryPoint.TryToEdwardsVartime(key, 0, out var point) && point.IsTorsionFreeVartime();
    }

    private static Scalar GetChallenge(IncrementalHash hash, ReadOnlySpan<byte> commitment, ReadOnlySpan<byte> key,
        IEnumerable<ReadOnlyMemory<byte>> message)
    {
        hash.AppendData(commitment);
        hash.AppendData(key);
        AppendMessage(hash, message);
        Span<byte> challenge = stackalloc byte[64];
        hash.GetHashAndReset(challenge);
        return Scalar.FromBytesModOrderWide(challenge);
    }

    private static void AppendMessage(IncrementalHash hash, IEnumerable<ReadOnlyMemory<byte>> message)
    {
        foreach (var piece in message)
            hash.AppendData(piece.Span);
    }
}
