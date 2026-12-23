// Copyright 2020-2021 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/core/src/curve/curve25519.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using curve25519.donna;
using org.whispersystems.curve25519.csharp;

namespace LibSignal.Core;

internal static class CurvePrimitives
{
    private static readonly byte[] BasePoint = [9, .. new byte[31]];
    private static readonly byte[] SignaturePrefix = Convert.FromHexString(
        "FEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF");
    private static readonly byte[] GroupOrder = Convert.FromHexString(
        "EDD3F55C1A631258D69CF7A2DEF9DE1400000000000000000000000000000010");

    internal static byte[] DerivePublicKey(byte[] privateKey) => Agree(privateKey, BasePoint);

    internal static byte[] Agree(byte[] privateKey, byte[] publicKey)
    {
        byte[] coordinate = (byte[])publicKey.Clone();
        coordinate[31] &= 0x7F;
        byte[] shared = new byte[32];
        Curve25519Donna.curve25519_donna(shared, privateKey, coordinate);
        return shared;
    }

    internal static byte[] Sign(byte[] key, IEnumerable<ReadOnlyMemory<byte>> message, RandomNumberGenerator? random)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
        Span<byte> randomness = stackalloc byte[64];
        if (random is null)
            RandomNumberGenerator.Fill(randomness);
        else
            random.GetBytes(randomness);

        byte[] nonce = [];
        try
        {
            hash.AppendData(SignaturePrefix);
            hash.AppendData(key);
            AppendMessage(hash, message);
            hash.AppendData(randomness);
            nonce = hash.GetHashAndReset();
            Sc_reduce.sc_reduce(nonce);

            byte[] commitment = MultiplyBasePoint(nonce);
            byte[] edwardsKey = MultiplyBasePoint(key);
            byte[] challenge = GetChallenge(hash, commitment, edwardsKey, message);
            byte[] signature = new byte[64];
            commitment.CopyTo(signature, 0);
            byte[] scalar = new byte[32];
            Sc_muladd.sc_muladd(scalar, challenge, key, nonce);
            scalar[31] |= (byte)(edwardsKey[31] & 0x80);
            scalar.CopyTo(signature, 32);
            return signature;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(randomness);
            CryptographicOperations.ZeroMemory(nonce);
        }
    }

    internal static bool Verify(byte[] key, IEnumerable<ReadOnlyMemory<byte>> message, ReadOnlySpan<byte> signature)
    {
        if (signature.Length != 64 || (signature[63] & 0x60) != 0)
            return false;

        if (!TryDecodeNegatedEdwards(key, (byte)(signature[63] & 0x80), out var minusKey, out byte[] edwardsKey))
            return false;

        byte[] scalar = new byte[64];
        signature[32..].CopyTo(scalar);
        scalar[31] &= 0x7F;
        Sc_reduce.sc_reduce(scalar);

        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
        byte[] challenge = GetChallenge(hash, signature[..32], edwardsKey, message);
        var commitment = new Ge_p2();
        Ge_double_scalarmult.ge_double_scalarmult_vartime(commitment, challenge, minusKey, scalar);
        byte[] encoded = new byte[32];
        Ge_tobytes.ge_tobytes(encoded, commitment);
        return CryptographicOperations.FixedTimeEquals(encoded, signature[..32]);
    }

    internal static bool IsCanonical(byte[] key)
    {
        if ((key[31] & 0x80) != 0 ||
            (key[31] == 0x7F && key[0] >= 0xED && !key.AsSpan(1, 30).ContainsAnyExcept((byte)0xFF)))
            return false;

        if (!TryDecodeNegatedEdwards(key, 0, out var minusKey, out _))
            return false;

        var product = new Ge_p2();
        Ge_double_scalarmult.ge_double_scalarmult_vartime(product, GroupOrder, minusKey, new byte[32]);
        byte[] encoded = new byte[32];
        Ge_tobytes.ge_tobytes(encoded, product);
        return encoded[0] == 1 && !encoded.AsSpan(1).ContainsAnyExcept((byte)0);
    }

    private static bool TryDecodeNegatedEdwards(byte[] key, byte sign, out Ge_p3 minusKey, out byte[] edwardsKey)
    {
        minusKey = new Ge_p3();
        edwardsKey = new byte[32];
        byte[] coordinate = (byte[])key.Clone();
        coordinate[31] &= 0x7F;
        int[] montgomeryX = new int[10];
        Fe_frombytes.fe_frombytes(montgomeryX, coordinate);
        int[] one = new int[10];
        Fe_1.fe_1(one);
        int[] denominator = new int[10];
        Fe_add.fe_add(denominator, montgomeryX, one);
        if (Fe_isnonzero.fe_isnonzero(denominator) == 0)
            return false;

        int[] edwardsY = new int[10];
        Fe_montx_to_edy.fe_montx_to_edy(edwardsY, montgomeryX);
        Fe_tobytes.fe_tobytes(edwardsKey, edwardsY);
        edwardsKey[31] |= sign;
        if (Ge_frombytes.ge_frombytes_negate_vartime(minusKey, edwardsKey) != 0)
            return false;

        if (Fe_isnonzero.fe_isnonzero(minusKey.X) == 0)
            edwardsKey[31] &= 0x7F;
        return true;
    }

    private static byte[] MultiplyBasePoint(byte[] scalar)
    {
        var point = new Ge_p3();
        Ge_scalarmult_base.ge_scalarmult_base(point, scalar);
        byte[] encoded = new byte[32];
        Ge_p3_tobytes.ge_p3_tobytes(encoded, point);
        return encoded;
    }

    private static byte[] GetChallenge(IncrementalHash hash, ReadOnlySpan<byte> commitment, byte[] key,
        IEnumerable<ReadOnlyMemory<byte>> message)
    {
        hash.AppendData(commitment);
        hash.AppendData(key);
        AppendMessage(hash, message);
        byte[] challenge = hash.GetHashAndReset();
        Sc_reduce.sc_reduce(challenge);
        return challenge;
    }

    private static void AppendMessage(IncrementalHash hash, IEnumerable<ReadOnlyMemory<byte>> message)
    {
        foreach (var piece in message)
            hash.AppendData(piece.Span);
    }
}
