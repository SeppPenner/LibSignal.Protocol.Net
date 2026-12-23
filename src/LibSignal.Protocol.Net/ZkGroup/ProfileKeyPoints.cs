// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/zkgroup/src/crypto/profile_key_struct.rs and rust/zkgroup/src/crypto/profile_key_encryption.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using LibSignal.Core;
using LibSignal.Crypto.Ristretto;
using LibSignal.Poksho;
using LibSignal.ZkCredential;

namespace LibSignal.ZkGroup;

internal static class ProfileKeyPoints
{
    internal static readonly AttributeDomain Domain = DeriveDomain("Signal_ZKGroup_20231011_ProfileKeyEncryption",
        "Signal_ZKGroup_20200424_Constant_ProfileKeyEncryption_SystemParams_Generate"u8);

    internal static AttributeDomain DeriveDomain(string id, ReadOnlySpan<byte> label)
    {
        using var sho = ZkGroupSho.Create(label, []);
        return new(id, sho.GetPoint(), sho.GetPoint());
    }

    internal static AttributePoints Encode(ReadOnlySpan<byte> bytes, Aci aci)
    {
        Span<byte> encoded = stackalloc byte[32];
        bytes.CopyTo(encoded);
        encoded[0] &= 0xfe;
        encoded[31] &= 0x3f;
        using var seed = CreateSeed();
        return new(FirstPoint(seed, bytes, aci), RistrettoPoint.MapToCurve(encoded));
    }

    private static ShoHmacSha256 CreateSeed() => new("Signal_ZKGroup_20200424_ProfileKeyAndUid_ProfileKey_CalcM3"u8);

    private static RistrettoPoint FirstPoint(ShoHmacSha256 seed, ReadOnlySpan<byte> key, Aci aci)
    {
        using var sho = seed.Clone();
        sho.Absorb(key);
        Span<byte> uuid = stackalloc byte[16];
        aci.Uuid.TryWriteBytes(uuid, bigEndian: true, out _);
        sho.AbsorbAndRatchet(uuid);
        return sho.GetSingleElligatorPoint();
    }

    internal static ProfileKey Decrypt(AttributeKeyPair key, AttributePoints ciphertext, Aci aci)
    {
        var second = key.DecryptSecondPoint(ciphertext);
        if (key.First == Scalar.Zero)
            throw new CryptographicException("Invalid profile key ciphertext.");
        var expected = key.First.Invert() * ciphertext.First;
        Span<RistrettoPoint.Preimage> candidates = stackalloc RistrettoPoint.Preimage[8];
        second.FindPositivePreimages(candidates);
        return Recover(aci, expected, candidates);
    }

    internal static ProfileKey Recover(Aci aci, RistrettoPoint expected, ReadOnlySpan<RistrettoPoint.Preimage> candidates)
    {
        Span<byte> baseBytes = stackalloc byte[32];
        Span<byte> trial = stackalloc byte[32];
        Span<byte> result = stackalloc byte[32];
        result.Clear();
        int matches = 0;
        using var seed = CreateSeed();
        foreach (var candidate in candidates)
        {
            FieldElement.Select(FieldElement.Zero, candidate.Value, candidate.ValidMask).WriteBytes(baseBytes);
            for (int i = 0; i < 8; i++)
            {
                baseBytes.CopyTo(trial);
                trial[0] |= (byte)(i >> 2);
                trial[31] |= (byte)((i & 3) << 6);
                ulong mask = candidate.ValidMask & expected.EqualMask(FirstPoint(seed, trial, aci));
                for (int j = 0; j < result.Length; j++)
                    result[j] ^= (byte)(mask & (uint)(result[j] ^ trial[j]));
                matches += (int)(mask & 1);
            }
        }

        try
        {
            if (matches != 1)
                throw new CryptographicException("Invalid profile key ciphertext.");
            return new(result);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(result);
            CryptographicOperations.ZeroMemory(trial);
            CryptographicOperations.ZeroMemory(baseBytes);
        }
    }
}
