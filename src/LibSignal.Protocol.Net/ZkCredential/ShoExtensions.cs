// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/zkcredential/src/sho.rs and rust/zkgroup/src/common/sho.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Security.Cryptography;
using LibSignal.Crypto.Ristretto;
using LibSignal.Poksho;

namespace LibSignal.ZkCredential;

/// <summary>Derives Ristretto group elements from a SHO transcript.</summary>
public static class ShoExtensions
{
    /// <summary>Squeezes 64 bytes and maps them to a Ristretto point.</summary>
    public static RistrettoPoint GetPoint(this ShoApi sho)
    {
        Span<byte> bytes = stackalloc byte[64];
        sho.SqueezeAndRatchet(bytes);
        var point = RistrettoPoint.FromUniformBytes(bytes);
        CryptographicOperations.ZeroMemory(bytes);
        return point;
    }

    /// <summary>Squeezes a 64-byte integer and reduces it to a Ristretto scalar.</summary>
    public static Scalar GetScalar(this ShoApi sho)
    {
        Span<byte> bytes = stackalloc byte[64];
        sho.SqueezeAndRatchet(bytes);
        var scalar = Scalar.FromBytesModOrderWide(bytes);
        CryptographicOperations.ZeroMemory(bytes);
        return scalar;
    }

    internal static ShoHmacSha256 Seeded(ReadOnlySpan<byte> label, ReadOnlySpan<byte> randomness)
    {
        if (randomness.Length != 32)
            throw new ArgumentException("Expected 32 bytes of randomness.", nameof(randomness));
        var sho = new ShoHmacSha256(label);
        sho.AbsorbAndRatchet(randomness);
        return sho;
    }

    internal static void AbsorbUInt64(this ShoApi sho, ulong value)
    {
        Span<byte> bytes = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(bytes, value);
        sho.AbsorbAndRatchet(bytes);
    }
}
