// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/keytrans/src/vrf.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using LibSignal.Crypto.Ristretto;

namespace LibSignal.KeyTrans;

/// <summary>A public key for ECVRF-EDWARDS25519-SHA512-TAI proof verification.</summary>
public sealed class VrfPublicKey
{
    private static readonly EdwardsPoint BasePoint = Decode(Convert.FromHexString(
        "5866666666666666666666666666666666666666666666666666666666666666"))!.Value;
    private readonly byte[] encoded;
    private readonly EdwardsPoint point;

    /// <summary>Decodes a canonical 32-byte VRF public key.</summary>
    public VrfPublicKey(ReadOnlySpan<byte> key)
    {
        if (Decode(key) is not { } decoded || IsIdentity(Cofactor(decoded)))
            throw new ArgumentException("Invalid VRF public key.", nameof(key));
        encoded = key.ToArray();
        point = decoded;
    }

    /// <summary>Returns the canonical 32-byte public key.</summary>
    public byte[] Serialize() => (byte[])encoded.Clone();

    internal ReadOnlySpan<byte> Bytes => encoded;

    /// <summary>Verifies the proof for the message and returns the first 32 bytes of the VRF output.</summary>
    public byte[] VerifyProof(ReadOnlySpan<byte> message, ReadOnlySpan<byte> proof)
    {
        if (proof.Length != 80 || Decode(proof[..32]) is not { } gamma ||
            !Scalar.TryFromCanonicalBytes(proof[48..], out Scalar s))
            throw new KeyTransparencyException("Malformed VRF proof.");

        Span<byte> challenge = stackalloc byte[32];
        challenge.Clear();
        proof.Slice(32, 16).CopyTo(challenge);
        Scalar negativeChallenge = -Scalar.FromBytesModOrder(challenge);
        EdwardsPoint h = HashToCurve(encoded, message);
        EdwardsPoint u = Multiply(BasePoint, s).Add(Multiply(point, negativeChallenge));
        EdwardsPoint v = Multiply(h, s).Add(Multiply(gamma, negativeChallenge));

        Span<byte> input = stackalloc byte[163];
        input[0] = 3;
        input[1] = 2;
        encoded.CopyTo(input[2..]);
        Encode(h, input[34..66]);
        proof[..32].CopyTo(input[66..98]);
        Encode(u, input[98..130]);
        Encode(v, input[130..162]);
        input[162] = 0;
        Span<byte> hash = stackalloc byte[64];
        SHA512.HashData(input, hash);
        if (!hash[..16].SequenceEqual(proof.Slice(32, 16)))
            throw new KeyTransparencyException("The VRF challenge does not match the proof.");
        Span<byte> output = stackalloc byte[35];
        output[0] = 3;
        output[1] = 3;
        Encode(Cofactor(gamma), output[2..34]);
        output[34] = 0;
        SHA512.HashData(output, hash);
        return hash[..32].ToArray();
    }

    internal static EdwardsPoint HashToCurve(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message)
    {
        using var sha512 = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
        Span<byte> hash = stackalloc byte[64];
        Span<byte> suffix = stackalloc byte[2];
        suffix[1] = 0;
        for (int counter = 0; counter <= byte.MaxValue; counter++)
        {
            sha512.AppendData([3, 1]);
            sha512.AppendData(publicKey);
            sha512.AppendData(message);
            suffix[0] = (byte)counter;
            sha512.AppendData(suffix);
            sha512.GetHashAndReset(hash);
            if (Decode(hash[..32]) is { } candidate)
            {
                EdwardsPoint cofactor = Cofactor(candidate);
                if (!IsIdentity(cofactor))
                    return cofactor;
            }
        }
        throw new KeyTransparencyException("The VRF input did not encode to a curve point.");
    }

    internal static EdwardsPoint? Decode(ReadOnlySpan<byte> compressed)
    {
        if (compressed.Length != 32)
            return null;
        FieldElement y = FieldElement.FromBytes(compressed);
        Span<byte> canonical = stackalloc byte[32];
        y.WriteBytes(canonical);
        bool negative = (compressed[31] & 0x80) != 0;
        canonical[31] |= (byte)(compressed[31] & 0x80);
        if (!canonical.SequenceEqual(compressed))
            return null;
        FieldElement ySquared = y.Square();
        var (square, x) = FieldElement.SqrtRatio(ySquared - FieldElement.One,
            FieldElement.EdwardsD * ySquared + FieldElement.One);
        if (square == 0 || negative && x.ZeroMask() != 0)
            return null;
        if ((x.NegativeMask() != 0) != negative)
            x = -x;
        return new EdwardsPoint(x, y, FieldElement.One, x * y);
    }

    internal static void Encode(EdwardsPoint value, Span<byte> destination)
    {
        // Squaring the inverse square root of Z squared gives 1 / Z squared.
        FieldElement inverse = FieldElement.SqrtRatio(FieldElement.One, value.Z.Square()).Root.Square() * value.Z;
        (value.Y * inverse).WriteBytes(destination);
        destination[31] |= (byte)((value.X * inverse).NegativeMask() & 0x80);
    }

    private static EdwardsPoint Cofactor(EdwardsPoint value) => value.Double().Double().Double();

    private static bool IsIdentity(EdwardsPoint value) => value.X.ZeroMask() != 0 && value.Y.EqualMask(value.Z) != 0;

    private static EdwardsPoint Multiply(EdwardsPoint value, Scalar scalar)
    {
        var result = EdwardsPoint.Identity;
        for (int bit = 252; bit >= 0; bit--)
        {
            result = result.Double();
            if (scalar.Bit(bit) != 0)
                result = result.Add(value);
        }
        return result;
    }
}
