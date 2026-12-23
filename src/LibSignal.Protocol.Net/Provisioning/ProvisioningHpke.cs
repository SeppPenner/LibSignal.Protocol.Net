// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/provisioning/src/v2/hpke_provider.rs (libsignal v0.110.0).
// Key derivation and scheduling follow hpke-rs 0.8.2 src/kem.rs, src/kdf.rs and src/lib.rs.

#nullable enable

using System;
using System.Buffers.Binary;
using System.Security.Cryptography;
using LibSignal.Crypto.MlKem;

namespace LibSignal.Provisioning;

internal static class ProvisioningHpke
{
    internal const int KemSize = 1568;
    internal const int PointSize = 97;
    internal const int TagSize = 16;
    internal const int ScheduleSize = KeySize + NonceSize + 64;
    private const int ScalarSize = 48;
    internal const int KeySize = 32;
    internal const int NonceSize = 12;

    private static ReadOnlySpan<byte> Suite => "HPKE\0\x51\0\x13\0\x02"u8;
    private static ReadOnlySpan<byte> PskId => "signal.org/provisioning/v2/eph_psk"u8;

    internal static void DeriveKeyPairSeed(ReadOnlySpan<byte> ikm, Span<byte> seed) =>
        Derive(ikm, "KEM\0\x51"u8, "DeriveKeyPair"u8, default, seed, turbo: false);

    internal static (byte[] PublicKey, byte[] PrivateKey) DeriveKeys(ReadOnlySpan<byte> seed)
    {
        Span<byte> expanded = stackalloc byte[64 + ScalarSize];
        Keccak.Shake256(seed, expanded);
        try
        {
            using ECDiffieHellman p384 = ImportScalar(expanded[64..]);
            byte[] point = EncodePoint(p384);
            (byte[] kemPublic, byte[] kemPrivate) = MlKem.MlKem1024.GenerateKeyPair(expanded[..64]);
            byte[] privateKey = [.. kemPrivate, .. expanded[64..]];
            CryptographicOperations.ZeroMemory(kemPrivate);
            return ([.. kemPublic, .. point], privateKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(expanded);
        }
    }

    internal static byte[] Encapsulate(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> randomness, Span<byte> shared)
    {
        ECDiffieHellman recipient;
        try
        {
            recipient = ImportPoint(publicKey[KemSize..]);
        }
        catch (CryptographicException error)
        {
            throw new ProvisioningException(ProvisioningError.MalformedPublicKey, error);
        }

        using (recipient)
        using (ECDiffieHellman ephemeral = ImportScalar(randomness[32..]))
        {
            using ECDiffieHellmanPublicKey recipientPublic = recipient.PublicKey;
            byte[] ephemeralPoint = EncodePoint(ephemeral);
            byte[] ecdh = ephemeral.DeriveRawSecretAgreement(recipientPublic);
            try
            {
                (byte[] kemCiphertext, byte[] kemSecret) =
                    MlKem.MlKem1024.Encapsulate(publicKey[..KemSize], randomness[..32]);
                Combine(kemSecret, ecdh, ephemeralPoint, publicKey[KemSize..], shared);
                return [.. kemCiphertext, .. ephemeralPoint];
            }
            finally
            {
                CryptographicOperations.ZeroMemory(ecdh);
            }
        }
    }

    internal static void Decapsulate(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> ciphertext, Span<byte> shared)
    {
        using ECDiffieHellman recipient = ImportScalar(privateKey[^ScalarSize..]);
        using ECDiffieHellman ephemeral = ImportPoint(ciphertext[KemSize..]);
        using ECDiffieHellmanPublicKey ephemeralPublic = ephemeral.PublicKey;
        byte[] ecdh = recipient.DeriveRawSecretAgreement(ephemeralPublic);
        try
        {
            byte[] kemSecret = MlKem.MlKem1024.Decapsulate(privateKey[..^ScalarSize], ciphertext[..KemSize]);
            Combine(kemSecret, ecdh, ciphertext[KemSize..], publicKey[KemSize..], shared);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ecdh);
        }
    }

    internal static void Schedule(ReadOnlySpan<byte> secret, ReadOnlySpan<byte> psk, ReadOnlySpan<byte> info,
        Span<byte> schedule)
    {
        Span<byte> secrets = stackalloc byte[2 + 32 + 2 + 32];
        Span<byte> context = stackalloc byte[1 + 2 + PskId.Length + 2 + info.Length];
        context[0] = 1; // HPKE PSK mode.
        WriteLengthPrefixed(context[1..], PskId);
        WriteLengthPrefixed(context[(3 + PskId.Length)..], info);
        WriteLengthPrefixed(secrets, psk);
        WriteLengthPrefixed(secrets[34..], secret);
        try
        {
            Derive(secrets, Suite, "secret"u8, context, schedule, turbo: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secrets);
        }
    }

    internal static byte[] Export(ReadOnlySpan<byte> schedule, ReadOnlySpan<byte> context)
    {
        byte[] output = new byte[32];
        Derive(schedule[(KeySize + NonceSize)..], Suite, "sec"u8, context, output, turbo: true);
        return output;
    }

    private static void Derive(ReadOnlySpan<byte> ikm, ReadOnlySpan<byte> suite, ReadOnlySpan<byte> label,
        ReadOnlySpan<byte> context, Span<byte> output, bool turbo)
    {
        ReadOnlySpan<byte> version = "HPKE-v1"u8;
        Span<byte> input = stackalloc byte[ikm.Length + version.Length + suite.Length + 2 +
            label.Length + 2 + context.Length];
        ikm.CopyTo(input);
        version.CopyTo(input[ikm.Length..]);
        suite.CopyTo(input[(ikm.Length + version.Length)..]);
        Span<byte> suffix = input[(ikm.Length + version.Length + suite.Length)..];
        WriteLengthPrefixed(suffix, label);
        suffix = suffix[(2 + label.Length)..];
        BinaryPrimitives.WriteUInt16BigEndian(suffix, (ushort)output.Length);
        context.CopyTo(suffix[2..]);
        try
        {
            if (turbo)
                Keccak.TurboShake256(input, output);
            else
                Keccak.Shake256(input, output);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
        }
    }

    private static void WriteLengthPrefixed(Span<byte> output, ReadOnlySpan<byte> value)
    {
        BinaryPrimitives.WriteUInt16BigEndian(output, (ushort)value.Length);
        value.CopyTo(output[2..]);
    }

    private static void Combine(Span<byte> kemSecret, ReadOnlySpan<byte> ecdh, ReadOnlySpan<byte> ephemeral,
        ReadOnlySpan<byte> recipient, Span<byte> shared)
    {
        ReadOnlySpan<byte> label = "MLKEM1024-P384"u8;
        Span<byte> input = stackalloc byte[32 + ScalarSize + 2 * PointSize + label.Length];
        kemSecret.CopyTo(input);
        CryptographicOperations.ZeroMemory(kemSecret);
        ecdh.CopyTo(input[32..]);
        ephemeral.CopyTo(input[(32 + ScalarSize)..]);
        recipient.CopyTo(input[(32 + ScalarSize + PointSize)..]);
        label.CopyTo(input[^label.Length..]);
        Keccak.Hash256(input, shared);
        CryptographicOperations.ZeroMemory(input);
    }

    private static ECDiffieHellman ImportScalar(ReadOnlySpan<byte> scalar)
    {
        byte[] value = scalar.ToArray();
        try
        {
            return ECDiffieHellman.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP384, D = value });
        }
        finally
        {
            CryptographicOperations.ZeroMemory(value);
        }
    }

    private static ECDiffieHellman ImportPoint(ReadOnlySpan<byte> point)
    {
        if (point.Length != PointSize || point[0] != 4)
            throw new CryptographicException("Invalid uncompressed P-384 point.");

        var parameters = new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP384,
            Q = new ECPoint { X = point.Slice(1, ScalarSize).ToArray(), Y = point[(1 + ScalarSize)..].ToArray() },
        };
        try
        {
            return ECDiffieHellman.Create(parameters);
        }
        catch (PlatformNotSupportedException error) when (error.InnerException is CryptographicException)
        {
            // CNG reports a rejected point for this named curve as a parameter error.
            throw new CryptographicException("Invalid uncompressed P-384 point.", error);
        }
    }

    private static byte[] EncodePoint(ECDiffieHellman key)
    {
        ECPoint point = key.ExportParameters(false).Q;
        return [4, .. point.X!, .. point.Y!];
    }
}
