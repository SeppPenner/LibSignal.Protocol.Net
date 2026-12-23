// SPDX-License-Identifier: AGPL-3.0-only
// Follows libcrux-ml-kem 0.0.13 src/ind_cca.rs, src/ind_cpa.rs and src/variant.rs.

#nullable enable

using System;
using System.Security.Cryptography;

namespace LibSignal.Crypto.MlKem;

/// <summary>Portable ML-KEM and round 3 Kyber with the raw libcrux key and ciphertext encodings.</summary>
public sealed class MlKem
{
    /// <summary>The FIPS 203 key generation seed length in bytes, encoded as d followed by z.</summary>
    public const int KeyGenerationSeedSize = 64;

    /// <summary>The length in bytes of the input randomness for deterministic encapsulation.</summary>
    public const int EncapsulationSeedSize = 32;

    /// <summary>The length in bytes of an established shared secret.</summary>
    public const int SharedSecretSize = 32;

    internal const int DigestSize = 32;
    internal const int MaxRank = 4;

    /// <summary>The ML-KEM-512 parameter set.</summary>
    public static MlKem MlKem512 { get; } = new(2, 3, 10, 4);

    /// <summary>The ML-KEM-768 parameter set.</summary>
    public static MlKem MlKem768 { get; } = new(3, 2, 10, 4);

    /// <summary>The ML-KEM-1024 parameter set.</summary>
    public static MlKem MlKem1024 { get; } = new(4, 2, 11, 5);

    /// <summary>The compatibility variant for Signal's Kyber1024 round 3 key type (0x08).</summary>
    public static MlKem Kyber1024 { get; } = new(4, 2, 11, 5, kyber: true);

    private readonly int rank;
    private readonly int eta1;
    private readonly int du;
    private readonly int dv;
    private readonly bool kyber;

    private MlKem(int rank, int eta1, int du, int dv, bool kyber = false)
    {
        this.rank = rank;
        this.eta1 = eta1;
        this.du = du;
        this.dv = dv;
        this.kyber = kyber;
    }

    internal int VectorSize => rank * Polynomial.Degree;
    private int EncodedVectorSize => rank * Polynomial.EncodedSize;
    private int Ciphertext1Size => VectorSize * du / 8;

    /// <summary>The encoded public key length in bytes.</summary>
    public int PublicKeySize => EncodedVectorSize + DigestSize;

    /// <summary>The expanded private key length in bytes.</summary>
    public int PrivateKeySize => EncodedVectorSize + PublicKeySize + DigestSize + SharedSecretSize;

    /// <summary>The encoded ciphertext length in bytes.</summary>
    public int CiphertextSize => Ciphertext1Size + Polynomial.Degree * dv / 8;

    /// <summary>Generates an encoded public and expanded private key using system randomness.</summary>
    public (byte[] PublicKey, byte[] PrivateKey) GenerateKeyPair()
    {
        Span<byte> seed = stackalloc byte[KeyGenerationSeedSize];
        RandomNumberGenerator.Fill(seed);
        try
        {
            return GenerateKeyPair(seed);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    /// <summary>Generates an encoded public and expanded private key from a 64-byte d || z seed.</summary>
    /// <remarks>Both halves of the seed must come from a cryptographically secure random source.</remarks>
    public (byte[] PublicKey, byte[] PrivateKey) GenerateKeyPair(ReadOnlySpan<byte> seed)
    {
        RequireLength(seed, KeyGenerationSeedSize, nameof(seed));
        byte[] publicKey = new byte[PublicKeySize];
        byte[] privateKey = new byte[PrivateKeySize];
        Span<byte> input = stackalloc byte[DigestSize + 1];
        Span<byte> expanded = stackalloc byte[2 * DigestSize];
        seed[..DigestSize].CopyTo(input);
        input[DigestSize] = (byte)rank;
        Keccak.Hash512(kyber ? input[..DigestSize] : input, expanded);
        CryptographicOperations.ZeroMemory(input);

        Span<int> secret = stackalloc int[MaxRank * Polynomial.Degree];
        secret = secret[..VectorSize];
        Span<int> matrixRow = stackalloc int[MaxRank * Polynomial.Degree];
        matrixRow = matrixRow[..VectorSize];
        Span<int> error = stackalloc int[Polynomial.Degree];
        Span<int> t = stackalloc int[Polynomial.Degree];

        ReadOnlySpan<byte> rho = expanded[..DigestSize];
        ReadOnlySpan<byte> sigma = expanded[DigestSize..];
        SampleNttVector(sigma, secret);
        Polynomial.Encode(secret, 12, privateKey);

        for (byte row = 0; row < rank; row++)
        {
            for (byte column = 0; column < rank; column++)
                Polynomial.SampleUniform(rho, column, row, matrixRow.Slice(column * Polynomial.Degree, Polynomial.Degree));

            Polynomial.DotNtt(matrixRow, secret, t);
            Polynomial.SampleNoise(sigma, (byte)(rank + row), eta1, error);
            Polynomial.ForwardNtt(error);
            for (int i = 0; i < t.Length; i++)
                t[i] += error[i];

            Polynomial.Encode(t, 12, publicKey.AsSpan(row * Polynomial.EncodedSize));
        }

        rho.CopyTo(publicKey.AsSpan(EncodedVectorSize));
        publicKey.CopyTo(privateKey.AsSpan(EncodedVectorSize));
        Keccak.Hash256(publicKey, privateKey.AsSpan(PrivateKeySize - 2 * DigestSize));
        seed[DigestSize..].CopyTo(privateKey.AsSpan(PrivateKeySize - SharedSecretSize));
        CryptographicOperations.ZeroMemory(expanded);
        Polynomial.Clear(secret);
        Polynomial.Clear(error);
        Polynomial.Clear(t);
        return (publicKey, privateKey);
    }

    /// <summary>Checks the public key's length and that each encoded coefficient is below 3329.</summary>
    public bool ValidatePublicKey(ReadOnlySpan<byte> publicKey) =>
        publicKey.Length == PublicKeySize && Polynomial.IsCanonical(publicKey[..EncodedVectorSize]);

    /// <summary>Checks the expanded private key's length and embedded public key hash.</summary>
    /// <remarks>Performs the FIPS 203 decapsulation key hash check used by libcrux.</remarks>
    public bool ValidatePrivateKey(ReadOnlySpan<byte> privateKey)
    {
        if (privateKey.Length != PrivateKeySize)
            return false;

        Span<byte> hash = stackalloc byte[DigestSize];
        Keccak.Hash256(privateKey.Slice(EncodedVectorSize, PublicKeySize), hash);
        return CryptographicOperations.FixedTimeEquals(hash, privateKey.Slice(PrivateKeySize - 2 * DigestSize, DigestSize));
    }

    /// <summary>Checks the private key and the supplied ciphertext's length.</summary>
    public bool ValidatePrivateKey(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> ciphertext) =>
        ciphertext.Length == CiphertextSize && ValidatePrivateKey(privateKey);

    /// <summary>Creates a ciphertext and shared secret using system randomness.</summary>
    public (byte[] Ciphertext, byte[] SharedSecret) Encapsulate(ReadOnlySpan<byte> publicKey)
    {
        Span<byte> randomness = stackalloc byte[EncapsulationSeedSize];
        RandomNumberGenerator.Fill(randomness);
        try
        {
            return Encapsulate(publicKey, randomness);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(randomness);
        }
    }

    /// <summary>Creates a ciphertext and shared secret using a 32-byte random message.</summary>
    /// <remarks>Use fresh cryptographically secure randomness for each encapsulation.</remarks>
    /// <exception cref="CryptographicException">The public key failed validation.</exception>
    public (byte[] Ciphertext, byte[] SharedSecret) Encapsulate(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> randomness)
    {
        RequireLength(randomness, EncapsulationSeedSize, nameof(randomness));
        if (!ValidatePublicKey(publicKey))
            throw new CryptographicException("Invalid KEM public key.");

        Span<byte> message = stackalloc byte[EncapsulationSeedSize];
        Span<byte> hashed = stackalloc byte[2 * DigestSize];
        Span<byte> publicKeyHash = stackalloc byte[DigestSize];
        if (kyber)
            Keccak.Hash256(randomness, message);
        else
            randomness.CopyTo(message);

        Keccak.Hash256(publicKey, publicKeyHash);
        PrepareEncapsulation(message, publicKeyHash, hashed);
        byte[] ciphertext = new byte[CiphertextSize];
        Encrypt(publicKey, message, hashed[SharedSecretSize..], ciphertext, default);
        byte[] sharedSecret = hashed[..SharedSecretSize].ToArray();
        if (kyber)
            DeriveKyberSecret(sharedSecret, ciphertext);

        CryptographicOperations.ZeroMemory(message);
        CryptographicOperations.ZeroMemory(hashed);
        return (ciphertext, sharedSecret);
    }

    /// <summary>Recovers the shared secret, or derives the implicit rejection secret for an invalid ciphertext.</summary>
    /// <remarks>The Kyber variant uses libcrux's rejection derivation followed by the round 3 KDF.</remarks>
    /// <exception cref="CryptographicException">The private key failed validation.</exception>
    public byte[] Decapsulate(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> ciphertext)
    {
        RequireLength(ciphertext, CiphertextSize, nameof(ciphertext));
        if (!ValidatePrivateKey(privateKey))
            throw new CryptographicException("Invalid KEM private key.");

        return DecapsulateUnchecked(privateKey, ciphertext);
    }

    internal byte[] DecapsulateUnchecked(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> ciphertext)
    {
        Span<int> secret = stackalloc int[MaxRank * Polynomial.Degree];
        secret = secret[..VectorSize];
        Polynomial.Decode(privateKey, 12, secret);
        byte[] sharedSecret = DecapsulateCore(
            secret,
            privateKey.Slice(EncodedVectorSize, PublicKeySize),
            privateKey.Slice(PrivateKeySize - 2 * DigestSize, DigestSize),
            privateKey[^SharedSecretSize..],
            ciphertext,
            default);
        Polynomial.Clear(secret);
        return sharedSecret;
    }

    internal byte[] DecapsulateCore(
        ReadOnlySpan<int> secret, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> publicKeyHash,
        ReadOnlySpan<byte> rejectionSeed, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<int> transposedMatrix)
    {
        Span<byte> message = stackalloc byte[EncapsulationSeedSize];
        Span<byte> hashed = stackalloc byte[2 * DigestSize];
        Span<byte> reencrypted = stackalloc byte[CiphertextSize];
        Span<byte> rejectionInput = stackalloc byte[SharedSecretSize + CiphertextSize];
        Span<byte> rejection = stackalloc byte[SharedSecretSize];

        Decrypt(secret, ciphertext, message);
        PrepareEncapsulation(message, publicKeyHash, hashed);
        Encrypt(publicKey, message, hashed[SharedSecretSize..], reencrypted, transposedMatrix);
        rejectionSeed.CopyTo(rejectionInput);
        ciphertext.CopyTo(rejectionInput[SharedSecretSize..]);
        Keccak.Shake256(rejectionInput, rejection);

        int difference = 0;
        for (int i = 0; i < ciphertext.Length; i++)
            difference |= ciphertext[i] ^ reencrypted[i];

        int rejectionMask = -difference >> 31;
        byte[] sharedSecret = new byte[SharedSecretSize];
        for (int i = 0; i < sharedSecret.Length; i++)
            sharedSecret[i] = (byte)((hashed[i] & ~rejectionMask) | (rejection[i] & rejectionMask));

        if (kyber)
            DeriveKyberSecret(sharedSecret, ciphertext);

        CryptographicOperations.ZeroMemory(message);
        CryptographicOperations.ZeroMemory(hashed);
        CryptographicOperations.ZeroMemory(reencrypted);
        CryptographicOperations.ZeroMemory(rejectionInput);
        CryptographicOperations.ZeroMemory(rejection);
        return sharedSecret;
    }

    private static void DeriveKyberSecret(Span<byte> secret, ReadOnlySpan<byte> ciphertext)
    {
        Span<byte> input = stackalloc byte[SharedSecretSize + DigestSize];
        secret.CopyTo(input);
        Keccak.Hash256(ciphertext, input[SharedSecretSize..]);
        Keccak.Shake256(input, secret);
        CryptographicOperations.ZeroMemory(input);
    }

    internal static void PrepareEncapsulation(ReadOnlySpan<byte> message, ReadOnlySpan<byte> publicKeyHash, Span<byte> hashed)
    {
        Span<byte> input = stackalloc byte[2 * DigestSize];
        message.CopyTo(input);
        publicKeyHash.CopyTo(input[DigestSize..]);
        Keccak.Hash512(input, hashed);
        CryptographicOperations.ZeroMemory(input);
    }

    private void SampleNttVector(ReadOnlySpan<byte> seed, Span<int> vector)
    {
        for (byte i = 0; i < rank; i++)
        {
            Span<int> polynomial = vector.Slice(i * Polynomial.Degree, Polynomial.Degree);
            Polynomial.SampleNoise(seed, i, eta1, polynomial);
            Polynomial.ForwardNtt(polynomial);
        }
    }

    private void Encrypt(
        ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> coins,
        Span<byte> ciphertext, ReadOnlySpan<int> transposedMatrix)
    {
        Span<int> r = stackalloc int[MaxRank * Polynomial.Degree];
        r = r[..VectorSize];
        Span<int> error2 = stackalloc int[Polynomial.Degree];
        EncryptPart1(publicKey[EncodedVectorSize..], coins, r, error2, ciphertext[..Ciphertext1Size], transposedMatrix);
        EncryptPart2(publicKey[..EncodedVectorSize], r, error2, message, ciphertext[Ciphertext1Size..]);
        Polynomial.Clear(r);
        Polynomial.Clear(error2);
    }

    internal void EncryptPart1(
        ReadOnlySpan<byte> rho, ReadOnlySpan<byte> coins, Span<int> r, Span<int> error2,
        Span<byte> ciphertext1, ReadOnlySpan<int> transposedMatrix)
    {
        Span<int> sampledRow = stackalloc int[MaxRank * Polynomial.Degree];
        sampledRow = sampledRow[..VectorSize];
        Span<int> u = stackalloc int[Polynomial.Degree];
        Span<int> error1 = stackalloc int[Polynomial.Degree];
        SampleNttVector(coins, r);
        for (byte row = 0; row < rank; row++)
        {
            if (transposedMatrix.IsEmpty)
            {
                for (byte column = 0; column < rank; column++)
                    Polynomial.SampleUniform(rho, row, column, sampledRow.Slice(column * Polynomial.Degree, Polynomial.Degree));

                Polynomial.DotNtt(sampledRow, r, u);
            }
            else
            {
                Polynomial.DotNtt(transposedMatrix.Slice(row * VectorSize, VectorSize), r, u);
            }

            Polynomial.InverseNtt(u);
            Polynomial.SampleNoise(coins, (byte)(rank + row), 2, error1);
            for (int i = 0; i < u.Length; i++)
                u[i] += error1[i];

            Polynomial.Encode(u, du, ciphertext1[(row * Polynomial.Degree * du / 8)..]);
        }

        Polynomial.SampleNoise(coins, (byte)(2 * rank), 2, error2);
        Polynomial.Clear(u);
        Polynomial.Clear(error1);
    }

    internal void EncryptPart2(
        ReadOnlySpan<byte> encodedT, ReadOnlySpan<int> r, ReadOnlySpan<int> error2,
        ReadOnlySpan<byte> message, Span<byte> ciphertext2)
    {
        Span<int> t = stackalloc int[MaxRank * Polynomial.Degree];
        t = t[..VectorSize];
        Span<int> v = stackalloc int[Polynomial.Degree];
        Span<int> decodedMessage = stackalloc int[Polynomial.Degree];
        Polynomial.Decode(encodedT, 12, t);
        Polynomial.DotNtt(t, r, v);
        Polynomial.InverseNtt(v);
        Polynomial.Decode(message, 1, decodedMessage);
        for (int i = 0; i < v.Length; i++)
            v[i] += error2[i] + decodedMessage[i];

        Polynomial.Encode(v, dv, ciphertext2);
        Polynomial.Clear(v);
        Polynomial.Clear(decodedMessage);
    }

    private void Decrypt(ReadOnlySpan<int> secret, ReadOnlySpan<byte> ciphertext, Span<byte> message)
    {
        Span<int> u = stackalloc int[MaxRank * Polynomial.Degree];
        u = u[..VectorSize];
        Span<int> v = stackalloc int[Polynomial.Degree];
        Span<int> product = stackalloc int[Polynomial.Degree];
        Polynomial.Decode(ciphertext[..Ciphertext1Size], du, u);
        for (int i = 0; i < u.Length; i += Polynomial.Degree)
            Polynomial.ForwardNtt(u.Slice(i, Polynomial.Degree));

        Polynomial.DotNtt(secret, u, product);
        Polynomial.InverseNtt(product);
        Polynomial.Decode(ciphertext[Ciphertext1Size..], dv, v);
        for (int i = 0; i < v.Length; i++)
            v[i] -= product[i];

        Polynomial.Encode(v, 1, message);
        Polynomial.Clear(v);
        Polynomial.Clear(product);
    }

    internal static void RequireLength(ReadOnlySpan<byte> input, int length, string parameter)
    {
        if (input.Length != length)
            throw new ArgumentException($"Expected {length} bytes.", parameter);
    }
}
