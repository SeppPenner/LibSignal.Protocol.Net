// SPDX-License-Identifier: AGPL-3.0-only
// Follows libcrux-ml-kem 0.0.13 src/mlkem.rs and src/ind_cca/incremental.rs,
// src/ind_cca/incremental/types.rs and SPQR v1.7.1 src/incremental_mlkem768.rs.

#nullable enable

using System;
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace LibSignal.Crypto.MlKem;

/// <summary>Split ML-KEM-768 encapsulation and the libcrux incremental wire and storage formats.</summary>
public static class MlKem768Incremental
{
    /// <summary>The length of public key part 1 in bytes, encoded as rho || H(ek).</summary>
    public const int HeaderSize = 64;

    /// <summary>The length of public key part 2 in bytes, encoded as the 12-bit coefficients of t in NTT form.</summary>
    public const int EncapsulationKeySize = 1152;

    /// <summary>The length of ciphertext part 1 in bytes.</summary>
    public const int Ciphertext1Size = 960;

    /// <summary>The length of ciphertext part 2 in bytes.</summary>
    public const int Ciphertext2Size = 128;

    /// <summary>The length of the serialized encapsulation state in bytes.</summary>
    /// <remarks>The encoding is 768 little-endian signed NTT coefficients, 256 signed error coefficients and 32 message bytes.</remarks>
    public const int EncapsulationStateSize = 2080;

    /// <summary>The length of an uncompressed incremental key pair in bytes.</summary>
    public const int KeyPairSize = 7392;

    /// <summary>The length of a compressed incremental key pair in bytes.</summary>
    public const int CompressedKeyPairSize = 2400;

    private const int Rank = 3;
    private const int CoefficientsPerVector = Rank * Polynomial.Degree;
    private const int VectorBytes = CoefficientsPerVector * sizeof(short);
    private const int PolynomialBytes = Polynomial.Degree * sizeof(short);
    private const int StateRandomnessOffset = VectorBytes + PolynomialBytes;
    private const int SecretOffset = HeaderSize + EncapsulationKeySize;
    private const int RejectionSeedOffset = SecretOffset + VectorBytes;
    private const int MatrixOffset = RejectionSeedOffset + MlKem.SharedSecretSize;
    private const int CoefficientBound = Polynomial.Modulus - 1;
    private const int Error2Bound = 2;
    private static readonly MlKem Kem = MlKem.MlKem768;

    /// <summary>Errors reported by the serialized incremental API.</summary>
    public enum Error
    {
        /// <summary>An input span has the wrong length.</summary>
        InvalidInputLength,

        /// <summary>An output span has the wrong length.</summary>
        InvalidOutputLength,

        /// <summary>The public key encoding or its commitment is invalid.</summary>
        InvalidPublicKey,

        /// <summary>An encapsulation state coefficient is out of range.</summary>
        InvalidState,

        /// <summary>A serialized key pair failed the coefficient range or public key hash check.</summary>
        InvalidKeyPair
    }

    /// <summary>Reports a libcrux incremental input or encoding error.</summary>
    public sealed class IncrementalException : CryptographicException
    {
        internal IncrementalException(Error reason) : base(reason switch
        {
            Error.InvalidInputLength => "Invalid incremental ML-KEM input length.",
            Error.InvalidOutputLength => "Invalid incremental ML-KEM output length.",
            Error.InvalidPublicKey => "Invalid incremental ML-KEM public key.",
            Error.InvalidState => "Invalid incremental ML-KEM encapsulation state.",
            _ => "Invalid incremental ML-KEM key pair."
        }) => Reason = reason;

        /// <summary>The validation error.</summary>
        public Error Reason { get; }
    }

    /// <summary>An encoded uncompressed key pair. Dispose to clear its private key material.</summary>
    public sealed class KeyPairBytes : IDisposable
    {
        private readonly byte[] bytes = new byte[KeyPairSize];

        private KeyPairBytes(ReadOnlySpan<byte> seed) => GenerateKeyPair(seed, bytes);

        /// <summary>Generates an incremental key pair from a securely generated d || z seed.</summary>
        public static KeyPairBytes FromSeed(ReadOnlySpan<byte> seed) => new(seed);

        /// <summary>Generates an incremental key pair using system randomness.</summary>
        public static KeyPairBytes Generate()
        {
            Span<byte> seed = stackalloc byte[MlKem.KeyGenerationSeedSize];
            RandomNumberGenerator.Fill(seed);
            try
            {
                return FromSeed(seed);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(seed);
            }
        }

        /// <summary>The first public key part.</summary>
        public ReadOnlySpan<byte> Pk1 => MlKem768Incremental.Pk1(bytes);

        /// <summary>The second public key part.</summary>
        public ReadOnlySpan<byte> Pk2 => MlKem768Incremental.Pk2(bytes);

        /// <summary>Writes the first public key part to a buffer of at least <see cref="HeaderSize"/> bytes.</summary>
        public void Pk1Bytes(Span<byte> destination) => CopyPublicPart(Pk1, destination);

        /// <summary>Writes the second public key part to a buffer of at least <see cref="EncapsulationKeySize"/> bytes.</summary>
        public void Pk2Bytes(Span<byte> destination) => CopyPublicPart(Pk2, destination);

        /// <summary>The encoded key pair, for use with <see cref="DecapsulateIncrementalKey"/>.</summary>
        public ReadOnlySpan<byte> AsSpan() => bytes;

        /// <summary>Copies the encoded key pair. The caller owns the copy and its secret material.</summary>
        public byte[] ToBytes() => (byte[])bytes.Clone();

        /// <inheritdoc/>
        public void Dispose() => CryptographicOperations.ZeroMemory(bytes);
    }

    /// <summary>An incremental key pair in expanded ML-KEM private key format.</summary>
    public sealed class KeyPairCompressedBytes : IDisposable
    {
        private readonly byte[] bytes;

        private KeyPairCompressedBytes(byte[] bytes) => this.bytes = bytes;

        /// <summary>Generates a compressed key pair from a securely generated d || z seed.</summary>
        public static KeyPairCompressedBytes FromSeed(ReadOnlySpan<byte> seed) => new(Kem.GenerateKeyPair(seed).PrivateKey);

        /// <summary>Generates a compressed key pair using system randomness.</summary>
        public static KeyPairCompressedBytes Generate() => new(Kem.GenerateKeyPair().PrivateKey);

        /// <summary>The first public key part.</summary>
        public ReadOnlySpan<byte> Pk1 => bytes.AsSpan(2 * EncapsulationKeySize, HeaderSize);

        /// <summary>The second public key part.</summary>
        public ReadOnlySpan<byte> Pk2 => bytes.AsSpan(EncapsulationKeySize, EncapsulationKeySize);

        /// <summary>The expanded ML-KEM private key.</summary>
        public ReadOnlySpan<byte> Sk => bytes;

        /// <summary>The encoded compressed key pair.</summary>
        public ReadOnlySpan<byte> AsSpan() => bytes;

        /// <summary>Copies the encoded private key. The caller owns the copy and its secret material.</summary>
        public byte[] ToBytes() => (byte[])bytes.Clone();

        /// <inheritdoc/>
        public void Dispose() => CryptographicOperations.ZeroMemory(bytes);
    }

    /// <summary>Writes header, pk2, signed NTT secret coefficients, z and the transposed NTT matrix.</summary>
    /// <remarks>The coefficient arrays use little-endian signed 16-bit integers.</remarks>
    public static void GenerateKeyPair(ReadOnlySpan<byte> seed, Span<byte> keyPair)
    {
        RequireInputLength(seed, MlKem.KeyGenerationSeedSize);
        if (keyPair.Length < KeyPairSize)
            throw new IncrementalException(Error.InvalidOutputLength);

        using KeyPairCompressedBytes compressed = KeyPairCompressedBytes.FromSeed(seed);
        compressed.Pk1.CopyTo(keyPair);
        compressed.Pk2.CopyTo(keyPair[HeaderSize..]);
        compressed.Sk[^MlKem.SharedSecretSize..].CopyTo(keyPair[RejectionSeedOffset..]);

        Span<int> secret = stackalloc int[CoefficientsPerVector];
        Polynomial.Decode(compressed.Sk[..EncapsulationKeySize], 12, secret);
        WriteCoefficients(secret, keyPair[SecretOffset..], centered: true);
        Polynomial.Clear(secret);

        ReadOnlySpan<byte> rho = compressed.Pk1[..MlKem.DigestSize];
        Span<int> polynomial = stackalloc int[Polynomial.Degree];
        int offset = MatrixOffset;
        for (byte row = 0; row < Rank; row++)
        {
            for (byte column = 0; column < Rank; column++)
            {
                Polynomial.SampleUniform(rho, row, column, polynomial);
                WriteCoefficients(polynomial, keyPair[offset..], centered: false);
                offset += PolynomialBytes;
            }
        }
    }

    /// <summary>Writes a compressed incremental key pair in expanded ML-KEM private key format.</summary>
    public static void GenerateKeyPairCompressed(ReadOnlySpan<byte> seed, Span<byte> keyPair)
    {
        RequireInputLength(seed, MlKem.KeyGenerationSeedSize);
        if (keyPair.Length != CompressedKeyPairSize)
            throw new IncrementalException(Error.InvalidOutputLength);

        using KeyPairCompressedBytes compressed = KeyPairCompressedBytes.FromSeed(seed);
        compressed.Sk.CopyTo(keyPair);
    }

    /// <summary>Reads the header of a serialized uncompressed key pair.</summary>
    public static ReadOnlySpan<byte> Pk1(ReadOnlySpan<byte> keyPair)
    {
        RequireInputLength(keyPair, KeyPairSize);
        return keyPair[..HeaderSize];
    }

    /// <summary>Reads the second public key part of a serialized uncompressed key pair.</summary>
    public static ReadOnlySpan<byte> Pk2(ReadOnlySpan<byte> keyPair)
    {
        RequireInputLength(keyPair, KeyPairSize);
        return keyPair.Slice(HeaderSize, EncapsulationKeySize);
    }

    /// <summary>Checks that pk2 encodes only coefficients below q.</summary>
    public static bool EkCanonical(ReadOnlySpan<byte> pk2) =>
        pk2.Length == EncapsulationKeySize && Polynomial.IsCanonical(pk2);

    /// <summary>Checks the encoding of pk2 and its commitment in pk1.</summary>
    /// <remarks>Validate both parts before using the shared secret returned by encapsulation.</remarks>
    public static bool ValidatePkBytes(ReadOnlySpan<byte> pk1, ReadOnlySpan<byte> pk2)
    {
        if (pk1.Length != HeaderSize || !EkCanonical(pk2))
            return false;

        Span<byte> publicKey = stackalloc byte[EncapsulationKeySize + MlKem.DigestSize];
        AssemblePublicKey(pk1, pk2, publicKey);
        return HashMatches(pk1, publicKey);
    }

    /// <summary>Validates both public key parts and reports the cause of validation failures.</summary>
    /// <exception cref="IncrementalException">A public key part has an invalid length, coefficient or commitment.</exception>
    public static void ValidatePk(ReadOnlySpan<byte> pk1, ReadOnlySpan<byte> pk2)
    {
        RequireInputLength(pk1, HeaderSize);
        RequireInputLength(pk2, EncapsulationKeySize);
        if (!ValidatePkBytes(pk1, pk2))
            throw new IncrementalException(Error.InvalidPublicKey);
    }

    /// <summary>Creates ciphertext part 1, encoded state and a shared secret using system randomness.</summary>
    /// <remarks>Validate both public key parts before using the shared secret.</remarks>
    public static (byte[] Ciphertext1, byte[] State, byte[] SharedSecret) Encapsulate1(ReadOnlySpan<byte> pk1)
    {
        Span<byte> randomness = stackalloc byte[MlKem.EncapsulationSeedSize];
        RandomNumberGenerator.Fill(randomness);
        try
        {
            return Encapsulate1(pk1, randomness);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(randomness);
        }
    }

    /// <summary>Creates ciphertext part 1, encoded state and a shared secret using a 32-byte random message.</summary>
    /// <remarks>Use fresh cryptographically secure randomness and validate both public key parts before using the shared secret.</remarks>
    public static (byte[] Ciphertext1, byte[] State, byte[] SharedSecret) Encapsulate1(
        ReadOnlySpan<byte> pk1, ReadOnlySpan<byte> randomness)
    {
        byte[] state = new byte[EncapsulationStateSize];
        byte[] sharedSecret = new byte[MlKem.SharedSecretSize];
        byte[] ciphertext1 = Encapsulate1(pk1, randomness, state, sharedSecret);
        return (ciphertext1, state, sharedSecret);
    }

    /// <summary>Creates ciphertext part 1 and writes the encoded state and shared secret into caller buffers.</summary>
    /// <remarks>Use fresh cryptographically secure randomness and validate both public key parts before using the shared secret.</remarks>
    public static byte[] Encapsulate1(
        ReadOnlySpan<byte> pk1, ReadOnlySpan<byte> randomness, Span<byte> state, Span<byte> sharedSecret)
    {
        RequireInputLength(randomness, MlKem.EncapsulationSeedSize);
        if (pk1.Length < HeaderSize)
            throw new IncrementalException(Error.InvalidInputLength);
        if (state.Length < EncapsulationStateSize || sharedSecret.Length < MlKem.SharedSecretSize)
            throw new IncrementalException(Error.InvalidOutputLength);

        Span<byte> hashed = stackalloc byte[2 * MlKem.DigestSize];
        Span<int> r = stackalloc int[CoefficientsPerVector];
        Span<int> error2 = stackalloc int[Polynomial.Degree];
        byte[] ciphertext = new byte[Ciphertext1Size];
        MlKem.PrepareEncapsulation(randomness, pk1.Slice(MlKem.DigestSize, MlKem.DigestSize), hashed);
        Kem.EncryptPart1(pk1[..MlKem.DigestSize], hashed[MlKem.SharedSecretSize..], r, error2, ciphertext, default);
        randomness.CopyTo(state[StateRandomnessOffset..]);
        WriteCoefficients(r, state, centered: true);
        WriteCoefficients(error2, state[VectorBytes..], centered: false);
        hashed[..MlKem.SharedSecretSize].CopyTo(sharedSecret);
        Polynomial.Clear(r);
        Polynomial.Clear(error2);
        CryptographicOperations.ZeroMemory(hashed);
        return ciphertext;
    }

    /// <summary>Creates ciphertext part 2 from little-endian state and the second public key part.</summary>
    /// <remarks>Call <see cref="ValidatePkBytes"/> to check that both parts belong to the same key.</remarks>
    public static byte[] Encapsulate2(ReadOnlySpan<byte> state, ReadOnlySpan<byte> pk2)
    {
        RequireInputLength(state, EncapsulationStateSize);
        RequireInputLength(pk2, EncapsulationKeySize);
        if (!EkCanonical(pk2))
            throw new IncrementalException(Error.InvalidPublicKey);
        if (!StateInRange(state, bigEndian: false))
            throw new IncrementalException(Error.InvalidState);

        Span<int> r = stackalloc int[CoefficientsPerVector];
        Span<int> error2 = stackalloc int[Polynomial.Degree];
        ReadCoefficients(state, r);
        ReadCoefficients(state[VectorBytes..], error2);
        byte[] ciphertext = new byte[Ciphertext2Size];
        Kem.EncryptPart2(pk2, r, error2, state[StateRandomnessOffset..], ciphertext);
        Polynomial.Clear(r);
        Polynomial.Clear(error2);
        return ciphertext;
    }

    /// <summary>Checks whether the state is in range in either byte order supported by SPQR.</summary>
    public static bool EncapsulationStateIsUsable(ReadOnlySpan<byte> state) =>
        state.Length == EncapsulationStateSize &&
        (StateInRange(state, bigEndian: false) | StateInRange(state, bigEndian: true));

    /// <summary>Returns a corrected copy of a legacy byte-swapped state, or null if it is already usable as encoded.</summary>
    /// <remarks>Implements the SPQR compatibility check for libcrux issue 1275. The final 32 bytes are copied verbatim.</remarks>
    public static byte[]? RepairLegacyEncapsulationState(ReadOnlySpan<byte> state)
    {
        RequireInputLength(state, EncapsulationStateSize);
        bool littleEndian = StateInRange(state, bigEndian: false);
        bool bigEndian = StateInRange(state, bigEndian: true);
        if (littleEndian)
            return null;
        if (!bigEndian)
            throw new IncrementalException(Error.InvalidState);

        byte[] repaired = state.ToArray();
        for (int i = 0; i < StateRandomnessOffset; i += sizeof(short))
            (repaired[i], repaired[i + 1]) = (repaired[i + 1], repaired[i]);

        return repaired;
    }

    /// <summary>Validates an uncompressed incremental key pair and decapsulates both ciphertext parts.</summary>
    public static byte[] DecapsulateIncrementalKey(
        ReadOnlySpan<byte> keyPair, ReadOnlySpan<byte> ciphertext1, ReadOnlySpan<byte> ciphertext2)
    {
        if (keyPair.Length < KeyPairSize)
            throw new IncrementalException(Error.InvalidInputLength);
        Span<byte> ciphertext = stackalloc byte[Ciphertext1Size + Ciphertext2Size];
        JoinCiphertext(ciphertext1, ciphertext2, ciphertext);

        ReadOnlySpan<byte> pk1 = keyPair[..HeaderSize];
        ReadOnlySpan<byte> pk2 = keyPair.Slice(HeaderSize, EncapsulationKeySize);
        if (!EkCanonical(pk2))
            throw new IncrementalException(Error.InvalidPublicKey);

        ReadOnlySpan<byte> encodedSecret = keyPair.Slice(SecretOffset, VectorBytes);
        ReadOnlySpan<byte> encodedMatrix = keyPair.Slice(MatrixOffset, Rank * VectorBytes);
        if (!(CoefficientsInRange(encodedSecret, -CoefficientBound, CoefficientBound, false) &
              CoefficientsInRange(encodedMatrix, 0, CoefficientBound, false)))
            throw new IncrementalException(Error.InvalidKeyPair);

        Span<byte> publicKey = stackalloc byte[EncapsulationKeySize + MlKem.DigestSize];
        AssemblePublicKey(pk1, pk2, publicKey);
        if (!HashMatches(pk1, publicKey))
            throw new IncrementalException(Error.InvalidKeyPair);

        Span<int> secret = stackalloc int[CoefficientsPerVector];
        Span<int> matrix = stackalloc int[Rank * CoefficientsPerVector];
        ReadCoefficients(encodedSecret, secret);
        ReadCoefficients(encodedMatrix, matrix);
        byte[] sharedSecret = Kem.DecapsulateCore(
            secret, publicKey, pk1[MlKem.DigestSize..], keyPair.Slice(RejectionSeedOffset, MlKem.SharedSecretSize),
            ciphertext, matrix);
        Polynomial.Clear(secret);
        return sharedSecret;
    }

    /// <summary>Decapsulates both ciphertext parts using an expanded ML-KEM private key.</summary>
    /// <remarks>As with libcrux, validate an imported compressed key using <see cref="MlKem.ValidatePrivateKey(ReadOnlySpan{byte})"/> before calling.</remarks>
    public static byte[] DecapsulateCompressedKey(
        ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> ciphertext1, ReadOnlySpan<byte> ciphertext2)
    {
        RequireInputLength(privateKey, CompressedKeyPairSize);
        Span<byte> ciphertext = stackalloc byte[Ciphertext1Size + Ciphertext2Size];
        JoinCiphertext(ciphertext1, ciphertext2, ciphertext);
        return Kem.DecapsulateUnchecked(privateKey, ciphertext);
    }

    private static void JoinCiphertext(ReadOnlySpan<byte> ciphertext1, ReadOnlySpan<byte> ciphertext2, Span<byte> ciphertext)
    {
        RequireInputLength(ciphertext1, Ciphertext1Size);
        RequireInputLength(ciphertext2, Ciphertext2Size);
        ciphertext1.CopyTo(ciphertext);
        ciphertext2.CopyTo(ciphertext[Ciphertext1Size..]);
    }

    private static void CopyPublicPart(ReadOnlySpan<byte> part, Span<byte> destination)
    {
        if (destination.Length < part.Length)
            throw new IncrementalException(Error.InvalidOutputLength);

        part.CopyTo(destination);
    }

    private static void AssemblePublicKey(ReadOnlySpan<byte> pk1, ReadOnlySpan<byte> pk2, Span<byte> publicKey)
    {
        pk2.CopyTo(publicKey);
        pk1[..MlKem.DigestSize].CopyTo(publicKey[EncapsulationKeySize..]);
    }

    private static bool HashMatches(ReadOnlySpan<byte> pk1, ReadOnlySpan<byte> publicKey)
    {
        Span<byte> hash = stackalloc byte[MlKem.DigestSize];
        Keccak.Hash256(publicKey, hash);
        return CryptographicOperations.FixedTimeEquals(pk1[MlKem.DigestSize..], hash);
    }

    private static bool StateInRange(ReadOnlySpan<byte> state, bool bigEndian) =>
        CoefficientsInRange(state[..VectorBytes], -CoefficientBound, CoefficientBound, bigEndian) &
        CoefficientsInRange(state.Slice(VectorBytes, PolynomialBytes), -Error2Bound, Error2Bound, bigEndian);

    private static bool CoefficientsInRange(ReadOnlySpan<byte> bytes, int min, int max, bool bigEndian)
    {
        int invalid = 0;
        for (int i = 0; i < bytes.Length; i += sizeof(short))
        {
            int coefficient = bigEndian
                ? BinaryPrimitives.ReadInt16BigEndian(bytes[i..])
                : BinaryPrimitives.ReadInt16LittleEndian(bytes[i..]);
            invalid |= (coefficient - min) | (max - coefficient);
        }

        return invalid >= 0;
    }

    private static void ReadCoefficients(ReadOnlySpan<byte> bytes, Span<int> coefficients)
    {
        for (int i = 0; i < coefficients.Length; i++)
            coefficients[i] = BinaryPrimitives.ReadInt16LittleEndian(bytes[(i * sizeof(short))..]);
    }

    private static void WriteCoefficients(ReadOnlySpan<int> coefficients, Span<byte> bytes, bool centered)
    {
        for (int i = 0; i < coefficients.Length; i++)
        {
            int coefficient = centered ? Polynomial.Center(coefficients[i]) : coefficients[i];
            BinaryPrimitives.WriteInt16LittleEndian(bytes[(i * sizeof(short))..], (short)coefficient);
        }
    }

    private static void RequireInputLength(ReadOnlySpan<byte> bytes, int size)
    {
        if (bytes.Length != size)
            throw new IncrementalException(Error.InvalidInputLength);
    }
}
