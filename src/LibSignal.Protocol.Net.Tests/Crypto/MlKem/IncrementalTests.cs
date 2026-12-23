// SPDX-License-Identifier: AGPL-3.0-only
// Follows libcrux-ml-kem 0.0.13 tests/incremental.rs and tests/nistkats.rs,
// plus SPQR v1.7.1 src/incremental_mlkem768.rs.

#nullable enable

using System;
using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Incremental = LibSignal.Crypto.MlKem.MlKem768Incremental;
using Error = LibSignal.Crypto.MlKem.MlKem768Incremental.Error;

namespace LibSignal.Crypto.MlKem.Tests;

/// <summary>Compatibility and validation tests for split ML-KEM-768.</summary>
[TestClass]
public sealed class IncrementalTests
{
    private const int SecretOffset = Incremental.HeaderSize + Incremental.EncapsulationKeySize;
    private const int MatrixOffset = SecretOffset + 1536 + 32;

    /// <summary>Matches both key encodings, the state, both ciphertext parts and the shared secret against libcrux.</summary>
    [TestMethod]
    public void SerializedKnownAnswers()
    {
        using Stream stream = typeof(IncrementalTests).Assembly.GetManifestResourceStream("Kats.libcrux_incremental_768.json")
            ?? throw new InvalidOperationException("Missing libcrux incremental vectors.");
        using JsonDocument document = JsonDocument.Parse(stream);
        Assert.AreEqual(4, document.RootElement.GetArrayLength());
        foreach (JsonElement vector in document.RootElement.EnumerateArray())
        {
            byte[] seed = Bytes(64, vector.GetProperty("seedByte").GetByte());
            byte[] randomness = Bytes(32, vector.GetProperty("randomnessByte").GetByte());
            using Incremental.KeyPairBytes keys = Incremental.KeyPairBytes.FromSeed(seed);
            using Incremental.KeyPairCompressedBytes packed = Incremental.KeyPairCompressedBytes.FromSeed(seed);
            (byte[] ct1, byte[] state, byte[] ss) = Incremental.Encapsulate1(keys.Pk1, randomness);
            byte[] ct2 = Incremental.Encapsulate2(state, keys.Pk2);
            AssertDigest(vector, "keyPair", keys.AsSpan());
            AssertDigest(vector, "compressedKeyPair", packed.Sk);
            AssertDigest(vector, "state", state);
            AssertDigest(vector, "ciphertext1", ct1);
            AssertDigest(vector, "ciphertext2", ct2);
            AssertDigest(vector, "sharedSecret", ss);
            CollectionAssert.AreEqual(ss, Incremental.DecapsulateIncrementalKey(keys.AsSpan(), ct1, ct2));
            CollectionAssert.AreEqual(ss, Incremental.DecapsulateCompressedKey(packed.Sk, ct1, ct2));
        }
    }

    /// <summary>Checks split and non-incremental ML-KEM against the same 100 deterministic inputs.</summary>
    [TestMethod]
    public void MatchesNonIncrementalKnownAnswers()
    {
        foreach (JsonElement vector in MlKemTests.ReadVectors("mlkem_768"))
        {
            byte[] seed = MlKemTests.Field(vector, "key_generation_seed");
            byte[] randomness = MlKemTests.Field(vector, "encapsulation_seed");
            using Incremental.KeyPairCompressedBytes keys = Incremental.KeyPairCompressedBytes.FromSeed(seed);
            byte[] publicKey = [.. keys.Pk2, .. keys.Pk1[..32]];
            Assert.IsTrue(Incremental.ValidatePkBytes(keys.Pk1, keys.Pk2));
            Assert.IsTrue(MlKem.MlKem768.ValidatePrivateKey(keys.Sk));

            (byte[] ct1, byte[] state, byte[] ss) = Incremental.Encapsulate1(keys.Pk1, randomness);
            byte[] ct2 = Incremental.Encapsulate2(state, keys.Pk2);
            (byte[] normalCiphertext, byte[] normalSecret) = MlKem.MlKem768.Encapsulate(publicKey, randomness);
            byte[] joined = [.. ct1, .. ct2];
            CollectionAssert.AreEqual(normalCiphertext, joined);
            CollectionAssert.AreEqual(normalSecret, ss);
            CollectionAssert.AreEqual(MlKemTests.Field(vector, "shared_secret"), ss);
            CollectionAssert.AreEqual(ss, Incremental.DecapsulateCompressedKey(keys.Sk, ct1, ct2));
        }
    }

    /// <summary>Checks SPQR's round trip and its legacy state repair, including an endian-ambiguous error polynomial.</summary>
    [TestMethod]
    public void SpqrRoundTripAndLegacyState()
    {
        using Incremental.KeyPairCompressedBytes keys = Incremental.KeyPairCompressedBytes.Generate();
        (byte[] ct1, byte[] state, byte[] ss) = Incremental.Encapsulate1(keys.Pk1);
        Assert.IsTrue(Incremental.EkCanonical(keys.Pk2));
        Assert.IsTrue(Incremental.EncapsulationStateIsUsable(state));
        Assert.IsNull(Incremental.RepairLegacyEncapsulationState(state));
        byte[] ct2 = Incremental.Encapsulate2(state, keys.Pk2);
        CollectionAssert.AreEqual(ss, Incremental.DecapsulateCompressedKey(keys.Sk, ct1, ct2));

        SetInt16(state, 1536, 2);
        CheckLegacyState(state, keys.Pk2);

        // Zero and -1 have the same byte representation in either order. The r vector must decide.
        state.AsSpan(1536, 512).Fill(0xFF);
        SetInt16(state, 0, 0x7F);
        CheckLegacyState(state, keys.Pk2);

        // If both interpretations are in range, SPQR keeps the original bytes.
        state.AsSpan(0, 1536).Clear();
        Assert.IsNull(Incremental.RepairLegacyEncapsulationState(state));
    }

    /// <summary>Checks that both split decapsulation APIs implicitly reject a change in either ciphertext part.</summary>
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public void ImplicitRejection(bool tamperFirstPart)
    {
        byte[] seed = Bytes(64, 0x52);
        using Incremental.KeyPairBytes keys = Incremental.KeyPairBytes.FromSeed(seed);
        using Incremental.KeyPairCompressedBytes packed = Incremental.KeyPairCompressedBytes.FromSeed(seed);
        (byte[] ct1, byte[] state, byte[] ss) = Incremental.Encapsulate1(keys.Pk1, Bytes(32, 0x77));
        byte[] ct2 = Incremental.Encapsulate2(state, keys.Pk2);
        (tamperFirstPart ? ct1 : ct2)[0] ^= 0x80;
        byte[] rejectionInput = [.. seed.AsSpan(32), .. ct1, .. ct2];
        byte[] expected = Shake256.HashData(rejectionInput, 32);
        CollectionAssert.AreNotEqual(ss, expected);
        CollectionAssert.AreEqual(expected, Incremental.DecapsulateIncrementalKey(keys.AsSpan(), ct1, ct2));
        CollectionAssert.AreEqual(expected, Incremental.DecapsulateCompressedKey(packed.Sk, ct1, ct2));
    }

    /// <summary>Validates state bounds at both ends of each field and checks both byte orders for unusable states.</summary>
    [TestMethod]
    public void StateCoefficientBounds()
    {
        using Incremental.KeyPairBytes keys = Incremental.KeyPairBytes.FromSeed(Bytes(64, 1));
        (_, byte[] state, _) = Incremental.Encapsulate1(keys.Pk1, Bytes(32, 0x5B));
        byte[] pk2 = keys.Pk2.ToArray();
        foreach ((int offset, short bound) in new (int, short)[] { (0, 3328), (1534, 3328), (1536, 2), (2046, 2) })
        {
            foreach (short value in Boundaries((short)-bound, bound))
            {
                byte[] modified = (byte[])state.Clone();
                SetInt16(modified, offset, value);
                if (value >= -bound && value <= bound)
                    Incremental.Encapsulate2(modified, pk2);
                else
                    Throws(Error.InvalidState, () => Incremental.Encapsulate2(modified, pk2));
            }
        }

        foreach (int offset in new[] { 0, 2, 1534, 1536, 1538, 2046 })
        {
            foreach (byte[] source in new[] { state, SwapState(state) })
            {
                byte[] modified = (byte[])source.Clone();
                SetInt16(modified, offset, 0x7F7F);
                Assert.IsFalse(Incremental.EncapsulationStateIsUsable(modified));
                Throws(Error.InvalidState, () => Incremental.RepairLegacyEncapsulationState(modified));
            }
        }

        state.AsSpan(2048).Fill(0xFF);
        Incremental.Encapsulate2(state, pk2);
    }

    /// <summary>Checks key pair coefficient bounds, public key hash and use of the serialized matrix.</summary>
    [TestMethod]
    public void SerializedKeyValidation()
    {
        using Incremental.KeyPairBytes keys = Incremental.KeyPairBytes.FromSeed(Bytes(64, 2));
        byte[] key = keys.ToBytes();
        (byte[] ct1, byte[] state, byte[] ss) = Incremental.Encapsulate1(keys.Pk1, Bytes(32, 0x58));
        byte[] ct2 = Incremental.Encapsulate2(state, keys.Pk2);
        foreach ((int offset, short min, short max) in new (int, short, short)[]
        {
            (SecretOffset, -3328, 3328), (SecretOffset + 1534, -3328, 3328),
            (MatrixOffset, 0, 3328), (Incremental.KeyPairSize - 2, 0, 3328)
        })
        {
            foreach (short value in Boundaries(min, max))
            {
                byte[] modified = (byte[])key.Clone();
                SetInt16(modified, offset, value);
                if (value >= min && value <= max)
                    Incremental.DecapsulateIncrementalKey(modified, ct1, ct2);
                else
                    Throws(Error.InvalidKeyPair, () => Incremental.DecapsulateIncrementalKey(modified, ct1, ct2));
            }
        }

        foreach (int offset in new[] { 0, 31, 32, 63, 64, SecretOffset - 1 })
        {
            byte[] modified = (byte[])key.Clone();
            modified[offset] ^= 1;
            bool canonical = Incremental.EkCanonical(Incremental.Pk2(modified));
            Throws(canonical ? Error.InvalidKeyPair : Error.InvalidPublicKey,
                () => Incremental.DecapsulateIncrementalKey(modified, ct1, ct2));

            if (canonical && (offset < 32 || offset >= 64))
            {
                Rehash(modified.AsSpan(0, 64), Incremental.Pk2(modified));
                Incremental.DecapsulateIncrementalKey(modified, ct1, ct2);
            }
        }

        CollectionAssert.AreEqual(ss, Incremental.DecapsulateIncrementalKey(key, ct1, ct2));
        key.AsSpan(MatrixOffset).Clear();
        CollectionAssert.AreNotEqual(ss, Incremental.DecapsulateIncrementalKey(key, ct1, ct2));
    }

    /// <summary>Validates split public keys, including non-canonical coefficients with a correct hash.</summary>
    [TestMethod]
    public void Pk2CanonicalAndMatchesHeader()
    {
        using Incremental.KeyPairBytes keys = Incremental.KeyPairBytes.FromSeed(Bytes(64, 3));
        (_, byte[] state, _) = Incremental.Encapsulate1(keys.Pk1, Bytes(32, 0x59));
        byte[] pk1 = keys.Pk1.ToArray();
        byte[] pk2 = keys.Pk2.ToArray();
        Assert.IsTrue(Incremental.ValidatePkBytes(pk1, pk2));
        Incremental.ValidatePk(pk1, pk2);
        Throws(Error.InvalidInputLength, () => Incremental.ValidatePk(pk1.AsSpan(1), pk2));
        Throws(Error.InvalidInputLength, () => Incremental.ValidatePk(pk1, [.. pk2, 0]));
        Assert.IsFalse(Incremental.ValidatePkBytes(pk1.AsSpan(1), pk2));
        Assert.IsFalse(Incremental.ValidatePkBytes(pk1, pk2.AsSpan(1)));
        Assert.IsFalse(Incremental.ValidatePkBytes(pk1, [.. pk2, 0]));
        Assert.IsFalse(Incremental.EkCanonical(pk2.AsSpan(1)));

        foreach (int index in new[] { 0, 767 })
        {
            byte[] modified = (byte[])pk2.Clone();
            MlKemTests.SetCoefficient(modified, index, 3328);
            Assert.IsTrue(Incremental.EkCanonical(modified));
            Incremental.Encapsulate2(state, modified);
            foreach (int value in new[] { 3329, 4095 })
            {
                MlKemTests.SetCoefficient(modified, index, value);
                Assert.IsFalse(Incremental.EkCanonical(modified));
                Assert.IsFalse(Incremental.ValidatePkBytes(pk1, modified));
                Rehash(pk1, modified);
                Assert.IsFalse(Incremental.ValidatePkBytes(pk1, modified));
                Throws(Error.InvalidPublicKey, () => Incremental.ValidatePk(pk1, modified));
                Throws(Error.InvalidPublicKey, () => Incremental.Encapsulate2(state, modified));
                byte[] serialized = keys.ToBytes();
                pk1.CopyTo(serialized, 0);
                modified.CopyTo(serialized, Incremental.HeaderSize);
                Throws(Error.InvalidPublicKey, () => Incremental.DecapsulateIncrementalKey(
                    serialized, new byte[Incremental.Ciphertext1Size], new byte[Incremental.Ciphertext2Size]));
            }
        }
    }

    /// <summary>Checks input and output lengths and the compatibility of the allocating and buffer overloads.</summary>
    [TestMethod]
    public void BufferSizes()
    {
        byte[] seed = Bytes(64, 5);
        byte[] randomness = Bytes(32, 6);
        using Incremental.KeyPairBytes keys = Incremental.KeyPairBytes.FromSeed(seed);
        byte[] pk1 = keys.Pk1.ToArray();
        (byte[] ct1, byte[] state, byte[] ss) = Incremental.Encapsulate1(pk1, randomness);
        byte[] ct2 = Incremental.Encapsulate2(state, keys.Pk2);
        byte[] buffer = Bytes(Incremental.EncapsulationStateSize + 7, 0xAA);
        byte[] secret = Bytes(40, 0xBB);

        foreach (int length in new[] { 0, 1, Incremental.EncapsulationStateSize - 1 })
            Throws(Error.InvalidOutputLength, () => Incremental.Encapsulate1(pk1, randomness, buffer.AsSpan(0, length), secret));

        foreach (int length in new[] { 0, 31 })
            Throws(Error.InvalidOutputLength, () => Incremental.Encapsulate1(pk1, randomness, buffer, secret.AsSpan(0, length)));

        Throws(Error.InvalidInputLength, () => Incremental.Encapsulate1(pk1.AsSpan(1), randomness, buffer, secret));
        Throws(Error.InvalidInputLength, () => Incremental.Encapsulate2(state.AsSpan(1), keys.Pk2));
        Throws(Error.InvalidInputLength, () => Incremental.Encapsulate2(state, keys.Pk2[1..]));
        CollectionAssert.AreEqual(ct1, Incremental.Encapsulate1(pk1, randomness, buffer, secret));
        CollectionAssert.AreEqual(state, buffer[..Incremental.EncapsulationStateSize]);
        CollectionAssert.AreEqual(Bytes(7, 0xAA), buffer[Incremental.EncapsulationStateSize..]);
        CollectionAssert.AreEqual(ss, secret[..32]);
        CollectionAssert.AreEqual(Bytes(8, 0xBB), secret[32..]);

        byte[] pk2 = new byte[Incremental.EncapsulationKeySize + 3];
        Throws(Error.InvalidOutputLength, () => keys.Pk1Bytes(pk1.AsSpan(1)));
        Throws(Error.InvalidOutputLength, () => keys.Pk2Bytes(pk2.AsSpan(0, 0)));
        keys.Pk1Bytes(pk1);
        keys.Pk2Bytes(pk2);
        CollectionAssert.AreEqual(keys.Pk1.ToArray(), pk1);
        CollectionAssert.AreEqual(keys.Pk2.ToArray(), pk2[..Incremental.EncapsulationKeySize]);
        CollectionAssert.AreEqual(new byte[3], pk2[^3..]);

        byte[] encoded = new byte[Incremental.KeyPairSize + 1];
        foreach (int length in new[] { 0, 1, Incremental.KeyPairSize - 1 })
        {
            Throws(Error.InvalidOutputLength, () => Incremental.GenerateKeyPair(seed, encoded.AsSpan(0, length)));
            Throws(Error.InvalidInputLength, () => Incremental.DecapsulateIncrementalKey(encoded.AsSpan(0, length), ct1, ct2));
        }

        Incremental.GenerateKeyPair(seed, encoded);
        CollectionAssert.AreEqual(keys.ToBytes(), encoded[..Incremental.KeyPairSize]);
        CollectionAssert.AreEqual(ss, Incremental.DecapsulateIncrementalKey(encoded, ct1, ct2));
        Assert.AreEqual(0, encoded[^1]);

        byte[] compressed = new byte[Incremental.CompressedKeyPairSize];
        Incremental.GenerateKeyPairCompressed(seed, compressed);
        CollectionAssert.AreEqual(MlKem.MlKem768.GenerateKeyPair(seed).PrivateKey, compressed);
        foreach (int offset in new[] { 1152, 2335, 2336, 2367 })
        {
            byte[] modified = (byte[])compressed.Clone();
            modified[offset] ^= 1;
            Assert.IsFalse(MlKem.MlKem768.ValidatePrivateKey(modified));
        }
    }

    /// <summary>Rejects arbitrary out-of-range states and uncompressed key pairs while accepting raw compressed inputs.</summary>
    [TestMethod]
    public void ArbitraryEncodings()
    {
        using Incremental.KeyPairBytes keys = Incremental.KeyPairBytes.FromSeed(Bytes(64, 8));
        byte[] publicPart = keys.Pk2.ToArray();
        (_, byte[] state, _) = Incremental.Encapsulate1(keys.Pk1, Bytes(32, 0x52));
        foreach (byte pattern in new byte[] { 0x00, 0x7F, 0x80, 0xFF, 0x13, 0xA5 })
        {
            byte[] arbitraryState = Pattern(Incremental.EncapsulationStateSize, pattern);
            byte[] arbitraryPk2 = Pattern(Incremental.EncapsulationKeySize, pattern);
            byte[] arbitraryKey = Pattern(Incremental.KeyPairSize, pattern);
            byte[] ct1 = Pattern(Incremental.Ciphertext1Size, pattern);
            byte[] ct2 = Pattern(Incremental.Ciphertext2Size, pattern);
            Throws(Error.InvalidState, () => Incremental.Encapsulate2(arbitraryState, publicPart));
            if (IsCanonical(arbitraryPk2))
                Incremental.Encapsulate2(state, arbitraryPk2);
            else
                Throws(Error.InvalidPublicKey, () => Incremental.Encapsulate2(state, arbitraryPk2));

            Error keyError = IsCanonical(Incremental.Pk2(arbitraryKey)) ? Error.InvalidKeyPair : Error.InvalidPublicKey;
            Throws(keyError, () => Incremental.DecapsulateIncrementalKey(arbitraryKey, ct1, ct2));

            byte[] compressed = Pattern(Incremental.CompressedKeyPairSize, pattern);
            Assert.HasCount(32, Incremental.DecapsulateCompressedKey(compressed, ct1, ct2));
        }
    }

    private static void CheckLegacyState(byte[] state, ReadOnlySpan<byte> pk2)
    {
        byte[] swapped = SwapState(state);
        Assert.IsTrue(Incremental.EncapsulationStateIsUsable(swapped));
        byte[]? repaired = Incremental.RepairLegacyEncapsulationState(swapped);
        Assert.IsNotNull(repaired);
        CollectionAssert.AreEqual(state, repaired);
        CollectionAssert.AreEqual(Incremental.Encapsulate2(state, pk2), Incremental.Encapsulate2(repaired, pk2));
    }

    private static byte[] SwapState(byte[] state)
    {
        byte[] swapped = (byte[])state.Clone();
        for (int i = 0; i < 2048; i += 2)
            (swapped[i], swapped[i + 1]) = (swapped[i + 1], swapped[i]);

        return swapped;
    }

    private static void Rehash(Span<byte> pk1, ReadOnlySpan<byte> pk2)
    {
        byte[] publicKey = [.. pk2, .. pk1[..32]];
        SHA3_256.HashData(publicKey, pk1[32..]);
    }

    private static void AssertDigest(JsonElement vector, string field, ReadOnlySpan<byte> bytes) =>
        CollectionAssert.AreEqual(MlKemTests.Field(vector, field), SHA256.HashData(bytes), field);

    private static short[] Boundaries(short min, short max) =>
        [min, max, (short)(min - 1), (short)(max + 1), short.MinValue, short.MaxValue];

    private static void SetInt16(Span<byte> bytes, int offset, short value) =>
        BinaryPrimitives.WriteInt16LittleEndian(bytes[offset..], value);

    private static byte[] Bytes(int length, byte value)
    {
        byte[] bytes = new byte[length];
        bytes.AsSpan().Fill(value);
        return bytes;
    }

    private static byte[] Pattern(int length, byte pattern)
    {
        byte[] bytes = new byte[length];
        for (int i = 0; i < bytes.Length; i++)
            bytes[i] = (byte)(pattern * ((byte)i | 1) + ((byte)i >> 3));

        return bytes;
    }

    private static bool IsCanonical(ReadOnlySpan<byte> pk2)
    {
        for (int i = 0; i < pk2.Length; i += 3)
        {
            if ((pk2[i] | ((pk2[i + 1] & 15) << 8)) >= 3329 ||
                ((pk2[i + 1] >> 4) | (pk2[i + 2] << 4)) >= 3329)
                return false;
        }

        return true;
    }

    private static void Throws(Error error, Action action) =>
        Assert.AreEqual(error, Assert.ThrowsExactly<Incremental.IncrementalException>(action).Reason);
}
