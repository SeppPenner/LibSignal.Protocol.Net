// SPDX-License-Identifier: AGPL-3.0-only
// Follows libcrux-ml-kem 0.0.13 tests/nistkats.rs and tests/ml-kem.rs.

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using DotNetKem = System.Security.Cryptography.MLKem;
using PortableKem = LibSignal.Crypto.MlKem.MlKem;

namespace LibSignal.Crypto.MlKem.Tests;

/// <summary>Known answers, validation and independent implementation checks for ML-KEM.</summary>
[TestClass]
public sealed class MlKemTests
{
    /// <summary>Checks every vector in the upstream NIST KAT file for the chosen parameter set.</summary>
    [TestMethod]
    [DataRow(512)]
    [DataRow(768)]
    [DataRow(1024)]
    public void KnownAnswers(int parameterSet) => CheckKnownAnswers(Parameters(parameterSet), $"mlkem_{parameterSet}");

    /// <summary>Checks all upstream Kyber1024 round 3 vectors.</summary>
    [TestMethod]
    public void KyberKnownAnswers() => CheckKnownAnswers(PortableKem.Kyber1024, "kyber_1024");

    /// <summary>Checks libcrux's Kyber rejection output, including its ciphertext-bound KDF.</summary>
    [TestMethod]
    public void KyberImplicitRejection()
    {
        PortableKem kem = PortableKem.Kyber1024;
        byte[] seed = new byte[PortableKem.KeyGenerationSeedSize];
        seed.AsSpan().Fill(0x22);
        (byte[] publicKey, byte[] privateKey) = kem.GenerateKeyPair(seed);
        byte[] randomness = new byte[PortableKem.EncapsulationSeedSize];
        randomness.AsSpan().Fill(0x33);
        (byte[] ciphertext, byte[] sharedSecret) = kem.Encapsulate(publicKey, randomness);
        ciphertext[^1] ^= 0x80;

        byte[] rejectionInput = new byte[32 + ciphertext.Length];
        seed.AsSpan(32).CopyTo(rejectionInput);
        ciphertext.CopyTo(rejectionInput.AsSpan(32));
        byte[] kdfInput = new byte[64];
        Shake256.HashData(rejectionInput, kdfInput.AsSpan(0, 32));
        SHA3_256.HashData(ciphertext, kdfInput.AsSpan(32));
        byte[] expected = Shake256.HashData(kdfInput, 32);
        byte[] actual = kem.Decapsulate(privateKey, ciphertext);
        CollectionAssert.AreEqual(Convert.FromHexString("55123D47598265C0ACCD1F2F39B4DDDF64FFF8E870D22F0982FD2D414E545DE1"), actual);
        CollectionAssert.AreNotEqual(sharedSecret, actual);
        CollectionAssert.AreEqual(expected, actual);
    }

    /// <summary>Matches expanded keys byte for byte and checks encapsulation in both directions.</summary>
    [TestMethod]
    [DataRow(768)]
    [DataRow(1024)]
    public void DotNetInteroperability(int parameterSet)
    {
        MLKemAlgorithm algorithm = parameterSet == 768 ? MLKemAlgorithm.MLKem768 : MLKemAlgorithm.MLKem1024;
        PortableKem kem = Parameters(parameterSet);
        for (int i = 0; i < 64; i++)
        {
            byte[] seed = RandomNumberGenerator.GetBytes(PortableKem.KeyGenerationSeedSize);
            (byte[] publicKey, byte[] privateKey) = kem.GenerateKeyPair(seed);
            using DotNetKem fromSeed = DotNetKem.ImportPrivateSeed(algorithm, seed);
            CollectionAssert.AreEqual(publicKey, fromSeed.ExportEncapsulationKey(), $"Public key at iteration {i}");
            CollectionAssert.AreEqual(privateKey, fromSeed.ExportDecapsulationKey(), $"Private key at iteration {i}");

            using DotNetKem fromPublicKey = DotNetKem.ImportEncapsulationKey(algorithm, publicKey);
            fromPublicKey.Encapsulate(out byte[] dotNetCiphertext, out byte[] dotNetSecret);
            CollectionAssert.AreEqual(dotNetSecret, kem.Decapsulate(privateKey, dotNetCiphertext));

            using DotNetKem dotNetKey = DotNetKem.GenerateKey(algorithm);
            (byte[] ciphertext, byte[] sharedSecret) = kem.Encapsulate(dotNetKey.ExportEncapsulationKey());
            CollectionAssert.AreEqual(sharedSecret, dotNetKey.Decapsulate(ciphertext));
        }
    }

    /// <summary>Checks ciphertext rejection against FIPS 203.</summary>
    [TestMethod]
    [DataRow(512)]
    [DataRow(768)]
    [DataRow(1024)]
    public void ImplicitRejection(int parameterSet)
    {
        PortableKem kem = Parameters(parameterSet);
        byte[] seed = RandomNumberGenerator.GetBytes(PortableKem.KeyGenerationSeedSize);
        (byte[] publicKey, byte[] privateKey) = kem.GenerateKeyPair(seed);
        (byte[] ciphertext, byte[] sharedSecret) = kem.Encapsulate(publicKey);
        foreach (int position in new[] { 0, ciphertext.Length / 2, ciphertext.Length - 1 })
        {
            byte[] tampered = (byte[])ciphertext.Clone();
            tampered[position] ^= 0x80;
            byte[] input = new byte[32 + tampered.Length];
            seed.AsSpan(32).CopyTo(input);
            tampered.CopyTo(input.AsSpan(32));
            byte[] expected = Shake256.HashData(input, PortableKem.SharedSecretSize);
            byte[] actual = kem.Decapsulate(privateKey, tampered);
            CollectionAssert.AreNotEqual(sharedSecret, actual);
            CollectionAssert.AreEqual(expected, actual);
        }

        Assert.ThrowsExactly<ArgumentException>(() => kem.Decapsulate(privateKey, ciphertext.AsSpan(1)));
    }

    /// <summary>Checks modulus boundaries in both packed coefficient positions and the private key hash.</summary>
    [TestMethod]
    [DataRow(512)]
    [DataRow(768)]
    [DataRow(1024)]
    public void KeyValidation(int parameterSet)
    {
        PortableKem kem = Parameters(parameterSet);
        (byte[] publicKey, byte[] privateKey) = kem.GenerateKeyPair();
        Assert.IsTrue(kem.ValidatePublicKey(publicKey));
        Assert.IsFalse(kem.ValidatePublicKey(publicKey.AsSpan(1)));
        foreach (int index in new[] { 0, 1, (publicKey.Length - 32) * 2 / 3 - 1 })
        {
            byte[] modified = (byte[])publicKey.Clone();
            SetCoefficient(modified, index, 3328);
            Assert.IsTrue(kem.ValidatePublicKey(modified));
            SetCoefficient(modified, index, 3329);
            Assert.IsFalse(kem.ValidatePublicKey(modified));
            Assert.ThrowsExactly<CryptographicException>(() => kem.Encapsulate(modified));
        }

        byte[] ciphertext = new byte[kem.CiphertextSize];
        Assert.IsTrue(kem.ValidatePrivateKey(privateKey, ciphertext));
        Assert.IsFalse(kem.ValidatePrivateKey(privateKey, ciphertext.AsSpan(1)));
        Assert.IsFalse(kem.ValidatePrivateKey(privateKey.AsSpan(1)));
        privateKey[^64] ^= 1;
        Assert.IsFalse(kem.ValidatePrivateKey(privateKey));
        Assert.ThrowsExactly<CryptographicException>(() => kem.Decapsulate(privateKey, ciphertext));
    }

    internal static void SetCoefficient(Span<byte> encoded, int index, int coefficient)
    {
        int offset = 3 * (index / 2);
        if (index % 2 == 0)
        {
            encoded[offset] = (byte)coefficient;
            encoded[offset + 1] = (byte)((encoded[offset + 1] & 0xF0) | (coefficient >> 8));
        }
        else
        {
            encoded[offset + 1] = (byte)((encoded[offset + 1] & 0x0F) | (coefficient << 4));
            encoded[offset + 2] = (byte)(coefficient >> 4);
        }
    }

    internal static IEnumerable<JsonElement> ReadVectors(string name)
    {
        using Stream stream = typeof(MlKemTests).Assembly.GetManifestResourceStream($"Kats.nistkats_{name}.json")
            ?? throw new InvalidOperationException($"Missing known answer resource {name}.");
        using JsonDocument document = JsonDocument.Parse(stream);
        Assert.AreEqual(100, document.RootElement.GetArrayLength());
        foreach (JsonElement vector in document.RootElement.EnumerateArray())
            yield return vector;
    }

    internal static byte[] Field(JsonElement vector, string name) =>
        Convert.FromHexString(vector.GetProperty(name).GetString()!);

    private static void CheckKnownAnswers(PortableKem kem, string name)
    {
        int index = 0;
        foreach (JsonElement vector in ReadVectors(name))
        {
            (byte[] publicKey, byte[] privateKey) = kem.GenerateKeyPair(Field(vector, "key_generation_seed"));
            Assert.IsTrue(kem.ValidatePublicKey(publicKey));
            CollectionAssert.AreEqual(Field(vector, "sha3_256_hash_of_public_key"), SHA3_256.HashData(publicKey), $"Public key at vector {index}");
            CollectionAssert.AreEqual(Field(vector, "sha3_256_hash_of_secret_key"), SHA3_256.HashData(privateKey), $"Private key at vector {index}");

            (byte[] ciphertext, byte[] sharedSecret) = kem.Encapsulate(publicKey, Field(vector, "encapsulation_seed"));
            CollectionAssert.AreEqual(Field(vector, "sha3_256_hash_of_ciphertext"), SHA3_256.HashData(ciphertext), $"Ciphertext at vector {index}");
            CollectionAssert.AreEqual(Field(vector, "shared_secret"), sharedSecret, $"Shared secret at vector {index}");
            Assert.IsTrue(kem.ValidatePrivateKey(privateKey, ciphertext));
            CollectionAssert.AreEqual(sharedSecret, kem.Decapsulate(privateKey, ciphertext), $"Decapsulation at vector {index}");
            index++;
        }
    }

    private static PortableKem Parameters(int parameterSet) => parameterSet switch
    {
        512 => PortableKem.MlKem512,
        768 => PortableKem.MlKem768,
        1024 => PortableKem.MlKem1024,
        _ => throw new ArgumentOutOfRangeException(nameof(parameterSet))
    };
}
