// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/kem.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Protocol;

/// <summary>Verifies libsignal's typed KEM key encodings and key agreement.</summary>
[TestClass]
public sealed class KemTests
{
    /// <summary>Checks serialization and encapsulation using the original Rust key vectors.</summary>
    [TestMethod]
    [DataRow(KemKeyType.Kyber1024, "")]
    [DataRow(KemKeyType.MlKem1024, "mlkem-")]
    public void RustKeys(KemKeyType type, string prefix)
    {
        byte[] publicKey = ReadFixture(prefix + "pk.dat");
        byte[] secretKey = ReadFixture(prefix + "sk.dat");
        if (type == KemKeyType.Kyber1024)
        {
            publicKey = [(byte)type, .. publicKey];
            secretKey = [(byte)type, .. secretKey];
        }

        var pair = KemKeyPair.FromPublicAndPrivate(publicKey, secretKey);
        Assert.AreEqual(type, pair.PublicKey.KeyType);
        CollectionAssert.AreEqual(publicKey, pair.PublicKey.Serialize());
        CollectionAssert.AreEqual(secretKey, pair.SecretKey.Serialize());
        AssertEncapsulation(pair);
    }

    /// <summary>Checks both generated algorithms and their encoded lengths.</summary>
    [TestMethod]
    [DataRow(KemKeyType.Kyber1024)]
    [DataRow(KemKeyType.MlKem1024)]
    public void GeneratedKeyPairs(KemKeyType type)
    {
        var pair = KemKeyPair.Generate(type);
        Assert.AreEqual(1569, pair.PublicKey.Serialize().Length);
        Assert.AreEqual(3169, pair.SecretKey.Serialize().Length);
        AssertEncapsulation(pair);
    }

    /// <summary>Checks that both algorithms reject public keys with unreduced coefficients.</summary>
    [TestMethod]
    [DataRow(KemKeyType.Kyber1024)]
    [DataRow(KemKeyType.MlKem1024)]
    public void RejectsUnreducedPublicKey(KemKeyType type)
    {
        byte[] publicKey = KemKeyPair.Generate(type).PublicKey.Serialize();
        publicKey[1] = 0x01;
        publicKey[2] = (byte)((publicKey[2] & 0xF0) | 0x0D);
        var key = KemPublicKey.Deserialize(publicKey);
        Assert.AreEqual(SignalProtocolError.BadKemPublicKey,
            Assert.ThrowsExactly<SignalProtocolException>(() => key.Encapsulate()).Error);
    }

    private static void AssertEncapsulation(KemKeyPair pair)
    {
        var (secret, ciphertext) = pair.PublicKey.Encapsulate();
        Assert.AreEqual(1569, ciphertext.Length);
        Assert.AreEqual(32, secret.Length);
        Assert.AreEqual((byte)pair.PublicKey.KeyType, ciphertext[0]);
        CollectionAssert.AreEqual(secret, pair.SecretKey.Decapsulate(ciphertext));
    }

    private static byte[] ReadFixture(string name)
    {
        using Stream stream = typeof(KemTests).Assembly.GetManifestResourceStream("Protocol.Kem." + name)!;
        using var buffer = new MemoryStream();
        stream.CopyTo(buffer);
        return buffer.ToArray();
    }
}
