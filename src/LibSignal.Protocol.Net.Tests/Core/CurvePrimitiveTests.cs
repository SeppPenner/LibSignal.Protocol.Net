// SPDX-License-Identifier: AGPL-3.0-only

#nullable enable

using System;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using LibSignal.Core;
using LibSignal.Crypto.Ristretto;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Core;

/// <summary>Checks the managed Curve25519 arithmetic and Signal signature encoding.</summary>
[TestClass]
public sealed class CurvePrimitiveTests
{
    private static readonly byte[] BaseU = [9, .. new byte[31]];
    private static readonly byte[] BaseEdwards = Hex("5866666666666666666666666666666666666666666666666666666666666666");
    private static readonly BigInteger Prime = (BigInteger.One << 255) - 19;
    private static readonly BigInteger Order = new(
        Hex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"), isUnsigned: true);
    private static readonly byte[] SignalKey = Hex("ab7e717d4a163b7d9a1d8071dfe9dcf8cdcd1cea3339b6356be84d887e322c64");
    private static readonly byte[] SignalMessage = Hex("05edce9d9c415ca78cb7252e72c2c4a554d3eb29485a0e1d503118d1a82d99fb4a");
    private const string SignalSignature =
        "5de88ca9a89b4a115da79109c67c9c7464a3e4180274f1cb8c63c2984e286dfb" +
        "ede82deb9dcd9fae0bfbb821569b3d9001bd8130cd11d486cef047bd60b86e88";

    /// <summary>Checks both RFC 7748 X25519 inputs, including the ignored coordinate bit.</summary>
    [TestMethod]
    [DataRow("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
        "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
        "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")]
    [DataRow("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
        "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
        "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957")]
    public void Rfc7748X25519(string scalar, string coordinate, string expected)
    {
        byte[] u = Hex(coordinate);
        CollectionAssert.AreEqual(Hex(expected), CurvePrimitives.Agree(Hex(scalar), u));
        u[31] ^= 0x80;
        CollectionAssert.AreEqual(Hex(expected), CurvePrimitives.Agree(Hex(scalar), u));
    }

    /// <summary>Checks the iteration procedure and both short checkpoints in RFC 7748.</summary>
    [TestMethod]
    public void Rfc7748Iteration()
    {
        byte[] k = BaseU;
        byte[] u = BaseU;
        (k, u) = (CurvePrimitives.Agree(k, u), k);
        CollectionAssert.AreEqual(Hex("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"), k);
        for (int i = 1; i < 1000; i++)
            (k, u) = (CurvePrimitives.Agree(k, u), k);
        CollectionAssert.AreEqual(Hex("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"), k);
    }

    /// <summary>Checks RFC 7748 public keys and agreement in both directions.</summary>
    [TestMethod]
    public void Rfc7748DiffieHellman()
    {
        var alice = PrivateKey.Deserialize(Hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"));
        var bob = PrivateKey.Deserialize(Hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"));
        var alicePublic = alice.GetPublicKey();
        var bobPublic = bob.GetPublicKey();
        CollectionAssert.AreEqual(Hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"),
            alicePublic.GetPublicKeyBytes());
        CollectionAssert.AreEqual(Hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"),
            bobPublic.GetPublicKeyBytes());
        byte[] expected = Hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        CollectionAssert.AreEqual(expected, alice.CalculateAgreement(bobPublic));
        CollectionAssert.AreEqual(expected, bob.CalculateAgreement(alicePublic));
    }

    /// <summary>Checks Ed25519 basepoint multiplication against RFC 8032 public keys.</summary>
    [TestMethod]
    [DataRow("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")]
    [DataRow("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")]
    [DataRow("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025")]
    public void Rfc8032Basepoint(string seed, string expected)
    {
        byte[] digest = SHA512.HashData(Hex(seed));
        var scalar = digest.AsSpan(0, 32);
        Scalar.ClampInteger(scalar);
        CollectionAssert.AreEqual(Hex(expected), Compress(EdwardsPoint.MultiplyBase(Scalar.FromBytesModOrder(scalar))));
        Assert.IsTrue(EdwardsPoint.TryDecompressVartime(Hex(expected), out var publicKey));
        CollectionAssert.AreEqual(Hex(expected), Compress(publicKey));
    }

    /// <summary>Checks zero, reduction around the group order and wide reduction.</summary>
    [TestMethod]
    public void ScalarBoundaries()
    {
        byte[] identity = Encode(1);
        byte[] negativeB = (byte[])BaseEdwards.Clone();
        negativeB[31] |= 0x80;
        CollectionAssert.AreEqual(identity, Compress(EdwardsPoint.MultiplyBase(Scalar.Zero)));
        CollectionAssert.AreEqual(negativeB, Compress(EdwardsPoint.MultiplyBase(Scalar.FromBytesModOrder(Encode(Order - 1)))));
        CollectionAssert.AreEqual(identity, Compress(EdwardsPoint.MultiplyBase(Scalar.FromBytesModOrder(Encode(Order)))));
        CollectionAssert.AreEqual(BaseEdwards, Compress(EdwardsPoint.MultiplyBase(Scalar.FromBytesModOrder(Encode(Order + 1)))));
        BigInteger limit = (BigInteger.One << 512) - 1;
        CollectionAssert.AreEqual(Encode(limit % Order), Scalar.FromBytesModOrderWide(Encode(limit, 64)).ToBytes());
        CollectionAssert.AreEqual(CurvePrimitives.Agree(new byte[32], BaseU),
            CurvePrimitives.DerivePublicKey(new byte[32]));
    }

    /// <summary>Checks the conversion rules for the twist, low-order and non-canonical coordinates.</summary>
    [TestMethod]
    public void MontgomeryCoordinates()
    {
        Assert.IsTrue(MontgomeryPoint.TryToEdwardsVartime(BaseU, 0, out var point));
        CollectionAssert.AreEqual(BaseEdwards, Compress(point));
        byte[] u = new byte[32];
        point.WriteMontgomery(u);
        CollectionAssert.AreEqual(BaseU, u);

        var key = PrivateKey.Deserialize(new byte[32]);
        byte[] expected = key.CalculateAgreement(PublicKey.FromDjbPublicKeyBytes(BaseU));
        foreach (BigInteger coordinate in new[] { Prime + 9, (BigInteger.One << 255) + 9, (BigInteger.One << 255) + Prime + 9 })
        {
            u = Encode(coordinate);
            Assert.IsTrue(MontgomeryPoint.TryToEdwardsVartime(u, 1, out var alias));
            CollectionAssert.AreEqual(Compress(point.Negate()), Compress(alias));
            var publicKey = PublicKey.FromDjbPublicKeyBytes(u);
            Assert.IsFalse(publicKey.IsCanonical());
            CollectionAssert.AreEqual(expected, key.CalculateAgreement(publicKey));
        }

        Assert.IsTrue(PublicKey.FromDjbPublicKeyBytes(BaseU).IsCanonical());
        foreach (BigInteger coordinate in new[] { new BigInteger(2), Prime + 2, Prime - 1, (BigInteger.One << 255) + Prime - 1 })
            Assert.IsFalse(MontgomeryPoint.TryToEdwardsVartime(Encode(coordinate), 0, out _));

        Assert.IsTrue(key.CalculateAgreement(PublicKey.FromDjbPublicKeyBytes(Encode(2))).AsSpan().ContainsAnyExcept((byte)0));
        Assert.IsTrue(MontgomeryPoint.TryToEdwardsVartime(Encode(0), 0, out var lowOrder));
        Assert.IsTrue(MontgomeryPoint.TryToEdwardsVartime(Encode(0), 1, out var lowOrderOtherSign));
        CollectionAssert.AreEqual(Compress(lowOrder), Compress(lowOrderOtherSign));
        foreach (byte[] low in new[]
        {
            Encode(0), Encode(1), Encode(Prime - 1), Encode(Prime), Encode(Prime + 1),
            Hex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
            Hex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
        })
        {
            var publicKey = PublicKey.FromDjbPublicKeyBytes(low);
            Assert.IsFalse(publicKey.IsCanonical());
            CollectionAssert.AreEqual(new byte[32], CurvePrimitives.Agree(key.Serialize(), low));
            Assert.AreEqual(CurveError.InvalidKeyAgreement,
                Assert.ThrowsExactly<CurveException>(() => key.CalculateAgreement(publicKey)).Error);
        }
    }

    /// <summary>Checks Signal's sign-bit and response-scalar rules with the upstream signature fixture.</summary>
    [TestMethod]
    public void SignatureEncoding()
    {
        var key = PublicKey.FromDjbPublicKeyBytes(SignalKey);
        byte[] signature = Hex(SignalSignature);
        Assert.IsTrue(key.VerifySignature(SignalMessage, signature));
        byte[] highKey = (byte[])SignalKey.Clone();
        highKey[31] |= 0x80;
        Assert.IsTrue(PublicKey.FromDjbPublicKeyBytes(highKey).VerifySignature(SignalMessage, signature));
        Assert.IsFalse(key.VerifySignature(SignalMessage, signature.AsSpan(0, 63)));
        foreach (byte bit in new byte[] { 0x20, 0x40, 0x80 })
        {
            signature[63] ^= bit;
            Assert.IsFalse(key.VerifySignature(SignalMessage, signature));
            signature[63] ^= bit;
        }

        // libsignal reduces a response below 2^253 even when it is at least the group order.
        signature[63] &= 0x7F;
        var response = new BigInteger(signature.AsSpan(32), isUnsigned: true);
        Encode(response + Order).CopyTo(signature, 32);
        signature[63] |= 0x80;
        Assert.IsTrue(key.VerifySignature(SignalMessage, signature));
    }

    /// <summary>Checks nonce derivation with fixed randomness and the upstream fixture's key and message.</summary>
    [TestMethod]
    public void FixedRandomSignature()
    {
        var key = PrivateKey.Deserialize(Hex("c097248412e58bf05df487968205132794178e367637f5818f81e0e6ce73e865"));
        using var random = new SequenceRandom();
        byte[] expected = Hex("f9c27b36edb54973736f587dd0e8d75c2afe54a8218d4b5cc5afbedfd2a4a2ddf" +
            "52f686c104e4a49f9f482e1bd559d6f33f8510423129821c4701fea427cf584");
        CollectionAssert.AreEqual(expected, key.CalculateSignatureForMultipartMessage(
            [SignalMessage.AsMemory(0, 7), ReadOnlyMemory<byte>.Empty, SignalMessage.AsMemory(7)], random));
    }

    /// <summary>Cross-checks keys, agreements and signatures in both directions using seeded inputs.</summary>
    [TestMethod]
    public void LibsodiumBothDirections()
    {
        Assert.IsGreaterThanOrEqualTo(0, SodiumInit());
        var random = new Random(0x25519);
        var seed = new byte[32];
        var peerSecret = new byte[32];
        var message = new byte[97];
        var edwardsKey = new byte[32];
        var edwardsSecret = new byte[64];
        var secret = new byte[32];
        var publicKey = new byte[32];
        var peerPublic = new byte[32];
        var agreement = new byte[32];
        var sodiumSignature = new byte[64];
        using var signingRandom = new SequenceRandom();

        for (int i = 0; i < 128; i++)
        {
            random.NextBytes(seed);
            random.NextBytes(peerSecret);
            random.NextBytes(message);
            Assert.AreEqual(0, SodiumEd25519KeyPair(edwardsKey, edwardsSecret, seed));
            Assert.AreEqual(0, SodiumToX25519Secret(secret, edwardsSecret));
            Assert.AreEqual(0, SodiumToX25519Public(publicKey, edwardsKey));
            var managed = KeyPair.FromPrivateKey(PrivateKey.Deserialize(secret));
            var peer = KeyPair.FromPrivateKey(PrivateKey.Deserialize(peerSecret));
            CollectionAssert.AreEqual(publicKey, managed.PublicKey.GetPublicKeyBytes());
            Assert.AreEqual(0, SodiumX25519Base(peerPublic, peerSecret));
            CollectionAssert.AreEqual(peerPublic, peer.PublicKey.GetPublicKeyBytes());
            Assert.AreEqual(0, SodiumX25519(agreement, peerSecret, publicKey));
            CollectionAssert.AreEqual(agreement, managed.CalculateAgreement(PublicKey.FromDjbPublicKeyBytes(peerPublic)));
            Assert.AreEqual(0, SodiumX25519(agreement, secret, peer.PublicKey.GetPublicKeyBytes()));
            CollectionAssert.AreEqual(agreement, peer.CalculateAgreement(managed.PublicKey));

            byte[] managedSignature = managed.PrivateKey.CalculateSignature(message, signingRandom);
            Assert.AreEqual(edwardsKey[31] & 0x80, managedSignature[63] & 0x80);
            managedSignature[63] &= 0x7F;
            Assert.AreEqual(0, SodiumVerify(managedSignature, message, (ulong)message.Length, edwardsKey));
            Assert.AreEqual(0, SodiumSign(sodiumSignature, out ulong size, message, (ulong)message.Length, edwardsSecret));
            Assert.AreEqual(64UL, size);
            sodiumSignature[63] |= (byte)(edwardsKey[31] & 0x80);
            Assert.IsTrue(managed.PublicKey.VerifySignature(message, sodiumSignature));
        }
    }

    private static byte[] Hex(string value) => Convert.FromHexString(value);

    private static byte[] Encode(BigInteger value, int size = 32)
    {
        byte[] encoded = new byte[size];
        Assert.IsTrue(value.TryWriteBytes(encoded, out _, isUnsigned: true));
        return encoded;
    }

    private static byte[] Compress(EdwardsPoint point)
    {
        byte[] encoded = new byte[32];
        point.Compress(encoded);
        return encoded;
    }

    private sealed class SequenceRandom : RandomNumberGenerator
    {
        public override void GetBytes(byte[] data) => GetBytes(data.AsSpan());

        public override void GetBytes(Span<byte> data)
        {
            for (int i = 0; i < data.Length; i++)
                data[i] = (byte)i;
        }
    }

    [DllImport("libsodium", EntryPoint = "sodium_init", CallingConvention = CallingConvention.Cdecl)]
    private static extern int SodiumInit();

    [DllImport("libsodium", EntryPoint = "crypto_scalarmult_curve25519", CallingConvention = CallingConvention.Cdecl)]
    private static extern int SodiumX25519(byte[] result, byte[] secret, byte[] publicKey);

    [DllImport("libsodium", EntryPoint = "crypto_scalarmult_curve25519_base", CallingConvention = CallingConvention.Cdecl)]
    private static extern int SodiumX25519Base(byte[] publicKey, byte[] secret);

    [DllImport("libsodium", EntryPoint = "crypto_sign_ed25519_seed_keypair", CallingConvention = CallingConvention.Cdecl)]
    private static extern int SodiumEd25519KeyPair(byte[] publicKey, byte[] secret, byte[] seed);

    [DllImport("libsodium", EntryPoint = "crypto_sign_ed25519_sk_to_curve25519", CallingConvention = CallingConvention.Cdecl)]
    private static extern int SodiumToX25519Secret(byte[] curveSecret, byte[] edwardsSecret);

    [DllImport("libsodium", EntryPoint = "crypto_sign_ed25519_pk_to_curve25519", CallingConvention = CallingConvention.Cdecl)]
    private static extern int SodiumToX25519Public(byte[] curvePublic, byte[] edwardsPublic);

    [DllImport("libsodium", EntryPoint = "crypto_sign_ed25519_verify_detached", CallingConvention = CallingConvention.Cdecl)]
    private static extern int SodiumVerify(byte[] signature, byte[] message, ulong messageSize, byte[] publicKey);

    [DllImport("libsodium", EntryPoint = "crypto_sign_ed25519_detached", CallingConvention = CallingConvention.Cdecl)]
    private static extern int SodiumSign(byte[] signature, out ulong signatureSize, byte[] message, ulong messageSize, byte[] secret);
}
