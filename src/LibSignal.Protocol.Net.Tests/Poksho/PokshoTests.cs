// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/poksho/src/shohmacsha256.rs, rust/poksho/src/shosha256.rs, rust/poksho/src/statement.rs and rust/poksho/src/sign.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using LibSignal.Crypto.Ristretto;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Poksho.Tests;

/// <summary>Checks the SHO transcripts and Poksho proof encodings.</summary>
[TestClass]
public sealed class PokshoTests
{
    /// <summary>Checks outputs across digest block boundaries and across repeated ratchets.</summary>
    [TestMethod]
    [DataRow(true,
        "392cb9449373037fa0c11aebed69cca3b7d3bc9790878f341729c65d5506442f04986cb5c9098f277c3ea640a4dc6e90372b433a90af9aea7072eaba3398c4fe7a",
        "c5c13bcc6596c25fc4514eac9269dd6e3e57ef70f4bfb8d67fd3082ed9732d7790d8d2686f19eb2533a65c94bb8ceda0a068e1b615c81bb26e411889da9fb7")]
    [DataRow(false,
        "ebe4ef29e18aa54137edd89c23f8bfeac2731c9f675da20e7c67d5ad68d7ee2d40a45232b599552d46b520082fb2705971f07b3158b072b63ab0934a05e6af6448",
        "0ddeea973f3210f7725a3cdb2473f873aeab8feb32b80dee67f0cde7954e929a4e787aefee6dbe91d3fff1621aab8d0d29194f8af986d6f357add0150df7d9")]
    public void ShoVectors(bool useHmac, string single, string repeated)
    {
        var expected = Convert.FromHexString(single);
        using var sho = CreateSho(useHmac, "asd"u8);
        sho.Absorb("asd"u8);
        using var clone = sho.Clone();
        sho.AbsorbAndRatchet("asd"u8);
        clone.AbsorbAndRatchet("asd"u8);
        CollectionAssert.AreEqual(expected[..64], sho.SqueezeAndRatchet(64));
        CollectionAssert.AreEqual(expected, clone.SqueezeAndRatchet(65));

        using var sequence = CreateSho(useHmac, []);
        sequence.AbsorbAndRatchet("abc"u8);
        int[] lengths = [63, 64, 65, 127, 128, 129];
        foreach (int length in lengths)
            sequence.AbsorbAndRatchet(new byte[length]);
        foreach (int length in lengths)
            sequence.SqueezeAndRatchet(length);
        sequence.AbsorbAndRatchet("def"u8);
        CollectionAssert.AreEqual(Convert.FromHexString(repeated), sequence.SqueezeAndRatchet(63));
    }

    /// <summary>Assigns scalar and point indices in order of first use.</summary>
    [TestMethod]
    public void StatementEncoding()
    {
        var single = new Statement();
        single.Add("A", ("a", "G"));
        CollectionAssert.AreEqual(new byte[] { 1, 1, 1, 0, 0 }, single.Encode());
        single.Add("B", ("a", "H"));
        CollectionAssert.AreEqual(new byte[] { 2, 1, 1, 0, 0, 2, 1, 0, 3 }, single.Encode());
        var combined = new Statement();
        combined.Add("A", ("a", "G"), ("b", "H"));
        CollectionAssert.AreEqual(new byte[] { 1, 1, 2, 0, 0, 1, 2 }, combined.Encode());
    }

    /// <summary>Checks the reference proof for a statement with multiple equations.</summary>
    [TestMethod]
    public void ComplexStatement()
    {
        var a = Scalar.FromBytesModOrderWide(Sequence(10, 64));
        var b = Scalar.FromBytesModOrderWide(Sequence(20, 64));
        var c = Scalar.FromBytesModOrderWide(Sequence(30, 64));
        var d = Scalar.FromBytesModOrderWide(Sequence(40, 64));
        var h = Scalar.FromBytesModOrderWide(Sequence(50, 64)) * RistrettoPoint.BasePoint;
        var i = Scalar.FromBytesModOrderWide(Sequence(60, 64)) * RistrettoPoint.BasePoint;
        var publicA = a * RistrettoPoint.BasePoint + b * h + c * i;
        var publicB = c * h + d * i;

        var statement = new Statement();
        statement.Add("A", ("a", "G"), ("b", "H"), ("c", "I"));
        statement.Add("B", ("c", "H"), ("d", "I"));
        CollectionAssert.AreEqual(new byte[] { 2, 1, 3, 0, 0, 1, 2, 2, 3, 4, 2, 2, 2, 3, 3 }, statement.Encode());

        var scalars = new Dictionary<string, Scalar> { ["a"] = a, ["b"] = b, ["c"] = c, ["d"] = d };
        var points = new Dictionary<string, RistrettoPoint> { ["A"] = publicA, ["B"] = publicB, ["H"] = h, ["I"] = i };
        var randomness = Sequence(0, 32);
        var proof = statement.Prove(scalars, points, [], randomness);
        var expected = Convert.FromHexString(
            "8efc676c33e6b2d0670ed5461a507f6a4bc9153e261db80fa438f3cd80a5c909b1" +
            "13cc0d7990ad616d0a2fc4b831d06357a5ee5d36d44b3427c7901061180c0fb1" +
            "798c51680fe21b9f98e97955b1597c49314725c1546a369328cf54daae710bfc" +
            "4a9911422aa77ed6d7231de3003ba5ae9d9fd0c53ced7ad782e29b04684a0722" +
            "1a6ef47ce61d817f01117cf59df69ac35b5bb590f1f7b6d029717bc1a62501");
        CollectionAssert.AreEqual(expected, proof);
        Assert.IsTrue(statement.Verify(proof, points, []));
        Assert.IsFalse(statement.Verify(proof, points, randomness));
        Assert.IsFalse(statement.Verify([.. proof, 0], points, []));
        Assert.IsFalse(statement.Verify(proof.AsSpan(0, proof.Length - 32), points, []));
        proof[^1]++;
        Assert.IsFalse(statement.Verify(proof, points, []));
        Assert.ThrowsExactly<ArgumentException>(() => statement.Verify(expected, new Dictionary<string, RistrettoPoint>(), []));
        scalars["extra"] = a;
        Assert.ThrowsExactly<ArgumentException>(() => statement.Prove(scalars, points, [], randomness));
        scalars.Remove("extra");
        scalars["a"] = Scalar.One;
        Assert.ThrowsExactly<CryptographicException>(() => statement.Prove(scalars, points, [], randomness));
    }

    /// <summary>Checks the compact Schnorr signature encoding against the upstream vector.</summary>
    [TestMethod]
    public void Signature()
    {
        var privateKey = Scalar.FromBytesModOrderWide(Sequence(0, 64));
        var publicKey = privateKey * RistrettoPoint.BasePoint;
        var message = Sequence(0, 100);
        var signature = SchnorrSignature.Sign(privateKey, publicKey, message, Sequence(0, 32));
        CollectionAssert.AreEqual(Convert.FromHexString(
            "a08f6b34a282dd4c7cfc40b918f224a6b631ca5f6480a10b42bd1408602a7e00" +
            "8a23a1e32479befb5e26b9f0f4fe0e9e9e9ec9afad269143acb03a22c6364f03"), signature);
        Assert.IsTrue(SchnorrSignature.Verify(signature, publicKey, message));
        Assert.IsFalse(SchnorrSignature.Verify(signature, publicKey, []));
    }

    private static ShoApi CreateSho(bool useHmac, ReadOnlySpan<byte> label) =>
        useHmac ? new ShoHmacSha256(label) : new ShoSha256(label);

    private static byte[] Sequence(int start, int count)
    {
        var result = new byte[count];
        for (int i = 0; i < count; i++)
            result[i] = (byte)(start + i);
        return result;
    }
}
