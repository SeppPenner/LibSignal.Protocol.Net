// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/zkcredential/src/credentials.rs, rust/zkcredential/src/attributes.rs, rust/zkcredential/src/issuance/blind.rs and rust/zkcredential/src/endorsements.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Linq;
using System.Security.Cryptography;
using LibSignal.Crypto.Ristretto;
using LibSignal.Poksho;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.ZkCredential.Tests;

/// <summary>Checks serialization and protocol flows for the credential primitives.</summary>
[TestClass]
public sealed class CredentialTests
{
    /// <summary>Matches the upstream fixed system generators byte for byte.</summary>
    [TestMethod]
    public void SystemParameters()
    {
        RistrettoPoint[] points = [CredentialSystem.Gw, CredentialSystem.GwPrime, CredentialSystem.Gx0,
            CredentialSystem.Gx1, CredentialSystem.Gv, CredentialSystem.Gz, .. CredentialSystem.Gy];
        var expected = Convert.FromHexString(
            "589c8718e8263a53a78932b6212a46e7fd52de3ad157b5bb277dba494cfd3471d4cc5f90685952917b33366efcce0512a1f8d70f974758266cb04fc424346d37b20f49cb2a081c94b1771fd8c172ae21785c61ea2c7e31947ce351e7b5ff07028c5329beb87b317ffcd981e440819d91136c988d6d9fbea4a87e55ed24a5993aa02f688ab1d3bd19056f94c8a44b8faddfa3c9c79c95ad44311a7bf00e5e862ec2c399f0d689dfb8c2dc0d7caba32afcf58cf0d85f78195a0b5ab732f565595492cfd982321d1f9be4b21fe6a0214306023d6a05d0d23f67ddc1c0400e5e0a5e92d17595131b7a095e740b884b8c9bb0226a39cfd027c769c4f4677c51f21b24da81fb2bd1356a9d0650f6a63fcc90d93bd74a954ba6f75f0e9fca47a6d21734bce7b28f06b76ef2c44d20a07026534e586eb8e1038874a93e44de362ce7bc0844bffc88e390c62519e281aa6fd53ff9ddd1d9ba303cf70004278ea2ae66ce05a2749d29eba56f3efe99e42902825c473dfc3c154c3762d2e76bd103f629d250b2d9d5c243a4cf8f3be21a84f153f44e2733a105cf780a20f03d84fe1ebbeb0e");
        CollectionAssert.AreEqual(expected, points.SelectMany(p => p.Encode()).ToArray());
    }

    /// <summary>Both modes round-trip their key material and produce verified presentations.</summary>
    [TestMethod]
    [DataRow(CredentialMode.Legacy)]
    [DataRow(CredentialMode.Standard)]
    public void IssuanceAndPresentation(CredentialMode mode)
    {
        var generated = CredentialKeyPair.Generate(Fill(0x42), mode);
        var key = CredentialKeyPair.Deserialize(generated.Serialize(), mode);
        CollectionAssert.AreEqual(generated.Serialize(), key.Serialize());
        var publicKey = CredentialPublicKey.Deserialize(key.PublicKey.Serialize());
        CollectionAssert.AreEqual(generated.PublicKey.Serialize(), publicKey.Serialize());

        using var sho = new ShoSha256("test"u8);
        var domain = AttributeDomain.Derive("TestDomain");
        var encryptionKey = AttributeKeyPair.Derive(domain, sho);
        var points = new AttributePoints(sho.GetPoint(), sho.GetPoint());
        var ciphertext = encryptionKey.Encrypt(points);
        Assert.AreEqual(points.Second, encryptionKey.DecryptSecondPoint(ciphertext));
        Assert.AreEqual(points, encryptionKey.Invert(AttributeDomain.Derive("InverseTestDomain")).Encrypt(ciphertext));

        using var issuance = new IssuanceProofBuilder("test"u8, "request"u8);
        issuance.AddPublicAttribute(42).AddAttribute(points);
        var issued = IssuanceProof.Deserialize(issuance.Issue(key, Fill(43)).Serialize());
        var credential = Credential.Deserialize(issuance.Receive(publicKey, issued).Serialize());
        var presentation = new PresentationProofBuilder("session"u8).AddAttribute(points, encryptionKey)
            .Present(publicKey, credential, Fill(44), mode);
        var proof = PresentationProof.Deserialize(presentation.Serialize());
        using var verifier = new PresentationProofVerifier("test"u8, "session"u8);
        verifier.AddPublicAttribute(42).AddAttribute(ciphertext, encryptionKey.PublicKey);
        Assert.IsTrue(verifier.Verify(key, proof));

        using var wrong = new PresentationProofVerifier("test"u8, "wrong session"u8);
        wrong.AddPublicAttribute(42).AddAttribute(ciphertext, encryptionKey.PublicKey);
        Assert.IsFalse(wrong.Verify(key, proof));
        Assert.ThrowsExactly<FormatException>(() => PresentationProof.Deserialize([.. proof.Serialize(), 0]));
    }

    /// <summary>Opens a blind issuance and checks the revealed attribute during verification.</summary>
    [TestMethod]
    public void BlindIssuance()
    {
        using var sho = new ShoSha256("test"u8);
        var client = BlindingKeyPair.Generate(sho);
        var key = CredentialKeyPair.Generate(Fill(42));
        var revealed = sho.GetPoint();
        var (encrypted, _) = client.Blind(revealed, sho);
        using var issuance = new IssuanceProofBuilder("blind"u8);
        var builder = issuance.AddPublicAttribute("public"u8).WithBlindedAttributes(encrypted);
        var response = BlindedIssuanceProof.Deserialize(builder.Issue(key, client.PublicKey, Fill(43)).Serialize());
        var credential = builder.Receive(key.PublicKey, client, response);
        var proof = new PresentationProofBuilder().AddRevealedAttribute().Present(key.PublicKey, credential, Fill(44));

        using var verifier = new PresentationProofVerifier("blind"u8);
        Assert.IsTrue(verifier.AddPublicAttribute("public"u8).AddRevealedAttribute(revealed).Verify(key, proof));
        using var wrong = new PresentationProofVerifier("blind"u8);
        Assert.IsFalse(wrong.AddPublicAttribute("public"u8).AddRevealedAttribute(sho.GetPoint()).Verify(key, proof));
        Assert.ThrowsExactly<CryptographicException>(() => builder.Receive(key.PublicKey, BlindingKeyPair.Generate(sho), response));
    }

    /// <summary>Verifies endorsements, combined tokens, serialization and rejection of mismatched inputs.</summary>
    [TestMethod]
    public void EndorsementFlow()
    {
        using var input = new ShoSha256("test"u8);
        using var tag = new ShoHmacSha256("ExamplePass"u8);
        tag.AbsorbAndRatchet("today's date"u8);

        var root = EndorsementRootKey.Generate(Fill(42));
        using var serverTag = tag.Clone();
        var server = root.Derive(serverTag);
        var expectedKey = EndorsementRootKey.DerivePublicKey(root.PublicKey, tag);

        RistrettoPoint[] original = [input.GetPoint(), input.GetPoint(), input.GetPoint()];
        var blinding = input.GetScalar();
        var inverse = blinding.Invert();
        var encrypted = original.Select(p => p * blinding).ToArray();
        var issued = EndorsementResponse.Issue(encrypted, server, Fill(43));
        var serialized = issued.Serialize();
        Assert.HasCount(176, serialized);
        var response = EndorsementResponse.Deserialize(serialized);
        CollectionAssert.AreEqual(serialized, response.Serialize());
        var received = response.Receive(encrypted, expectedKey);
        Assert.HasCount(original.Length, received);
        Assert.ThrowsExactly<CryptographicException>(() => response.Receive(encrypted.AsSpan(1), expectedKey));
        Assert.ThrowsExactly<CryptographicException>(() => response.Receive(original, expectedKey));

        for (int i = 0; i < original.Length; i++)
        {
            var restored = Endorsement.Deserialize(received[i].Serialize());
            Assert.IsTrue(server.Verify(original[i], restored.ToToken(inverse)));
            Assert.IsFalse(server.Verify(RistrettoPoint.BasePoint, restored.ToToken(inverse)));
        }

        var sum = Endorsement.Combine(received).Remove(received[1]);
        Assert.IsTrue(server.Verify(original[0] + original[2], sum.ToToken(inverse)));
        CollectionAssert.AreEqual(Endorsement.Identity.Serialize(), Endorsement.Combine([]).Serialize());
    }

    private static byte[] Fill(byte value)
    {
        var bytes = new byte[32];
        Array.Fill(bytes, value);
        return bytes;
    }
}
