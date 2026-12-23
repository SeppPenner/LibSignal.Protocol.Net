// SPDX-License-Identifier: AGPL-3.0-only

#nullable enable

using System;
using System.Threading.Tasks;
using LibSignal.Usernames;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.InteropTests;

/// <summary>Compares username hashes, proofs and links with official libsignal.</summary>
[TestClass]
public sealed class UsernameInteropTests
{
    /// <summary>Checks the deterministic hash and proof, verifies both directions and exchanges link ciphertexts.</summary>
    [TestMethod]
    [DataRow("He110.01")]
    [DataRow("_identifier.999999999")]
    public async Task UsernameFlow(string username)
    {
        byte[] randomness = Convert.FromHexString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        var managed = Username.Parse(username);
        var hash = managed.Hash();
        var proof = managed.GenerateProof(randomness);
        var officialProof = await Oracle.Instance.callAsync("usernameProof", new { username, randomness, proof, hash });
        CollectionAssert.AreEqual(hash, officialProof.GetProperty("hash").GetBytesFromBase64());
        byte[] proofBytes = officialProof.GetProperty("proof").GetBytesFromBase64();
        CollectionAssert.AreEqual(proof, proofBytes);
        Assert.IsTrue(Username.VerifyProof(proofBytes, hash));

        var link = UsernameLink.Create(username, randomness);
        var officialLink = await Oracle.Instance.callAsync("usernameLink",
            new { username, entropy = link.GetEntropy(), encrypted = link.GetEncryptedUsername() });
        Assert.AreEqual(username, officialLink.GetProperty("decoded").GetString());
        byte[] officialEntropy = officialLink.GetProperty("entropy").GetBytesFromBase64();
        byte[] officialCiphertext = officialLink.GetProperty("encrypted").GetBytesFromBase64();
        CollectionAssert.AreEqual(randomness, officialEntropy);
        Assert.AreEqual(username, new UsernameLink(officialEntropy, officialCiphertext).Decrypt());
        CollectionAssert.AreEqual(officialCiphertext,
            UsernameLink.Create(username, officialEntropy, officialCiphertext.AsSpan(0, 16)).GetEncryptedUsername());
    }
}
