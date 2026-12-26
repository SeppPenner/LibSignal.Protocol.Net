// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/usernames/src/username.rs, rust/usernames/src/constants.rs and rust/usernames/src/username_links.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Linq;
using System.Security.Cryptography;
using LibSignal.Crypto;
using LibSignal.Crypto.Ristretto;
using LibSignal.ZkCredential;
using LibSignal.ZkGroup;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Usernames.Tests;

/// <summary>Checks username validation, encoding, proofs, and link authentication.</summary>
[TestClass]
public sealed class UsernameTests
{
    /// <summary>Checks the upstream generator derivation and base-37 nickname fixture.</summary>
    [TestMethod]
    public void GeneratorsAndNicknameScalar()
    {
        using var sho = ZkGroupSho.Create("Signal_Username_20230130_Constant_Points_Generate"u8, []);
        foreach (var point in Username.Generators)
            Assert.AreEqual(point, sho.GetPoint());
        Assert.AreEqual(Scalar.FromUInt64(74656), Username.EncodeNickname("_z9_"));
    }

    /// <summary>Preserves case on display, hashes without case, and verifies a proof.</summary>
    [TestMethod]
    [DataRow("He110.01")]
    [DataRow("usr.999999999")]
    [DataRow("_identifier.42")]
    [DataRow("LOUD.700")]
    public void ValidUsernames(string value)
    {
        var username = Username.Parse(value);
        Assert.AreEqual(value, username.ToString());
        var hash = username.Hash();
        CollectionAssert.AreEqual(hash, Username.Parse(value.ToLowerInvariant()).Hash());
        byte[] proof = username.GenerateProof(new byte[32]);
        Assert.IsTrue(Username.VerifyProof(proof, hash));
        proof[^1] ^= 1;
        Assert.IsFalse(Username.VerifyProof(proof, hash));
    }

    /// <summary>Rejects malformed nicknames and discriminators.</summary>
    [TestMethod]
    [DataRow("no_discriminator", UsernameError.MissingSeparator)]
    [DataRow(".42", UsernameError.NicknameCannotBeEmpty)]
    [DataRow("0start.42", UsernameError.NicknameCannotStartWithDigit)]
    [DataRow("ab🦀d.42", UsernameError.BadNicknameCharacter)]
    [DataRow("s p a c e s.42", UsernameError.BadNicknameCharacter)]
    [DataRow("ehren.", UsernameError.DiscriminatorCannotBeEmpty)]
    [DataRow("ehren.0", UsernameError.DiscriminatorCannotBeZero)]
    [DataRow("ehren.00", UsernameError.DiscriminatorCannotBeZero)]
    [DataRow("ehren.001", UsernameError.DiscriminatorCannotHaveLeadingZeros)]
    [DataRow("ehren.0123", UsernameError.DiscriminatorCannotHaveLeadingZeros)]
    [DataRow("ehren.1", UsernameError.DiscriminatorCannotBeSingleDigit)]
    [DataRow("ehren.+1", UsernameError.BadDiscriminatorCharacter)]
    [DataRow("ehren.-1", UsernameError.BadDiscriminatorCharacter)]
    [DataRow("ehren.+01", UsernameError.BadDiscriminatorCharacter)]
    [DataRow("ehren.-01", UsernameError.BadDiscriminatorCharacter)]
    [DataRow("ehren.+123", UsernameError.BadDiscriminatorCharacter)]
    [DataRow("ehren.-123", UsernameError.BadDiscriminatorCharacter)]
    [DataRow("ehren.a1", UsernameError.BadDiscriminatorCharacter)]
    [DataRow("ehren.18446744073709551616", UsernameError.DiscriminatorTooLarge)]
    public void InvalidUsernames(string value, UsernameError error) =>
        Assert.AreEqual(error, Assert.ThrowsExactly<UsernameFormatException>(() => Username.Parse(value)).Error);

    /// <summary>Applies hard and soft nickname limits and generates distinct candidates by range.</summary>
    [TestMethod]
    public void LimitsAndCandidates()
    {
        Assert.AreEqual(UsernameError.NicknameTooLong, Assert.ThrowsExactly<UsernameFormatException>(
            () => Username.Parse(new string('a', 49) + ".42")).Error);
        Assert.AreEqual(UsernameError.NicknameTooLong, Assert.ThrowsExactly<UsernameFormatException>(
            () => Username.FromParts("abcd", "42", new NicknameLimits(2, 3))).Error);
        Assert.AreEqual(UsernameError.NicknameTooShort, Assert.ThrowsExactly<UsernameFormatException>(
            () => Username.FromParts("abcd", "42", new NicknameLimits(5, 10))).Error);
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new NicknameLimits(3, 49));

        var candidates = Username.GenerateCandidates("Test_User").Select(Username.Parse).ToArray();
        Assert.HasCount(20, candidates);
        Assert.AreEqual(20, candidates.Select(x => x.Discriminator).Distinct().Count());
        Assert.IsTrue(candidates.All(candidate => candidate.Nickname == "Test_User"));
        (ulong Start, ulong End, int Count)[] ranges =
        [
            (1, 100, 4), (100, 1_000, 3), (1_000, 10_000, 3), (10_000, 100_000, 2),
            (100_000, 1_000_000, 2), (1_000_000, 10_000_000, 2),
            (10_000_000, 100_000_000, 2), (100_000_000, 1_000_000_000, 2),
        ];
        int offset = 0;
        foreach (var (start, end, count) in ranges)
        {
            foreach (var candidate in candidates.AsSpan(offset, count))
            {
                Assert.IsGreaterThanOrEqualTo(start, candidate.Discriminator);
                Assert.IsLessThan(end, candidate.Discriminator);
            }
            offset += count;
        }
    }

    /// <summary>Round-trips links at representative username lengths and authenticates before decryption.</summary>
    [TestMethod]
    public void UsernameLinkRoundTrip()
    {
        foreach (string username in new[] { "test_username.42", new string('a', 48) + ".999999999" })
        {
            var link = UsernameLink.Create(username);
            Assert.AreEqual(username, link.Decrypt());
            Assert.HasCount(112, link.GetEncryptedUsername());
            var repeated = UsernameLink.Create(username, link.GetEntropy());
            CollectionAssert.AreEqual(link.GetEntropy(), repeated.GetEntropy());
            CollectionAssert.AreNotEqual(link.GetEncryptedUsername(), repeated.GetEncryptedUsername());
            Assert.AreEqual(username, repeated.Decrypt());
            var tampered = repeated.GetEncryptedUsername();
            tampered[16] ^= 1;
            Assert.ThrowsExactly<CryptographicException>(() => new UsernameLink(link.GetEntropy(), tampered).Decrypt());
        }
        Assert.ThrowsExactly<ArgumentException>(() => UsernameLink.Create(new string('a', 130)));
        Assert.ThrowsExactly<CryptographicException>(() => new UsernameLink(new byte[32], new byte[48]).Decrypt());
    }

    /// <summary>Checks invalid ciphertext, malformed plaintext and unknown protobuf fields with valid MACs.</summary>
    [TestMethod]
    public void UsernameLinkParsing()
    {
        var entropy = new byte[32];
        var key = HKDF.DeriveKey(HashAlgorithmName.SHA256, entropy, 32, info: "Signal Username Link Encryption Key"u8.ToArray());
        var mac = HKDF.DeriveKey(HashAlgorithmName.SHA256, entropy, 32, info: "Signal Username Link Authentication Key"u8.ToArray());
        var iv = new byte[16];

        UsernameLink Wrap(byte[] ciphertext)
        {
            byte[] body = [.. iv, .. ciphertext];
            return new UsernameLink(entropy, [.. body, .. HMACSHA256.HashData(mac, body)]);
        }

        Assert.ThrowsExactly<CryptographicException>(() => Wrap(new byte[31]).Decrypt());
        var malformed = Aes256Cbc.Encrypt([10, 4, 97], key, iv);
        Assert.ThrowsExactly<CryptographicException>(() => Wrap(malformed).Decrypt());
        var unknown = Aes256Cbc.Encrypt([0xf8, 0x7f, 0], key, iv);
        Assert.AreEqual(string.Empty, Wrap(unknown).Decrypt());
    }
}
