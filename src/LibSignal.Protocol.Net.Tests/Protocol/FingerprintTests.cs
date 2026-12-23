// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/fingerprint.rs (libsignal v0.110.0).

#nullable enable

using System;
using LibSignal.Core;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Protocol;

/// <summary>Verifies the fixed upstream Signal safety numbers and comparison rules.</summary>
[TestClass]
public sealed class FingerprintTests
{
    private static readonly IdentityKey Alice = IdentityKey.Deserialize(
        Convert.FromHexString("0506863bc66d02b40d27b8d49ca7c09e9239236f9d7d25d6fcca5ce13c7064d868"));
    private static readonly IdentityKey Bob = IdentityKey.Deserialize(
        Convert.FromHexString("05f781b6fb32fed9ba1cf2de978d4d5da28dc34046ae814402b5c0dbd96fda907b"));

    /// <summary>Checks the upstream v1 and v2 display and scan encodings for both peers.</summary>
    [TestMethod]
    [DataRow(1u, "080112220a201e301a0353dce3dbe7684cb8336e85136cdc0ee96219494ada305d62a7bd61df1a220a20d62cbf73a11592015b6b9f1682ac306fea3aaf3885b84d12bca631e9d4fb3a4d",
        "080112220a20d62cbf73a11592015b6b9f1682ac306fea3aaf3885b84d12bca631e9d4fb3a4d1a220a201e301a0353dce3dbe7684cb8336e85136cdc0ee96219494ada305d62a7bd61df")]
    [DataRow(2u, "080212220a201e301a0353dce3dbe7684cb8336e85136cdc0ee96219494ada305d62a7bd61df1a220a20d62cbf73a11592015b6b9f1682ac306fea3aaf3885b84d12bca631e9d4fb3a4d",
        "080212220a20d62cbf73a11592015b6b9f1682ac306fea3aaf3885b84d12bca631e9d4fb3a4d1a220a201e301a0353dce3dbe7684cb8336e85136cdc0ee96219494ada305d62a7bd61df")]
    public void RustVectors(uint version, string aliceBytes, string bobBytes)
    {
        var alice = Fingerprint.Create(version, 5200, "+14152222222"u8, Alice, "+14153333333"u8, Bob);
        var bob = Fingerprint.Create(version, 5200, "+14153333333"u8, Bob, "+14152222222"u8, Alice);
        const string display = "300354477692869396892869876765458257569162576843440918079131";
        Assert.AreEqual(display, alice.Display);
        Assert.AreEqual(display, bob.Display);
        CollectionAssert.AreEqual(Convert.FromHexString(aliceBytes), alice.Scannable.Serialize());
        CollectionAssert.AreEqual(Convert.FromHexString(bobBytes), bob.Scannable.Serialize());
        Assert.IsTrue(alice.Scannable.Compare(bob.Scannable.Serialize()));
        Assert.IsTrue(ScannableFingerprint.Deserialize(bob.Scannable.Serialize()).Compare(alice.Scannable.Serialize()));
    }

    /// <summary>Checks the wire encoding of two fixed logical fingerprints.</summary>
    [TestMethod]
    public void FingerprintEncodings()
    {
        string encoding = "080212220a20" + new string('1', 64).Replace("11", "12") +
            "1a220a20" + new string('B', 64).Replace("BB", "BA");
        byte[] bytes = Convert.FromHexString(encoding);
        CollectionAssert.AreEqual(bytes, ScannableFingerprint.Deserialize(bytes).Serialize());
    }

    /// <summary>Compares matching identifiers and rejects mismatched fingerprints and versions.</summary>
    [TestMethod]
    public void FingerprintComparison()
    {
        var alice = Fingerprint.Create(2, 5200, "+14152222222"u8, Alice, "+14153333333"u8, Bob);
        var wrongIdentity = Fingerprint.Create(2, 5200, "+14153333333"u8, IdentityKeyPair.Generate().IdentityKey,
            "+14152222222"u8, Alice);
        var wrongId = Fingerprint.Create(2, 5200, "+14153333333"u8, Bob, "+14152222223"u8, Alice);
        var wrongVersion = Fingerprint.Create(1, 5200, "+14153333333"u8, Bob, "+14152222222"u8, Alice);
        Assert.IsFalse(alice.Scannable.Compare(wrongIdentity.Scannable.Serialize()));
        Assert.IsFalse(alice.Scannable.Compare(wrongId.Scannable.Serialize()));
        Assert.AreEqual(FingerprintError.VersionMismatch,
            Assert.ThrowsExactly<FingerprintException>(() => alice.Scannable.Compare(wrongVersion.Scannable.Serialize())).Error);
    }
}
