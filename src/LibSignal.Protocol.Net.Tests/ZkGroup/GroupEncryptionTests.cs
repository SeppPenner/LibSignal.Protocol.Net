// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/zkgroup/src/api/profiles/profile_key_version.rs, rust/zkgroup/src/api/profiles/profile_key.rs and rust/zkgroup/src/api/groups/group_params.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using LibSignal.Core;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.ZkGroup.Tests;

/// <summary>Checks group encryption and deterministic profile key derivations.</summary>
[TestClass]
public sealed class GroupEncryptionTests
{
    /// <summary>Matches the upstream profile key version fixtures.</summary>
    [TestMethod]
    [DataRow(10, 1, "540169ba2813a4d92326faec4a07de372db4319ab3bb812827019fc8a771a38f")]
    [DataRow(11, 2, "4a471108a53e1b278f43be5a8d18c6b5f26cd038ebec80c2cf3058059f3e8950")]
    public void ProfileVersion(int uidByte, int keyByte, string expected)
    {
        var uid = new byte[16];
        Array.Fill(uid, (byte)uidByte);
        var key = new byte[32];
        Array.Fill(key, (byte)keyByte);
        Assert.AreEqual(expected, new ProfileKey(key).GetVersion(new Aci(new Guid(uid))).ToString());
        Assert.AreEqual(expected, ProfileKeyVersion.Parse(expected.ToUpperInvariant()).ToString());
    }

    /// <summary>Matches the upstream profile access key fixtures.</summary>
    [TestMethod]
    [DataRow("b95042a2c2d9e5b3bb09300ee408a172facd96e91b504e043a5a023dc4cff359", "24fb96d4a5e333e9d4451205b9e2faed")]
    [DataRow("26197b17e5a2c36d8c9518c35358f123c476000db6da7565c0d41f6674462c4d", "e895c30cf780757d22f7a179708b14a1")]
    public void ProfileAccessKey(string key, string expected) =>
        CollectionAssert.AreEqual(Convert.FromHexString(expected), new ProfileKey(Convert.FromHexString(key)).DeriveAccessKey());

    /// <summary>Rejects wrong ACI or group keys when authenticating encrypted attributes and blobs.</summary>
    [TestMethod]
    public void WrongContext()
    {
        var group = GroupSecretParams.Generate(new byte[32]);
        var other = GroupSecretParams.DeriveFromMasterKey(new GroupMasterKey(new byte[32]));
        var aci = new Aci(Guid.Empty);
        var wrongAci = new Aci(Guid.Parse("00000000-0000-0000-0000-000000000001"));
        var ciphertext = group.EncryptProfileKey(new ProfileKey(new byte[32]), aci);
        Assert.ThrowsExactly<CryptographicException>(() => group.DecryptProfileKey(ciphertext, wrongAci));
        Assert.ThrowsExactly<CryptographicException>(() => other.DecryptServiceId(group.EncryptServiceId(aci.ToServiceId())));
        var blob = group.EncryptBlobWithPadding("content"u8, 24, new byte[32]);
        CollectionAssert.AreEqual("content"u8.ToArray(), group.DecryptBlobWithPadding(blob));
        Assert.ThrowsExactly<CryptographicException>(() => other.DecryptBlobWithPadding(blob));
        blob[0] ^= 1;
        Assert.ThrowsExactly<CryptographicException>(() => group.DecryptBlobWithPadding(blob));
    }
}
