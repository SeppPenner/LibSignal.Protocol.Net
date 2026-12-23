// SPDX-License-Identifier: AGPL-3.0-only

#nullable enable

using System;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.ZkGroup;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.InteropTests;

/// <summary>Exchanges group parameters and ciphertexts with the official zkgroup implementation.</summary>
[TestClass]
public sealed class ZkGroupCipherInteropTests
{
    /// <summary>Derives identical parameters and exchanges UID, profile and blob ciphertexts.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task GroupCipher(bool usePni)
    {
        byte[] masterKey = Convert.FromHexString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        var managed = GroupSecretParams.DeriveFromMasterKey(new GroupMasterKey(masterKey));
        var derived = await Oracle.Instance.callAsync("zkGroupDerive", new { masterKey });
        byte[] officialSecret = Get(derived, "secret");
        CollectionAssert.AreEqual(officialSecret, managed.Serialize());
        CollectionAssert.AreEqual(Get(derived, "publicParams"), managed.GetPublicParams().Serialize());
        CollectionAssert.AreEqual(Get(derived, "groupId"), managed.GetGroupIdentifier());

        var aci = new Aci(Guid.Parse("00000000-0000-4000-8000-000000000001"));
        var id = usePni ? new Pni(aci.Uuid).ToServiceId() : aci.ToServiceId();
        byte[] profileKey = Convert.FromHexString("fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0efeeedecebeae9e8e7e6e5e4e3e2e1e0");
        var key = new ProfileKey(profileKey);
        byte[] blob = Encoding.UTF8.GetBytes("Signal group interoperability");
        byte[] randomness = new byte[32];
        randomness[0] = 45;
        var official = await Oracle.Instance.callAsync("zkGroupEncrypt",
            new { secret = managed.Serialize(), serviceId = id.ToString(), aci = aci.ToString(), profileKey, blob, randomness });

        var managedUid = managed.EncryptServiceId(id).Serialize();
        var managedProfile = managed.EncryptProfileKey(key, aci).Serialize();
        var managedBlob = managed.EncryptBlobWithPadding(blob, 0, randomness);
        CollectionAssert.AreEqual(Get(official, "uid"), managedUid);
        CollectionAssert.AreEqual(Get(official, "profile"), managedProfile);
        CollectionAssert.AreEqual(Get(official, "commitment"), key.GetCommitment(aci).Serialize());
        CollectionAssert.AreEqual(Get(official, "version"), key.GetVersion(aci).Serialize());
        CollectionAssert.AreEqual(Get(official, "accessKey"), key.DeriveAccessKey());
        CollectionAssert.AreEqual(Get(official, "blob"), managedBlob);

        var restored = GroupSecretParams.Deserialize(officialSecret);
        Assert.AreEqual(id, restored.DecryptServiceId(UuidCiphertext.Deserialize(Get(official, "uid"))));
        CollectionAssert.AreEqual(profileKey, restored.DecryptProfileKey(ProfileKeyCiphertext.Deserialize(Get(official, "profile")), aci).Serialize());
        CollectionAssert.AreEqual(blob, restored.DecryptBlobWithPadding(Get(official, "blob")));

        var decrypted = await Oracle.Instance.callAsync("zkGroupDecrypt",
            new { secret = officialSecret, uid = managedUid, aci = aci.ToString(), profile = managedProfile, blob = managedBlob });
        Assert.AreEqual(id.ToString(), decrypted.GetProperty("serviceId").GetString());
        CollectionAssert.AreEqual(profileKey, Get(decrypted, "profileKey"));
        CollectionAssert.AreEqual(blob, Get(decrypted, "blob"));
    }

    private static byte[] Get(JsonElement response, string name) => response.GetProperty(name).GetBytesFromBase64();
}
