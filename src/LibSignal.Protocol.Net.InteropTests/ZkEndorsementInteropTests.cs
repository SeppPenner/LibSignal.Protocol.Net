// SPDX-License-Identifier: AGPL-3.0-only

#nullable enable

using System;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.ZkGroup;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.InteropTests;

/// <summary>Exchanges group send endorsements and tokens with official libsignal.</summary>
[TestClass]
public sealed class ZkEndorsementInteropTests
{
    /// <summary>Checks canonical issuance order, client extraction order and verification in both directions.</summary>
    [TestMethod]
    public async Task Endorsements()
    {
        const ulong now = 1681344000;
        var server = ServerSecretParams.Generate(Fill(20));
        var group = GroupSecretParams.Generate(Fill(21));
        ulong expiration = GroupSendEndorsementsResponse.DefaultExpiration(now);
        var key = GroupSendDerivedKeyPair.ForExpiration(expiration, server);
        var local = new Aci(new Guid("00000000-0000-4000-8000-000000000001"));
        ServiceId[] members = [
            new Pni(new Guid("00000000-0000-4000-8000-000000000003")).ToServiceId(),
            local.ToServiceId(),
            new Aci(new Guid("00000000-0000-4000-8000-000000000002")).ToServiceId(),
        ];
        UuidCiphertext[] ciphertexts = members.Select(group.EncryptServiceId).ToArray();
        byte[] randomness = Fill(22);
        var issued = GroupSendEndorsementsResponse.Issue(ciphertexts, key, randomness);
        var official = await Oracle.Instance.callAsync("zkEndorsementsIssue", new
        {
            secret = server.Serialize(), members = ciphertexts.Reverse().Select(x => x.Serialize()).ToArray(), expiration, randomness,
        });
        CollectionAssert.AreEqual(Get(official, "key"), key.Serialize());
        CollectionAssert.AreEqual(Get(official, "response"), issued.Serialize());

        var publicParams = server.GetPublicParams();
        var parsed = GroupSendEndorsementsResponse.Deserialize(Get(official, "response"));
        var received = parsed.ReceiveWithServiceIds(members, group, publicParams.GetEndorsementPublicKey(), now);
        var byCiphertext = parsed.ReceiveWithCiphertexts(ciphertexts, publicParams.GetEndorsementPublicKey(), now);
        var combined = GroupSendEndorsement.Combine(received).Remove(received[1]);
        var token = combined.ToToken(group).ToFullToken(expiration);

        var officialReceived = await Oracle.Instance.callAsync("zkEndorsementsReceive", new
        {
            publicParams = publicParams.Serialize(), group = group.Serialize(), members = members.Select(x => x.ToString()).ToArray(),
            ciphertexts = ciphertexts.Select(x => x.Serialize()).ToArray(), localUser = local.ToString(), response = issued.Serialize(), now,
        });
        for (int i = 0; i < received.Length; i++)
        {
            CollectionAssert.AreEqual(officialReceived.GetProperty("endorsements")[i].GetBytesFromBase64(), received[i].Serialize());
            CollectionAssert.AreEqual(officialReceived.GetProperty("ciphertextEndorsements")[i].GetBytesFromBase64(), byCiphertext[i].Serialize());
        }
        CollectionAssert.AreEqual(Get(officialReceived, "combined"), combined.Serialize());
        CollectionAssert.AreEqual(Get(officialReceived, "token"), token.Serialize());

        ServiceId[] recipients = [members[0], members[2]];
        var restored = GroupSendFullToken.Deserialize(Get(officialReceived, "token"));
        Assert.IsTrue(restored.Verify(recipients, key, now));
        Assert.IsFalse(restored.Verify(members, key, now));
        Assert.IsFalse(restored.Verify(recipients, key, expiration + 1));
        var verified = await Oracle.Instance.callAsync("zkEndorsementsVerify", new
        {
            key = key.Serialize(), token = token.Serialize(), recipients = recipients.Select(x => x.ToString()).ToArray(), now,
        });
        Assert.IsTrue(verified.GetProperty("valid").GetBoolean());
    }

    private static byte[] Get(JsonElement response, string name) => response.GetProperty(name).GetBytesFromBase64();

    private static byte[] Fill(byte value)
    {
        var result = new byte[32];
        Array.Fill(result, value);
        return result;
    }
}
