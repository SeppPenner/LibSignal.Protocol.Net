// SPDX-License-Identifier: AGPL-3.0-only

#nullable enable

using System;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.ZkCredential;
using LibSignal.ZkGroup;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.InteropTests;

/// <summary>Exchanges avatar upload credentials and donation permits with official libsignal.</summary>
[TestClass]
public sealed class ZkAdditionalCredentialInteropTests
{
    /// <summary>Checks avatar issuance, account and rotation binding, and verification in both directions.</summary>
    [TestMethod]
    [DataRow(CredentialMode.Legacy)]
    [DataRow(CredentialMode.Standard)]
    public async Task AvatarFlow(CredentialMode mode)
    {
        const ulong redemptionTime = 1681344000;
        const ulong rotationId = 1;
        var aci = new Aci(new Guid("c0fc16e4-bae5-4343-9f0d-e7ecf4251343"));
        byte[] keyRandomness = Fill(0x42), requestRandomness = Fill(0xa1), issueRandomness = Fill(0xa2), presentRandomness = Fill(0xa3);
        var accountKey = ZkCredentialKeyPair.Generate(keyRandomness);
        var server = GenericServerSecretParams.Generate(Fill(0xa0), mode);
        var publicKey = server.GetPublicParams();
        var context = AvatarUploadCredentialRequestContext.Create(aci, accountKey, rotationId, requestRandomness);

        var officialRequest = await Oracle.Instance.callAsync("zkAvatarRequest",
            new { aci = aci.ToString(), keyRandomness, rotationId, randomness = requestRandomness });
        CollectionAssert.AreEqual(Get(officialRequest, "key"), accountKey.Serialize());
        CollectionAssert.AreEqual(Get(officialRequest, "publicKey"), accountKey.GetPublicKey().Serialize());
        CollectionAssert.AreEqual(Get(officialRequest, "context"), context.Serialize());
        CollectionAssert.AreEqual(Get(officialRequest, "request"), context.Request.Serialize());

        var accountPublic = accountKey.GetPublicKey();
        var request = AvatarUploadCredentialRequest.Deserialize(Get(officialRequest, "request"));
        var issued = request.Issue(aci, accountPublic, rotationId, redemptionTime, server, issueRandomness);
        var officialIssue = await Oracle.Instance.callAsync("zkAvatarIssue", new
        {
            secret = server.Serialize(), aci = aci.ToString(), publicKey = accountPublic.Serialize(), rotationId,
            redemptionTime, request = context.Request.Serialize(), randomness = issueRandomness,
        });
        CollectionAssert.AreEqual(Get(officialIssue, "response"), issued.Serialize());
        Assert.ThrowsExactly<CryptographicException>(() => request.Issue(aci, accountPublic, 2, redemptionTime, server, issueRandomness));
        Assert.ThrowsExactly<CryptographicException>(() => request.Issue(new Aci(Guid.Empty), accountPublic,
            rotationId, redemptionTime, server, issueRandomness));

        var received = context.Receive(AvatarUploadCredentialResponse.Deserialize(Get(officialIssue, "response")), publicKey, redemptionTime);
        var managed = received.Present(publicKey, presentRandomness);
        var officialPresent = await Oracle.Instance.callAsync("zkAvatarPresent", new
        {
            publicParams = publicKey.Serialize(), context = Get(officialRequest, "context"), response = issued.Serialize(),
            now = redemptionTime, randomness = presentRandomness,
        });
        CollectionAssert.AreEqual(Get(officialPresent, "credential"), received.Serialize());
        CollectionAssert.AreEqual(Get(officialPresent, "presentation"), managed.Serialize());

        var verified = await Oracle.Instance.callAsync("zkAvatarVerify", new
        {
            secret = server.Serialize(), presentation = managed.Serialize(), now = redemptionTime,
        });
        CollectionAssert.AreEqual(Get(verified, "commitment"), received.GetCommitment());
        var officialPresentation = AvatarUploadCredentialPresentation.Deserialize(Get(officialPresent, "presentation"));
        Assert.IsTrue(officialPresentation.Verify(server, redemptionTime));
        Assert.IsFalse(officialPresentation.Verify(server, redemptionTime + 2 * 86400 + 1));
    }

    /// <summary>Blindly issues and opens permits and verifies the spend identifier in both implementations.</summary>
    [TestMethod]
    public async Task DonationPermitFlow()
    {
        const ulong now = 1681344000;
        const int count = 3;
        ulong expiration = DonationPermitResponse.DefaultExpiration(now);
        var server = ServerSecretParams.Generate(Fill(31));
        var publicKey = server.GetPublicParams();
        var key = DonationPermitDerivedKeyPair.ForExpiration(expiration, server);
        byte[] randomness = Fill(32), issueRandomness = Fill(33);
        var context = DonationPermitRequestContext.Create(count, randomness);
        var officialRequest = await Oracle.Instance.callAsync("zkDonationRequest", new { count, randomness });
        CollectionAssert.AreEqual(Get(officialRequest, "context"), context.Serialize());
        CollectionAssert.AreEqual(Get(officialRequest, "request"), context.Request.Serialize());

        var response = DonationPermitResponse.Issue(DonationPermitRequest.Deserialize(Get(officialRequest, "request")), key, issueRandomness);
        var issued = await Oracle.Instance.callAsync("zkDonationIssue", new
        {
            secret = server.Serialize(), request = context.Request.Serialize(), expiration, randomness = issueRandomness,
        });
        CollectionAssert.AreEqual(Get(issued, "key"), key.Serialize());
        CollectionAssert.AreEqual(Get(issued, "response"), response.Serialize());

        var opened = context.Receive(DonationPermitResponse.Deserialize(Get(issued, "response")), publicKey.GetEndorsementPublicKey(), now);
        var official = await Oracle.Instance.callAsync("zkDonationReceive", new
        {
            publicParams = publicKey.Serialize(), context = Get(officialRequest, "context"), response = response.Serialize(), now,
        });
        Assert.HasCount(count, opened);
        for (int i = 0; i < count; i++)
        {
            var bytes = official.GetProperty("permits")[i].GetBytesFromBase64();
            CollectionAssert.AreEqual(bytes, opened[i].Serialize());
            Assert.IsTrue(DonationPermit.Deserialize(bytes).Verify(key, now));
            Assert.IsFalse(opened[i].Verify(key, expiration));
        }
        var result = await Oracle.Instance.callAsync("zkDonationVerify",
            new { key = key.Serialize(), permit = opened[0].Serialize(), now });
        CollectionAssert.AreEqual(opened[0].GetSpendId(), Get(result, "spendId"));
        CollectionAssert.AreNotEqual(opened[0].GetSpendId(), opened[1].GetSpendId());
    }

    private static byte[] Get(JsonElement response, string name) => response.GetProperty(name).GetBytesFromBase64();

    private static byte[] Fill(byte value)
    {
        var result = new byte[32];
        Array.Fill(result, value);
        return result;
    }
}
