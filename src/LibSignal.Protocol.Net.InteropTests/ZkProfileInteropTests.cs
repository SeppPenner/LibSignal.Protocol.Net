// SPDX-License-Identifier: AGPL-3.0-only

#nullable enable

using System;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.ZkGroup;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.InteropTests;

/// <summary>Exchanges expiring profile key credentials with official libsignal.</summary>
[TestClass]
public sealed class ZkProfileInteropTests
{
    /// <summary>Compares deterministic profile credential messages and verifies both directions.</summary>
    [TestMethod]
    public async Task ExpiringProfileFlow()
    {
        const ulong now = 1681344000;
        const ulong expiration = now + 5 * 86400;
        var aci = new Aci(new Guid("00000000-0000-4000-8000-000000000001"));
        byte[] key = Fill(21), requestRandom = Fill(22), issueRandom = Fill(23), presentRandom = Fill(24);
        var profileKey = new ProfileKey(key);
        var server = ServerSecretParams.Generate(Fill(20));
        var publicKey = server.GetPublicParams();
        var publicParams = publicKey.Serialize();
        var secret = server.Serialize();
        var group = GroupSecretParams.Generate(Fill(19));
        var context = ProfileKeyCredentialRequestContext.Create(aci, profileKey, requestRandom);
        var officialRequest = await Oracle.Instance.callAsync("zkProfileRequest",
            new { publicParams, aci = aci.ToString(), key, randomness = requestRandom });
        CollectionAssert.AreEqual(Get(officialRequest, "context"), context.Serialize());
        CollectionAssert.AreEqual(Get(officialRequest, "request"), context.Request.Serialize());

        var commitment = profileKey.GetCommitment(aci);
        var official = await Oracle.Instance.callAsync("zkProfileIssue", new
        {
            secret, request = context.Request.Serialize(), aci = aci.ToString(), commitment = commitment.Serialize(),
            expiration, randomness = issueRandom,
        });
        var issued = ProfileKeyCredentialRequest.Deserialize(Get(officialRequest, "request"))
            .Issue(server, aci, commitment, expiration, issueRandom);
        CollectionAssert.AreEqual(Get(official, "response"), issued.Serialize());

        var received = context.Receive(publicKey, ExpiringProfileKeyCredentialResponse.Deserialize(Get(official, "response")), now);
        var managed = received.Present(publicKey, group, presentRandom);
        var reversed = await Oracle.Instance.callAsync("zkProfilePresent", new
        {
            publicParams, group = group.Serialize(), context = Get(officialRequest, "context"),
            response = issued.Serialize(), now, randomness = presentRandom,
        });
        CollectionAssert.AreEqual(Get(reversed, "credential"), received.Serialize());
        CollectionAssert.AreEqual(Get(reversed, "presentation"), managed.Serialize());

        var presentation = ProfileKeyCredentialPresentation.Deserialize(Get(reversed, "presentation"));
        Assert.IsTrue(presentation.Verify(server, group.GetPublicParams(), now));
        Assert.IsFalse(presentation.Verify(server, group.GetPublicParams(), expiration));
        Assert.AreEqual(aci, group.DecryptServiceId(presentation.UidCiphertext).AsAci());
        CollectionAssert.AreEqual(key, group.DecryptProfileKey(presentation.ProfileKeyCiphertext, aci).Serialize());
        var verified = await Oracle.Instance.callAsync("zkProfileVerify",
            new { secret, group = group.GetPublicParams().Serialize(), presentation = managed.Serialize(), now });
        Assert.IsTrue(verified.GetProperty("valid").GetBoolean());

        var badCommitment = new ProfileKey(Fill(40)).GetCommitment(aci);
        Assert.ThrowsExactly<CryptographicException>(() => context.Request.Issue(server, aci, badCommitment, expiration, issueRandom));
        var legacy = ProfileKeyCredentialPresentation.Deserialize(presentation.ToStructurallyValidLegacyPresentation());
        Assert.IsFalse(legacy.Verify(server, group.GetPublicParams(), now));
        CollectionAssert.AreEqual(presentation.UidCiphertext.Serialize(), legacy.UidCiphertext.Serialize());
    }

    private static byte[] Get(JsonElement response, string name) => response.GetProperty(name).GetBytesFromBase64();

    private static byte[] Fill(byte value)
    {
        var result = new byte[32];
        Array.Fill(result, value);
        return result;
    }
}
