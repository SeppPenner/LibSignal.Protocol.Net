// SPDX-License-Identifier: AGPL-3.0-only

#nullable enable

using System;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.ZkCredential;
using LibSignal.ZkGroup;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.InteropTests;

/// <summary>Exchanges both kinds of call link credential with official libsignal.</summary>
[TestClass]
public sealed class ZkCallLinkInteropTests
{
    /// <summary>Matches call link authorization messages and presentations for both server key versions.</summary>
    [TestMethod]
    [DataRow(CredentialMode.Legacy)]
    [DataRow(CredentialMode.Standard)]
    public async Task CreateAndAuthenticate(CredentialMode mode)
    {
        const ulong timestamp = 1681344000;
        var aci = new Aci(new Guid("c0fc16e4-bae5-4343-9f0d-e7ecf4251343"));
        byte[] room = Encoding.UTF8.GetBytes("call link room ID");
        byte[] root = Fill(14), requestRandom = Fill(21), issueRandom = Fill(22), presentRandom = Fill(23);
        var link = CallLinkSecretParams.DeriveFromRootKey(root);
        var publicLink = link.GetPublicParams();
        var server = GenericServerSecretParams.Generate(Fill(20), mode);
        var publicKey = server.GetPublicParams();
        var publicParams = publicKey.Serialize();
        var secret = server.Serialize();
        var decoded = await Oracle.Instance.callAsync("zkCallLinkParams", new { root, aci = aci.ToString() });
        CollectionAssert.AreEqual(Get(decoded, "secret"), link.Serialize());
        CollectionAssert.AreEqual(Get(decoded, "publicParams"), publicLink.Serialize());
        CollectionAssert.AreEqual(Get(decoded, "ciphertext"), link.EncryptUserId(aci).Serialize());

        var context = CreateCallLinkCredentialRequestContext.Create(room, requestRandom);
        var officialRequest = await Oracle.Instance.callAsync("zkCallLinkRequest", new { room, randomness = requestRandom });
        byte[] officialContext = Get(officialRequest, "context");
        CollectionAssert.AreEqual(officialContext, context.Serialize());
        CollectionAssert.AreEqual(Get(officialRequest, "request"), context.Request.Serialize());

        var created = CreateCallLinkCredentialRequest.Deserialize(Get(officialRequest, "request"))
            .Issue(aci, timestamp, server, issueRandom);
        var officialCreate = await Oracle.Instance.callAsync("zkCallLinkIssue",
            new { secret, aci = aci.ToString(), timestamp, request = context.Request.Serialize(), randomness = issueRandom });
        CollectionAssert.AreEqual(Get(officialCreate, "response"), created.Serialize());

        var createCredential = context.Receive(CreateCallLinkCredentialResponse.Deserialize(Get(officialCreate, "response")), aci, publicKey, timestamp);
        var createPresentation = createCredential.Present(room, aci, publicKey, link, presentRandom);
        var officialCreatePresentation = await Oracle.Instance.callAsync("zkCallLinkPresent", new
        {
            publicParams, link = link.Serialize(), aci = aci.ToString(), room, context = officialContext,
            response = created.Serialize(), timestamp, randomness = presentRandom,
        });
        CollectionAssert.AreEqual(Get(officialCreatePresentation, "credential"), createCredential.Serialize());
        CollectionAssert.AreEqual(Get(officialCreatePresentation, "presentation"), createPresentation.Serialize());

        var parsedCreate = CreateCallLinkCredentialPresentation.Deserialize(Get(officialCreatePresentation, "presentation"));
        Assert.IsTrue(parsedCreate.Verify(room, server, publicLink, timestamp));
        Assert.IsFalse(parsedCreate.Verify("different room"u8, server, publicLink, timestamp));
        Assert.IsFalse(parsedCreate.Verify(room, server, publicLink, timestamp + 30 * 60 * 60));
        Assert.AreEqual(aci, link.DecryptUserId(parsedCreate.UserId));
        var verifiedCreate = await Oracle.Instance.callAsync("zkCallLinkVerify", new
        {
            secret, link = publicLink.Serialize(), room, presentation = createPresentation.Serialize(), now = timestamp,
        });
        Assert.IsTrue(verifiedCreate.GetProperty("valid").GetBoolean());

        var auth = CallLinkAuthCredentialResponse.Issue(aci, timestamp, server, issueRandom);
        var officialAuth = await Oracle.Instance.callAsync("zkCallLinkIssue",
            new { secret, aci = aci.ToString(), timestamp, randomness = issueRandom });
        CollectionAssert.AreEqual(Get(officialAuth, "response"), auth.Serialize());
        var authCredential = CallLinkAuthCredentialResponse.Deserialize(Get(officialAuth, "response")).Receive(aci, timestamp, publicKey);
        var authPresentation = authCredential.Present(aci, timestamp, publicKey, link, presentRandom);
        var officialAuthPresentation = await Oracle.Instance.callAsync("zkCallLinkPresent", new
        {
            publicParams, link = link.Serialize(), aci = aci.ToString(), response = auth.Serialize(), timestamp, randomness = presentRandom,
        });
        CollectionAssert.AreEqual(Get(officialAuthPresentation, "credential"), authCredential.Serialize());
        CollectionAssert.AreEqual(Get(officialAuthPresentation, "presentation"), authPresentation.Serialize());

        var parsedAuth = CallLinkAuthCredentialPresentation.Deserialize(Get(officialAuthPresentation, "presentation"));
        Assert.IsTrue(parsedAuth.Verify(server, publicLink, timestamp));
        Assert.IsFalse(parsedAuth.Verify(server, publicLink, timestamp + 2 * 86400 + 1));
        Assert.AreEqual(aci, link.DecryptUserId(parsedAuth.UserId));
        var verifiedAuth = await Oracle.Instance.callAsync("zkCallLinkVerify", new
        {
            secret, link = publicLink.Serialize(), presentation = authPresentation.Serialize(), now = timestamp,
        });
        Assert.IsTrue(verifiedAuth.GetProperty("valid").GetBoolean());
    }

    private static byte[] Get(JsonElement response, string name) => response.GetProperty(name).GetBytesFromBase64();

    private static byte[] Fill(byte value)
    {
        var result = new byte[32];
        Array.Fill(result, value);
        return result;
    }
}
