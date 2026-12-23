// SPDX-License-Identifier: AGPL-3.0-only

#nullable enable

using System;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading.Tasks;
using LibSignal.ZkGroup;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.InteropTests;

/// <summary>Exchanges receipt credentials with official libsignal.</summary>
[TestClass]
public sealed class ZkReceiptInteropTests
{
    /// <summary>Compares every deterministic receipt credential message in both directions.</summary>
    [TestMethod]
    public async Task ReceiptFlow()
    {
        const ulong expiration = 1681344000;
        const ulong level = 201;
        byte[] serial = Convert.FromHexString("00112233445566778899aabbccddeeff");
        byte[] requestRandom = Fill(21), issueRandom = Fill(22), presentRandom = Fill(23);
        var server = ServerSecretParams.Generate(Fill(20));
        var publicParams = server.GetPublicParams().Serialize();
        var secret = server.Serialize();
        var context = ReceiptCredentialRequestContext.Create(serial, requestRandom);
        var officialRequest = await Oracle.Instance.callAsync("zkReceiptRequest",
            new { publicParams, serial, randomness = requestRandom });
        CollectionAssert.AreEqual(Get(officialRequest, "context"), context.Serialize());
        CollectionAssert.AreEqual(Get(officialRequest, "request"), context.Request.Serialize());

        var fromOfficial = ReceiptCredentialRequest.Deserialize(Get(officialRequest, "request"));
        var issued = fromOfficial.Issue(server, expiration, level, issueRandom);
        var officialIssue = await Oracle.Instance.callAsync("zkReceiptIssue",
            new { secret, request = context.Request.Serialize(), expiration, level, randomness = issueRandom });
        CollectionAssert.AreEqual(Get(officialIssue, "response"), issued.Serialize());

        var publicKey = ServerPublicParams.Deserialize(publicParams);
        var received = context.Receive(publicKey, ReceiptCredentialResponse.Deserialize(Get(officialIssue, "response")));
        var presentation = received.Present(publicKey, presentRandom);
        var officialPresentation = await Oracle.Instance.callAsync("zkReceiptPresent", new
        {
            publicParams, context = Get(officialRequest, "context"), response = issued.Serialize(), randomness = presentRandom,
        });
        CollectionAssert.AreEqual(Get(officialPresentation, "credential"), received.Serialize());
        CollectionAssert.AreEqual(Get(officialPresentation, "presentation"), presentation.Serialize());

        var parsed = ReceiptCredentialPresentation.Deserialize(Get(officialPresentation, "presentation"));
        Assert.IsTrue(parsed.Verify(server));
        CollectionAssert.AreEqual(serial, parsed.GetSerial());
        Assert.AreEqual(expiration, parsed.ExpirationTime);
        Assert.AreEqual(level, parsed.Level);
        var verified = await Oracle.Instance.callAsync("zkReceiptVerify", new { secret, presentation = presentation.Serialize() });
        Assert.IsTrue(verified.GetProperty("valid").GetBoolean());

        var wrongExpiration = context.Request.Issue(server, expiration + 1, level, issueRandom);
        Assert.ThrowsExactly<CryptographicException>(() => context.Receive(publicKey, wrongExpiration));
        var tampered = parsed.Serialize();
        tampered[^1] ^= 1;
        Assert.IsFalse(ReceiptCredentialPresentation.Deserialize(tampered).Verify(server));
    }

    private static byte[] Get(JsonElement response, string name) => response.GetProperty(name).GetBytesFromBase64();

    private static byte[] Fill(byte value)
    {
        var result = new byte[32];
        Array.Fill(result, value);
        return result;
    }
}
