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

/// <summary>Exchanges server parameters, signatures, and authentication credentials with libsignal.</summary>
[TestClass]
public sealed class ZkServerInteropTests
{
    /// <summary>Compares deterministic server parameters and verifies notary signatures in both directions.</summary>
    [TestMethod]
    public async Task ServerParamsAndSignatures()
    {
        byte[] randomness = Fill(14);
        byte[] message = Encoding.UTF8.GetBytes("Signal notary signature");
        var managed = ServerSecretParams.Generate(randomness);
        var publicParams = managed.GetPublicParams().Serialize();
        byte[] signature = managed.Sign(message, randomness);
        var official = await Oracle.Instance.callAsync("zkServerParams", new { randomness, message, publicParams, signature });
        byte[] secret = Get(official, "secret");
        CollectionAssert.AreEqual(secret, managed.Serialize());
        CollectionAssert.AreEqual(Get(official, "publicParams"), publicParams);
        CollectionAssert.AreEqual(Get(official, "signature"), signature);
        var restored = ServerPublicParams.Deserialize(Get(official, "publicParams"));
        Assert.IsTrue(restored.VerifySignature(message, Get(official, "signature")));
        Assert.IsFalse(restored.VerifySignature("another message"u8, Get(official, "signature")));
        var usingManaged = await Oracle.Instance.callAsync("zkServerParams", new { randomness, message, secret = managed.Serialize() });
        CollectionAssert.AreEqual(secret, Get(usingManaged, "secret"));
        CollectionAssert.AreEqual(publicParams, ServerSecretParams.Deserialize(secret).GetPublicParams().Serialize());
    }

    /// <summary>Confirms both generic server parameter formats with the official deserializer.</summary>
    [TestMethod]
    [DataRow(CredentialMode.Legacy)]
    [DataRow(CredentialMode.Standard)]
    public async Task GenericParams(CredentialMode mode)
    {
        byte[] randomness = Fill(15);
        var managed = GenericServerSecretParams.Generate(randomness, mode);
        var official = mode == CredentialMode.Legacy
            ? await Oracle.Instance.callAsync("zkGenericServerParams", new { randomness })
            : await Oracle.Instance.callAsync("zkGenericServerParams", new { secret = managed.Serialize() });
        CollectionAssert.AreEqual(Get(official, "secret"), managed.Serialize());
        CollectionAssert.AreEqual(Get(official, "publicParams"), managed.GetPublicParams().Serialize());
        CollectionAssert.AreEqual(Get(official, "publicParams"),
            GenericServerSecretParams.Deserialize(Get(official, "secret")).GetPublicParams().Serialize());
    }

    /// <summary>Issues, receives, and verifies presentations in both directions with a real or derived PNI.</summary>
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task AuthenticationFlow(bool usePni)
    {
        const ulong redemptionTime = 1681344000;
        var aci = new Aci(new Guid("00000000-0000-4000-8000-000000000001"));
        var pni = new Pni(new Guid("00000000-0000-4000-8000-000000000002"));
        byte[] salt = Fill(0x55);
        var server = ServerSecretParams.Generate(Fill(41));
        var publicParams = server.GetPublicParams();
        var group = GroupSecretParams.Generate(Fill(42));
        byte[] issueRandom = Fill(43);
        byte[] presentRandom = Fill(44);
        var issued = usePni
            ? AuthCredentialWithPniResponse.Issue(server, aci, pni, redemptionTime, issueRandom)
            : AuthCredentialWithPniResponse.IssueWithoutPni(server, aci, salt, redemptionTime, issueRandom);
        var official = await Oracle.Instance.callAsync("zkAuthIssue", new
        {
            secret = server.Serialize(), aci = aci.ToString(), pni = usePni ? pni.ToString() : null,
            salt, redemptionTime, randomness = issueRandom,
        });
        CollectionAssert.AreEqual(Get(official, "response"), issued.Serialize());

        var receivedResponse = AuthCredentialWithPniResponse.Deserialize(Get(official, "response"));
        var received = usePni
            ? receivedResponse.Receive(publicParams, aci, pni, redemptionTime)
            : receivedResponse.ReceiveWithoutPni(publicParams, aci, salt, redemptionTime);
        var managed = received.Present(publicParams, group, presentRandom);
        var reversed = await Oracle.Instance.callAsync("zkAuthPresent", new
        {
            publicParams = publicParams.Serialize(), group = group.Serialize(), aci = aci.ToString(),
            pni = usePni ? pni.ToString() : null, salt, redemptionTime, response = issued.Serialize(), randomness = presentRandom,
        });
        CollectionAssert.AreEqual(Get(reversed, "credential"), received.Serialize());
        CollectionAssert.AreEqual(Get(reversed, "presentation"), managed.Serialize());
        var fromOfficial = AuthCredentialPresentation.Deserialize(Get(reversed, "presentation"));
        Assert.IsTrue(fromOfficial.Verify(server, group.GetPublicParams(), redemptionTime));
        Assert.IsFalse(fromOfficial.Verify(server, group.GetPublicParams(), redemptionTime + 172801));
        Assert.AreEqual(aci, group.DecryptServiceId(fromOfficial.AciCiphertext).AsAci());
        if (usePni)
            Assert.AreEqual(pni, group.DecryptServiceId(fromOfficial.PniCiphertext).AsPni());

        var verified = await Oracle.Instance.callAsync("zkAuthVerify", new
        {
            secret = server.Serialize(), group = group.GetPublicParams().Serialize(),
            presentation = managed.Serialize(), now = redemptionTime,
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
