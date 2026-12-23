// SPDX-License-Identifier: AGPL-3.0-only

#nullable enable

using System;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading.Tasks;
using LibSignal.AccountKeys;
using LibSignal.Core;
using LibSignal.ZkCredential;
using LibSignal.ZkGroup;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.InteropTests;

/// <summary>Exchanges backup credentials with official libsignal.</summary>
[TestClass]
public sealed class ZkBackupInteropTests
{
    /// <summary>Verifies both directions and exact deterministic encodings for either server key version.</summary>
    [TestMethod]
    [DataRow(CredentialMode.Legacy)]
    [DataRow(CredentialMode.Standard)]
    public async Task BackupCredentialFlow(CredentialMode mode)
    {
        const ulong redemptionTime = 1681344000;
        const BackupLevel level = BackupLevel.Paid;
        const BackupCredentialType type = BackupCredentialType.Media;
        var aci = new Aci(new Guid("c0fc16e4-bae5-4343-9f0d-e7ecf4251343"));
        byte[] key = Fill(0x42), issueRandom = Fill(0xa1), presentRandom = Fill(0xa2);
        var backupKey = new BackupKey(key);
        var server = GenericServerSecretParams.Generate(Fill(0xa0), mode);
        var publicKey = server.GetPublicParams();
        byte[] secret = server.Serialize(), publicParams = publicKey.Serialize();
        var context = BackupAuthCredentialRequestContext.Create(backupKey, aci);
        var officialRequest = await Oracle.Instance.callAsync("zkBackupRequest", new { key, aci = aci.ToString() });
        CollectionAssert.AreEqual(Get(officialRequest, "context"), context.Serialize());
        CollectionAssert.AreEqual(Get(officialRequest, "request"), context.Request.Serialize());

        var issued = BackupAuthCredentialRequest.Deserialize(Get(officialRequest, "request"))
            .Issue(server, redemptionTime, level, type, issueRandom);
        var official = await Oracle.Instance.callAsync("zkBackupIssue", new
        {
            secret, request = context.Request.Serialize(), redemptionTime, level, type, randomness = issueRandom,
        });
        CollectionAssert.AreEqual(Get(official, "response"), issued.Serialize());

        var received = context.Receive(BackupAuthCredentialResponse.Deserialize(Get(official, "response")), publicKey, redemptionTime, type);
        var managed = received.Present(publicKey, presentRandom);
        var reversed = await Oracle.Instance.callAsync("zkBackupPresent", new
        {
            publicParams, context = Get(officialRequest, "context"), response = issued.Serialize(),
            redemptionTime, type, randomness = presentRandom,
        });
        CollectionAssert.AreEqual(Get(reversed, "credential"), received.Serialize());
        CollectionAssert.AreEqual(Get(reversed, "presentation"), managed.Serialize());

        var presentation = BackupAuthCredentialPresentation.Deserialize(Get(reversed, "presentation"));
        Assert.IsTrue(presentation.Verify(server, redemptionTime));
        Assert.IsFalse(presentation.Verify(server, redemptionTime - 86401));
        Assert.AreEqual(level, presentation.Level);
        Assert.AreEqual(type, presentation.Type);
        CollectionAssert.AreEqual(backupKey.DeriveBackupId(aci), presentation.GetBackupId());
        var verified = await Oracle.Instance.callAsync("zkBackupVerify",
            new { secret, presentation = managed.Serialize(), now = redemptionTime });
        Assert.IsTrue(verified.GetProperty("valid").GetBoolean());
        Assert.ThrowsExactly<CryptographicException>(() => context.Receive(issued, publicKey, redemptionTime, BackupCredentialType.Messages));
    }

    private static byte[] Get(JsonElement response, string name) => response.GetProperty(name).GetBytesFromBase64();

    private static byte[] Fill(byte value)
    {
        var result = new byte[32];
        Array.Fill(result, value);
        return result;
    }
}
