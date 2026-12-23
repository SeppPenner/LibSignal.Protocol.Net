// SPDX-License-Identifier: AGPL-3.0-only
// Exercises rust/provisioning/src/v1.rs (libsignal v0.110.0).

#nullable enable

using System.Text.Json;
using System.Threading.Tasks;
using LibSignal.Provisioning;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.InteropTests;

/// <summary>Exchanges provisioning envelopes with the official Node.js bindings.</summary>
[TestClass]
public sealed class ProvisioningInteropTests
{
    /// <summary>Exchanges v1 envelopes in both directions.</summary>
    [TestMethod]
    public async Task ProvisioningV1BothDirections()
    {
        var recipient = ProvisioningCipherV1.Generate();
        byte[] message = "official provisioning v1"u8.ToArray();
        JsonElement sent = await Oracle.Instance.callAsync("provisioningV1Encrypt", new
        {
            key = recipient.GetPublicKey(),
            message,
        });
        CollectionAssert.AreEqual(message, recipient.Decrypt(sent.GetProperty("envelope").GetBytesFromBase64()));

        JsonElement nativeRecipient = await Oracle.Instance.callAsync("provisioningV1Generate", new { });
        byte[] publicKey = nativeRecipient.GetProperty("key").GetBytesFromBase64();
        byte[] envelope = ProvisioningCipherV1.Encrypt(publicKey, message);
        JsonElement received = await Oracle.Instance.callAsync("provisioningV1Decrypt", new { envelope });
        CollectionAssert.AreEqual(message, received.GetProperty("message").GetBytesFromBase64());
    }

}
