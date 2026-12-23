// SPDX-License-Identifier: AGPL-3.0-only

#nullable enable

using System;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using LibSignal.Protocol;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.InteropTests;

/// <summary>Exchanges sender key distributions and group ciphertext with official libsignal.</summary>
[TestClass]
public sealed class GroupInteropTest
{
    /// <summary>Checks that .NET installs an official sender key and decrypts successive messages.</summary>
    [TestMethod]
    public async Task testOfficialGroupMessagesToDotNet()
    {
        OfficialParty official = await OfficialParty.createAsync();
        var dotnet = new NetParty();
        Guid distributionId = Guid.NewGuid();
        JsonElement distribution = await Oracle.Instance.callAsync("senderKeyDistribution",
            new { official.Name, distributionId });
        byte[] bytes = distribution.GetProperty("message").GetBytesFromBase64();
        var message = SenderKeyDistributionMessage.Deserialize(bytes);
        Assert.AreEqual(distributionId, message.DistributionId);
        Assert.AreEqual(0u, message.Iteration);
        await GroupCipher.ProcessDistributionAsync(official.Address, message, dotnet.Store);
        await MessageInteropTest.AssertRoundTripAsync("senderKeyDistribution", bytes);

        for (uint iteration = 0; iteration < 3; iteration++)
        {
            byte[] plaintext = Encoding.UTF8.GetBytes($"Official group message {iteration}");
            InteropCiphertext encrypted = await Oracle.Instance.callAsync<InteropCiphertext>("groupEncrypt",
                new { official.Name, distributionId, plaintext });
            CollectionAssert.AreEqual(plaintext, await GroupCipher.DecryptAsync(encrypted.Ciphertext, dotnet.Store, official.Address));
            Assert.AreEqual(iteration, SenderKeyMessage.Deserialize(encrypted.Ciphertext).Iteration);
            await MessageInteropTest.AssertRoundTripAsync("senderKey", encrypted.Ciphertext);
        }
    }

    /// <summary>Checks that official libsignal installs a .NET sender key and decrypts successive messages.</summary>
    [TestMethod]
    public async Task testDotNetGroupMessagesToOfficial()
    {
        OfficialParty official = await OfficialParty.createAsync();
        var dotnet = new NetParty();
        Guid distributionId = Guid.NewGuid();
        byte[] message = (await GroupCipher.CreateDistributionAsync(dotnet.Address, distributionId, dotnet.Store)).Serialize();
        object senderAddress = OfficialParty.EncodeAddress(dotnet.Address);
        await Oracle.Instance.callAsync("processSenderKeyDistribution", new { official.Name, senderAddress, message });
        await MessageInteropTest.AssertRoundTripAsync("senderKeyDistribution", message);

        for (uint iteration = 0; iteration < 3; iteration++)
        {
            byte[] plaintext = Encoding.UTF8.GetBytes($".NET group message {iteration}");
            var encrypted = await GroupCipher.EncryptAsync(dotnet.Store, dotnet.Address, distributionId, plaintext);
            byte[] ciphertext = encrypted.Serialize();
            JsonElement decrypted = await Oracle.Instance.callAsync("groupDecrypt", new { official.Name, senderAddress, ciphertext });
            CollectionAssert.AreEqual(plaintext, decrypted.GetProperty("plaintext").GetBytesFromBase64());
            Assert.AreEqual(iteration, encrypted.Iteration);
            await MessageInteropTest.AssertRoundTripAsync("senderKey", ciphertext);
        }
    }
}
