// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using libsignal.groups;
using libsignal.protocol;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace libsignal_interop_test
{
    /// <summary>
    /// Exchanges sender key distributions and group ciphertext with official libsignal.
    /// </summary>
    [TestClass]
    public class GroupInteropTest
    {
        /// <summary>
        /// Checks that .NET installs an official sender key and decrypts successive messages.
        /// </summary>
        // The .NET distribution parser reports "Incomplete message." in Stage 2.
        [TestMethod]
        [Ignore("Stage 5: Current sender key format not implemented yet")]
        public async Task testOfficialGroupMessagesToDotNet()
        {
            OfficialParty official = await OfficialParty.createAsync();
            var dotnet = new NetParty();
            string distributionId = Guid.NewGuid().ToString();
            var sender = new SenderKeyName(distributionId, official.Address);

            JsonElement distribution = await Oracle.Instance.callAsync("senderKeyDistribution",
                new { official.Name, distributionId });
            byte[] message = distribution.GetProperty("message").GetBytesFromBase64();
            new GroupSessionBuilder(dotnet.SenderKeys).process(sender, new SenderKeyDistributionMessage(message));
            await assertDistributionAsync(distributionId, message);

            var cipher = new GroupCipher(dotnet.SenderKeys, sender);
            for (uint iteration = 0; iteration < 3; iteration++)
            {
                byte[] plaintext = Encoding.UTF8.GetBytes($"Official group message {iteration}");
                InteropCiphertext encrypted = await Oracle.Instance.callAsync<InteropCiphertext>("groupEncrypt",
                    new { official.Name, distributionId, plaintext });
                CollectionAssert.AreEqual(plaintext, cipher.decrypt(encrypted.Ciphertext));
                await assertSenderKeyMessageAsync(distributionId, iteration, encrypted.Ciphertext);
            }
        }

        /// <summary>
        /// Checks that official libsignal installs a .NET sender key and decrypts successive messages.
        /// </summary>
        // Official libsignal reports "protobuf encoding was invalid" for the distribution in Stage 2.
        [TestMethod]
        [Ignore("Stage 5: Current sender key format not implemented yet")]
        public async Task testDotNetGroupMessagesToOfficial()
        {
            OfficialParty official = await OfficialParty.createAsync();
            var dotnet = new NetParty();
            string distributionId = Guid.NewGuid().ToString();
            var sender = new SenderKeyName(distributionId, dotnet.Address);
            byte[] message = new GroupSessionBuilder(dotnet.SenderKeys).create(sender).serialize();

            await Oracle.Instance.callAsync("processSenderKeyDistribution",
                new { official.Name, senderAddress = dotnet.Address, message });
            await assertDistributionAsync(distributionId, message);

            var cipher = new GroupCipher(dotnet.SenderKeys, sender);
            for (uint iteration = 0; iteration < 3; iteration++)
            {
                byte[] plaintext = Encoding.UTF8.GetBytes($".NET group message {iteration}");
                byte[] ciphertext = cipher.encrypt(plaintext);
                JsonElement decrypted = await Oracle.Instance.callAsync("groupDecrypt",
                    new { official.Name, senderAddress = dotnet.Address, ciphertext });
                CollectionAssert.AreEqual(plaintext, decrypted.GetProperty("plaintext").GetBytesFromBase64());
                await assertSenderKeyMessageAsync(distributionId, iteration, ciphertext);
            }
        }

        private static async Task assertDistributionAsync(string distributionId, byte[] message)
        {
            JsonElement parsed = await Oracle.Instance.callAsync("parseMessage",
                new { kind = "senderKeyDistribution", message });
            Assert.AreEqual(distributionId, parsed.GetProperty("distributionId").GetString());
            Assert.AreEqual(0u, parsed.GetProperty("iteration").GetUInt32());
        }

        private static async Task assertSenderKeyMessageAsync(string distributionId, uint iteration, byte[] message)
        {
            JsonElement parsed = await Oracle.Instance.callAsync("parseMessage", new { kind = "senderKey", message });
            Assert.AreEqual(distributionId, parsed.GetProperty("distributionId").GetString());
            Assert.AreEqual(iteration, parsed.GetProperty("iteration").GetUInt32());
        }
    }
}
