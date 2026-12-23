// SPDX-License-Identifier: AGPL-3.0-only

using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using libsignal.ecc;
using libsignal.protocol;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace libsignal_interop_test
{
    /// <summary>
    /// Exercises PQXDH session establishment and the post-quantum ratchet against official libsignal.
    /// </summary>
    [TestClass]
    public class SessionInteropTest
    {
        /// <summary>
        /// Checks that .NET can start a session using an official recipient's published bundle.
        /// </summary>
        // Official libsignal reports "invalid PreKey message: X3DH no longer supported" in Stage 2.
        [TestMethod]
        [Ignore("Stage 3: PQXDH not implemented yet")]
        public async Task testDotNetInitiatesSession()
        {
            OfficialParty official = await OfficialParty.createAsync();
            var dotnet = new NetParty();
            InteropCiphertext first = await initiateFromDotNetAsync(dotnet, official);
            await assertPreKeyVersionAsync(first);
        }

        /// <summary>
        /// Checks that official libsignal can start a session using a .NET recipient's published bundle.
        /// </summary>
        // The .NET PreKeySignalMessage parser reports "Unknown version: 4" in Stage 2.
        [TestMethod]
        [Ignore("Stage 3: PQXDH not implemented yet")]
        public async Task testOfficialInitiatesSession()
        {
            OfficialParty official = await OfficialParty.createAsync();
            var dotnet = new NetParty();
            InteropPreKeyBundle bundle = dotnet.createPreKeyBundle();
            if (bundle.KyberPreKey == null)
            {
                // Stage 2 fixture to reach .NET's incoming v4 parser. Stage 3 must publish and store
                // a .NET Kyber prekey so the recipient also has the matching private key.
                InteropPreKeyBundle fixture = await official.createPreKeyBundleAsync();
                bundle = bundle with
                {
                    KyberPreKeyId = fixture.KyberPreKeyId,
                    KyberPreKey = fixture.KyberPreKey,
                    KyberPreKeySignature = Curve.calculateSignature(dotnet.Identity.getPrivateKey(), fixture.KyberPreKey)
                };
            }

            await official.processPreKeyBundleAsync(dotnet.Address, bundle);
            byte[] plaintext = [0x00, 0x05, 0x80, 0xff];
            InteropCiphertext first = await official.encryptAsync(dotnet.Address, plaintext);
            Assert.AreEqual(CiphertextMessage.PREKEY_TYPE, first.Type);
            CollectionAssert.AreEqual(plaintext, dotnet.decrypt(official.Address, first));
            await assertPreKeyVersionAsync(first);
        }

        /// <summary>
        /// Alternates multiple rounds of version 4 Signal messages between the two implementations.
        /// </summary>
        // In Stage 2, setup stops at "X3DH no longer supported" before the first ratchet step.
        [TestMethod]
        [Ignore("Stage 4: SPQR not implemented yet")]
        public async Task testRatchetInBothDirections()
        {
            OfficialParty official = await OfficialParty.createAsync();
            var dotnet = new NetParty();
            await initiateFromDotNetAsync(dotnet, official);

            for (int round = 1; round <= 12; round++)
            {
                byte[] officialPlaintext = Encoding.UTF8.GetBytes($"Official ratchet message {round}");
                InteropCiphertext officialMessage = await official.encryptAsync(dotnet.Address, officialPlaintext);
                CollectionAssert.AreEqual(officialPlaintext, dotnet.decrypt(official.Address, officialMessage));
                await assertRatchetMessageAsync(officialMessage);

                byte[] dotnetPlaintext = Encoding.UTF8.GetBytes($".NET ratchet message {round}");
                InteropCiphertext dotnetMessage = dotnet.encrypt(official.Address, dotnetPlaintext);
                CollectionAssert.AreEqual(dotnetPlaintext, await official.decryptAsync(dotnet.Address, dotnetMessage));
                await assertRatchetMessageAsync(dotnetMessage);
            }
        }

        private static async Task<InteropCiphertext> initiateFromDotNetAsync(NetParty dotnet, OfficialParty official)
        {
            dotnet.processPreKeyBundle(official.Address, await official.createPreKeyBundleAsync());
            byte[] plaintext = [0x00, 0x03, 0x81, 0xfe];
            InteropCiphertext first = dotnet.encrypt(official.Address, plaintext);
            Assert.AreEqual(CiphertextMessage.PREKEY_TYPE, first.Type);
            CollectionAssert.AreEqual(plaintext, await official.decryptAsync(dotnet.Address, first));
            return first;
        }

        private static async Task assertPreKeyVersionAsync(InteropCiphertext first)
        {
            JsonElement parsed = await Oracle.Instance.callAsync("parseMessage",
                new { kind = "preKey", message = first.Ciphertext });
            Assert.AreEqual(4, parsed.GetProperty("messageVersion").GetInt32());
        }

        private static async Task assertRatchetMessageAsync(InteropCiphertext ciphertext)
        {
            Assert.AreEqual(CiphertextMessage.WHISPER_TYPE, ciphertext.Type);
            JsonElement message = await Oracle.Instance.callAsync("parseMessage",
                new { kind = "signal", message = ciphertext.Ciphertext });
            Assert.AreEqual(4, message.GetProperty("messageVersion").GetInt32());
            Assert.IsGreaterThan(0, message.GetProperty("pqRatchetLength").GetInt32());
        }
    }
}
