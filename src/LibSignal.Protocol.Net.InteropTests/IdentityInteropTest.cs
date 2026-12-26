// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using LibSignal.Protocol;
using LibSignal.Core;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.InteropTests
{
    /// <summary>
    /// Compares identity keys, signed prekeys, and safety numbers with the official libsignal implementation.
    /// </summary>
    [TestClass]
    public class IdentityInteropTest
    {
        /// <summary>
        /// Checks that .NET deserializes and reserializes the official public key.
        /// </summary>
        [TestMethod]
        public async Task testOfficialPublicKeyToDotNet()
        {
            OfficialParty official = await OfficialParty.createAsync();
            JsonElement pair = await Oracle.Instance.callAsync("getIdentityKeyPair", new { official.Name });
            byte[] publicKey = pair.GetProperty("publicKey").GetBytesFromBase64();
            CollectionAssert.AreEqual(official.IdentityKey, publicKey);
            assertPublicKeyFormat(publicKey);
            CollectionAssert.AreEqual(publicKey, PublicKey.Deserialize(publicKey).Serialize());
        }

        /// <summary>
        /// Checks that official libsignal deserializes and reserializes the .NET public key.
        /// </summary>
        [TestMethod]
        public async Task testDotNetPublicKeyToOfficial()
        {
            byte[] key = KeyPair.Generate().PublicKey.Serialize();
            assertPublicKeyFormat(key);
            JsonElement result = await Oracle.Instance.callAsync("deserializePublicKey", new { key });
            CollectionAssert.AreEqual(key, result.GetProperty("key").GetBytesFromBase64());
        }

        /// <summary>
        /// Checks that .NET verifies the official signed prekey and rejects a modified signature.
        /// </summary>
        [TestMethod]
        public async Task testVerifyOfficialSignedPreKey()
        {
            OfficialParty official = await OfficialParty.createAsync();
            InteropPreKeyBundle bundle = await official.createPreKeyBundleAsync();
            PublicKey identity = PublicKey.Deserialize(bundle.IdentityKey);

            Assert.IsTrue(identity.VerifySignature(bundle.SignedPreKey, bundle.SignedPreKeySignature));
            byte[] modifiedSignature = (byte[])bundle.SignedPreKeySignature.Clone();
            modifiedSignature[0] ^= 1;
            Assert.IsFalse(identity.VerifySignature(bundle.SignedPreKey, modifiedSignature));
        }

        /// <summary>
        /// Checks that official libsignal verifies the .NET signed prekey and rejects a modified signature.
        /// </summary>
        [TestMethod]
        public async Task testVerifyDotNetSignedPreKey()
        {
            KeyPair identity = KeyPair.Generate();
            byte[] publicKey = identity.PublicKey.Serialize();
            byte[] message = KeyPair.Generate().PublicKey.Serialize();
            byte[] signature = identity.CalculateSignature(message);

            JsonElement verified = await Oracle.Instance.callAsync("verifySignature", new { publicKey, message, signature });
            Assert.IsTrue(verified.GetProperty("valid").GetBoolean());
            signature[0] ^= 1;
            JsonElement rejected = await Oracle.Instance.callAsync("verifySignature", new { publicKey, message, signature });
            Assert.IsFalse(rejected.GetProperty("valid").GetBoolean());
        }

        /// <summary>Compares seeded keys and checks agreements and signatures in both directions.</summary>
        [TestMethod]
        public async Task SeededCurveOperations()
        {
            var random = new Random(0x75334);
            byte[] aliceSecret = new byte[32];
            byte[] bobSecret = new byte[32];
            for (int i = 0; i < 128; i++)
            {
                byte[] message = new byte[i];
                random.NextBytes(aliceSecret);
                random.NextBytes(bobSecret);
                random.NextBytes(message);
                var alice = KeyPair.FromPrivateKey(PrivateKey.Deserialize(aliceSecret));
                var bob = KeyPair.FromPrivateKey(PrivateKey.Deserialize(bobSecret));
                await CompareCurveOperations(aliceSecret, alice, bob.PublicKey, message);
                await CompareCurveOperations(bobSecret, bob, alice.PublicKey, message);
            }
        }

        private static async Task CompareCurveOperations(byte[] secret, KeyPair pair, PublicKey peer, byte[] message)
        {
            byte[] signature = pair.CalculateSignature(message);
            JsonElement official = await Oracle.Instance.callAsync("curveOperations", new
            {
                secret, peer = peer.Serialize(), message, signature
            });
            CollectionAssert.AreEqual(pair.PrivateKey.Serialize(), official.GetProperty("secret").GetBytesFromBase64());
            byte[] officialPublic = official.GetProperty("publicKey").GetBytesFromBase64();
            CollectionAssert.AreEqual(pair.PublicKey.Serialize(), officialPublic);
            CollectionAssert.AreEqual(officialPublic, PublicKey.Deserialize(officialPublic).Serialize());
            CollectionAssert.AreEqual(pair.CalculateAgreement(peer), official.GetProperty("agreement").GetBytesFromBase64());
            Assert.IsTrue(official.GetProperty("valid").GetBoolean());
            byte[] officialSignature = official.GetProperty("signature").GetBytesFromBase64();
            Assert.IsTrue(pair.PublicKey.VerifySignature(message, officialSignature));
        }

        /// <summary>
        /// Compares the display text and encoded fingerprints for both parties and scans each party's fingerprint.
        /// </summary>
        /// <param name="version">The safety number format version.</param>
        [TestMethod]
        [DataRow(1)]
        [DataRow(2)]
        public async Task testFingerprint(int version)
        {
            const int iterations = 5200;
            OfficialParty official = await OfficialParty.createAsync();
            var dotnet = new NetParty();
            byte[] officialId = version == 1
                ? Encoding.UTF8.GetBytes("+12025550123")
                : Guid.Parse(official.Name).ToByteArray(bigEndian: true);
            byte[] dotnetId = version == 1
                ? Encoding.UTF8.GetBytes("+12025550124")
                : Guid.Parse(dotnet.Address.Name).ToByteArray(bigEndian: true);
            IdentityKey officialIdentity = IdentityKey.Deserialize(official.IdentityKey);
            IdentityKey dotnetIdentity = dotnet.Identity.IdentityKey;

            Fingerprint dotnetLocal = Fingerprint.Create((uint)version, iterations, dotnetId, dotnetIdentity, officialId, officialIdentity);
            Fingerprint dotnetRemote = Fingerprint.Create((uint)version, iterations, officialId, officialIdentity, dotnetId, dotnetIdentity);
            JsonElement officialLocal = await Oracle.Instance.callAsync("fingerprint", new
            {
                localName = official.Name, localId = officialId,
                remoteKey = dotnetIdentity.Serialize(), remoteId = dotnetId, iterations, version
            });
            JsonElement officialRemote = await Oracle.Instance.callAsync("fingerprint", new
            {
                localKey = dotnetIdentity.Serialize(), localId = dotnetId,
                remoteKey = official.IdentityKey, remoteId = officialId, iterations, version
            });

            string displayable = dotnetLocal.Display;
            Assert.AreEqual(60, displayable.Length);
            Assert.AreEqual(displayable, dotnetRemote.Display);
            Assert.AreEqual(displayable, officialLocal.GetProperty("displayable").GetString());
            Assert.AreEqual(displayable, officialRemote.GetProperty("displayable").GetString());

            byte[] officialScannable = officialLocal.GetProperty("scannable").GetBytesFromBase64();
            byte[] dotnetScannable = dotnetLocal.Scannable.Serialize();
            CollectionAssert.AreEqual(officialScannable, dotnetRemote.Scannable.Serialize());
            CollectionAssert.AreEqual(dotnetScannable, officialRemote.GetProperty("scannable").GetBytesFromBase64());
            Assert.IsTrue(dotnetLocal.Scannable.Compare(officialScannable));
            JsonElement compared = await Oracle.Instance.callAsync("compareScannable",
                new { scannable = officialScannable, other = dotnetScannable });
            Assert.IsTrue(compared.GetProperty("matches").GetBoolean());
        }

        private static void assertPublicKeyFormat(byte[] key)
        {
            Assert.AreEqual(33, key.Length);
            Assert.AreEqual((byte)0x05, key[0]);
        }
    }
}
