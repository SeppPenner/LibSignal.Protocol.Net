// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using libsignal;
using libsignal.ecc;
using libsignal.util;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using org.whispersystems.libsignal.fingerprint;

namespace libsignal_interop_test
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
            CollectionAssert.AreEqual(publicKey, Curve.decodePoint(publicKey, 0).serialize());
        }

        /// <summary>
        /// Checks that official libsignal deserializes and reserializes the .NET public key.
        /// </summary>
        [TestMethod]
        public async Task testDotNetPublicKeyToOfficial()
        {
            byte[] key = KeyHelper.generateIdentityKeyPair().getPublicKey().serialize();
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
            ECPublicKey identity = Curve.decodePoint(bundle.IdentityKey, 0);

            Assert.IsTrue(Curve.verifySignature(identity, bundle.SignedPreKey, bundle.SignedPreKeySignature));
            byte[] modifiedSignature = (byte[])bundle.SignedPreKeySignature.Clone();
            modifiedSignature[0] ^= 1;
            Assert.IsFalse(Curve.verifySignature(identity, bundle.SignedPreKey, modifiedSignature));
        }

        /// <summary>
        /// Checks that official libsignal verifies the .NET signed prekey and rejects a modified signature.
        /// </summary>
        [TestMethod]
        public async Task testVerifyDotNetSignedPreKey()
        {
            InteropPreKeyBundle bundle = new NetParty().createPreKeyBundle();
            byte[] publicKey = bundle.IdentityKey;
            byte[] message = bundle.SignedPreKey;
            byte[] signature = bundle.SignedPreKeySignature;

            JsonElement verified = await Oracle.Instance.callAsync("verifySignature", new { publicKey, message, signature });
            Assert.IsTrue(verified.GetProperty("valid").GetBoolean());
            signature[0] ^= 1;
            JsonElement rejected = await Oracle.Instance.callAsync("verifySignature", new { publicKey, message, signature });
            Assert.IsFalse(rejected.GetProperty("valid").GetBoolean());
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
            IdentityKey officialIdentity = new(official.IdentityKey, 0);
            IdentityKey dotnetIdentity = dotnet.Identity.getPublicKey();

            var generator = new NumericFingerprintGenerator(iterations);
            Fingerprint dotnetLocal = generator.createFor(version, dotnetId, dotnetIdentity, officialId, officialIdentity);
            Fingerprint dotnetRemote = generator.createFor(version, officialId, officialIdentity, dotnetId, dotnetIdentity);
            JsonElement officialLocal = await Oracle.Instance.callAsync("fingerprint", new
            {
                localName = official.Name, localId = officialId,
                remoteKey = dotnetIdentity.serialize(), remoteId = dotnetId, iterations, version
            });
            JsonElement officialRemote = await Oracle.Instance.callAsync("fingerprint", new
            {
                localKey = dotnetIdentity.serialize(), localId = dotnetId,
                remoteKey = official.IdentityKey, remoteId = officialId, iterations, version
            });

            string displayable = dotnetLocal.getDisplayableFingerprint().getDisplayText();
            Assert.AreEqual(60, displayable.Length);
            Assert.AreEqual(displayable, dotnetRemote.getDisplayableFingerprint().getDisplayText());
            Assert.AreEqual(displayable, officialLocal.GetProperty("displayable").GetString());
            Assert.AreEqual(displayable, officialRemote.GetProperty("displayable").GetString());

            byte[] officialScannable = officialLocal.GetProperty("scannable").GetBytesFromBase64();
            byte[] dotnetScannable = dotnetLocal.getScannableFingerprint().getSerialized();
            CollectionAssert.AreEqual(officialScannable, dotnetRemote.getScannableFingerprint().getSerialized());
            CollectionAssert.AreEqual(dotnetScannable, officialRemote.GetProperty("scannable").GetBytesFromBase64());
            Assert.IsTrue(dotnetLocal.getScannableFingerprint().compareTo(officialScannable));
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
