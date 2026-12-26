// SPDX-License-Identifier: AGPL-3.0-only
// Exercises rust/crypto/src/hpke.rs (libsignal v0.110.0).

#nullable enable

using System.Security.Cryptography;
using System.Threading.Tasks;
using LibSignal.Core;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.InteropTests;

/// <summary>Exchanges Signal base-mode HPKE ciphertexts with the native library.</summary>
[TestClass]
public sealed class HpkeInteropTests
{
    /// <summary>Checks both directions with supplied context and associated data, including an empty plaintext.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task BaseModeInBothDirections(bool empty)
    {
        var recipient = PrivateKey.Generate();
        byte[] plaintext = empty ? [] : "a general Signal HPKE payload"u8.ToArray();
        byte[] info = "custom context"u8.ToArray();
        byte[] associatedData = "external metadata"u8.ToArray();

        var official = await Oracle.Instance.callAsync("hpkeSeal", new
        {
            key = recipient.GetPublicKey().Serialize(), plaintext, info, associatedData,
        });
        byte[] nativeCiphertext = official.GetProperty("ciphertext").GetBytesFromBase64();
        Assert.AreEqual(1, nativeCiphertext[0]);
        Assert.HasCount(49 + plaintext.Length, nativeCiphertext);
        CollectionAssert.AreEqual(plaintext, recipient.HpkeOpen(nativeCiphertext, info, associatedData));
        Assert.ThrowsExactly<AuthenticationTagMismatchException>(() => recipient.HpkeOpen(nativeCiphertext, info, "wrong"u8));
        Assert.ThrowsExactly<AuthenticationTagMismatchException>(() => recipient.HpkeOpen(nativeCiphertext, "wrong"u8, associatedData));

        byte[] ciphertext = recipient.GetPublicKey().HpkeSeal(plaintext, info, associatedData);
        Assert.AreEqual(1, ciphertext[0]);
        Assert.HasCount(49 + plaintext.Length, ciphertext);
        var opened = await Oracle.Instance.callAsync("hpkeOpen", new
        {
            key = recipient.Serialize(), ciphertext, info, associatedData,
        });
        CollectionAssert.AreEqual(plaintext, opened.GetProperty("plaintext").GetBytesFromBase64());
    }

    /// <summary>Rejects absent, unknown and truncated ciphertext framing.</summary>
    [TestMethod]
    [DataRow("")]
    [DataRow("ff")]
    [DataRow("01")]
    public void InvalidFraming(string encoded) =>
        Assert.ThrowsExactly<CryptographicException>(() =>
            PrivateKey.Generate().HpkeOpen(System.Convert.FromHexString(encoded), "context"u8, "metadata"u8));
}
