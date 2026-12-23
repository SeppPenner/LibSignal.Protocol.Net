// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/crypto.rs and node/ts/test/PublicAPITest.ts (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using LibSignal.Crypto;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Crypto;

/// <summary>Verifies the symmetric ciphers used by sealed sender.</summary>
[TestClass]
public sealed class SealedSenderCryptoTests
{
    /// <summary>Checks the upstream zero-nonce CTR vector and the appended truncated HMAC.</summary>
    [TestMethod]
    public void CtrHmacVector()
    {
        byte[] key = Convert.FromHexString("603DEB1015CA71BE2B73AEF0857D77811F352C073B6108D72D9810A30914DFF4");
        byte[] plaintext = new byte[35];
        byte[] macKey = new byte[32];
        byte[] expected = Convert.FromHexString("e568f68194cf76d6174d4cc04310a85491151e5d0b7a1f1bc0d7acd0ae3e51e4170e23");
        byte[] encrypted = Aes256CtrHmacSha256.Encrypt(plaintext, key, macKey);
        CollectionAssert.AreEqual(expected, encrypted[..plaintext.Length]);
        CollectionAssert.AreEqual(HMACSHA256.HashData(macKey, expected)[..10], encrypted[plaintext.Length..]);
        CollectionAssert.AreEqual(plaintext, Aes256CtrHmacSha256.Decrypt(encrypted, key, macKey));
        encrypted[^1] ^= 1;
        Assert.ThrowsExactly<CryptographicException>(() => Aes256CtrHmacSha256.Decrypt(encrypted, key, macKey));
        Assert.ThrowsExactly<CryptographicException>(() => Aes256CtrHmacSha256.Decrypt(new byte[9], key, macKey));
    }

    /// <summary>Checks the upstream RFC 8452 AES-256-GCM-SIV vector and rejects changed AAD and tags.</summary>
    [TestMethod]
    public void GcmSivVector()
    {
        byte[] key = Convert.FromHexString("0100000000000000000000000000000000000000000000000000000000000000");
        byte[] nonce = Convert.FromHexString("030000000000000000000000");
        byte[] aad = Convert.FromHexString("010000000000000000000000");
        byte[] plaintext = [2, 0, 0, 0];
        byte[] ciphertext = Aes256GcmSiv.Encrypt(plaintext, key, nonce, aad);
        CollectionAssert.AreEqual(Convert.FromHexString("22b3f4cd1835e517741dfddccfa07fa4661b74cf"), ciphertext);
        CollectionAssert.AreEqual(plaintext, Aes256GcmSiv.Decrypt(ciphertext, key, nonce, aad));
        Assert.ThrowsExactly<CryptographicException>(() => Aes256GcmSiv.Decrypt(ciphertext, key, nonce));
        ciphertext[^1] ^= 1;
        Assert.ThrowsExactly<CryptographicException>(() => Aes256GcmSiv.Decrypt(ciphertext, key, nonce, aad));
        Assert.ThrowsExactly<CryptographicException>(() => Aes256GcmSiv.Decrypt(new byte[15], key, nonce));
    }
}
