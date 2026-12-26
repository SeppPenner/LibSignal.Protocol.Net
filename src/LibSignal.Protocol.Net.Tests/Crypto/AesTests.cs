// Copyright 2021-2023 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/crypto/src/aes_cbc.rs and rust/crypto/tests/{aes_ctr,aes_gcm}.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using LibSignal.Crypto;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Crypto;

/// <summary>Verifies the Signal AES modes against known answers.</summary>
[TestClass]
public sealed class AesTests
{
    /// <summary>Checks CBC padding, encryption and decryption against the upstream vector.</summary>
    [TestMethod]
    public void CbcVector()
    {
        byte[] key = Convert.FromHexString("4e22eb16d964779994222e82192ce9f747da72dc4abe49dfdeeb71d0ffe3796e");
        byte[] iv = Convert.FromHexString("6f8a557ddc0a140c878063a6d5f31d3d");
        byte[] plaintext = Convert.FromHexString("30736294a124482a4159");
        byte[] ciphertext = Aes256Cbc.Encrypt(plaintext, key, iv);
        CollectionAssert.AreEqual(Convert.FromHexString("dd3f573ab4508b9ed0e45e0baf5608f3"), ciphertext);
        CollectionAssert.AreEqual(plaintext, Aes256Cbc.Decrypt(ciphertext, key, iv));
        Assert.ThrowsExactly<CryptographicException>(() => Aes256Cbc.Decrypt(plaintext, key, iv));
        Assert.ThrowsExactly<CryptographicException>(() => Aes256Cbc.Decrypt(ciphertext, key, ciphertext));

        byte[] modifiedIv = Convert.FromHexString("ef8a557ddc0a140c878063a6d5f31d3d");
        CollectionAssert.AreEqual(Convert.FromHexString("b0736294a124482a4159"),
            Aes256Cbc.Decrypt(ciphertext, key, modifiedIv));
    }

    /// <summary>Checks the CTR counter endianness and continuity across calls.</summary>
    [TestMethod]
    public void CtrVector()
    {
        byte[] key = Convert.FromHexString("603DEB1015CA71BE2B73AEF0857D77811F352C073B6108D72D9810A30914DFF4");
        byte[] nonce = Convert.FromHexString("F0F1F2F3F4F5F6F7F8F9FAFB");
        byte[] buffer = Convert.FromHexString(
            "6BC1BEE22E409F96E93D7E117393172AAE2D8A571E03AC9C9EB76FAC45AF8E51" +
            "30C81C46A35CE411E5FBC1191A0A52EFF69F2445DF4F9B17AD2B417BE66C3710");
        byte[] expected = Convert.FromHexString(
            "601EC313775789A5B7A7F504BBF3D228F443E3CA4D62B59ACA84E990CACAF5C5" +
            "2B0930DAA23DE94CE87017BA2D84988DDFC9C58DB67AADA613C2DD08457941A6");
        using var cipher = new Aes256Ctr32(key, nonce, 0xFCFDFEFF);
        cipher.Process(buffer.AsSpan(0, 7));
        cipher.Process(buffer.AsSpan(7, 24));
        cipher.Process(buffer.AsSpan(31));
        CollectionAssert.AreEqual(expected, buffer);
    }

    /// <summary>Checks the GCM ciphertext and tag and rejects a modified tag.</summary>
    [TestMethod]
    public void GcmVector()
    {
        byte[] key = new byte[32];
        byte[] nonce = new byte[12];
        byte[] plaintext = new byte[16];
        var (ciphertext, tag) = Aes256Gcm.Encrypt(plaintext, key, nonce);
        CollectionAssert.AreEqual(Convert.FromHexString("CEA7403D4D606B6E074EC5D3BAF39D18"), ciphertext);
        CollectionAssert.AreEqual(Convert.FromHexString("D0D1C8A799996BF0265B98B5D48AB919"), tag);
        CollectionAssert.AreEqual(plaintext, Aes256Gcm.Decrypt(ciphertext, key, nonce, tag));
        tag[0] ^= 1;
        Assert.ThrowsExactly<AuthenticationTagMismatchException>(() => Aes256Gcm.Decrypt(ciphertext, key, nonce, tag));
    }

    /// <summary>Enumerates the upstream Wycheproof vectors for 256-bit keys, 96-bit nonces and 128-bit tags.</summary>
    public static IEnumerable<object[]> GcmVectors()
    {
        using Stream stream = typeof(AesTests).Assembly.GetManifestResourceStream("Crypto.AesGcmWycheproof.json")!;
        using JsonDocument document = JsonDocument.Parse(stream);
        foreach (var test in document.RootElement.EnumerateArray())
            yield return [test.GetProperty("tcId").GetInt32(), test.Clone()];
    }

    /// <summary>Checks known ciphertexts and tags and rejects invalid authentication tags with the original associated data.</summary>
    [TestMethod]
    [DynamicData(nameof(GcmVectors))]
    public void GcmWycheproof(int caseId, JsonElement vector)
    {
        byte[] key = ReadHex("key");
        byte[] nonce = ReadHex("iv");
        byte[] aad = ReadHex("aad");
        byte[] plaintext = ReadHex("msg");
        byte[] ciphertext = ReadHex("ct");
        byte[] tag = ReadHex("tag");
        var (actualCiphertext, actualTag) = Aes256Gcm.Encrypt(plaintext, key, nonce, aad);
        if (vector.GetProperty("result").GetString() == "valid")
        {
            CollectionAssert.AreEqual(ciphertext, actualCiphertext, $"Wycheproof case {caseId}");
            CollectionAssert.AreEqual(tag, actualTag);
            CollectionAssert.AreEqual(plaintext, Aes256Gcm.Decrypt(ciphertext, key, nonce, tag, aad));
        }
        else
        {
            CollectionAssert.AreNotEqual(tag, actualTag, $"Wycheproof case {caseId}");
            Assert.ThrowsExactly<AuthenticationTagMismatchException>(() => Aes256Gcm.Decrypt(ciphertext, key, nonce, tag, aad));
        }

        byte[] ReadHex(string field) => Convert.FromHexString(vector.GetProperty(field).GetString()!);
    }
}
