// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/test/java/org/whispersystems/signalservice/api/crypto/ProfileCipherTest.java (Signal-Android v8.40.2).

#nullable enable

using System;
using System.IO;
using System.Security.Cryptography;
using LibSignal.Service.Crypto;
using LibSignal.ZkGroup;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Exercises the upstream name and avatar scenarios using managed streams.</summary>
[TestClass]
public sealed class ProfileCipherTests
{
    private static readonly ProfileKey Key = new(new byte[32]);

    /// <summary>Preserves embedded NULs and strips trailing padding.</summary>
    [TestMethod]
    [DataRow("Clement\0Duval", 53)]
    [DataRow("", 26)]
    public void EncryptedName(string name, int padding)
    {
        var cipher = new ProfileCipher(Key);
        Assert.AreEqual(name, cipher.DecryptString(cipher.EncryptString(name, padding)));
    }

    /// <summary>Checks the upstream base64 field lengths and binary payment address padding.</summary>
    [TestMethod]
    [DataRow(53, 108)]
    [DataRow(257, 380)]
    public void EncodedBuckets(int padding, int base64Length)
    {
        var cipher = new ProfileCipher(Key);
        Assert.AreEqual(base64Length, Convert.ToBase64String(cipher.EncryptString("Peter\0Parker", padding)).Length);
        byte[] address = [1, 0, 3, 0];
        byte[] encrypted = cipher.EncryptPaymentAddress(address);
        Assert.AreEqual(ProfileCipher.PaymentsAddressBase64FieldSize, Convert.ToBase64String(encrypted).Length);
        CollectionAssert.AreEqual(address, cipher.DecryptWithLength(encrypted));
    }

    /// <summary>Checks size boundaries with both single-byte and multibyte names.</summary>
    [TestMethod]
    [DataRow(52, 53)]
    [DataRow(53, 53)]
    [DataRow(54, 257)]
    public void NameBucket(int size, int expected)
    {
        const string lettersAndDigits = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ12";
        Assert.AreEqual(expected, ProfileCipher.GetTargetNameLength(lettersAndDigits[..size]));
        Assert.AreEqual(expected, ProfileCipher.GetTargetNameLength(new string('é', size / 2) + new string('x', size % 2)));
    }

    /// <summary>Round-trips the Android avatar using three reader buffer sizes.</summary>
    [TestMethod]
    [DataRow(2048)]
    [DataRow(16)]
    [DataRow(5)]
    public void AvatarStream(int bufferSize)
    {
        using var encrypted = new MemoryStream(EncryptAvatar());
        Assert.AreEqual(0L, encrypted.Position);
        using var input = new ProfileCipherInputStream(encrypted, Key, leaveOpen: true);
        long length = encrypted.Length;
        Assert.AreEqual(length, encrypted.Position);
        using var actual = new MemoryStream();
        byte[] buffer = new byte[bufferSize];
        int read;
        while ((read = input.Read(buffer)) != 0)
        {
            Assert.AreEqual(length, encrypted.Position);
            Assert.AreEqual(actual.Length + read, input.Position);
            actual.Write(buffer, 0, read);
        }
        Assert.AreEqual(length, encrypted.Position);
        CollectionAssert.AreEqual("This is an avatar"u8.ToArray(), actual.ToArray());
    }

    /// <summary>Rejects an invalid authentication tag before exposing the avatar.</summary>
    [TestMethod]
    public void BadAvatarAuthentication()
    {
        byte[] bytes = EncryptAvatar();
        bytes[^1] ^= 1;
        using var input = new MemoryStream(bytes);
        Assert.ThrowsExactly<IOException>(() => new ProfileCipherInputStream(input, Key));
    }

    private static byte[] EncryptAvatar()
    {
        using var encrypted = new MemoryStream();
        var output = new ProfileCipherOutputStream(encrypted, Key, leaveOpen: true);
        using (output)
        {
            output.Write("This is an avatar"u8);
            output.Flush();
        }
        byte[] bytes = encrypted.ToArray();
        Assert.AreEqual(ProfileCipherOutputStream.GetCiphertextLength(17), bytes.LongLength);
        CollectionAssert.AreEqual(SHA256.HashData(bytes), output.TransmittedDigest!.Value.ToArray());
        return bytes;
    }
}
