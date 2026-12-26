// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/account-keys/src/lib.rs, rust/account-keys/src/backup.rs, rust/account-keys/src/hash.rs and rust/account-keys/src/mfa_metadata.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using LibSignal.Core;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.AccountKeys.Tests;

/// <summary>Checks account secrets, PIN hashing, and encrypted MFA metadata.</summary>
[TestClass]
public sealed class AccountKeyTests
{
    /// <summary>Generated entropy pools use the canonical alphabet and parse again.</summary>
    [TestMethod]
    public void EntropyPool()
    {
        var pools = new HashSet<string>();
        for (int i = 0; i < 1000; i++)
        {
            string secret = AccountEntropyPool.Generate().ToString();
            Assert.AreEqual(AccountEntropyPool.Length, secret.Length);
            Assert.AreEqual(secret, AccountEntropyPool.Parse(secret).ToString());
            Assert.IsTrue(pools.Add(secret));
        }
        Assert.ThrowsExactly<FormatException>(() => AccountEntropyPool.Parse("abc"));
        Assert.ThrowsExactly<FormatException>(() => AccountEntropyPool.Parse(new string(' ', 64)));
        Assert.ThrowsExactly<FormatException>(() => AccountEntropyPool.Parse(new string('A', 64)));
    }

    /// <summary>Derives the upstream backup key and account-bound backup identifier.</summary>
    [TestMethod]
    public void BackupKeyAndId()
    {
        var entropy = AccountEntropyPool.Parse("dtjs858asj6tv0jzsqrsmj0ubp335pisj98e9ssnss8myoc08drhtcktyawvx45l");
        var key = entropy.DeriveBackupKey();
        var aci = new Aci(new Guid("659aa5f4-a28d-fcc1-1ea1-b997537a3d95"));
        Check("ea26a2ddb5dba5ef9e34e1b8dea1f5ae7f255306a6d2d883e542306eaa9fe985", key.Serialize());
        Check("8a624fbc45379043f39f1391cddc5fe8", key.DeriveBackupId(aci));
    }

    /// <summary>Matches the master-key derivation vectors.</summary>
    [TestMethod]
    public void SvrKeyDerivations()
    {
        var key = new SvrKey(Fill(42));
        Check("3a40e25812e6c20cca76a602451dd2bc7484553514438cade320c2aef54e10d1", key.DeriveRegistrationLock());
        Check("91f959cfee39676dedd028bc8bbbd1e91ffa6a42c57754d095fe8abe7f0d4f56", key.DeriveRegistrationRecoveryPassword());
        Check("3f31b618172a9f8ad45e290788e6176736e6161d4ea0e8050f8553521f59c200", key.DeriveStorageServiceKey());
        Check("cd2a39f4857de4df3fe793d1de061bfa3dd63533c0a4ef79b3fa3eba2bf96e62", key.DeriveLoggingKey());
        var (cipher, mac) = key.DeriveMfaMetadataKeys();
        Check("3ac203547d12b86aedc2c0ed76f4d80b2d504fa8859a85153378b2694af67116", cipher);
        Check("8f89663ca56515705125d2208be3a5828147fa7326e0796edc26871dfe7c8aa0", mac);
    }

    /// <summary>Hashes the deterministic SVR2 PIN vectors and checks master-key encryption.</summary>
    [TestMethod]
    [DataRow("password", 0, "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f", "ab7e8499d21f80a6600b3b9ee349ac6d72c07e3359fe885a934ba7aa844429f8",
        "3f33ce58eb25b40436592a30eae2a8fabab1899095f4e2fba6e2d0dc43b4a2d9cac5a3931748522393951e0e54dec769")]
    [DataRow("anotherpassword", 32, "88a787415a2ecd79da0d1016a82a27c5c695c9a19b88b0aa1d35683280aa9a67", "301d9dd1e96f20ce51083f67d3298fd37b97525de8324d5e12ed2d407d3d927b",
        "9d9b05402ea39c17ff1c9298c8a0e86784a352aa02a74943bf8bcf07ec0f4b574a5b786ad0182c8d308d9eb06538b8c9")]
    public void PinHashVectors(string pin, int saltStart, string masterKey, string accessKey, string encrypted)
    {
        var master = Convert.FromHexString(masterKey);
        var hash = PinHash.Create(System.Text.Encoding.UTF8.GetBytes(pin), Sequence(saltStart, 32));
        Check(accessKey, hash.GetAccessKey());
        var ciphertext = hash.EncodeMasterKey(new SvrKey(master));
        Check(encrypted, ciphertext);
        CollectionAssert.AreEqual(master, hash.DecodeMasterKey(ciphertext)!.Serialize());
        ciphertext[^1] ^= 1;
        Assert.IsNull(hash.DecodeMasterKey(ciphertext));
    }

    /// <summary>Checks the upstream salt, local PIN hash and encrypted master-key fixtures.</summary>
    [TestMethod]
    public void LocalPinHash()
    {
        const string expected = "$argon2i$v=19$m=512,t=64,p=1$ICEiIyQlJicoKSorLC0uLw$NeZzhiNv4cRmRMct9scf7d838bzmHJvrZtU/0BH0v/U";
        Assert.AreEqual(expected, PinHash.LocalHash("apassword"u8, Sequence(32, 16)));
        Assert.IsTrue(PinHash.VerifyLocalHash(expected, "apassword"u8));
        Assert.IsFalse(PinHash.VerifyLocalHash(expected, "wrongpin"u8));
        Assert.IsTrue(PinHash.VerifyLocalHash(PinHash.LocalHash("hunter2"u8), "hunter2"u8));
        Check("d6159ba30f90b6eb6ccf1ec844427f052baaf0705da849767471744cdb3f8a5e",
            PinHash.MakeSalt("username", 3862621253427332054));
        var pin = new PinHash(Sequence(0, 32), new byte[32]);
        var ciphertext = Convert.FromHexString("f27036915a60d704b04d452ef0d55a5d1668e7d91339daba9c950d985b7556471d13cc609e59eec62fb1ce27f5c5a342");
        CollectionAssert.AreEqual(Sequence(32, 32), pin.DecodeMasterKey(ciphertext)!.Serialize());
        ciphertext[0] ^= 1;
        Assert.IsNull(pin.DecodeMasterKey(ciphertext));
    }

    /// <summary>Checks official PHC verification with absent version and lane parameters.</summary>
    [TestMethod]
    [DataRow("$v=19", ",p=1")]
    [DataRow("", ",p=1")]
    [DataRow("$v=19", "")]
    [DataRow("", "")]
    public void LocalPinHashOptionalFields(string version, string lanes)
    {
        string encoded = $"$argon2i{version}$m=512,t=64{lanes}$ICEiIyQlJicoKSorLC0uLw$NeZzhiNv4cRmRMct9scf7d838bzmHJvrZtU/0BH0v/U";
        Assert.IsTrue(PinHash.VerifyLocalHash(encoded, "apassword"u8));
        Assert.IsFalse(PinHash.VerifyLocalHash(encoded, "wrongpin"u8));
    }

    /// <summary>Uses the upstream memory and iteration defaults when they are absent.</summary>
    [TestMethod]
    [DataRow("")]
    [DataRow("$v=19$t=2,p=1")]
    [DataRow("$v=19$m=19456,p=1")]
    public void LocalPinHashDefaultCosts(string settings)
    {
        // Generated with standard Argon2id defaults and verified with native libsignal v0.110.0.
        string encoded = $"$argon2id{settings}$ICEiIyQlJicoKSorLC0uLw$1R15lxBEapLrBeNO8ayy6EygujjGBYuso4vPLUvT3MQ";
        Assert.IsTrue(PinHash.VerifyLocalHash(encoded, "apassword"u8));
        Assert.IsFalse(PinHash.VerifyLocalHash(encoded, "wrongpin"u8));
    }

    /// <summary>Round-trips fixed-length MFA metadata, including timestamp and name boundaries.</summary>
    [TestMethod]
    public void MfaMetadataRoundTrip()
    {
        var key = new SvrKey(Fill(0x42));
        foreach (ulong millis in new[] { 0UL, 1782484792999UL, ulong.MaxValue })
        {
            foreach (int nameLength in new[] { 0, 49, 98 })
            {
                var metadata = new MfaMetadata(new string('a', nameLength), millis);
                var bytes = metadata.Encrypt(key).Serialize();
                Assert.HasCount(160, bytes);
                var decrypted = new EncryptedMfaMetadata(bytes).Decrypt(key);
                Assert.AreEqual(metadata.Name, decrypted.Name);
                Assert.AreEqual(millis / 1000 * 1000, decrypted.CreatedAtMilliseconds);
            }
        }

        Assert.ThrowsExactly<ArgumentException>(() => new MfaMetadata(new string('ä', 50), 0));
        Assert.ThrowsExactly<ArgumentException>(() => new MfaMetadata("name\0", 0));
        var blob = new MfaMetadata("MFA", 1000).Encrypt(key).Serialize();
        Assert.ThrowsExactly<CryptographicException>(() => new EncryptedMfaMetadata(blob).Decrypt(new SvrKey(Fill(0x43))));
        foreach (int index in new[] { 0, 16, 127, 159 })
        {
            var tampered = (byte[])blob.Clone();
            tampered[index] ^= 1;
            Assert.ThrowsExactly<CryptographicException>(() => new EncryptedMfaMetadata(tampered).Decrypt(key));
        }
    }

    private static void Check(string expected, byte[] actual) => CollectionAssert.AreEqual(Convert.FromHexString(expected), actual);

    private static byte[] Sequence(int start, int count) => Enumerable.Range(start, count).Select(i => (byte)i).ToArray();

    private static byte[] Fill(byte value)
    {
        var result = new byte[32];
        Array.Fill(result, value);
        return result;
    }
}
