// SPDX-License-Identifier: AGPL-3.0-only
// Exercises rust/message-backup/src/key.rs, rust/message-backup/src/frame.rs, and
// rust/message-backup/tests/test_cases.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using LibSignal.AccountKeys;
using LibSignal.Core;
using LibSignal.MessageBackup;
using LibSignal.MessageBackup.Tests;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.InteropTests;

/// <summary>Checks message backup interoperability with the official Node.js bindings.</summary>
[TestClass]
public sealed class MessageBackupInteropTests
{
    private const int RemoteBackup = 1;

    /// <summary>Derives the same legacy or forward secrecy key with both official constructor forms.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task KeyDerivation(bool legacy)
    {
        var key = BackupFixtures.Key(legacy);
        var root = AccountEntropyPool.Parse(BackupFixtures.Entropy).DeriveBackupKey();
        var backupId = root.DeriveBackupId(new Aci(Guid.Parse(BackupFixtures.AciString)));
        foreach (object args in new[] { KeyArgs(legacy), new { backupKey = root.Serialize(), backupId, token = legacy ? null : BackupFixtures.Token } })
        {
            var result = await Oracle.Instance.callAsync("messageBackupKey", args);
            CollectionAssert.AreEqual(key.HmacKey, result.GetProperty("hmacKey").GetBytesFromBase64());
            CollectionAssert.AreEqual(key.AesKey, result.GetProperty("aesKey").GetBytesFromBase64());
        }
    }

    /// <summary>Reads an upstream-produced container in C# and validates a C#-produced container in libsignal.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task ContainerRoundTrip(bool legacy)
    {
        string path = BackupFixtures.EncryptedFixture(legacy);
        var key = BackupFixtures.Key(legacy);
        using var source = BackupFixtures.ReadJsonProto(path + ".source.jsonproto");
        using var upstream = BackupContainer.Open(File.ReadAllBytes(path), key);
        Assert.AreEqual(BackupFrames.ReadHeader(source), BackupFrames.ReadHeader(upstream));
        CollectionAssert.AreEqual(BackupFrames.ReadFrames(source).ToArray(), BackupFrames.ReadFrames(upstream).ToArray());

        source.Position = 0;
        var backup = BackupContainer.Encrypt(source, key, legacy ? null : BackupFixtures.Metadata());
        var result = await Oracle.Instance.callAsync("validateMessageBackup", new { key = KeyArgs(legacy), backup, purpose = RemoteBackup });
        Assert.IsTrue(result.GetProperty("valid").GetBoolean(), result.ToString());
        Assert.AreEqual(0, result.GetProperty("unknownFields").GetArrayLength());
    }

    /// <summary>Checks that both implementations report the same HMAC mismatch.</summary>
    [TestMethod]
    public async Task AuthenticationError()
    {
        byte[] backup = File.ReadAllBytes(BackupFixtures.EncryptedFixture(legacy: true));
        backup[^1] ^= 0x80;
        var expected = Assert.ThrowsExactly<BackupException>(() => BackupContainer.Open(backup, BackupFixtures.Key(legacy: true)));
        var result = await Oracle.Instance.callAsync("validateMessageBackup", new { key = KeyArgs(legacy: true), backup, purpose = RemoteBackup });
        Assert.IsFalse(result.GetProperty("valid").GetBoolean());
        Assert.AreEqual(BackupError.InvalidHmac, expected.Error);
        Assert.AreEqual(expected.Message, result.GetProperty("errorMessage").GetString());
    }

    private static object KeyArgs(bool legacy) => new
    {
        entropy = BackupFixtures.Entropy,
        aci = BackupFixtures.AciString,
        token = legacy ? null : BackupFixtures.Token,
    };
}
