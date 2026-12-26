// SPDX-License-Identifier: AGPL-3.0-only
// Exercises rust/message-backup/src/key.rs, rust/message-backup/src/frame.rs, and
// rust/message-backup/tests/test_cases.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.AccountKeys;
using LibSignal.Core;
using LibSignal.MessageBackup;
using LibSignal.MessageBackup.Tests;
using LibSignal.MessageBackup.Proto;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Validator = LibSignal.MessageBackup.MessageBackup;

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

    /// <summary>Validates the original containers in both implementations and checks the managed writer with libsignal.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task ContainerRoundTrip(bool legacy)
    {
        string path = BackupFixtures.EncryptedFixture(legacy);
        var key = BackupFixtures.Key(legacy);
        using var source = BackupFixtures.ReadJsonProto(path + ".source.jsonproto");
        byte[] upstreamBytes = File.ReadAllBytes(path);
        using var upstream = BackupContainer.Open(upstreamBytes, key);
        Assert.AreEqual(BackupFrames.ReadHeader(source), BackupFrames.ReadHeader(upstream));
        CollectionAssert.AreEqual(BackupFrames.ReadFrames(source).ToArray(), BackupFrames.ReadFrames(upstream).ToArray());
        var managed = Validator.Validate(upstreamBytes, key, BackupPurpose.RemoteBackup);
        Assert.IsTrue(managed.IsValid, managed.Error?.Message);
        Assert.IsEmpty(managed.UnknownFields);
        await AssertValidWithOracleAsync(upstreamBytes);

        source.Position = 0;
        var backup = BackupContainer.Encrypt(source, key, legacy ? null : BackupFixtures.Metadata());
        await AssertValidWithOracleAsync(backup);

        async Task AssertValidWithOracleAsync(byte[] bytes)
        {
            var result = await Oracle.Instance.callAsync("validateMessageBackup",
                new { key = KeyArgs(legacy), backup = bytes, purpose = RemoteBackup });
            Assert.IsTrue(result.GetProperty("valid").GetBoolean(), result.ToString());
            Assert.AreEqual(0, result.GetProperty("unknownFields").GetArrayLength());
        }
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

    /// <summary>Compares complete canonical output with the upstream Rust fixture.</summary>
    [TestMethod]
    public async Task ComparableJson()
    {
        byte[] backup = File.ReadAllBytes(Path.Combine(BackupFixtures.Root, "canonical-backup.binproto"));
        using var source = new MemoryStream(backup);
        var ours = ComparableBackup.Read(source, BackupPurpose.RemoteBackup);
        var expected = File.ReadAllText(Path.Combine(BackupFixtures.Root, "canonical-backup.expected.json"))
            .ReplaceLineEndings("\n");
        Assert.AreEqual(expected, ours.Json);
        Assert.IsEmpty(ours.UnknownFields);
        var result = await Oracle.Instance.callAsync("comparableMessageBackup", new { backup, purpose = RemoteBackup });
        if (result.GetProperty("available").GetBoolean())
            Assert.AreEqual(ours.Json, result.GetProperty("json").GetString());
    }

    /// <summary>Compares semantic rejection messages from the upstream invalid fixtures.</summary>
    [TestMethod]
    [DataRow("multiple-account-data")]
    [DataRow("missing-account-data")]
    [DataRow("favorite-sticker-duplicate")]
    [DataRow("favorite-sticker-list-multiple")]
    [DataRow("sticker-pack-installed-and-hidden")]
    [DataRow("chat-pinned-order-conflict")]
    [DataRow("deleted-contact-duplicate")]
    [DataRow("missing-recipient")]
    [DataRow("sticker-pack-id")]
    [DataRow("group-update-invalid-aci")]
    public async Task SemanticError(string name)
    {
        string path = Path.Combine(BackupFixtures.TestCases, "invalid", name + ".jsonproto");
        using var source = BackupFixtures.ReadJsonProto(path);
        var ours = Assert.ThrowsExactly<BackupException>(() => ComparableBackup.Read(source, BackupPurpose.RemoteBackup));
        source.Position = 0;
        var backup = BackupContainer.Encrypt(source, BackupFixtures.Key(legacy: true));
        var result = await Oracle.Instance.callAsync("validateMessageBackup", new { key = KeyArgs(legacy: true), backup, purpose = RemoteBackup });
        string expected = File.ReadAllText(path + ".expected").TrimEnd();
        Assert.AreEqual(expected, ours.Message);
        Assert.AreEqual(expected, result.GetProperty("errorMessage").GetString());
        Assert.IsFalse(result.GetProperty("valid").GetBoolean());
        Assert.AreEqual(name is "missing-account-data" or "deleted-contact-duplicate"
            ? BackupError.BackupCompletion : BackupError.BackupValidation, ours.Error);
    }

    /// <summary>Enumerates every upstream valid JSON protobuf case.</summary>
    public static IEnumerable<object[]> ValidJsonCases =>
        Directory.EnumerateFiles(Path.Combine(BackupFixtures.TestCases, "valid"), "*.jsonproto")
            .OrderBy(Path.GetFileName, StringComparer.Ordinal)
            .Select(path => new object[] { Path.GetFileName(path), path });

    /// <summary>Validates every upstream valid JSON protobuf case in both implementations.</summary>
    [TestMethod]
    [DynamicData(nameof(ValidJsonCases))]
    public async Task ValidJsonProto(string name, string path)
    {
        using var source = BackupFixtures.ReadJsonProto(path);
        var ours = ComparableBackup.Read(source, BackupPurpose.RemoteBackup);
        Assert.IsNotEmpty(ours.Json);
        Assert.IsEmpty(ours.UnknownFields);
        foreach (bool legacy in new[] { false, true })
        {
            source.Position = 0;
            var key = BackupFixtures.Key(legacy);
            byte[] iv = Enumerable.Repeat((byte)'I', 16).ToArray();
            var backup = BackupContainer.Encrypt(source, key, iv, legacy ? null : BackupFixtures.Metadata());
            var managed = Validator.Validate(backup, key, BackupPurpose.RemoteBackup);
            Assert.IsTrue(managed.IsValid, managed.Error?.Message);
            Assert.IsEmpty(managed.UnknownFields);
            var result = await Oracle.Instance.callAsync("validateMessageBackup", new { key = KeyArgs(legacy), backup, purpose = RemoteBackup });
            Assert.IsTrue(result.GetProperty("valid").GetBoolean(), name + "\n" + result);
            Assert.AreEqual(0, result.GetProperty("unknownFields").GetArrayLength());
        }
    }

    /// <summary>Reports the same unknown field paths on a valid encrypted backup.</summary>
    [TestMethod]
    public async Task UnknownFieldDiagnostics()
    {
        string path = Path.Combine(BackupFixtures.TestCases, "valid", "account-data.jsonproto");
        using var source = BackupFixtures.ReadJsonProto(path);
        var header = BackupFrames.ReadHeader(source);
        var frames = BackupFrames.ReadFrames(source).ToArray();
        var recipient = frames.First(frame => frame.Recipient is not null);
        byte[] recipientBytes = [.. recipient.Recipient.ToByteArray(), 0xe0, 0x03, 0x01];
        recipient.Recipient = Recipient.Parser.ParseFrom(recipientBytes);
        using var output = new MemoryStream();
        BackupFrames.Write(output, header, frames);
        output.Position = 0;
        var key = BackupFixtures.Key(legacy: true);
        byte[] backup = BackupContainer.Encrypt(output, key);
        var managed = Validator.Validate(backup, key, BackupPurpose.RemoteBackup);
        Assert.IsTrue(managed.IsValid, managed.Error?.Message);
        var result = await Oracle.Instance.callAsync("validateMessageBackup", new { key = KeyArgs(legacy: true), backup, purpose = RemoteBackup });
        Assert.IsTrue(result.GetProperty("valid").GetBoolean());
        CollectionAssert.AreEqual(managed.UnknownFields.Select(field => field.ToString()).ToArray(),
            result.GetProperty("unknownFields").EnumerateArray().Select(field => field.GetString()).ToArray());
        Assert.HasCount(1, managed.UnknownFields);
    }

    /// <summary>Computes the same DEFLATE block interval as the native library.</summary>
    [TestMethod]
    public async Task FlushInterval()
    {
        foreach ((ulong position, ulong estimate) in new (ulong, ulong)[] { (0, 0), (1_048_576, 0), (7_700_000, 16_777_216) })
        {
            var result = await Oracle.Instance.callAsync<string>("messageBackupFlushInterval", new { position, estimate });
            Assert.AreEqual(BackupSizing.FlushInterval(position, estimate).ToString(System.Globalization.CultureInfo.InvariantCulture), result);
        }
    }

    private static object KeyArgs(bool legacy) => new
    {
        entropy = BackupFixtures.Entropy,
        aci = BackupFixtures.AciString,
        token = legacy ? null : BackupFixtures.Token,
    };
}
