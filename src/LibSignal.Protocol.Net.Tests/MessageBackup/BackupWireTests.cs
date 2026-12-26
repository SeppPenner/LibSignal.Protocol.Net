// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/key.rs, rust/message-backup/src/parse.rs,
// rust/message-backup/src/padding.rs, rust/message-backup/src/frame.rs,
// rust/message-backup/src/unknown.rs, and rust/message-backup/tests/test_cases.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using Google.Protobuf;
using LibSignal.AccountKeys;
using LibSignal.Core;
using LibSignal.MessageBackup.Json;
using LibSignal.MessageBackup.Proto;
using LibSignal.MessageBackup.Proto.Test;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.MessageBackup.Tests;

/// <summary>Exercises the upstream message backup key, wire, and protobuf fixtures.</summary>
[TestClass]
public sealed class BackupWireTests
{
    /// <summary>Checks the known legacy and forward secrecy key derivations.</summary>
    [TestMethod]
    [DataRow(false, "20e6ab57b87e051f3e695e953cf8a261dd307e4f92ae2921673f1d397e07887b", "602af6ecfc09d695a8d58da9f18225e967979c5e03543ca0224a03cca3d9735e")]
    [DataRow(true, "f425e22a607c529717e1e1b29f9fe139f9d1c7e7d01e371c7753c544a3026649", "e143f4ad5668d8bfed2f88562f0693f53bda2c0e55c9d71730f30e24695fd6df")]
    public void KeyVectors(bool legacy, string hmac, string aes)
    {
        var entropy = AccountEntropyPool.Parse("dtjs858asj6tv0jzsqrsmj0ubp335pisj98e9ssnss8myoc08drhtcktyawvx45l");
        var aci = new Aci(Guid.Parse("659aa5f4-a28d-fcc1-1ea1-b997537a3d95"));
        byte[] token = legacy ? [] : Convert.FromHexString("69207061737320746865206b6e69666520746f207468652061786f6c6f746c21");
        var key = MessageBackupKey.Derive(entropy, aci, token);
        Assert.AreEqual(hmac, Convert.ToHexStringLower(key.HmacKey));
        Assert.AreEqual(aes, Convert.ToHexStringLower(key.AesKey));
        var root = entropy.DeriveBackupKey();
        var explicitKey = MessageBackupKey.Derive(root, root.DeriveBackupId(aci), token);
        CollectionAssert.AreEqual(key.HmacKey, explicitKey.HmacKey);
        CollectionAssert.AreEqual(key.AesKey, explicitKey.AesKey);
    }

    /// <summary>Checks the upstream DEFLATE block interval values.</summary>
    [TestMethod]
    [DataRow(0UL, 0UL, 8192UL)]
    [DataRow(1UL, 0UL, 8192UL)]
    [DataRow(65536UL, 0UL, 9459UL)]
    [DataRow(1048576UL, 0UL, 37837UL)]
    [DataRow(7700000UL, 0UL, 102533UL)]
    [DataRow(16777216UL, 0UL, 151348UL)]
    [DataRow(200000000UL, 0UL, 522557UL)]
    [DataRow(0UL, 1048576UL, 26754UL)]
    [DataRow(0UL, 16777216UL, 107019UL)]
    [DataRow(0UL, 200000000UL, 369504UL)]
    public void FlushInterval(ulong position, ulong estimate, ulong expected)
    {
        Assert.AreEqual(expected, BackupSizing.FlushInterval(position, estimate));
    }

    /// <summary>Checks that randomized padding is positive and respects the backup size floor.</summary>
    [TestMethod]
    public void PaddingSize()
    {
        Assert.IsGreaterThanOrEqualTo(65536UL - 12, BackupSizing.PaddingSize(8192, 12));
        Assert.IsGreaterThan(0UL, BackupSizing.PaddingSize(8192, 65536));
        Assert.AreEqual(541u, BackupSizing.BucketedLength(1));
        Assert.IsGreaterThanOrEqualTo(10000u, BackupSizing.BucketedLength(10000));
    }

    /// <summary>Decodes the upstream encrypted fixtures and compares their protobuf JSON source.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void EncryptedMatchesSource(bool legacy)
    {
        string path = BackupFixtures.EncryptedFixture(legacy);
        using var actual = BackupContainer.Open(File.ReadAllBytes(path), BackupFixtures.Key(legacy));
        using var expected = BackupFixtures.ReadJsonProto(path + ".source.jsonproto");
        CompareFrames(expected, actual);
    }

    /// <summary>Checks fixed-width hexadecimal argument handling.</summary>
    [TestMethod]
    [DataRow("bard", "character r at position 2 is not a hex digit")]
    [DataRow("ab", "got 2 hex digits, expected 4 (2 bytes)")]
    [DataRow("abc", "got 3 hex digits, expected 4 (2 bytes)")]
    public void HexArgumentErrors(string value, string expected)
    {
        Assert.AreEqual(expected, Assert.ThrowsExactly<FormatException>(() => BackupArguments.ParseHexBytes(value, 2)).Message);
    }

    /// <summary>Decodes a valid fixed-width hexadecimal argument.</summary>
    [TestMethod]
    public void HexArgumentValue() => CollectionAssert.AreEqual(new byte[] { 0xab, 0xcd }, BackupArguments.ParseHexBytes("abcd", 2));

    /// <summary>Checks the upstream URL scrambler vectors.</summary>
    [TestMethod]
    [DataRow("", "")]
    [DataRow("https://cdn.signal.org/profiles/abc", "https://zujxzBql3QHxEN/yynvh2SI/CH9")]
    [DataRow("http://cdn.signal.org/profiles/abc", "http://zujxzBql3QHxEN/yynvh2SI/CH9")]
    [DataRow("profiles/abc", "zujxzBql/3QH")]
    [DataRow("/profiles/", "/zujxzBql/")]
    [DataRow("https://cdn.signal.org//abc", "https://zujxzBql3QHxEN//yyn")]
    [DataRow("ftp://cdn.signal.org/abc", "zujx//zBql3QHxENyynv/h2S")]
    [DataRow("https://cdn.signal.org/é", "https://zujxzBql3QHxEN/yy")]
    public void ScrambleUrl(string url, string expected) => Assert.AreEqual(expected, new ScrambleRandom().Url(url));

    /// <summary>Checks the authentication failure and metadata error paths.</summary>
    [TestMethod]
    public void RejectsTampering()
    {
        byte[] bytes = File.ReadAllBytes(BackupFixtures.EncryptedFixture(legacy: false));
        bytes[^33] ^= 0x80;
        var error = Assert.ThrowsExactly<BackupException>(() => BackupContainer.Open(bytes, BackupFixtures.Key(legacy: false)));
        Assert.AreEqual(BackupError.InvalidHmac, error.Error);
        StringAssert.StartsWith(error.Message, "HMAC doesn't match: expected ");

        using var input = new MemoryStream();
        var metadata = BackupFixtures.Metadata();
        metadata.Pair[0].PwSalt = ByteString.Empty;
        error = Assert.ThrowsExactly<BackupException>(() => BackupContainer.Encrypt(input, BackupFixtures.Key(legacy: false), metadata));
        Assert.AreEqual(BackupError.MissingMetadataField, error.Error);
        Assert.AreEqual("missing field 'pair.pw_salt' in unencrypted metadata", error.Message);
    }

    /// <summary>Finds all JSON protobuf input fixtures in the upstream suite.</summary>
    public static IEnumerable<object[]> JsonProtoCases => new[] { "valid", "invalid" }
        .SelectMany(folder => Directory.EnumerateFiles(Path.Combine(BackupFixtures.TestCases, folder), "*.jsonproto"))
        .OrderBy(Path.GetFileName, StringComparer.Ordinal).Select(path => new object[] { Path.GetFileName(path), path });

    /// <summary>Round-trips the protobuf data in each upstream JSON fixture.</summary>
    [TestMethod]
    [DynamicData(nameof(JsonProtoCases))]
    public void JsonProtoRoundTrip(string name, string path)
    {
        using var source = BackupFixtures.ReadJsonProto(path);
        using var json = new MemoryStream();
        using (var writer = new Utf8JsonWriter(json))
            BackupProtoJson.Write(source, writer);

        json.Position = 0;
        using var text = new StreamReader(json);
        using var roundTrip = new MemoryStream();
        BackupProtoJson.Read(text.ReadToEnd(), roundTrip);
        source.Position = 0;
        roundTrip.Position = 0;
        CollectionAssert.AreEqual(source.ToArray(), roundTrip.ToArray(), name);
    }

    /// <summary>Checks empty, truncated, and multiple varint-length records.</summary>
    [TestMethod]
    public void DelimitedRecords()
    {
        using var empty = new MemoryStream();
        Assert.IsNull(BackupFrames.ReadRecord(empty));
        using var stream = new MemoryStream([0, 3, 0x98, 3, 1, 0]);
        CollectionAssert.AreEqual(Array.Empty<byte>(), BackupFrames.ReadRecord(stream));
        CollectionAssert.AreEqual(new byte[] { 0x98, 3, 1 }, BackupFrames.ReadRecord(stream));
        CollectionAssert.AreEqual(Array.Empty<byte>(), BackupFrames.ReadRecord(stream));
        Assert.IsNull(BackupFrames.ReadRecord(stream));

        using var truncated = new MemoryStream([10, .. new byte[9]]);
        var error = Assert.ThrowsExactly<BackupException>(() => BackupFrames.ReadRecord(truncated));
        Assert.AreEqual(BackupError.Parse, error.Error);
        Assert.AreEqual("unexpected end of file", error.Message);
    }

    /// <summary>Reads large frames in chunks and rejects an incomplete frame with a huge length prefix.</summary>
    [TestMethod]
    public void LargeDelimitedRecords()
    {
        using var incomplete = new MemoryStream([0xff, 0xff, 0xff, 0xff, 0x0f]);
        var error = Assert.ThrowsExactly<BackupException>(() => BackupFrames.ReadRecord(incomplete));
        Assert.AreEqual(BackupError.Parse, error.Error);
        Assert.AreEqual("unexpected end of file", error.Message);

        const int length = 3 * 64 * 1024 + 1;
        using var full = new MemoryStream();
        using (var prefix = new CodedOutputStream(full, leaveOpen: true))
            prefix.WriteLength(length);
        var expected = new byte[length];
        expected.AsSpan().Fill(0xab);
        full.Write(expected);
        full.Position = 0;
        CollectionAssert.AreEqual(expected, BackupFrames.ReadRecord(full));
        Assert.IsNull(BackupFrames.ReadRecord(full));
    }

    /// <summary>Reports unknown tags, nested enum values, and repeated and map paths.</summary>
    [TestMethod]
    public void UnknownFields()
    {
        var expanded = new TestMessageWithExtraFields
        {
            Enum = TestEnumWithExtraVariants.ExtraThree,
            OneofMessage = new TestMessageWithExtraFields { ExtraString = "nested" },
            RepeatedMessage = { new TestMessageWithExtraFields { ExtraString = "repeated" } },
            Map = { { "key", new TestMessageWithExtraFields { ExtraString = "map" } } },
            ExtraString = "root",
        };
        byte[] bytes = expanded.ToByteArray();
        var message = TestMessage.Parser.ParseFrom(bytes);
        CollectionAssert.AreEquivalent(
            new[]
            {
                "in frame 7, enum has unknown enum value 3",
                "in frame 7, oneof.oneof_message has unknown field with tag 701",
                "in frame 7, repeated_message[0] has unknown field with tag 701",
                "in frame 7, map[\"key\"] has unknown field with tag 701",
                "in frame 7,  has unknown field with tag 701",
            },
            UnknownBackupField.Collect(message, 7).Select(field => field.ToString()).ToArray());
        Assert.AreEqual(expanded, TestMessageWithExtraFields.Parser.ParseFrom(message.ToByteArray()));
    }

    /// <summary>Finds no unknowns in the default fixture or in populated fixtures with only shared fields.</summary>
    [TestMethod]
    public void NoUnknownFieldsInKnownFixtures()
    {
        TestMessage known = MakeKnownMessage();
        byte[] bytes = known.ToByteArray();
        IMessage[] messages = [new TestMessage(), known, TestMessage.Parser.ParseFrom(bytes),
            TestMessageWithExtraFields.Parser.ParseFrom(bytes)];
        foreach (IMessage message in messages)
            Assert.HasCount(0, UnknownBackupField.Collect(message, 7));
    }

    /// <summary>Reports the unknown top-level tag for each upstream scalar and composite field fixture.</summary>
    [TestMethod]
    [DataRow(612)]
    [DataRow(611)]
    [DataRow(610)]
    [DataRow(701)]
    [DataRow(731)]
    [DataRow(711)]
    [DataRow(721)]
    [DataRow(741)]
    [DataRow(751)]
    [DataRow(761)]
    [DataRow(771)]
    public void UnknownTopLevelTag(int tag)
    {
        var fixture = TestMessageWithExtraFields.Parser.ParseFrom(MakeKnownMessage().ToByteArray());
        switch (tag)
        {
            case 612: fixture.OneofExtraInt64 = 32; break;
            case 611: fixture.OneofExtraString = "asdf"; break;
            case 610: fixture.OneofExtraMessage = new(); break;
            case 701: fixture.ExtraString = "fghij"; break;
            case 731: fixture.ExtraBytes = ByteString.CopyFromUtf8("abcde"); break;
            case 711: fixture.ExtraInt64 = 49582945; break;
            case 721: fixture.ExtraRepeatedMessage.Add(Enumerable.Range(0, 4).Select(_ => new TestMessageWithExtraFields())); break;
            case 741: fixture.ExtraRepeatedUint64.Add(new ulong[] { 42, 85 }); break;
            case 751: fixture.ExtraEnum = TestEnumWithExtraVariants.TwoExtraVariants; break;
            case 761: fixture.ExtraNestedMessage = new(); break;
            case 771: fixture.ExtraMap.Add("extra key", new()); break;
        }
        var read = TestMessage.Parser.ParseFrom(fixture.ToByteArray());
        int occurrences = tag == 721 ? 4 : 1;
        var expected = Enumerable.Repeat(new UnknownBackupField(7, "", tag, null), occurrences).ToArray();
        CollectionAssert.AreEqual(expected, UnknownBackupField.Collect(read, 7).ToArray());
    }

    /// <summary>Reports an unknown field in a nested repeated entry and an unknown enum in a map oneof.</summary>
    [TestMethod]
    public void UnknownFieldsInNestedMessage()
    {
        var fixture = new TestMessageWithExtraFields
        {
            NestedMessage = new() { RepeatedMessage = { new TestMessageWithExtraFields(), new TestMessageWithExtraFields { ExtraInt64 = 49582945 } } },
            Map = { { "map_key", new() { OneofMessage = new() { Enum = TestEnumWithExtraVariants.ExtraThree } } } },
        };
        var read = TestMessage.Parser.ParseFrom(fixture.ToByteArray());
        UnknownBackupField[] expected =
        [
            new(7, "nested_message.repeated_message[1]", 711, null),
            new(7, "map[\"map_key\"].oneof.oneof_message.enum", null, 3),
        ];
        CollectionAssert.AreEquivalent(expected, UnknownBackupField.Collect(read, 7).ToArray());
    }

    /// <summary>Checks seeded URL scrubbing for each scheme, slash pattern and UTF-8 input.</summary>
    [TestMethod]
    [DataRow("", "")]
    [DataRow("https://cdn.signal.org/profiles/abc", "https://zujxzBql3QHxEN/yynvh2SI/CH9")]
    [DataRow("http://cdn.signal.org/profiles/abc", "http://zujxzBql3QHxEN/yynvh2SI/CH9")]
    [DataRow("profiles/abc", "zujxzBql/3QH")]
    [DataRow("/profiles/", "/zujxzBql/")]
    [DataRow("https://cdn.signal.org//abc", "https://zujxzBql3QHxEN//yyn")]
    [DataRow("ftp://cdn.signal.org/abc", "zujx//zBql3QHxENyynv/h2S")]
    [DataRow("https://cdn.signal.org/é", "https://zujxzBql3QHxEN/yy")]
    public void ScramblesUrl(string input, string expected) => Assert.AreEqual(expected, new ScrambleRandom().Url(input));

    /// <summary>Matches the upstream deterministic scrambler fixture.</summary>
    [TestMethod]
    public void ScrambledCanonical()
    {
        using var source = File.OpenRead(Path.Combine(BackupFixtures.Root, "canonical-backup.binproto"));
        var scrambler = new BackupScrambler();
        using var destination = new MemoryStream();
        BackupFrames.Write(destination, scrambler.Scramble(BackupFrames.ReadHeader(source)),
            BackupFrames.ReadFrames(source).Select(scrambler.Scramble));
        destination.Position = 0;
        var actual = ComparableBackup.Read(destination, BackupPurpose.RemoteBackup).Json;
        var expected = File.ReadAllText(Path.Combine(BackupFixtures.Root, "canonical-backup.scrambled.expected.json"))
            .ReplaceLineEndings("\n");
        Assert.AreEqual(expected, actual);
    }

    /// <summary>Matches the upstream sanitized JSON lines and completion outcome.</summary>
    [TestMethod]
    public void TakeoutCanonical()
    {
        using var source = File.OpenRead(Path.Combine(BackupFixtures.Root, "canonical-backup.binproto"));
        var exporter = new BackupJsonExporter(BackupFrames.ReadRecord(source)!);
        using var batch = new MemoryStream();
        source.CopyTo(batch);
        var actual = new StringBuilder(exporter.HeaderLine);
        foreach (var line in exporter.ExportFrames(batch.ToArray()))
        {
            Assert.IsNull(line.Error);
            Assert.IsNotNull(line.Line);
            actual.Append('\n').Append(line.Line);
        }
        Assert.IsNull(exporter.Finish());
        var expected = File.ReadAllText(Path.Combine(BackupFixtures.Root, "canonical-backup.takeout-export.expected.jsonl"))
            .ReplaceLineEndings("\n");
        Assert.AreEqual(expected, actual.ToString());
    }

    private static TestMessage MakeKnownMessage() => new()
    {
        Bytes = ByteString.CopyFromUtf8("abcde"), String = "fghij", Int64 = 49582945,
        RepeatedMessage = { new TestMessage(), new TestMessage(), new TestMessage() }, RepeatedUint64 = { 42, 85 }, Enum = TestEnum.Two,
        OneofBool = false, NestedMessage = new(), Map = { { "key", new() } },
    };

    private static void CompareFrames(Stream expected, Stream actual)
    {
        Assert.AreEqual(BackupFrames.ReadHeader(expected), BackupFrames.ReadHeader(actual));
        CollectionAssert.AreEqual(BackupFrames.ReadFrames(expected).ToArray(), BackupFrames.ReadFrames(actual).ToArray());
    }
}
