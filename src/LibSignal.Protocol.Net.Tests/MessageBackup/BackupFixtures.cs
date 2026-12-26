// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/tests/test_cases.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using Google.Protobuf;
using LibSignal.AccountKeys;
using LibSignal.Core;
using LibSignal.MessageBackup.Proto;
using LibSignal.Svrb.Proto;

namespace LibSignal.MessageBackup.Tests;

internal static class BackupFixtures
{
    internal static string Root => Path.Combine(AppContext.BaseDirectory, "MessageBackup", "Resources");
    internal static string TestCases => Path.Combine(Root, "test-cases");
    internal const string Entropy = "mmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmm";
    internal const string AciString = "11111111-1111-1111-1111-111111111111";

    internal static byte[] Token => Enumerable.Repeat((byte)0xab, 32).ToArray();

    internal static FilePointer FilePointer() => new()
    {
        LocatorInfo = new(), ContentType = "image/jpeg",
        IncrementalMac = ByteString.CopyFrom(new byte[] { 0x12, 0x34 }), IncrementalMacChunkSize = 16,
        FileName = "test.jpg", Width = 640, Height = 480,
        Caption = "test caption", BlurHash = "abcd",
        AudioWaveform = ByteString.CopyFrom(new byte[] { 0, 128, 255 }), AudioDurationSeconds = 12.5f,
    };

    internal static MessageBackupKey Key(bool legacy) => MessageBackupKey.Derive(
        AccountEntropyPool.Parse(Entropy), new Aci(Guid.Parse(AciString)), legacy ? [] : Token);

    internal static MetadataPb Metadata() => new()
    {
        Iv = ByteString.CopyFromUtf8("iv_12_bytes_"),
        Pair =
        {
            new MetadataPb.Types.Pair
            {
                Ct = ByteString.CopyFrom(Enumerable.Repeat((byte)0xcc, 48).ToArray()),
                PwSalt = ByteString.CopyFrom(Enumerable.Repeat((byte)0x50, 32).ToArray()),
            },
        },
    };

    internal static MemoryStream ReadJsonProto(string path)
    {
        var frames = new MemoryStream();
        using var document = JsonDocument.Parse(File.ReadAllText(path), new JsonDocumentOptions
        {
            CommentHandling = JsonCommentHandling.Skip,
            AllowTrailingCommas = true,
        });
        BackupProtoJson.Read(JsonSerializer.Serialize(document.RootElement), frames);
        frames.Position = 0;
        return frames;
    }

    internal static string EncryptedFixture(bool legacy) => Path.Combine(TestCases, "valid-encrypted",
        legacy ? "legacy-account.binproto.encrypted" : "new-account.binproto.encrypted");
}
