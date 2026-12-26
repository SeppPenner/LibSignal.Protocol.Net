// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup/file.rs and rust/message-backup/src/frame/forward_secrecy.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;
using Google.Protobuf;
using LibSignal.MessageBackup.Backup;
using LibSignal.MessageBackup.Proto;
using LibSignal.Svrb.Proto;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Locator = LibSignal.MessageBackup.Proto.FilePointer.Types.LocatorInfo;

namespace LibSignal.MessageBackup.Tests;

/// <summary>Checks backup validation boundaries and error messages.</summary>
[TestClass]
public sealed class BackupValidationTests
{
    private const ulong ReferenceTimestamp = (2024UL - 1970) * 365 * 24 * 60 * 60 * 1000;

    /// <summary>Gets plaintext hash and encrypted digest locator cases.</summary>
    public static IEnumerable<(string Name, bool Digest, Action<Locator> Change, string? Error)> LocatorCases()
    {
        yield return ("plaintext hash", false, _ => { }, null);
        yield return ("digest", true, _ => { }, null);
        yield return ("missing integrity check", false, x => x.ClearIntegrityCheck(), "Missing integrity check (digest or plaintextHash)");
        yield return ("no media tier number", false, x => x.ClearMediaTierCdnNumber(), null);
        yield return ("missing key", false, x => x.Key = ByteString.Empty, "Missing key");
        yield return ("zero size", false, x => x.Size = 0, null);
        yield return ("no transit key", false, x => x.ClearTransitCdnKey(), "Locator had exactly one of transitCdnKey and transitCdnNumber");
        yield return ("empty transit key", false, x => x.TransitCdnKey = "", "transitCdnKey was present but empty");
        yield return ("no transit number", false, x => x.ClearTransitCdnNumber(), "Locator had exactly one of transitCdnKey and transitCdnNumber");
        yield return ("timestamp without transit", false, x =>
        {
            x.ClearTransitCdnKey();
            x.ClearTransitCdnNumber();
        }, "Locator had transitCdnUploadTimestamp but not transitCdnKey");
        yield return ("no transit timestamp", false, x => x.ClearTransitTierUploadTimestamp(), null);
        yield return ("invalid transit timestamp", false, x => x.TransitTierUploadTimestamp = 100_000_000_000_000_000,
            "Timestamp 100000000000000000 for 'LocatorInfo.transitTierUploadTimestamp' was too far in the future");
        yield return ("no transit fields", false, ClearTransit, null);
        yield return ("empty digest", true, x => x.EncryptedDigest = ByteString.Empty, "Missing integrity check (digest or plaintextHash)");
        yield return ("local key with digest", true, x => x.LocalKey = ByteString.CopyFromUtf8("key"), "localKey is present but plaintextHash is not set");
        yield return ("media tier number with digest", true, x => x.MediaTierCdnNumber = 1, "mediaTierCdnNumber is present but plaintextHash is not set");
        yield return ("no transit or plaintext hash", true, ClearTransit, "encryptedDigest requires transitCdnKey, transitCdnNumber, and key");
        yield return ("digest only", true, x =>
        {
            x.Key = ByteString.Empty;
            ClearTransit(x);
        }, "encryptedDigest requires transitCdnKey, transitCdnNumber, and key");
        yield return ("digest without transit", true, ClearTransit, "encryptedDigest requires transitCdnKey, transitCdnNumber, and key");
        yield return ("digest without key", true, x => x.Key = ByteString.Empty, "encryptedDigest requires transitCdnKey, transitCdnNumber, and key");
        yield return ("digest without transit key", true, x => x.ClearTransitCdnKey(), "Locator had exactly one of transitCdnKey and transitCdnNumber");
        yield return ("digest without transit number", true, x => x.ClearTransitCdnNumber(), "Locator had exactly one of transitCdnKey and transitCdnNumber");
    }

    /// <summary>Validates both locator types independently of the enclosing message.</summary>
    [TestMethod]
    [DynamicData(nameof(LocatorCases))]
    public void FileLocator(string name, bool digest, Action<Locator> change, string? expected)
    {
        Locator locator = ReferenceLocator(digest);
        change(locator);
        var pointer = new FilePointer { LocatorInfo = locator };
        if (expected is not null)
        {
            AssertValidation(() => FilePointerRules.Pointer(pointer), "Locator info: " + expected, name);
            return;
        }

        var result = JsonSerializer.SerializeToElement(FilePointerRules.Pointer(pointer))
            .GetProperty("locator_info").GetProperty("LocatorInfo");
        Assert.AreEqual("1234", result.GetProperty("key").GetString());
        Assert.AreEqual(locator.Size, result.GetProperty("plaintext_size").GetUInt32());
        var integrity = result.GetProperty("integrity_check");
        if (digest)
            Assert.AreEqual("abcd", integrity.GetProperty("EncryptedDigest").GetProperty("digest").GetString());
        else
            Assert.AreEqual("706c61696e7465787448617368", integrity.GetProperty("PlaintextHash").GetProperty("plaintext_hash").GetString());
        Assert.AreEqual(digest ? null : "6c6f63616c206b6579", result.GetProperty("local_key").GetString());
        uint? media = result.GetProperty("media_tier_cdn_number").ValueKind == JsonValueKind.Null
            ? null : result.GetProperty("media_tier_cdn_number").GetUInt32();
        Assert.AreEqual(locator.HasMediaTierCdnNumber ? locator.MediaTierCdnNumber : (uint?)null, media);
        var transit = result.GetProperty("transit");
        if (locator.HasTransitCdnKey)
        {
            Assert.AreEqual("ABCDEFG", transit.GetProperty("cdn_key").GetString());
            Assert.AreEqual(2U, transit.GetProperty("cdn_number").GetUInt32());
            ulong? uploaded = transit.GetProperty("upload_timestamp").ValueKind == JsonValueKind.Null
                ? null : transit.GetProperty("upload_timestamp").GetUInt64();
            Assert.AreEqual(locator.HasTransitTierUploadTimestamp ? ReferenceTimestamp : (ulong?)null, uploaded);
        }
        else
            Assert.AreEqual(JsonValueKind.Null, transit.ValueKind);
    }

    /// <summary>Gets file pointer cases covering optional fields and attachment constraints.</summary>
    public static IEnumerable<(string Name, Action<FilePointer> Change, string? Error)> PointerCases()
    {
        yield return ("valid", _ => { }, null);
        yield return ("with locator", x => x.LocatorInfo = ReferenceLocator(false), null);
        yield return ("no locator", x => x.LocatorInfo = null, "FilePointer.locatorInfo is missing");
        yield return ("no content type", x => x.ClearContentType(), null);
        yield return ("empty content type", x => x.ContentType = "", null);
        yield return ("no incremental mac", x => x.ClearIncrementalMac(), "Found exactly one of incrementalMac and incrementalMacChunkSize");
        yield return ("empty incremental mac", x => x.IncrementalMac = ByteString.Empty, "incrementalMac was present but empty");
        yield return ("no mac chunk size", x => x.ClearIncrementalMacChunkSize(), "Found exactly one of incrementalMac and incrementalMacChunkSize");
        yield return ("no mac fields", x =>
        {
            x.ClearIncrementalMac();
            x.ClearIncrementalMacChunkSize();
        }, null);
        yield return ("no file name", x => x.ClearFileName(), null);
        yield return ("empty file name", x => x.FileName = "", null);
        yield return ("no width", x => x.ClearWidth(), null);
        yield return ("zero width", x => x.Width = 0, null);
        yield return ("no height", x => x.ClearHeight(), null);
        yield return ("zero height", x => x.Height = 0, null);
        yield return ("no caption", x => x.ClearCaption(), null);
        yield return ("empty caption", x => x.Caption = "", null);
        yield return ("no blur hash", x => x.ClearBlurHash(), null);
        yield return ("empty blur hash", x => x.BlurHash = "", null);
        yield return ("no audio waveform", x => x.ClearAudioWaveform(), null);
        yield return ("empty audio waveform", x => x.AudioWaveform = ByteString.Empty, "audioWaveform was present but empty");
        yield return ("largest audio waveform", x => x.AudioWaveform = ByteString.CopyFrom(new byte[100]), null);
        yield return ("oversize audio waveform", x => x.AudioWaveform = ByteString.CopyFrom(new byte[101]), "audioWaveform was 101 bytes (too long)");
        yield return ("no audio duration", x => x.ClearAudioDurationSeconds(), null);
        yield return ("zero audio duration", x => x.AudioDurationSeconds = 0, null);
        yield return ("negative audio duration", x => x.AudioDurationSeconds = -1, "audioDurationSeconds was -1 (not a non-negative finite number)");
        yield return ("infinite audio duration", x => x.AudioDurationSeconds = float.PositiveInfinity, "audioDurationSeconds was inf (not a non-negative finite number)");
        yield return ("NaN audio duration", x => x.AudioDurationSeconds = float.NaN, "audioDurationSeconds was NaN (not a non-negative finite number)");
    }

    /// <summary>Validates file pointers with each presence or range boundary.</summary>
    [TestMethod]
    [DynamicData(nameof(PointerCases))]
    public void FilePointerFields(string name, Action<FilePointer> change, string? expected)
    {
        var pointer = BackupFixtures.FilePointer();
        change(pointer);
        AssertValidation(() => FilePointerRules.Pointer(pointer), expected, name);
    }

    private static Locator ReferenceLocator(bool digest)
    {
        var locator = new Locator
        {
            Key = ByteString.CopyFrom([0x12, 0x34]), Size = 123, TransitCdnKey = "ABCDEFG",
            TransitCdnNumber = 2, TransitTierUploadTimestamp = ReferenceTimestamp,
        };
        if (digest)
            locator.EncryptedDigest = ByteString.CopyFrom([0xab, 0xcd]);
        else
        {
            locator.PlaintextHash = ByteString.CopyFromUtf8("plaintextHash");
            locator.MediaTierCdnNumber = 87;
            locator.LocalKey = ByteString.CopyFromUtf8("local key");
        }
        return locator;
    }

    /// <summary>Rejects malformed modern metadata before reading the ciphertext.</summary>
    [TestMethod]
    [DataRow(0, BackupError.MissingMetadataField, "missing field 'pair' in unencrypted metadata")]
    [DataRow(1, BackupError.MissingMetadataField, "missing field 'pair.pw_salt' in unencrypted metadata")]
    [DataRow(2, BackupError.MissingMetadataField, "missing field 'pair.ct' in unencrypted metadata")]
    [DataRow(3, BackupError.TooManyForwardSecrecyPairs, "unencrypted metadata contains 3 forward secrecy pairs")]
    [DataRow(4, BackupError.InvalidMetadataFieldLength, "unencrypted metadata field 'iv' was 0 bytes long (expected 12)")]
    public void ForwardSecrecyMetadata(int variant, BackupError kind, string message)
    {
        var metadata = BackupFixtures.Metadata();
        switch (variant)
        {
            case 0:
                metadata.Pair.Clear();
                break;
            case 1:
                metadata.Pair[0].PwSalt = ByteString.Empty;
                break;
            case 2:
                metadata.Pair[0].Ct = ByteString.Empty;
                break;
            case 3:
                metadata.Pair.Add(new MetadataPb.Types.Pair());
                metadata.Pair.Add(new MetadataPb.Types.Pair());
                break;
            case 4:
                metadata.Iv = ByteString.Empty;
                break;
        }
        using var wire = new MemoryStream();
        wire.Write("SBACKUP\x01"u8);
        metadata.WriteDelimitedTo(wire);
        var error = Assert.ThrowsExactly<BackupException>(() => BackupContainer.Open(wire.ToArray(), BackupFixtures.Key(legacy: false)));
        Assert.AreEqual(kind, error.Error);
        Assert.AreEqual(message, error.Message);
    }

    private static void ClearTransit(Locator value)
    {
        value.ClearTransitCdnKey();
        value.ClearTransitCdnNumber();
        value.ClearTransitTierUploadTimestamp();
    }

    private static void AssertValidation(Func<object> action, string? expected, string name)
    {
        if (expected is null)
            Assert.IsNotNull(action(), name);
        else
        {
            var error = Assert.ThrowsExactly<BackupException>(() => action(), name);
            Assert.AreEqual(BackupError.BackupValidation, error.Error, name);
            Assert.AreEqual(expected, error.Message, name);
        }
    }
}
