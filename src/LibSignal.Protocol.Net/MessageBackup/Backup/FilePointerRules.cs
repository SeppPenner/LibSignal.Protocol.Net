// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup/file.rs (libsignal v0.110.0).

#nullable enable

using LibSignal.MessageBackup.Proto;
using static LibSignal.MessageBackup.Backup.RecordRules;
using IntegrityCase = LibSignal.MessageBackup.Proto.FilePointer.Types.LocatorInfo.IntegrityCheckOneofCase;

namespace LibSignal.MessageBackup.Backup;

internal static class FilePointerRules
{
    internal static object Pointer(FilePointer pointer)
    {
        var locatorInfo = pointer.LocatorInfo ?? throw Error("FilePointer.locatorInfo is missing");
        var locator = WithContext("Locator info: ", () => Locator(locatorInfo));

        if (pointer.HasIncrementalMac != pointer.HasIncrementalMacChunkSize)
            throw Error("Found exactly one of incrementalMac and incrementalMacChunkSize");
        if (pointer.HasIncrementalMac && pointer.IncrementalMac.IsEmpty)
            throw Error("incrementalMac was present but empty");
        if (pointer.HasAudioWaveform)
        {
            if (pointer.AudioWaveform.IsEmpty)
                throw Error("audioWaveform was present but empty");
            if (pointer.AudioWaveform.Length > 100)
                throw Error($"audioWaveform was {pointer.AudioWaveform.Length} bytes (too long)");
        }
        if (pointer.HasAudioDurationSeconds && (!float.IsFinite(pointer.AudioDurationSeconds) || pointer.AudioDurationSeconds < 0))
            throw Error($"audioDurationSeconds was {Display(pointer.AudioDurationSeconds)} (not a non-negative finite number)");

        return new
        {
            locator_info = locator,
            content_type = pointer.HasContentType ? pointer.ContentType : null,
            incremental_mac = pointer.HasIncrementalMac ? Hex(pointer.IncrementalMac) : null,
            incremental_mac_chunk_size = pointer.HasIncrementalMacChunkSize ? pointer.IncrementalMacChunkSize : (uint?)null,
            file_name = pointer.HasFileName ? pointer.FileName : null,
            width = pointer.HasWidth ? pointer.Width : (uint?)null,
            height = pointer.HasHeight ? pointer.Height : (uint?)null,
            caption = pointer.HasCaption ? pointer.Caption : null,
            blur_hash = pointer.HasBlurHash ? pointer.BlurHash : null,
            audio_waveform = pointer.HasAudioWaveform ? Hex(pointer.AudioWaveform) : null,
            audio_duration_seconds = pointer.HasAudioDurationSeconds ? pointer.AudioDurationSeconds : (float?)null,
        };
    }

    internal static object Attachment(MessageAttachment attachment)
    {
        if (attachment.HasClientUuid && attachment.ClientUuid.Length != 16)
            throw Error("clientUuid is present but invalid");
        var pointer = attachment.Pointer ?? throw Error("missing file pointer");
        return new
        {
            pointer = WithContext("file pointer: ", () => Pointer(pointer)),
            flag = EnumName(attachment.Flag),
            client_uuid = attachment.HasClientUuid ? Uuid(attachment.ClientUuid) : (System.Guid?)null,
        };
    }

    private static object Locator(FilePointer.Types.LocatorInfo info)
    {
        if (info.Equals(new FilePointer.Types.LocatorInfo()))
            return "Invalid";

        if (info.HasTransitCdnKey != info.HasTransitCdnNumber)
            throw Error("Locator had exactly one of transitCdnKey and transitCdnNumber");
        if (!info.HasTransitCdnKey && info.HasTransitTierUploadTimestamp)
            throw Error("Locator had transitCdnUploadTimestamp but not transitCdnKey");
        if (info.HasTransitCdnKey && info.TransitCdnKey.Length == 0)
            throw Error("transitCdnKey was present but empty");
        var transit = info.HasTransitCdnKey ? new
        {
            cdn_key = info.TransitCdnKey,
            cdn_number = info.TransitCdnNumber,
            upload_timestamp = info.HasTransitTierUploadTimestamp
                ? Timestamp(info.TransitTierUploadTimestamp, "LocatorInfo.transitTierUploadTimestamp") : (ulong?)null,
        } : null;

        bool plaintext = info.IntegrityCheckCase == IntegrityCase.PlaintextHash;
        object integrity;
        switch (info.IntegrityCheckCase)
        {
            case IntegrityCase.EncryptedDigest when !info.EncryptedDigest.IsEmpty:
                if (transit is null || info.Key.IsEmpty)
                    throw Error("encryptedDigest requires transitCdnKey, transitCdnNumber, and key");
                integrity = new { EncryptedDigest = new { digest = Hex(info.EncryptedDigest) } };
                break;
            case IntegrityCase.PlaintextHash when !info.PlaintextHash.IsEmpty:
                integrity = new { PlaintextHash = new { plaintext_hash = Hex(info.PlaintextHash) } };
                break;
            default:
                throw Error("Missing integrity check (digest or plaintextHash)");
        }

        if (info.Key.IsEmpty)
            throw Error("Missing key");
        if (!plaintext && info.HasLocalKey)
            throw Error("localKey is present but plaintextHash is not set");
        if (!plaintext && info.HasMediaTierCdnNumber)
            throw Error("mediaTierCdnNumber is present but plaintextHash is not set");

        return new
        {
            LocatorInfo = new
            {
                key = Hex(info.Key),
                integrity_check = integrity,
                plaintext_size = info.Size,
                transit,
                media_tier_cdn_number = info.HasMediaTierCdnNumber ? info.MediaTierCdnNumber : (uint?)null,
                local_key = info.HasLocalKey ? Hex(info.LocalKey) : null,
            },
        };
    }
}
