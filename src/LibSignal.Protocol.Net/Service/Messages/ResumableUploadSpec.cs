// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/internal/push/http/ResumableUploadSpec.kt
// (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using Google.Protobuf;
using LibSignal.Service.Proto.Uploads;

namespace LibSignal.Service.Messages;

/// <summary>Stores the keys, endpoint, and request headers for a resumable attachment upload.</summary>
/// <param name="AttachmentKey">The attachment's AES and MAC keys.</param>
/// <param name="AttachmentIv">The attachment cipher IV.</param>
/// <param name="CdnKey">The CDN object key.</param>
/// <param name="CdnNumber">The selected CDN.</param>
/// <param name="ResumeLocation">The upload resume URL.</param>
/// <param name="ExpirationTimestamp">The time when the resume data expires.</param>
/// <param name="Headers">The headers required by the upload endpoint.</param>
public sealed record ResumableUploadSpec(ByteString AttachmentKey, ByteString AttachmentIv, string CdnKey, uint CdnNumber,
    string ResumeLocation, ulong ExpirationTimestamp, IReadOnlyDictionary<string, string> Headers)
{
    /// <summary>Reads upload metadata, taking the final value when a header occurs more than once.</summary>
    public static ResumableUploadSpec FromProto(ResumableUpload value)
    {
        var headers = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var header in value.Headers)
            headers[header.Key] = header.Value;
        return new(value.SecretKey, value.Iv, value.CdnKey, value.CdnNumber, value.Location, value.Timeout,
            new ReadOnlyDictionary<string, string>(headers));
    }

    /// <summary>Encodes this upload's resume metadata.</summary>
    public ResumableUpload ToProto()
    {
        var value = new ResumableUpload
        {
            SecretKey = AttachmentKey,
            Iv = AttachmentIv,
            CdnKey = CdnKey,
            CdnNumber = CdnNumber,
            Location = ResumeLocation,
            Timeout = ExpirationTimestamp
        };
        foreach (var header in Headers)
            value.Headers.Add(new ResumableUpload.Types.Header { Key = header.Key, Value = header.Value });
        return value;
    }

    /// <summary>Returns the stored metadata as a padded base64 string.</summary>
    public string Serialize() => Convert.ToBase64String(ToProto().ToByteArray());

    /// <summary>Reads stored metadata from its padded base64 protobuf encoding.</summary>
    public static ResumableUploadSpec Deserialize(string encoded) =>
        FromProto(ResumableUpload.Parser.ParseFrom(Convert.FromBase64String(encoded)));
}
