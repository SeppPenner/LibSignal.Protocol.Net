// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/network/src/main/java/org/signal/network/api/CdnApi.kt (Signal-Android v8.40.2).

#nullable enable

using LibSignal.Net;

namespace LibSignal.Service;

/// <summary>Reasons the CDN can reject an upload operation.</summary>
public enum CdnUploadFailure
{
    /// <summary>The request is invalid.</summary>
    InvalidRequest,
    /// <summary>The resumable upload is missing or expired.</summary>
    InvalidResumeLocation,
    /// <summary>The upload exceeds the size limit.</summary>
    TooLarge,
    /// <summary>The received bytes did not match the advertised checksum.</summary>
    ChecksumMismatch,
    /// <summary>The CDN rate limited the upload.</summary>
    RateLimited
}

/// <summary>A CDN upload failure with the original status, headers and body.</summary>
public sealed class CdnUploadException : ServiceStatusException
{
    private CdnUploadException(ChatResponse response, CdnUploadFailure failure) : base(response) => Failure = failure;

    /// <summary>The CDN's reason for rejecting the upload operation.</summary>
    public CdnUploadFailure Failure { get; }

    internal static ServiceStatusException Create(ChatResponse response)
    {
        CdnUploadFailure? reason = response.StatusCode switch
        {
            400 => CdnUploadFailure.InvalidRequest,
            404 or 410 => CdnUploadFailure.InvalidResumeLocation,
            413 => CdnUploadFailure.TooLarge,
            415 => CdnUploadFailure.ChecksumMismatch,
            429 => CdnUploadFailure.RateLimited,
            _ => null
        };
        return reason is { } failure ? new CdnUploadException(response, failure) : new ServiceStatusException(response);
    }
}
