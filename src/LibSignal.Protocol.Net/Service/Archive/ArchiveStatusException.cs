// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/network/src/main/java/org/signal/network/api/ArchiveApiV2.kt (Signal-Android v8.40.2).

#nullable enable

using LibSignal.Net;

namespace LibSignal.Service.Archive;

/// <summary>Reasons the archive WebSocket endpoints can reject a request.</summary>
public enum ArchiveFailure
{
    /// <summary>The requested redemption window is invalid.</summary>
    InvalidRedemptionTimes,
    /// <summary>The backup credential request is invalid.</summary>
    InvalidCredential,
    /// <summary>The archive request is invalid.</summary>
    InvalidRequest,
    /// <summary>The endpoint's account or archive authorization was rejected.</summary>
    Unauthorized,
    /// <summary>No backup ID is reserved for this account.</summary>
    BackupIdNotFound,
    /// <summary>The server refused access to the requested archive resource.</summary>
    Forbidden,
    /// <summary>The server rate limited the request.</summary>
    RateLimited
}

/// <summary>An archive WebSocket failure with its underlying service response.</summary>
public sealed class ArchiveStatusException : ServiceStatusException
{
    private ArchiveStatusException(ChatResponse response, ArchiveFailure failure) : base(response) => Failure = failure;

    /// <summary>The endpoint's failure category.</summary>
    public ArchiveFailure Failure { get; }

    internal static ChatResponse EnsureSuccess(ChatResponse response, ArchiveOperation operation)
    {
        if (response.StatusCode is >= 200 and <= 299)
            return response;

        ArchiveFailure? failure = (operation, response.StatusCode) switch
        {
            (ArchiveOperation.Credentials, 400) => ArchiveFailure.InvalidRedemptionTimes,
            (ArchiveOperation.ReserveId, 400) => ArchiveFailure.InvalidCredential,
            (ArchiveOperation.ListMedia, 400) => ArchiveFailure.InvalidRequest,
            (ArchiveOperation.Credentials, 404) => ArchiveFailure.BackupIdNotFound,
            (ArchiveOperation.RotationLimit or ArchiveOperation.ListMedia, 403) => ArchiveFailure.Forbidden,
            (not ArchiveOperation.RotationLimit, 401) => ArchiveFailure.Unauthorized,
            (not ArchiveOperation.RotationLimit, 429) => ArchiveFailure.RateLimited,
            _ => null
        };
        throw failure is { } mapped ? new ArchiveStatusException(response, mapped) : new ServiceStatusException(response);
    }
}

internal enum ArchiveOperation
{
    Credentials,
    ReserveId,
    RotationLimit,
    ListMedia
}
