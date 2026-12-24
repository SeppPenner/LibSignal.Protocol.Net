// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/internal/push/PushServiceSocket.java
// and api/storage/StorageServiceApi.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using LibSignal.Net;

namespace LibSignal.Service.Storage;

/// <summary>Reasons the storage service can reject a request.</summary>
public enum StorageFailure
{
    /// <summary>The service returned no content for an operation that needs a response.</summary>
    NoContent,
    /// <summary>The storage credentials were rejected.</summary>
    Unauthorized,
    /// <summary>The requested object does not exist.</summary>
    NotFound,
    /// <summary>The request conflicts with the current storage manifest.</summary>
    ManifestConflict,
    /// <summary>The service rate limited the request.</summary>
    RateLimited,
    /// <summary>The server requires a newer client.</summary>
    ClientExpired
}

/// <summary>A storage service failure with any binary manifest supplied by the server.</summary>
public sealed class StorageStatusException : ServiceStatusException
{
    private StorageStatusException(ChatResponse response, StorageFailure failure) : base(response) => Failure = failure;

    /// <summary>The reason for rejection on the storage authority.</summary>
    public StorageFailure Failure { get; }

    /// <summary>The original manifest bytes supplied with a conflict, when present.</summary>
    public ReadOnlyMemory<byte>? Manifest => Failure == StorageFailure.ManifestConflict ? Body : null;

    internal static ServiceStatusException Map(ChatResponse response)
    {
        StorageFailure? failure = response.StatusCode switch
        {
            204 => StorageFailure.NoContent,
            401 or 403 => StorageFailure.Unauthorized,
            404 => StorageFailure.NotFound,
            409 => StorageFailure.ManifestConflict,
            429 => StorageFailure.RateLimited,
            499 => StorageFailure.ClientExpired,
            _ => null
        };
        return failure is { } mapped ? new StorageStatusException(response, mapped) : new ServiceStatusException(response);
    }

    internal static ChatResponse EnsureSuccess(ChatResponse response) =>
        response.StatusCode is >= 200 and < 300 and not 204 ? response : throw Map(response);
}
