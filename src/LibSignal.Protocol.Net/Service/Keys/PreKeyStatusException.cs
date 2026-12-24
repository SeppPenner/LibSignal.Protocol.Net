// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/NetworkResultUtil.kt
// and api/keys/KeysApi.kt (Signal-Android v8.40.2).

#nullable enable

using LibSignal.Net;

namespace LibSignal.Service.Keys;

/// <summary>Reasons the prekey service can reject a key bundle request.</summary>
public enum PreKeyFailure
{
    /// <summary>The prekey request's authorization was rejected.</summary>
    Unauthorized,
    /// <summary>The destination has no prekey bundle.</summary>
    NotFound,
    /// <summary>The service rate limited the request.</summary>
    RateLimited,
    /// <summary>The server rejected the prekey request.</summary>
    ServerRejected
}

/// <summary>A rejected prekey bundle request with its classified failure.</summary>
public sealed class PreKeyStatusException : ServiceStatusException
{
    private PreKeyStatusException(ChatResponse response, PreKeyFailure failure) : base(response) => Failure = failure;

    /// <summary>The cause of the prekey rejection.</summary>
    public PreKeyFailure Failure { get; }

    internal static ServiceStatusException Create(ChatResponse response)
    {
        PreKeyFailure? failure = response.StatusCode switch
        {
            400 or 401 => PreKeyFailure.Unauthorized,
            404 => PreKeyFailure.NotFound,
            429 => PreKeyFailure.RateLimited,
            508 => PreKeyFailure.ServerRejected,
            _ => null
        };
        return failure is { } mapped ? new PreKeyStatusException(response, mapped) : new ServiceStatusException(response);
    }
}

/// <summary>The service holds different repeated-use prekeys for the requested identity.</summary>
public sealed class RepeatedUseKeysMismatchException : ServiceStatusException
{
    internal RepeatedUseKeysMismatchException(ChatResponse response) : base(response) { }
}
