// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/NetworkResultUtil.kt
// and internal/push/exceptions/PaymentsRegionException.java (Signal-Android v8.40.2).

#nullable enable

using LibSignal.Net;

namespace LibSignal.Service.Profiles;

/// <summary>Reasons the service can reject a profile update.</summary>
public enum ProfileUpdateFailure
{
    /// <summary>The account could not authorize the update.</summary>
    Unauthorized,
    /// <summary>The account region cannot publish payment information.</summary>
    PaymentsRegion,
    /// <summary>The service rate limited profile updates.</summary>
    RateLimited
}

/// <summary>A profile update failure with the original service response.</summary>
public sealed class ProfileStatusException : ServiceStatusException
{
    private ProfileStatusException(ChatResponse response, ProfileUpdateFailure failure) : base(response) => Failure = failure;

    /// <summary>The endpoint's failure category.</summary>
    public ProfileUpdateFailure Failure { get; }

    internal static ServiceStatusException Create(ChatResponse response)
    {
        ProfileUpdateFailure? failure = response.StatusCode switch
        {
            401 => ProfileUpdateFailure.Unauthorized,
            403 => ProfileUpdateFailure.PaymentsRegion,
            413 or 429 => ProfileUpdateFailure.RateLimited,
            _ => null
        };
        return failure is { } mapped ? new ProfileStatusException(response, mapped) : new ServiceStatusException(response);
    }
}
