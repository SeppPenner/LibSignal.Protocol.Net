// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/internal/websocket/DefaultErrorMapper.java
// and internal/push/PushServiceSocket.java (Signal-Android v8.40.2).

#nullable enable

using LibSignal.Net;
using LibSignal.Service.Message;
using LibSignal.Service.Registration;

namespace LibSignal.Service;

/// <summary>Failure categories in the legacy Android service response mapper.</summary>
public enum LegacyServiceFailure
{
    /// <summary>The request's authorization was rejected.</summary>
    Unauthorized,
    /// <summary>The requested object does not exist.</summary>
    NotFound,
    /// <summary>The request needs a different set of devices.</summary>
    MismatchedDevices,
    /// <summary>One or more device registrations are stale.</summary>
    StaleDevices,
    /// <summary>The account reached its linked-device limit.</summary>
    DeviceLimitExceeded,
    /// <summary>The service rate limited the request.</summary>
    RateLimited,
    /// <summary>The request failed a server expectation.</summary>
    ExpectationFailed,
    /// <summary>A registration lock protects the account.</summary>
    RegistrationLocked,
    /// <summary>The server requested a challenge proof.</summary>
    ProofRequired,
    /// <summary>The service requires a newer client.</summary>
    ClientExpired,
    /// <summary>The server rejected the request.</summary>
    ServerRejected
}

/// <summary>A legacy service response with its decoded failure category and payload.</summary>
public sealed class LegacyServiceStatusException : ServiceStatusException
{
    private LegacyServiceStatusException(ChatResponse response, LegacyServiceFailure failure) : base(response) => Failure = failure;

    /// <summary>The service failure category.</summary>
    public LegacyServiceFailure Failure { get; }

    /// <summary>The expected changes to the device list.</summary>
    public MismatchedDevices? MismatchedDevices { get; private init; }

    /// <summary>The devices with stale registrations.</summary>
    public StaleDeviceList? StaleDevices { get; private init; }

    /// <summary>The device limit reported by the service.</summary>
    public DeviceLimit? DeviceLimit { get; private init; }

    /// <summary>The account lock details.</summary>
    public RegistrationLockDetails? RegistrationLock { get; private init; }

    /// <summary>The proof challenge issued by the service.</summary>
    public ProofRequiredResponse? ProofRequired { get; private init; }

    internal static ServiceStatusException Map(ChatResponse response) => response.StatusCode switch
    {
        401 or 403 => new LegacyServiceStatusException(response, LegacyServiceFailure.Unauthorized),
        404 => new LegacyServiceStatusException(response, LegacyServiceFailure.NotFound),
        409 => new LegacyServiceStatusException(response, LegacyServiceFailure.MismatchedDevices)
        {
            MismatchedDevices = ServiceResponseMapper.ReadJson<MismatchedDevices>(response.Body)
        },
        410 => new LegacyServiceStatusException(response, LegacyServiceFailure.StaleDevices)
        {
            StaleDevices = ServiceResponseMapper.ReadJson<StaleDeviceList>(response.Body)
        },
        411 => new LegacyServiceStatusException(response, LegacyServiceFailure.DeviceLimitExceeded)
        {
            DeviceLimit = ServiceResponseMapper.ReadJson<DeviceLimit>(response.Body)
        },
        413 or 429 => new LegacyServiceStatusException(response, LegacyServiceFailure.RateLimited),
        417 => new LegacyServiceStatusException(response, LegacyServiceFailure.ExpectationFailed),
        423 => new LegacyServiceStatusException(response, LegacyServiceFailure.RegistrationLocked)
        {
            RegistrationLock = ServiceResponseMapper.ReadJson<RegistrationLockDetails>(response.Body)
        },
        428 => new LegacyServiceStatusException(response, LegacyServiceFailure.ProofRequired)
        {
            ProofRequired = ServiceResponseMapper.ReadJson<ProofRequiredResponse>(response.Body)
        },
        499 => new LegacyServiceStatusException(response, LegacyServiceFailure.ClientExpired),
        508 => new LegacyServiceStatusException(response, LegacyServiceFailure.ServerRejected),
        _ => new ServiceStatusException(response)
    };
}
