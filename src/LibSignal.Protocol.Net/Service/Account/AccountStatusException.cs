// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/account/AccountApi.kt,
// internal/push/MismatchedDevices.kt, StaleDevices.kt and RegistrationLockFailure.kt (Signal-Android v8.40.2).

#nullable enable

using LibSignal.Net;
using LibSignal.Service.Message;
using LibSignal.Service.Registration;

namespace LibSignal.Service.Account;

/// <summary>Reasons the account service can reject a number change or username confirmation.</summary>
public enum AccountMutationFailure
{
    /// <summary>The request did not present a valid registration recovery credential.</summary>
    RecoveryRejected,
    /// <summary>The request specified the wrong set of linked devices.</summary>
    MismatchedDevices,
    /// <summary>The request specified stale device registrations.</summary>
    StaleDevices,
    /// <summary>The server could not parse the mutation.</summary>
    InvalidRequest,
    /// <summary>The new phone number is protected by a registration lock.</summary>
    RegistrationLocked,
    /// <summary>The username reservation has expired or does not exist.</summary>
    UsernameNotReserved,
    /// <summary>The username is unavailable.</summary>
    UsernameUnavailable,
    /// <summary>The service rate limited the mutation.</summary>
    RateLimited
}

/// <summary>A rejected account mutation and any device or registration details it returned.</summary>
public sealed class AccountStatusException : ServiceStatusException
{
    private AccountStatusException(ChatResponse response, AccountMutationFailure failure) : base(response) => Failure = failure;

    /// <summary>The mutation's failure category.</summary>
    public AccountMutationFailure Failure { get; }

    /// <summary>The changes to the account's linked device list, when reported.</summary>
    public MismatchedDevices? MismatchedDevices { get; private init; }

    /// <summary>The devices whose registration information is stale, when reported.</summary>
    public StaleDeviceList? StaleDevices { get; private init; }

    /// <summary>The registration lock protecting the new phone number, when reported.</summary>
    public RegistrationLockDetails? RegistrationLock { get; private init; }

    internal static ServiceStatusException ForNumberChange(ChatResponse response) => response.StatusCode switch
    {
        403 => new AccountStatusException(response, AccountMutationFailure.RecoveryRejected),
        409 => new AccountStatusException(response, AccountMutationFailure.MismatchedDevices)
        {
            MismatchedDevices = ServiceResponseMapper.TryReadJson<MismatchedDevices>(response.Body)
        },
        410 => new AccountStatusException(response, AccountMutationFailure.StaleDevices)
        {
            StaleDevices = ServiceResponseMapper.TryReadJson<StaleDeviceList>(response.Body)
        },
        423 => new AccountStatusException(response, AccountMutationFailure.RegistrationLocked)
        {
            RegistrationLock = ServiceResponseMapper.TryReadJson<RegistrationLockDetails>(response.Body)
        },
        _ => ForMutation(response)
    };

    internal static ServiceStatusException ForUsernameConfirmation(ChatResponse response) => response.StatusCode switch
    {
        409 => new AccountStatusException(response, AccountMutationFailure.UsernameNotReserved),
        410 => new AccountStatusException(response, AccountMutationFailure.UsernameUnavailable),
        _ => ForMutation(response)
    };

    private static ServiceStatusException ForMutation(ChatResponse response) => response.StatusCode switch
    {
        422 => new AccountStatusException(response, AccountMutationFailure.InvalidRequest),
        429 => new AccountStatusException(response, AccountMutationFailure.RateLimited),
        _ => new ServiceStatusException(response)
    };
}
