// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/internal/push/PushServiceSocket.java,
// RegistrationLockFailure.kt, LockedException.java, VerificationCodeFailureResponseBody.kt and DeviceLimit.kt
// (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Text.Json.Serialization;
using LibSignal.Net;

namespace LibSignal.Service.Registration;

/// <summary>Endpoint-specific reasons that a registration step failed.</summary>
public enum RegistrationFailure
{
    /// <summary>The request body was malformed.</summary>
    MalformedRequest,
    /// <summary>The session identifier was malformed.</summary>
    InvalidSessionId,
    /// <summary>The account recovery password was incorrect.</summary>
    IncorrectRecoveryPassword,
    /// <summary>The server rejected a captcha or push challenge token.</summary>
    TokenRejected,
    /// <summary>The verification session has expired or does not exist.</summary>
    SessionNotFound,
    /// <summary>The session already verified the phone number.</summary>
    AlreadyVerified,
    /// <summary>The server requires one or more challenges to continue.</summary>
    ChallengeRequired,
    /// <summary>The requested action conflicts with the session state.</summary>
    SessionConflict,
    /// <summary>The requested code delivery transport is invalid.</summary>
    InvalidTransport,
    /// <summary>The previous code can no longer be submitted.</summary>
    MustRequestNewCode,
    /// <summary>The server rate limited this request.</summary>
    RateLimited,
    /// <summary>The verification provider failed to deliver the code.</summary>
    DeliveryFailed,
    /// <summary>A registration lock protects the account.</summary>
    RegistrationLocked,
    /// <summary>The code presented by the linking device was rejected.</summary>
    InvalidLinkVerification,
    /// <summary>The linking device lacks a capability required by the account.</summary>
    MissingDeviceCapability,
    /// <summary>The account already has the maximum number of linked devices.</summary>
    DeviceLimitExceeded,
    /// <summary>The service could not process the linked-device registration.</summary>
    InvalidDeviceRegistration
}

/// <summary>Device counts returned when linking would exceed the account's limit.</summary>
/// <param name="Current">The number of devices currently linked.</param>
/// <param name="Max">The maximum number of linked devices.</param>
public sealed record DeviceLimit(int Current, int Max);

/// <summary>Details returned when a registration lock protects the account.</summary>
/// <param name="Length">The legacy lock PIN length, when provided.</param>
/// <param name="TimeRemaining">The lock duration remaining in milliseconds.</param>
/// <param name="Svr2Credentials">The optional credentials for restoring the account key from SVR2.</param>
/// <param name="Svr3Credentials">Legacy SVR3 credentials, when provided.</param>
public sealed record RegistrationLockDetails(int Length, long TimeRemaining, EnclaveAuth? Svr2Credentials,
    Svr3LockCredentials? Svr3Credentials)
{
    /// <summary>The legacy SVR1 authorization included in older registration-lock responses.</summary>
    [JsonPropertyName("backupCredentials")]
    public EnclaveAuth? Svr1Credentials { get; init; }
}

/// <summary>Legacy SVR3 authorization and the share set needed to restore data.</summary>
/// <param name="Username">The enclave authorization username.</param>
/// <param name="Password">The enclave authorization password.</param>
/// <param name="ShareSet">The optional base64-encoded share set.</param>
public sealed record Svr3LockCredentials(string Username, string Password, string? ShareSet)
{
    /// <summary>Returns a description without authentication or recovery material.</summary>
    public override string ToString() => nameof(Svr3LockCredentials);
}

/// <summary>A registration endpoint failure with its underlying HTTP response and any recovered state.</summary>
public sealed class RegistrationStatusException : ServiceStatusException
{
    private RegistrationStatusException(ChatResponse response, RegistrationFailure failure,
        RegistrationSessionMetadataResponse? session = null, VerificationCodeDeliveryFailure? delivery = null,
        RegistrationLockDetails? registrationLock = null, DeviceLimit? deviceLimit = null) : base(response)
    {
        Failure = failure;
        Session = session;
        DeliveryFailure = delivery;
        RegistrationLock = registrationLock;
        DeviceLimit = deviceLimit;
    }

    /// <summary>The failure specific to the registration operation.</summary>
    public RegistrationFailure Failure { get; }

    /// <summary>The latest verification session state when present on a conflict or rate limit.</summary>
    public RegistrationSessionMetadataResponse? Session { get; }

    /// <summary>The external provider's reason for a code delivery failure.</summary>
    public VerificationCodeDeliveryFailure? DeliveryFailure { get; }

    /// <summary>The server's account lock metadata.</summary>
    public RegistrationLockDetails? RegistrationLock { get; }

    /// <summary>The account's current and maximum device counts on a device limit error.</summary>
    public DeviceLimit? DeviceLimit { get; }

    internal static ServiceStatusException ForSession(ChatResponse response, HttpMethod method, bool verificationCode, DateTimeOffset now)
    {
        var raw = new ServiceStatusException(response);
        RegistrationSessionMetadata? metadata = response.StatusCode is 409 or 429
            ? ServiceResponseMapper.TryReadJson<RegistrationSessionMetadata>(response.Body) : null;
        RegistrationSessionMetadataResponse? session = metadata is { Id.Length: > 0 }
            ? new(metadata, now, raw.RetryAfterSeconds) : null;
        bool submittingCode = verificationCode && method == HttpMethod.Put;
        bool requestingCode = verificationCode && method == HttpMethod.Post;

        RegistrationFailure? failure = response.StatusCode switch
        {
            400 when submittingCode => RegistrationFailure.InvalidTransport,
            400 when requestingCode => RegistrationFailure.MalformedRequest,
            400 when method != HttpMethod.Patch => RegistrationFailure.InvalidSessionId,
            403 when method == HttpMethod.Patch => RegistrationFailure.TokenRejected,
            403 when !submittingCode => RegistrationFailure.IncorrectRecoveryPassword,
            404 => RegistrationFailure.SessionNotFound,
            409 when session?.Metadata.Verified == true => RegistrationFailure.AlreadyVerified,
            409 when submittingCode && session is { Metadata.NextVerificationAttempt: null } => RegistrationFailure.MustRequestNewCode,
            409 when !submittingCode && RequiresChallenge(session?.Metadata.RequestedInformation) => RegistrationFailure.ChallengeRequired,
            409 when session is not null => RegistrationFailure.SessionConflict,
            418 when requestingCode => RegistrationFailure.InvalidTransport,
            429 when !verificationCode || session is not null => RegistrationFailure.RateLimited,
            _ => null
        };
        if (failure is { } mapped)
            return new RegistrationStatusException(response, mapped, session);
        if (method != HttpMethod.Patch && response.StatusCode == (verificationCode ? 440 : 502))
            return ServiceResponseMapper.TryReadJson<VerificationCodeDeliveryFailure>(response.Body) is { Reason: not null } delivery
                ? new RegistrationStatusException(response, RegistrationFailure.DeliveryFailed, delivery: delivery) : raw;

        if (response.StatusCode == 409 || verificationCode && response.StatusCode == 429)
            return raw;
        return LegacyServiceStatusException.Map(response);
    }

    internal static ServiceStatusException ForAccount(ChatResponse response, DateTimeOffset now)
    {
        if (response.StatusCode == 423 &&
            ServiceResponseMapper.TryReadJson<RegistrationLockDetails>(response.Body) is { } details)
            return new RegistrationStatusException(response, RegistrationFailure.RegistrationLocked, registrationLock: details);
        return ForSession(response, HttpMethod.Post, verificationCode: false, now);
    }

    internal static ServiceStatusException ForLink(ChatResponse response) => response.StatusCode switch
    {
        403 => new RegistrationStatusException(response, RegistrationFailure.InvalidLinkVerification),
        409 => new RegistrationStatusException(response, RegistrationFailure.MissingDeviceCapability),
        411 => new RegistrationStatusException(response, RegistrationFailure.DeviceLimitExceeded,
            deviceLimit: ServiceResponseMapper.ReadJson<DeviceLimit>(response.Body)),
        422 => new RegistrationStatusException(response, RegistrationFailure.InvalidDeviceRegistration),
        429 => new RegistrationStatusException(response, RegistrationFailure.RateLimited),
        _ => LegacyServiceStatusException.Map(response)
    };

    private static bool RequiresChallenge(IReadOnlyList<string>? requested)
    {
        if (requested is not null)
        {
            foreach (string field in requested)
            {
                if (field is "pushChallenge" or "captcha")
                    return true;
            }
        }

        return false;
    }
}
