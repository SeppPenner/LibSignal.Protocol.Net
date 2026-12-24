// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/network/src/main/java/org/signal/network/api/RegistrationApiV2.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Text.Json.Serialization;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Service.Account;
using LibSignal.Service.Svr;
using LibSignal.ZkGroup;

namespace LibSignal.Service.Registration;

/// <summary>The account attributes advertised during current Android registration.</summary>
/// <param name="RegistrationId">The account identity registration identifier.</param>
/// <param name="FetchesMessages">Whether the device polls for messages.</param>
/// <param name="UnrestrictedUnidentifiedAccess">Whether sealed sender access is unrestricted.</param>
/// <param name="PniRegistrationId">The phone-number identity registration identifier.</param>
/// <param name="DiscoverableByPhoneNumber">The discoverability preference for phone-number accounts.</param>
/// <param name="UnidentifiedAccessKey">The sealed sender access key.</param>
/// <param name="Capabilities">The flags advertised by the device.</param>
/// <param name="Name">The encrypted device name.</param>
/// <param name="SignalingKey">The legacy signaling key.</param>
/// <param name="RegistrationLock">The registration lock secret.</param>
/// <param name="RecoveryPassword">The account recovery password.</param>
/// <param name="Voice">Whether the device supports voice calls.</param>
/// <param name="Video">Whether the device supports video calls.</param>
public sealed record RegistrationAccountAttributesV2(int RegistrationId,
    bool FetchesMessages,
    bool UnrestrictedUnidentifiedAccess,
    int? PniRegistrationId = null,
    bool? DiscoverableByPhoneNumber = null,
    byte[]? UnidentifiedAccessKey = null,
    IReadOnlyDictionary<string, bool>? Capabilities = null,
    string? Name = null,
    string? SignalingKey = null,
    string? RegistrationLock = null,
    string? RecoveryPassword = null,
    bool Voice = true,
    bool Video = true)
{
    /// <summary>Returns a description without account or authentication material.</summary>
    public override string ToString() => nameof(RegistrationAccountAttributesV2);
}

/// <summary>The data and proof for current Android account registration.</summary>
/// <param name="Password">The new account password.</param>
/// <param name="Attributes">The account attributes to register.</param>
/// <param name="AciKeys">The keys for the account identity.</param>
/// <param name="Number">The phone number used for phone-number registration.</param>
/// <param name="PniKeys">The keys for the optional phone-number identity.</param>
/// <param name="SessionId">The verified session identifier.</param>
/// <param name="RecoveryPassword">The proof used to recover an existing account.</param>
/// <param name="Receipt">The receipt presentation for phone-number-less signup.</param>
/// <param name="RecoverAci">The account identity for recovery without the phone number.</param>
/// <param name="FcmToken">The push token for the registering device.</param>
/// <param name="SkipDeviceTransfer">Whether to skip device transfer.</param>
/// <param name="Totp">The optional authenticator code used for account recovery.</param>
/// <param name="WebAuthnResponse">The optional passkey response used for account recovery.</param>
public sealed record RegisterAccountV2Request(string Password,
    RegistrationAccountAttributesV2 Attributes,
    RegistrationPreKeyCollection AciKeys,
    E164? Number = null,
    RegistrationPreKeyCollection? PniKeys = null,
    string? SessionId = null,
    string? RecoveryPassword = null,
    ReceiptCredentialPresentation? Receipt = null,
    Aci? RecoverAci = null,
    string? FcmToken = null,
    bool SkipDeviceTransfer = false,
    uint? Totp = null,
    string? WebAuthnResponse = null)
{
    /// <summary>Returns a description without account or authentication material.</summary>
    public override string ToString() => nameof(RegisterAccountV2Request);
}

/// <summary>The identity and entitlements returned by successful Android account registration.</summary>
/// <param name="Aci">The registered account identifier.</param>
/// <param name="Pni">The optional phone-number identifier.</param>
/// <param name="Number">The optional registered phone number.</param>
/// <param name="UsernameHash">The reserved username hash, when present.</param>
/// <param name="UsernameLinkHandle">The username link handle, when present.</param>
/// <param name="StorageCapable">Whether the device can access storage.</param>
/// <param name="Entitlements">The registered account's badge and backup entitlements.</param>
/// <param name="AuthCredentialSalt">The optional base64 salt for PNI credentials.</param>
/// <param name="Reregistration">Whether an existing account was registered again.</param>
public sealed record RegisteredAccountV2([property: JsonPropertyName("uuid"), JsonRequired] Guid Aci,
    Guid? Pni,
    string? Number,
    string? UsernameHash,
    Guid? UsernameLinkHandle,
    bool StorageCapable,
    AccountServiceEntitlements? Entitlements,
    string? AuthCredentialSalt,
    bool Reregistration)
{
    /// <summary>Returns a description without account or authentication material.</summary>
    public override string ToString() => nameof(RegisteredAccountV2);
}

/// <summary>The attributes of a device being linked through the current Android API.</summary>
/// <param name="FetchesMessages">Whether the device polls for messages.</param>
/// <param name="RegistrationId">The account identity registration identifier.</param>
/// <param name="PniRegistrationId">The optional phone-number identity registration identifier.</param>
/// <param name="Name">The encrypted device name.</param>
/// <param name="Capabilities">The flags advertised by the linked device.</param>
public sealed record RegistrationDeviceAttributesV2(bool FetchesMessages,
    int RegistrationId,
    int? PniRegistrationId,
    string? Name,
    IReadOnlyDictionary<string, bool>? Capabilities);

/// <summary>The identifier assigned to a device linked through the current Android API.</summary>
/// <param name="DeviceId">The new device identifier.</param>
public sealed record RegisteredLinkedDeviceV2(int DeviceId);

/// <summary>Verification session state reported by the current Android registration service.</summary>
/// <param name="Id">The opaque session identifier.</param>
/// <param name="NextSms">The remaining wait before requesting an SMS, in seconds.</param>
/// <param name="NextCall">The remaining wait before requesting a voice call, in seconds.</param>
/// <param name="NextVerificationAttempt">The remaining wait before submitting the code, in seconds.</param>
/// <param name="AllowedToRequestCode">Whether the service permits sending a verification code.</param>
/// <param name="RequestedInformation">The challenges required before the session can proceed.</param>
/// <param name="Verified">Whether the phone number is verified.</param>
public sealed record RegistrationSessionStateV2(string Id, long? NextSms, long? NextCall, long? NextVerificationAttempt,
    bool AllowedToRequestCode, IReadOnlyList<string>? RequestedInformation, bool Verified);

/// <summary>The current verification session state and its response timing.</summary>
/// <param name="Metadata">The state reported by the service.</param>
/// <param name="ReceivedAt">The local time when the response arrived.</param>
/// <param name="RetryAfterSeconds">The delay in seconds supplied with the response.</param>
public sealed record RegistrationSessionResponseV2(RegistrationSessionStateV2 Metadata, DateTimeOffset ReceivedAt,
    long? RetryAfterSeconds);

/// <summary>The match status of each candidate SVR2 credential.</summary>
public sealed class RegistrationSvr2CheckResponse
{
    internal RegistrationSvr2CheckResponse(Dictionary<string, string> matches)
    {
        Matches = new ReadOnlyDictionary<string, string>(matches);
        ValidCredential = BackupAuthCheckResponse.Read(matches, status => status, (credential, _) => credential).Match;
    }

    /// <summary>The original service statuses keyed by the raw credentials submitted for validation.</summary>
    public IReadOnlyDictionary<string, string> Matches { get; }

    /// <summary>The first matching credential, when the service found a valid candidate.</summary>
    public EnclaveAuth? ValidCredential { get; }
}

/// <summary>The second factors required to recover a registered account.</summary>
/// <param name="HasTotpKey">Whether an authenticator app is available.</param>
/// <param name="WebAuthnParameters">The passkey challenge, if available.</param>
public sealed record RegistrationMfaFailure(bool HasTotpKey,
    RegistrationWebAuthnParameters? WebAuthnParameters);

/// <summary>The server challenge for a registration passkey assertion.</summary>
/// <param name="Challenge">The relying party's binary challenge.</param>
/// <param name="TimeoutSeconds">The validity of the challenge in seconds.</param>
/// <param name="AllowedCredentialIds">The credential identifiers that may be used.</param>
public sealed record RegistrationWebAuthnParameters(byte[] Challenge,
    long TimeoutSeconds,
    IReadOnlyList<byte[]>? AllowedCredentialIds);

/// <summary>Reasons the current Android registration endpoints can reject a request.</summary>
public enum RegistrationV2Failure
{
    /// <summary>The server could not process the request.</summary>
    InvalidRequest,
    /// <summary>The session identifier or verification code was rejected.</summary>
    InvalidSession,
    /// <summary>The verification session is missing or expired.</summary>
    SessionNotFound,
    /// <summary>The challenge response could not be accepted.</summary>
    TokenRejected,
    /// <summary>The session state prevented the requested update.</summary>
    UpdateRejected,
    /// <summary>The code request or submission conflicted with the session state.</summary>
    SessionConflict,
    /// <summary>The service could not deliver a code on the requested transport.</summary>
    TransportUnavailable,
    /// <summary>An external verification provider failed.</summary>
    DeliveryFailed,
    /// <summary>The service rate limited the request.</summary>
    RateLimited,
    /// <summary>The purchase receipt could not be redeemed for registration.</summary>
    InvalidReceipt,
    /// <summary>The service could not find a verified registration session.</summary>
    UnverifiedSession,
    /// <summary>The recovery password could not authorize account recovery.</summary>
    IncorrectRecoveryPassword,
    /// <summary>The account can transfer its data from a previous device.</summary>
    DeviceTransferPossible,
    /// <summary>The account is protected by a registration lock.</summary>
    RegistrationLocked,
    /// <summary>A second factor is required to recover the account.</summary>
    TwoFactorRequired,
    /// <summary>The account requires a client that supports the post-quantum ratchet.</summary>
    PostQuantumRatchetRequired,
    /// <summary>The device verification code was rejected.</summary>
    InvalidLinkVerification,
    /// <summary>The linking device lacks a required capability.</summary>
    MissingDeviceCapability,
    /// <summary>The account has the maximum number of linked devices.</summary>
    DeviceLimitExceeded,
    /// <summary>The credential check was unauthorized.</summary>
    Unauthorized,
}

/// <summary>A current Android registration failure with the original service response and any returned state.</summary>
public sealed class RegistrationV2StatusException : ServiceStatusException
{
    private RegistrationV2StatusException(ChatResponse response, RegistrationV2Failure failure) : base(response) => Failure = failure;

    /// <summary>The endpoint's failure category.</summary>
    public RegistrationV2Failure Failure { get; }

    /// <summary>The session state returned with certain errors.</summary>
    public RegistrationSessionResponseV2? Session { get; private init; }

    /// <summary>The code delivery provider's failure.</summary>
    public VerificationCodeDeliveryFailure? DeliveryFailure { get; private init; }

    /// <summary>The account registration lock details.</summary>
    public RegistrationLockDetails? RegistrationLock { get; private init; }

    /// <summary>The second factor requirements returned by the service.</summary>
    public RegistrationMfaFailure? Mfa { get; private init; }

    internal static ServiceStatusException Create(ChatResponse response, RegistrationV2Operation operation, DateTimeOffset now)
    {
        if (operation == RegistrationV2Operation.CreateSession && PhoneNumberNormalizationException.TryCreate(response) is { } normalization)
            return normalization;

        RegistrationV2Failure? failure = (operation, response.StatusCode) switch
        {
            (RegistrationV2Operation.CreateSession or RegistrationV2Operation.RegisterAccount or RegistrationV2Operation.RegisterWithReceipt
                or RegistrationV2Operation.Link or RegistrationV2Operation.SvrCheck, 422) => RegistrationV2Failure.InvalidRequest,
            (RegistrationV2Operation.GetSession or RegistrationV2Operation.UpdateSession or RegistrationV2Operation.SvrCheck, 400) =>
                RegistrationV2Failure.InvalidRequest,
            (RegistrationV2Operation.GetSession, 422) => RegistrationV2Failure.InvalidSession,
            (RegistrationV2Operation.RequestCode or RegistrationV2Operation.VerifyCode, 400) => RegistrationV2Failure.InvalidSession,
            (RegistrationV2Operation.GetSession or RegistrationV2Operation.UpdateSession or RegistrationV2Operation.RequestCode
                or RegistrationV2Operation.VerifyCode, 404) => RegistrationV2Failure.SessionNotFound,
            (RegistrationV2Operation.UpdateSession, 403) => RegistrationV2Failure.TokenRejected,
            (RegistrationV2Operation.UpdateSession, 409) => RegistrationV2Failure.UpdateRejected,
            (RegistrationV2Operation.RequestCode or RegistrationV2Operation.VerifyCode, 409) => RegistrationV2Failure.SessionConflict,
            (RegistrationV2Operation.RequestCode, 418) => RegistrationV2Failure.TransportUnavailable,
            (RegistrationV2Operation.RequestCode, 440) => RegistrationV2Failure.DeliveryFailed,
            (RegistrationV2Operation.RegisterWithReceipt, 400) => RegistrationV2Failure.InvalidReceipt,
            (RegistrationV2Operation.RegisterAccount, 400) => RegistrationV2Failure.InvalidRequest,
            (RegistrationV2Operation.RegisterAccount or RegistrationV2Operation.RegisterWithReceipt, 401) => RegistrationV2Failure.UnverifiedSession,
            (RegistrationV2Operation.RegisterAccount or RegistrationV2Operation.RegisterWithReceipt, 403) => RegistrationV2Failure.IncorrectRecoveryPassword,
            (RegistrationV2Operation.RegisterAccount or RegistrationV2Operation.RegisterWithReceipt, 409) => RegistrationV2Failure.DeviceTransferPossible,
            (RegistrationV2Operation.RegisterAccount or RegistrationV2Operation.RegisterWithReceipt, 423) => RegistrationV2Failure.RegistrationLocked,
            (RegistrationV2Operation.RegisterAccount or RegistrationV2Operation.RegisterWithReceipt, 441) => RegistrationV2Failure.TwoFactorRequired,
            (RegistrationV2Operation.RegisterAccount or RegistrationV2Operation.RegisterWithReceipt, 499) => RegistrationV2Failure.PostQuantumRatchetRequired,
            (RegistrationV2Operation.SvrCheck, 401) => RegistrationV2Failure.Unauthorized,
            (RegistrationV2Operation.Link, 403) => RegistrationV2Failure.InvalidLinkVerification,
            (RegistrationV2Operation.Link, 409) => RegistrationV2Failure.MissingDeviceCapability,
            (RegistrationV2Operation.Link, 411) => RegistrationV2Failure.DeviceLimitExceeded,
            (not (RegistrationV2Operation.GetSession or RegistrationV2Operation.SvrCheck), 429) => RegistrationV2Failure.RateLimited,
            (RegistrationV2Operation.RestoreChoice, _) => RegistrationV2Failure.InvalidRequest,
            _ => null
        };
        if (failure is null)
            return new ServiceStatusException(response);

        var snapshot = new ServiceStatusException(response);
        bool hasSession = failure is RegistrationV2Failure.SessionConflict or RegistrationV2Failure.TransportUnavailable ||
            failure == RegistrationV2Failure.RateLimited &&
                operation is RegistrationV2Operation.UpdateSession or RegistrationV2Operation.RequestCode or RegistrationV2Operation.VerifyCode;
        return new RegistrationV2StatusException(response, failure.Value)
        {
            Session = hasSession ? new(ServiceResponseMapper.ReadJson<RegistrationSessionStateV2>(response.Body), now,
                snapshot.RetryAfterSeconds) : null,
            DeliveryFailure = failure == RegistrationV2Failure.DeliveryFailed
                ? ServiceResponseMapper.ReadJson<VerificationCodeDeliveryFailure>(response.Body) : null,
            RegistrationLock = failure == RegistrationV2Failure.RegistrationLocked
                ? ServiceResponseMapper.ReadJson<RegistrationLockDetails>(response.Body) : null,
            Mfa = failure == RegistrationV2Failure.TwoFactorRequired
                ? ServiceResponseMapper.ReadJson<RegistrationMfaFailure>(response.Body) : null
        };
    }
}

internal enum RegistrationV2Operation
{
    CreateSession,
    GetSession,
    UpdateSession,
    RequestCode,
    VerifyCode,
    RegisterAccount,
    RegisterWithReceipt,
    Link,
    SvrCheck,
    RestoreChoice
}
