// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/registration/RegistrationApi.kt,
// RestoreMethodBody.kt, api/provisioning/RestoreMethod.kt, api/account/DeviceAttributes.kt and
// internal/push/PushServiceSocket.java, RegisterAsSecondaryDeviceRequest.kt, RegistrationSessionRequestBody.kt,
// RegistrationSessionMetadataResponse.kt, VerificationSessionMetadataRequestBody.kt and UpdateVerificationSessionRequestBody.kt
// (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Net.Http;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Service.Account;

namespace LibSignal.Service.Registration;

/// <summary>The verification session state and the time it was received.</summary>
/// <param name="Metadata">The state returned by the service.</param>
/// <param name="ReceivedAt">The local time when the response was received.</param>
/// <param name="RetryAfterSeconds">The delay indicated by the service, in seconds.</param>
public sealed record RegistrationSessionMetadataResponse(RegistrationSessionMetadata Metadata, DateTimeOffset ReceivedAt,
    long? RetryAfterSeconds);

/// <summary>Server state for an account verification session.</summary>
/// <param name="Id">The opaque session identifier.</param>
/// <param name="NextSms">The delay until another SMS can be requested, in seconds.</param>
/// <param name="NextCall">The delay until another voice verification can be requested, in seconds.</param>
/// <param name="NextVerificationAttempt">The delay until another code submission, in seconds.</param>
/// <param name="AllowedToRequestCode">Whether the user can request a code.</param>
/// <param name="RequestedInformation">Information the service requires before continuing.</param>
/// <param name="Verified">Whether the service has verified the session.</param>
public sealed record RegistrationSessionMetadata(string Id, int? NextSms, int? NextCall, int? NextVerificationAttempt,
    bool AllowedToRequestCode, IReadOnlyList<string>? RequestedInformation, bool Verified);

/// <summary>The restore method selected on the registering device.</summary>
public enum RestoreMethod
{
    /// <summary>Restore a remote backup.</summary>
    RemoteBackup,
    /// <summary>Restore a local backup.</summary>
    LocalBackup,
    /// <summary>Transfer directly from another device.</summary>
    DeviceTransfer,
    /// <summary>Decline restoration.</summary>
    Decline
}

/// <summary>Installs the public keys needed to register one device identity.</summary>
/// <param name="IdentityKey">The typed public identity key.</param>
/// <param name="SignedPreKey">The signed Curve25519 prekey.</param>
/// <param name="LastResortPreKey">The signed post-quantum last-resort prekey.</param>
public sealed record RegistrationPreKeyCollection(ReadOnlyMemory<byte> IdentityKey, RegistrationPreKey SignedPreKey,
    RegistrationPreKey LastResortPreKey);

/// <summary>The attributes submitted when claiming a linked device.</summary>
/// <param name="FetchesMessages">Whether the device polls for messages.</param>
/// <param name="RegistrationId">The ACI registration identifier.</param>
/// <param name="PniRegistrationId">The PNI registration identifier.</param>
/// <param name="Name">The encrypted device name.</param>
/// <param name="Capabilities">The device's capability flags.</param>
public sealed record DeviceAttributes(bool FetchesMessages, uint RegistrationId, uint PniRegistrationId,
    string? Name, IReadOnlyDictionary<string, bool>? Capabilities);

/// <summary>The assigned identifiers from linking a device.</summary>
/// <param name="Aci">The account identifier.</param>
/// <param name="Pni">The phone-number identifier.</param>
/// <param name="DeviceId">The ID assigned to the new device.</param>
public sealed record LinkedDeviceRegistration([property: JsonPropertyName("uuid")] Guid Aci, Guid Pni,
    [property: JsonNumberHandling(JsonNumberHandling.AllowReadingFromString)] int DeviceId);

/// <summary>Uses the Android HTTPS registration and device-link endpoints.</summary>
public sealed class RegistrationApi(PushServiceSocket socket, TimeProvider? timeProvider = null)
{
    private const string Session = "/v1/verification/session";
    private readonly TimeProvider clock = timeProvider ?? TimeProvider.System;

    /// <summary>Creates a phone-number verification session.</summary>
    public Task<RegistrationSessionMetadataResponse> CreateSessionAsync(E164 number, string? pushToken = null,
        string? mcc = null, string? mnc = null, CancellationToken cancellationToken = default) =>
        SessionAsync(HttpMethod.Post, Session, new
        {
            number = number.ToString(),
            pushToken,
            pushTokenType = pushToken is null ? null : "fcm",
            mcc,
            mnc
        }, null, cancellationToken);

    /// <summary>Fetches the current state of a session.</summary>
    public Task<RegistrationSessionMetadataResponse> GetSessionAsync(string sessionId, CancellationToken cancellationToken = default) =>
        SessionAsync(HttpMethod.Get, PathFor(sessionId), null, null, cancellationToken);

    /// <summary>Updates the session's push token, captcha or push challenge response.</summary>
    public Task<RegistrationSessionMetadataResponse> UpdateSessionAsync(string sessionId, string? pushToken = null,
        string? captcha = null, string? pushChallenge = null, string? mcc = null, string? mnc = null,
        CancellationToken cancellationToken = default) =>
        SessionAsync(HttpMethod.Patch, PathFor(sessionId), new
        {
            pushToken,
            pushTokenType = pushToken is null ? null : "fcm",
            captcha,
            pushChallenge,
            mcc,
            mnc
        }, null, cancellationToken);

    /// <summary>Requests a code through SMS or a voice call.</summary>
    public Task<RegistrationSessionMetadataResponse> RequestCodeAsync(string sessionId, VerificationTransport transport,
        bool smsRetrieverSupported = false, string? acceptedLanguage = null, CancellationToken cancellationToken = default)
    {
        string mode = transport switch
        {
            VerificationTransport.Sms => "sms",
            VerificationTransport.Voice => "voice",
            _ => throw new ArgumentOutOfRangeException(nameof(transport))
        };
        var body = new { transport = mode, client = smsRetrieverSupported ? "android-2021-03" : "android" };
        return SessionAsync(HttpMethod.Post, PathFor(sessionId) + "/code", body, acceptedLanguage, cancellationToken, verificationCode: true);
    }

    /// <summary>Submits the verification code received by the user.</summary>
    public Task<RegistrationSessionMetadataResponse> VerifyCodeAsync(string sessionId, string code,
        CancellationToken cancellationToken = default) =>
        SessionAsync(HttpMethod.Put, PathFor(sessionId) + "/code", new { code }, null, cancellationToken, verificationCode: true);

    /// <summary>Registers an account using a verified session or recovery password and installs both identities' keys.</summary>
    public async Task<VerifyAccountResponse> RegisterAccountAsync(string? sessionId, string? recoveryPassword,
        AccountAttributes attributes, RegistrationPreKeyCollection aci, RegistrationPreKeyCollection pni,
        string? fcmToken = null, bool skipDeviceTransfer = false, CancellationToken cancellationToken = default)
    {
        if ((sessionId is null) == (recoveryPassword is null))
            throw new ArgumentException("Supply exactly one session ID or recovery password.");
        if (!attributes.FetchesMessages && fcmToken is null)
            throw new ArgumentException("A push token is required when the device does not poll.", nameof(fcmToken));

        var body = new
        {
            sessionId,
            recoveryPassword,
            accountAttributes = attributes,
            aciIdentityKey = Encode(aci.IdentityKey.Span),
            pniIdentityKey = Encode(pni.IdentityKey.Span),
            aciSignedPreKey = ToWire(aci.SignedPreKey),
            pniSignedPreKey = ToWire(pni.SignedPreKey),
            aciPqLastResortPreKey = ToWire(aci.LastResortPreKey),
            pniPqLastResortPreKey = ToWire(pni.LastResortPreKey),
            gcmToken = attributes.FetchesMessages ? null : new { gcmRegistrationId = fcmToken, webSocketChannel = true },
            skipDeviceTransfer,
            requireAtomic = true
        };
        ChatResponse response = await socket.RequestAsync(HttpMethod.Post, "/v1/registration",
            PushServiceSocket.JsonContent(body), cancellationToken: cancellationToken).ConfigureAwait(false);
        if (response.StatusCode != 200)
            throw RegistrationStatusException.ForAccount(response, clock.GetUtcNow());
        return ServiceResponseMapper.ReadJson<VerifyAccountResponse>(response.Body);
    }

    /// <summary>Registers the linked device with the verification code from its provisioning message.</summary>
    public async Task<LinkedDeviceRegistration> RegisterLinkedDeviceAsync(string verificationCode, DeviceAttributes attributes,
        RegistrationPreKeyCollection aci, RegistrationPreKeyCollection pni, string? fcmToken = null,
        CancellationToken cancellationToken = default)
    {
        var body = new
        {
            verificationCode,
            accountAttributes = attributes,
            aciSignedPreKey = ToWire(aci.SignedPreKey),
            pniSignedPreKey = ToWire(pni.SignedPreKey),
            aciPqLastResortPreKey = ToWire(aci.LastResortPreKey),
            pniPqLastResortPreKey = ToWire(pni.LastResortPreKey),
            gcmToken = fcmToken is null ? null : new { gcmRegistrationId = fcmToken, webSocketChannel = true }
        };
        ChatResponse response = await socket.RequestAsync(HttpMethod.Put, "/v1/devices/link", PushServiceSocket.JsonContent(body),
            cancellationToken: cancellationToken).ConfigureAwait(false);
        return ServiceResponseMapper.ReadJson<LinkedDeviceRegistration>(ServiceResponseMapper.EnsureStatus(response, 200).Body);
    }

    /// <summary>Notifies the source device which restore method the user selected.</summary>
    public async Task SetRestoreMethodAsync(string token, RestoreMethod method, CancellationToken cancellationToken = default)
    {
        string value = method switch
        {
            RestoreMethod.RemoteBackup => "REMOTE_BACKUP",
            RestoreMethod.LocalBackup => "LOCAL_BACKUP",
            RestoreMethod.DeviceTransfer => "DEVICE_TRANSFER",
            RestoreMethod.Decline => "DECLINE",
            _ => throw new ArgumentOutOfRangeException(nameof(method))
        };
        var response = await socket.RequestAsync(HttpMethod.Put, "/v1/devices/restore_account/" + Uri.EscapeDataString(token),
            PushServiceSocket.JsonContent(new { method = value }), cancellationToken: cancellationToken).ConfigureAwait(false);
        ServiceResponseMapper.EnsureStatus(response);
    }

    /// <summary>Checks candidate SVR2 credentials before registration.</summary>
    public Task<Dictionary<string, string>> CheckSvr2CredentialsAsync(E164? number, IReadOnlyList<string> tokens,
        CancellationToken cancellationToken = default) =>
        CheckCredentialsAsync<string>("/v2/svr/auth/check", number, tokens, cancellationToken);

    /// <summary>Checks candidate legacy SVR3 credentials and returns each result and its share set.</summary>
    public Task<Dictionary<string, JsonElement>> CheckSvr3CredentialsAsync(E164? number, IReadOnlyList<string> tokens,
        CancellationToken cancellationToken = default) =>
        CheckCredentialsAsync<JsonElement>("/v3/backup/auth/check", number, tokens, cancellationToken);

    private async Task<Dictionary<string, T>> CheckCredentialsAsync<T>(string path, E164? number, IReadOnlyList<string> tokens,
        CancellationToken token)
    {
        var response = await socket.RequestAsync(HttpMethod.Post, path,
            PushServiceSocket.JsonContent(new { number = number?.ToString(), tokens }), cancellationToken: token).ConfigureAwait(false);
        var body = ServiceResponseMapper.ReadJson<CredentialMatches<T>>(ServiceResponseMapper.EnsureStatus(response, 200).Body);
        return body.Matches ?? throw new MalformedServiceResponseException("Missing credential matches.");
    }

    private async Task<RegistrationSessionMetadataResponse> SessionAsync(HttpMethod method, string path, object? body,
        string? language, CancellationToken token, bool verificationCode = false)
    {
        var headers = language is null ? null : new Dictionary<string, string> { ["Accept-Language"] = language };
        ChatResponse response = await socket.RequestAsync(method, path, body is null ? null : PushServiceSocket.JsonContent(body),
            headers, cancellationToken: token).ConfigureAwait(false);
        DateTimeOffset received = clock.GetUtcNow();
        if (response.StatusCode != 200)
            throw RegistrationStatusException.ForSession(response, method, verificationCode, received);
        var metadata = ServiceResponseMapper.ReadJson<RegistrationSessionMetadata>(response.Body);
        if (string.IsNullOrEmpty(metadata.Id))
            throw new MalformedServiceResponseException("The registration response is missing its session identifier.");
        ulong? retry = ChatConnection.ReadNumericHeader(response.Headers, "Retry-After");
        return new(metadata, received, retry <= long.MaxValue ? (long?)retry : null);
    }

    private static string PathFor(string id) => Session + '/' + Uri.EscapeDataString(id);

    private static string Encode(ReadOnlySpan<byte> key) => Convert.ToBase64String(key).TrimEnd('=');

    private static object ToWire(RegistrationPreKey key) => new
    {
        keyId = key.KeyId,
        publicKey = Encode(key.PublicKey.Span),
        signature = Encode(key.Signature.Span)
    };

    private sealed record CredentialMatches<T>(Dictionary<string, T>? Matches);
}
