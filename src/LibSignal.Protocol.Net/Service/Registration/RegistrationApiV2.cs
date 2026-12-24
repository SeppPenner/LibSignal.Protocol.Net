// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/network/src/main/java/org/signal/network/api/RegistrationApiV2.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Service.Account;
using LibSignal.Service.Svr;
using LibSignal.ZkGroup;

namespace LibSignal.Service.Registration;

/// <summary>Registers Signal accounts and linked devices through Android's current HTTPS registration API.</summary>
public sealed class RegistrationApiV2(PushServiceSocket socket, TimeProvider? timeProvider = null)
{
    private const string SessionPath = "/v1/verification/session";
    private static readonly JsonSerializerOptions IncludeNulls = new(ServiceResponseMapper.JsonOptions)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.Never
    };

    /// <summary>Starts an unauthenticated verification session for a phone number.</summary>
    public Task<RegistrationSessionResponseV2> CreateSessionAsync(E164 number, string? pushToken = null,
        string? mcc = null, string? mnc = null, CancellationToken cancellationToken = default) =>
        SessionAsync(HttpMethod.Post, SessionPath, new
        {
            number = number.ToString(),
            pushToken,
            pushTokenType = pushToken is null ? null : "fcm",
            mcc,
            mnc
        }, null, RegistrationV2Operation.CreateSession, cancellationToken);

    /// <summary>Gets the current state of a verification session.</summary>
    public Task<RegistrationSessionResponseV2> GetSessionAsync(string sessionId, CancellationToken cancellationToken = default) =>
        SessionAsync(HttpMethod.Get, PathFor(sessionId), null, null, RegistrationV2Operation.GetSession, cancellationToken);

    /// <summary>Updates the session's captcha, push challenge, push token or cellular network information.</summary>
    public Task<RegistrationSessionResponseV2> UpdateSessionAsync(string sessionId, string? pushToken = null,
        string? captcha = null, string? pushChallenge = null, string? mcc = null, string? mnc = null,
        CancellationToken cancellationToken = default) =>
        SessionAsync(HttpMethod.Patch, PathFor(sessionId), new
        {
            captcha,
            pushToken,
            pushTokenType = pushToken is null ? null : "fcm",
            pushChallenge,
            mcc,
            mnc
        }, null, RegistrationV2Operation.UpdateSession, cancellationToken);

    /// <summary>Requests a verification code on the selected transport.</summary>
    public Task<RegistrationSessionResponseV2> RequestCodeAsync(string sessionId, VerificationTransport transport,
        bool smsRetrieverSupported = false, string? acceptLanguage = null, CancellationToken cancellationToken = default)
    {
        string mode = transport switch
        {
            VerificationTransport.Sms => "sms",
            VerificationTransport.Voice => "voice",
            _ => throw new ArgumentOutOfRangeException(nameof(transport))
        };
        return SessionAsync(HttpMethod.Post, PathFor(sessionId) + "/code",
            new { transport = mode, client = smsRetrieverSupported ? "android-2021-03" : "android" },
            acceptLanguage, RegistrationV2Operation.RequestCode, cancellationToken);
    }

    /// <summary>Submits the verification code for a registration session.</summary>
    public Task<RegistrationSessionResponseV2> VerifyCodeAsync(string sessionId, string code,
        CancellationToken cancellationToken = default) =>
        SessionAsync(HttpMethod.Put, PathFor(sessionId) + "/code", new { code }, null,
            RegistrationV2Operation.VerifyCode, cancellationToken);

    /// <summary>Registers or recovers an account using the selected proof and device key material.</summary>
    public async Task<RegisteredAccountV2> RegisterAccountAsync(RegisterAccountV2Request request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        bool hasReceipt = request.Receipt is not null;
        bool phoneNumberless = hasReceipt || request.RecoverAci is not null;
        int proofCount = (request.SessionId is null ? 0 : 1) + (request.RecoveryPassword is null ? 0 : 1) + (hasReceipt ? 1 : 0);
        if (proofCount != 1)
            throw new ArgumentException("Supply exactly one session ID, recovery password or receipt presentation.", nameof(request));
        if (request.RecoverAci is not null && request.RecoveryPassword is null)
            throw new ArgumentException("Recovery by ACI requires a recovery password.", nameof(request));
        if (request.Totp is not null && request.WebAuthnResponse is not null)
            throw new ArgumentException("Supply at most one second factor.", nameof(request));
        if (phoneNumberless == (request.Number is not null) || phoneNumberless == request.Attributes.DiscoverableByPhoneNumber.HasValue)
            throw new ArgumentException("The number and discoverability must agree with the registration method.", nameof(request));

        bool needsPni = !phoneNumberless || request.RecoverAci is not null;
        if (needsPni != (request.PniKeys is not null) || needsPni != request.Attributes.PniRegistrationId.HasValue)
            throw new ArgumentException("The PNI key material must agree with the registration method.", nameof(request));

        var pni = request.PniKeys;
        var body = new
        {
            request.SessionId,
            request.RecoveryPassword,
            receiptCredentialPresentation = request.Receipt is { } receipt ? Convert.ToBase64String(receipt.Serialize()) : null,
            request.Totp,
            request.WebAuthnResponse,
            accountAttributes = request.Attributes,
            aciIdentityKey = EncodeKey(request.AciKeys.IdentityKey.Span),
            pniIdentityKey = pni is null ? null : EncodeKey(pni.IdentityKey.Span),
            aciSignedPreKey = ToWire(request.AciKeys.SignedPreKey),
            pniSignedPreKey = pni is null ? null : ToWire(pni.SignedPreKey),
            aciPqLastResortPreKey = ToWire(request.AciKeys.LastResortPreKey),
            pniPqLastResortPreKey = pni is null ? null : ToWire(pni.LastResortPreKey),
            gcmToken = request.Attributes.FetchesMessages || request.FcmToken is null ? null : PushToken(request.FcmToken),
            request.SkipDeviceTransfer,
            requireAtomic = true
        };
        string username = request.Number?.ToString() ?? request.RecoverAci?.ToString() ?? "no_number";
        ChatResponse response = await SendAsync(HttpMethod.Post, "/v1/registration", body, Authorization(username, request.Password),
            omitNulls: phoneNumberless, cancellationToken).ConfigureAwait(false);
        EnsureSuccess(response, hasReceipt ? RegistrationV2Operation.RegisterWithReceipt : RegistrationV2Operation.RegisterAccount);
        return ServiceResponseMapper.ReadJson<RegisteredAccountV2>(response.Body);
    }

    /// <summary>Registers a secondary device, including for accounts that have no phone-number identity.</summary>
    public async Task<RegisteredLinkedDeviceV2> RegisterLinkedDeviceAsync(Aci aci, string password, string verificationCode,
        RegistrationDeviceAttributesV2 attributes, RegistrationPreKeyCollection aciKeys, RegistrationPreKeyCollection? pniKeys = null,
        string? fcmToken = null, CancellationToken cancellationToken = default)
    {
        var body = new
        {
            verificationCode,
            accountAttributes = attributes,
            aciSignedPreKey = ToWire(aciKeys.SignedPreKey),
            pniSignedPreKey = pniKeys is null ? null : ToWire(pniKeys.SignedPreKey),
            aciPqLastResortPreKey = ToWire(aciKeys.LastResortPreKey),
            pniPqLastResortPreKey = pniKeys is null ? null : ToWire(pniKeys.LastResortPreKey),
            gcmToken = fcmToken is null ? null : PushToken(fcmToken)
        };
        ChatResponse response = await SendAsync(HttpMethod.Put, "/v1/devices/link", body, Authorization(aci.ToString(), password),
            omitNulls: true, cancellationToken).ConfigureAwait(false);
        EnsureSuccess(response, RegistrationV2Operation.Link);
        return ServiceResponseMapper.ReadJson<RegisteredLinkedDeviceV2>(response.Body);
    }

    /// <summary>Validates candidate SVR2 credentials without account authentication.</summary>
    public async Task<RegistrationSvr2CheckResponse> CheckSvr2CredentialsAsync(E164 number,
        IReadOnlyList<EnclaveAuth> credentials, CancellationToken cancellationToken = default)
    {
        var body = new BackupAuthCheckRequest(number.ToString(), credentials.Select(item => $"{item.Username}:{item.Password}").ToArray());
        var response = await SendAsync(HttpMethod.Post, "/v2/svr/auth/check", body, null, omitNulls: false, cancellationToken)
            .ConfigureAwait(false);
        EnsureSuccess(response, RegistrationV2Operation.SvrCheck);
        var matches = ServiceResponseMapper.ReadJson<BackupAuthMatches<string>>(response.Body).Matches ??
            throw new MalformedServiceResponseException("The credential check response is missing its matches.");
        return new RegistrationSvr2CheckResponse(matches);
    }

    /// <summary>Publishes the selected restore method using only the opaque restore token.</summary>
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
        var response = await SendAsync(HttpMethod.Put, "/v1/devices/restore_account/" + PushServiceSocket.FormEncode(token),
            new { method = value }, null, omitNulls: false, cancellationToken).ConfigureAwait(false);
        EnsureSuccess(response, RegistrationV2Operation.RestoreChoice);
    }

    private async Task<RegistrationSessionResponseV2> SessionAsync(HttpMethod method, string path, object? body,
        string? language, RegistrationV2Operation operation, CancellationToken token)
    {
        var headers = language is null ? null : new Dictionary<string, string> { ["Accept-Language"] = language };
        ChatResponse response = await SendAsync(method, path, body, headers, omitNulls: false, token).ConfigureAwait(false);
        EnsureSuccess(response, operation);
        var snapshot = new ServiceStatusException(response);
        RegistrationSessionStateV2 metadata = ServiceResponseMapper.ReadJson<RegistrationSessionStateV2>(response.Body);
        if (string.IsNullOrEmpty(metadata.Id))
            throw new MalformedServiceResponseException("The registration response is missing its session identifier.");
        return new(metadata, (timeProvider ?? TimeProvider.System).GetUtcNow(), snapshot.RetryAfterSeconds);
    }

    private void EnsureSuccess(ChatResponse response, RegistrationV2Operation operation)
    {
        if (response.StatusCode is < 200 or >= 300)
            throw RegistrationV2StatusException.Create(response, operation, (timeProvider ?? TimeProvider.System).GetUtcNow());
    }

    private Task<ChatResponse> SendAsync(HttpMethod method, string path, object? body, IReadOnlyDictionary<string, string>? headers,
        bool omitNulls, CancellationToken token)
    {
        ByteArrayContent? content = body is null ? null : new ByteArrayContent(
            JsonSerializer.SerializeToUtf8Bytes(body, omitNulls ? ServiceResponseMapper.JsonOptions : IncludeNulls));
        if (content is not null)
            content.Headers.ContentType = new("application/json");
        return socket.RequestAsync(method, path, content, headers, authenticate: false, cancellationToken: token);
    }

    private static Dictionary<string, string> Authorization(string username, string password) =>
        new() { ["Authorization"] = SignalCredentials.BasicAuthorization(username, password) };

    private static string PathFor(string id) => SessionPath + '/' + Uri.EscapeDataString(id);

    private static string EncodeKey(ReadOnlySpan<byte> key) => Convert.ToBase64String(key).TrimEnd('=');

    private static object ToWire(RegistrationPreKey key) => new
    {
        keyId = key.KeyId,
        publicKey = Convert.ToBase64String(key.PublicKey.Span),
        signature = Convert.ToBase64String(key.Signature.Span)
    };

    private static object PushToken(string token) => new { gcmRegistrationId = token, webSocketChannel = true };
}
