// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/api/registration.rs and rust/net/chat/src/ws/registration/error.rs (libsignal v0.110.0).

#nullable enable

using System.IO;
using System.Net.Http;
using System.Text.Json;

namespace LibSignal.Net;

/// <summary>Failures defined by the registration endpoint handling the request.</summary>
public enum RegistrationError
{
    /// <summary>The server rejected an update to a verification session.</summary>
    UpdateRejected,
    /// <summary>The verification session no longer exists.</summary>
    SessionNotFound,
    /// <summary>The verification session identifier was malformed.</summary>
    InvalidSessionId,
    /// <summary>The session is currently unable to request or accept a verification code.</summary>
    NotReadyForVerification,
    /// <summary>The server failed to send the verification code.</summary>
    SendFailed,
    /// <summary>The code could not be delivered for the reason supplied by the server.</summary>
    CodeNotDeliverable,
    /// <summary>The server could not parse the supplied SVR2 credentials.</summary>
    CredentialsCouldNotBeParsed,
    /// <summary>The server rejected the account registration request.</summary>
    RequestRejected,
    /// <summary>The registration endpoint rejected a session credential.</summary>
    InvalidSession,
    /// <summary>The registration endpoint rejected a receipt credential.</summary>
    InvalidReceipt,
    /// <summary>The registration recovery password failed verification.</summary>
    RecoveryVerificationFailed,
    /// <summary>The server can transfer from an existing device and the request did not skip transfer.</summary>
    DeviceTransferPossible,
    /// <summary>The account is protected by registration lock.</summary>
    RegistrationLock,
    /// <summary>The server requires a one-time password to proceed.</summary>
    OneTimePasswordRequired,
}

/// <summary>The server's verification code delivery failure.</summary>
/// <param name="Reason">The server's reason for failing to deliver the code.</param>
/// <param name="PermanentFailure">Whether subsequent attempts will also fail.</param>
public sealed record VerificationCodeDeliveryFailure(string Reason, bool PermanentFailure);

/// <summary>The server's registration lock details.</summary>
/// <param name="TimeRemainingMilliseconds">The remaining registration lock duration in milliseconds.</param>
/// <param name="Svr2Credentials">The server-supplied SVR2 credentials, if available.</param>
public sealed record RegistrationLockInfo(ulong TimeRemainingMilliseconds, EnclaveAuth? Svr2Credentials);

internal static class RegistrationErrors
{
    internal static RegistrationException ForSvr2Credentials(ChatResponse response) =>
        new(response, null, response.StatusCode == 422 ? RegistrationError.CredentialsCouldNotBeParsed : null);

    internal static RegistrationException ForSession(ChatResponse response, RegistrationSession? recovered, HttpMethod method,
        bool verificationCode)
    {
        int status = response.StatusCode;
        if (verificationCode && method == HttpMethod.Post && status == 440 &&
            ReadCodeDeliveryFailure(response) is { } failure)
            return new RegistrationException(response, recovered, RegistrationError.CodeNotDeliverable, delivery: failure);

        RegistrationError? specific = status switch
        {
            403 when method == HttpMethod.Patch => RegistrationError.UpdateRejected,
            400 when verificationCode || method == HttpMethod.Get => RegistrationError.InvalidSessionId,
            404 when verificationCode || method == HttpMethod.Get => RegistrationError.SessionNotFound,
            409 when verificationCode => RegistrationError.NotReadyForVerification,
            418 when verificationCode && method == HttpMethod.Post => RegistrationError.SendFailed,
            _ => null,
        };
        return new RegistrationException(response, recovered, specific);
    }

    internal static RegistrationException ForAccount(ChatResponse response, string methodField)
    {
        if (response.StatusCode == 423 && ReadRegistrationLock(response) is { } details)
            return new RegistrationException(response, null, RegistrationError.RegistrationLock, registrationLock: details);
        RegistrationError? specific = response.StatusCode switch
        {
            400 => RegistrationError.RequestRejected,
            401 when methodField == "sessionId" => RegistrationError.InvalidSession,
            401 when methodField == "receiptCredentialPresentation" => RegistrationError.InvalidReceipt,
            403 => RegistrationError.RecoveryVerificationFailed,
            409 => RegistrationError.DeviceTransferPossible,
            441 => RegistrationError.OneTimePasswordRequired,
            _ => null,
        };
        return new RegistrationException(response, null, specific);
    }

    private static VerificationCodeDeliveryFailure? ReadCodeDeliveryFailure(ChatResponse response)
    {
        try
        {
            using JsonDocument document = ChatConnection.ParseJsonBody(response);
            JsonElement body = document.RootElement;
            if (body.ValueKind != JsonValueKind.Object)
                return null;
            if (body.TryGetProperty("reason", out var reason) && reason.ValueKind != JsonValueKind.String ||
                body.TryGetProperty("permanentFailure", out var permanent) &&
                permanent.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
                return null;
            return new VerificationCodeDeliveryFailure(
                reason.ValueKind == JsonValueKind.String ? reason.GetString()! : "", permanent.ValueKind == JsonValueKind.True);
        }
        catch (InvalidDataException)
        {
            return null;
        }
    }

    private static RegistrationLockInfo? ReadRegistrationLock(ChatResponse response)
    {
        try
        {
            using JsonDocument document = ChatConnection.ParseJsonBody(response);
            JsonElement body = document.RootElement;
            if (body.ValueKind != JsonValueKind.Object || !body.TryGetProperty("timeRemaining", out var time) ||
                time.ValueKind != JsonValueKind.Number || !time.TryGetUInt64(out ulong milliseconds))
                return null;

            if (!body.TryGetProperty("svr2Credentials", out var svr2) || svr2.ValueKind == JsonValueKind.Null)
                return new RegistrationLockInfo(milliseconds, null);
            if (svr2.ValueKind != JsonValueKind.Object ||
                !svr2.TryGetProperty("username", out var user) || user.ValueKind != JsonValueKind.String ||
                !svr2.TryGetProperty("password", out var password) || password.ValueKind != JsonValueKind.String)
                return null;
            return new RegistrationLockInfo(milliseconds, new EnclaveAuth(user.GetString()!, password.GetString()!));
        }
        catch (InvalidDataException)
        {
            return null;
        }
    }
}
