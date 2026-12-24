// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/internal/push/
// CreateCallLinkAuthRequest.kt, CreateCallLinkAuthResponse.kt, DeviceInfoList.kt, DonationIntentResult.kt,
// GetCallingRelaysResponse.kt, GetUsernameFromLinkResponseBody.kt and RequestVerificationCodeResponse.java
// and api/messages/multidevice/DeviceInfo.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;
using LibSignal.Service.Messages;
using LibSignal.ZkGroup;

namespace LibSignal.Service;

/// <summary>The legacy JSON envelope for a blinded call-link credential request.</summary>
/// <param name="CreateCallLinkCredentialRequest">The padded base64 credential request.</param>
public sealed record CreateCallLinkAuthRequest(string CreateCallLinkCredentialRequest)
{
    /// <summary>Wraps a serialized call-link credential request.</summary>
    public static CreateCallLinkAuthRequest Create(CreateCallLinkCredentialRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        return new(Convert.ToBase64String(request.Serialize()));
    }
}

/// <summary>The legacy JSON envelope for an issued call-link credential.</summary>
/// <param name="Credential">The serialized credential encoded in base64.</param>
public sealed record CreateCallLinkAuthResponse(string Credential)
{
    /// <summary>Deserializes the blinded credential response.</summary>
    public CreateCallLinkCredentialResponse DecodeCredential() =>
        CreateCallLinkCredentialResponse.Deserialize(ServiceResponseMapper.DecodeBase64(Credential));
}

/// <summary>A device in the legacy JSON list returned by the device service.</summary>
/// <param name="Id">The assigned device identifier.</param>
/// <param name="Name">The encrypted name, when supplied.</param>
/// <param name="LastSeen">The timestamp of the last device activity.</param>
/// <param name="RegistrationId">The device registration identifier.</param>
/// <param name="CreatedAtCiphertext">The encrypted creation timestamp, when supplied.</param>
public sealed record DeviceInfo(int Id = 0, string? Name = null, long LastSeen = 0, int RegistrationId = 0,
    string? CreatedAtCiphertext = null);

/// <summary>The legacy JSON response for a list of linked devices.</summary>
public sealed class DeviceInfoList
{
    /// <summary>The linked devices known to the service.</summary>
    public IReadOnlyList<DeviceInfo> Devices { get; init; } = [];
}

/// <summary>The JSON payment processor response to a legacy donation intent request.</summary>
/// <param name="Id">The payment intent identifier.</param>
/// <param name="ClientSecret">The payment processor's client secret.</param>
public sealed record DonationIntentResult(string Id, [property: JsonPropertyName("client_secret")] string ClientSecret)
{
    /// <summary>Returns a description without the payment secret.</summary>
    public override string ToString() => nameof(DonationIntentResult);
}

/// <summary>The legacy response carrying TURN relays.</summary>
/// <param name="Relays">The available relays and their credentials.</param>
public sealed record GetCallingRelaysResponse(IReadOnlyList<TurnServerInfo>? Relays);

/// <summary>The legacy JSON response for a lookup by username link.</summary>
/// <param name="UsernameLinkEncryptedValue">The encoded encrypted link payload.</param>
public sealed record GetUsernameFromLinkResponseBody(string UsernameLinkEncryptedValue);

/// <summary>The legacy result of a verification code request using a push token.</summary>
/// <param name="FcmToken">The push token associated with the verification request, when supplied.</param>
public sealed record RequestVerificationCodeResponse(string? FcmToken)
{
    /// <summary>Returns a description without the push token.</summary>
    public override string ToString() => nameof(RequestVerificationCodeResponse);
}
