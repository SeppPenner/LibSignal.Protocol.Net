// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/account/AccountApi.kt,
// AccountAttributes.kt and internal/push/WhoAmIResponse.kt, VerifyAccountResponse.kt,
// ConfirmUsernameRequest.kt and ConfirmUsernameResponse.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.AccountKeys;
using LibSignal.Net;
using SignalWebSocket = LibSignal.Service.WebSocket.SignalWebSocket;
using LibSignal.Usernames;

namespace LibSignal.Service.Account;

/// <summary>Account attributes sent during account creation or update.</summary>
/// <param name="RegistrationId">The ACI registration ID.</param>
/// <param name="PniRegistrationId">The PNI registration ID.</param>
/// <param name="FetchesMessages">Whether this device polls for messages.</param>
/// <param name="DiscoverableByPhoneNumber">Whether others can discover this account by number.</param>
/// <param name="UnidentifiedAccessKey">The account's optional sealed sender access key.</param>
/// <param name="UnrestrictedUnidentifiedAccess">Whether the account permits unrestricted sealed sender.</param>
/// <param name="Capabilities">The advertised device capability flags.</param>
/// <param name="RegistrationLock">The optional registration lock secret.</param>
/// <param name="RecoveryPassword">The optional registration recovery password.</param>
/// <param name="Name">The optional encrypted device name.</param>
/// <param name="SignalingKey">The optional legacy signaling key.</param>
/// <param name="Voice">Whether the device supports voice calls.</param>
/// <param name="Video">Whether the device supports video calls.</param>
public sealed record AccountAttributes(int RegistrationId, int PniRegistrationId, bool FetchesMessages,
    bool DiscoverableByPhoneNumber, byte[]? UnidentifiedAccessKey, bool UnrestrictedUnidentifiedAccess,
    IReadOnlyDictionary<string, bool>? Capabilities = null, string? RegistrationLock = null, string? RecoveryPassword = null,
    string? Name = null, string? SignalingKey = null, bool Voice = true, bool Video = true)
{
    /// <summary>Summarizes the registration identifier without including account secrets.</summary>
    public override string ToString() => $"AccountAttributes {{ RegistrationId = {RegistrationId} }}";
}

/// <summary>The account identity information and entitlements reported by the chat service.</summary>
/// <param name="Aci">The account identifier.</param>
/// <param name="Pni">The phone-number identifier.</param>
/// <param name="Number">The account's E.164 phone number.</param>
/// <param name="UsernameHash">The optional reserved username hash.</param>
/// <param name="Entitlements">Optional backup and badge entitlements.</param>
public sealed record WhoAmIResponse([property: JsonPropertyName("uuid")] Guid? Aci, Guid? Pni,
    string? Number, string? UsernameHash, JsonElement? Entitlements);

/// <summary>The identity state returned after successful registration or a number change.</summary>
/// <param name="Aci">The account identifier.</param>
/// <param name="Pni">The phone-number identifier.</param>
/// <param name="StorageCapable">Whether the storage service can be used.</param>
/// <param name="Number">The registered number.</param>
/// <param name="Reregistration">Whether the number was previously registered.</param>
public sealed record VerifyAccountResponse([property: JsonPropertyName("uuid")] Guid? Aci, Guid? Pni,
    bool StorageCapable, string? Number, bool Reregistration);

/// <summary>Manages the authenticated Signal account over the chat WebSocket and gRPC APIs.</summary>
public sealed class AccountApi(SignalWebSocket authenticated, SignalGrpcClient grpc)
{
    /// <summary>Reads the account identifiers and entitlements.</summary>
    public Task<WhoAmIResponse> WhoAmIAsync(CancellationToken cancellationToken = default) =>
        authenticated.RequestJsonAsync<WhoAmIResponse>(HttpMethod.Get, "/v1/accounts/whoami", cancellationToken: cancellationToken);

    /// <summary>Updates the account attributes.</summary>
    public Task SetAccountAttributesAsync(AccountAttributes attributes, CancellationToken cancellationToken = default) =>
        authenticated.SendJsonAsync(HttpMethod.Put, "/v1/accounts/attributes", attributes, cancellationToken);

    /// <summary>Updates the capability flags advertised by the calling device.</summary>
    public Task SetCapabilitiesAsync(IReadOnlyDictionary<string, bool> capabilities, CancellationToken cancellationToken = default) =>
        authenticated.SendJsonAsync(HttpMethod.Put, "/v1/devices/capabilities", capabilities, cancellationToken);

    /// <summary>Sets the device's FCM push token.</summary>
    public Task SetFcmTokenAsync(string token, CancellationToken cancellationToken = default) =>
        grpc.SetFcmPushTokenAsync(token, cancellationToken);

    /// <summary>Clears the device's push token.</summary>
    public Task ClearFcmTokenAsync(CancellationToken cancellationToken = default) =>
        grpc.ClearPushTokenAsync(cancellationToken);

    /// <summary>Updates the account's phone number discoverability.</summary>
    public Task SetPhoneNumberDiscoverabilityAsync(bool discoverable, CancellationToken cancellationToken = default) =>
        grpc.SetDiscoverableByPhoneNumberAsync(discoverable, cancellationToken);

    /// <summary>Enables the account registration lock.</summary>
    public Task EnableRegistrationLockAsync(SvrKey key, CancellationToken cancellationToken = default) =>
        grpc.SetRegistrationLockAsync(key, cancellationToken);

    /// <summary>Disables the account registration lock.</summary>
    public Task DisableRegistrationLockAsync(CancellationToken cancellationToken = default) =>
        grpc.ClearRegistrationLockAsync(cancellationToken);

    /// <summary>Updates the registration recovery password derived from the supplied key.</summary>
    public Task SetRegistrationRecoveryPasswordAsync(SvrKey key, CancellationToken cancellationToken = default) =>
        grpc.SetRegistrationRecoveryPasswordAsync(key, cancellationToken);

    /// <summary>Deletes the account and accepts the corresponding chat disconnection.</summary>
    public async Task DeleteAccountAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            await authenticated.SendJsonAsync(HttpMethod.Delete, "/v1/accounts/me", cancellationToken: cancellationToken)
                .ConfigureAwait(false);
        }
        catch (ChatDisconnectedException error) when (error.CloseCode is 4401 or 4409)
        {
        }
    }

    /// <summary>Fetches the service-generated account data report.</summary>
    public async Task<string> GetDataReportAsync(CancellationToken cancellationToken = default)
    {
        ChatResponse response = await authenticated.RequestAsync(HttpMethod.Get, "/v2/accounts/data_report",
            cancellationToken: cancellationToken).ConfigureAwait(false);
        return Encoding.UTF8.GetString(ServiceResponseMapper.EnsureStatus(response, 200).Body?.ToArray() ?? []);
    }

    /// <summary>Submits an encoded change-number request to update the account's number.</summary>
    public Task<VerifyAccountResponse> ChangeNumberAsync(JsonElement request, CancellationToken cancellationToken = default) =>
        authenticated.RequestJsonAsync<VerifyAccountResponse>(HttpMethod.Put, "/v2/accounts/number", request,
            cancellationToken: cancellationToken);

    /// <summary>Updates the phone number and submits the PNI updates for the account's linked devices.</summary>
    public Task<VerifyAccountResponse> ChangeNumberAsync(ChangePhoneNumberRequest request,
        CancellationToken cancellationToken = default) =>
        authenticated.RequestJsonAsync<VerifyAccountResponse>(HttpMethod.Put, "/v2/accounts/number", request.ToWire(),
            cancellationToken: cancellationToken);

    /// <summary>Reserves one of the proposed username hashes.</summary>
    public Task<ByteString> ReserveUsernameAsync(IEnumerable<ReadOnlyMemory<byte>> hashes, CancellationToken cancellationToken = default) =>
        grpc.ReserveUsernameHashAsync(hashes, cancellationToken);

    /// <summary>Confirms a reserved username and publishes its encrypted link payload.</summary>
    public async Task<Guid> ConfirmUsernameAsync(Username username, ReadOnlyMemory<byte> encryptedUsername,
        CancellationToken cancellationToken = default)
    {
        var body = new
        {
            usernameHash = PushServiceSocket.Base64Url(username.Hash()),
            zkProof = PushServiceSocket.Base64Url(username.GenerateProof()),
            encryptedUsername = PushServiceSocket.Base64Url(encryptedUsername.Span)
        };
        var response = await authenticated.RequestJsonAsync<ConfirmUsernameResponse>(HttpMethod.Put,
            "/v1/accounts/username_hash/confirm", body, cancellationToken: cancellationToken).ConfigureAwait(false);
        return response.UsernameLinkHandle ?? throw new MalformedServiceResponseException("The username link handle is missing.");
    }

    /// <summary>Deletes the username and its link.</summary>
    public Task DeleteUsernameAsync(CancellationToken cancellationToken = default) =>
        grpc.DeleteUsernameHashAsync(cancellationToken);

    /// <summary>Creates or updates the encrypted username link.</summary>
    public Task<Guid> SetUsernameLinkAsync(ReadOnlyMemory<byte> ciphertext, bool keepLinkHandle,
        CancellationToken cancellationToken = default) => grpc.SetUsernameLinkAsync(ciphertext, keepLinkHandle, cancellationToken);

    /// <summary>Deletes the username link.</summary>
    public Task DeleteUsernameLinkAsync(CancellationToken cancellationToken = default) =>
        grpc.DeleteUsernameLinkAsync(cancellationToken);

    private sealed record ConfirmUsernameResponse(Guid? UsernameLinkHandle);
}
