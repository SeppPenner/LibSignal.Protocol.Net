// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/network/src/main/java/org/signal/network/api/LinkDeviceApi.kt and
// lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/link/LinkedDeviceVerificationCodeResponse.kt,
// WaitForLinkedDeviceResponse.kt, SetLinkedDeviceTransferArchiveRequest.kt, TransferArchiveResponse.kt
// and TransferArchiveError.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Provisioning;
using LibSignal.Service.Crypto;
using LibSignal.Service.Proto.Provisioning;
using LibSignal.Service.Provisioning;
using SignalWebSocket = LibSignal.Service.WebSocket.SignalWebSocket;

namespace LibSignal.Service.Link;

/// <summary>The code and identifier used to provision and then locate a linked device.</summary>
/// <param name="VerificationCode">The code sent in the provisioning envelope.</param>
/// <param name="TokenIdentifier">The identifier used to wait for the linked device.</param>
public sealed record LinkedDeviceVerificationCodeResponse(string VerificationCode, string TokenIdentifier);

/// <summary>Information reported after the new device completes registration.</summary>
/// <param name="Id">The assigned linked device ID.</param>
/// <param name="Name">The encrypted device name.</param>
/// <param name="LastSeen">The timestamp of the last device activity.</param>
/// <param name="RegistrationId">The linked device's registration ID.</param>
/// <param name="CreatedAtCiphertext">The optional encrypted creation time.</param>
public sealed record WaitForLinkedDeviceResponse(int Id, string? Name, long LastSeen, int RegistrationId,
    string? CreatedAtCiphertext);

/// <summary>The primary device's answer to a transfer archive request.</summary>
/// <param name="Cdn">The CDN containing the archive, if available.</param>
/// <param name="Key">The archive's CDN object key, if available.</param>
/// <param name="Error">The reason the primary device did not provide an archive.</param>
public sealed record TransferArchiveResponse(uint? Cdn, string? Key, string? Error)
{
    /// <summary>Indicates that the primary device supplied both parts of the archive location.</summary>
    [JsonIgnore]
    public bool HasArchive => Cdn.HasValue && Key is not null;
}

/// <summary>Manages linked devices and the link-and-sync archive exchange.</summary>
public sealed class LinkDeviceApi(SignalWebSocket authenticated, SignalGrpcClient grpc)
{
    /// <summary>Lists all devices registered to the account.</summary>
    public Task<IReadOnlyList<LinkedDevice>> GetDevicesAsync(CancellationToken cancellationToken = default) =>
        grpc.GetDevicesAsync(cancellationToken);

    /// <summary>Unlinks a device from the account.</summary>
    public Task RemoveDeviceAsync(DeviceId device, CancellationToken cancellationToken = default) =>
        grpc.RemoveDeviceAsync(device, cancellationToken);

    /// <summary>Changes the encrypted name attached to a device.</summary>
    public Task SetDeviceNameAsync(DeviceId device, ReadOnlyMemory<byte> encryptedName, CancellationToken cancellationToken = default) =>
        grpc.SetDeviceNameAsync(device, encryptedName, cancellationToken);

    /// <summary>Gets the verification code used by the primary device when provisioning a new device.</summary>
    public Task<LinkedDeviceVerificationCodeResponse> GetVerificationCodeAsync(CancellationToken cancellationToken = default) =>
        authenticated.RequestJsonAsync<LinkedDeviceVerificationCodeResponse>(HttpMethod.Get,
            "/v1/devices/provisioning/code", cancellationToken: cancellationToken);

    /// <summary>Encrypts and sends the provisioning message to the opaque address given to the secondary device.</summary>
    public Task ProvisionAsync(string address, ReadOnlyMemory<byte> publicKey, ProvisionMessage message,
        CancellationToken cancellationToken = default)
    {
        byte[] ciphertext = PrimaryProvisioningCipher.Encrypt(publicKey.Span, message);
        return authenticated.SendJsonAsync(HttpMethod.Put, "/v1/provisioning/" + PushServiceSocket.FormEncode(address),
            new ProvisioningMessage(Convert.ToBase64String(ciphertext)), cancellationToken);
    }

    /// <summary>Verifies the secondary-device public key, encrypts the link message, and returns its provisioning secrets.</summary>
    public async Task<EncryptedProvisioningMessage> ProvisionPostQuantumAsync(ProvisioningQrCode qr, ProvisionMessage message,
        CancellationToken cancellationToken = default)
    {
        ByteString key = await grpc.GetProvisioningPublicKeyAsync(qr.Address.Memory, qr.PublicKeyHash, cancellationToken)
            .ConfigureAwait(false);
        EncryptedProvisioningMessage encrypted = ProvisioningCipherV2.Encrypt(key.Span, qr.PresharedKey,
            message.ToByteArray(), ProvisioningType.Link);
        await grpc.SendProvisioningMessageAsync(qr.Address.Memory, encrypted.Envelope, cancellationToken).ConfigureAwait(false);
        return encrypted;
    }

    /// <summary>Waits for the secondary device to complete registration.</summary>
    public Task<WaitForLinkedDeviceResponse> WaitForLinkedDeviceAsync(string token, int timeoutSeconds = 30,
        CancellationToken cancellationToken = default) =>
        authenticated.PollJsonAsync<WaitForLinkedDeviceResponse>(HttpMethod.Get,
            FormattableString.Invariant($"/v1/devices/wait_for_linked_device/{PushServiceSocket.FormEncode(token)}?timeout={timeoutSeconds}"),
            SignalWebSocket.LongPollingTimeout(timeoutSeconds), cancellationToken);

    /// <summary>Publishes the transfer archive location for the linked device.</summary>
    public Task SetTransferArchiveAsync(DeviceId destination, uint registrationId, uint cdn, string key,
        CancellationToken cancellationToken = default) =>
        SetTransferArchiveAsync(destination, registrationId, new { cdn, key }, cancellationToken);

    /// <summary>Informs the linked device whether to relink or continue without an archive.</summary>
    public Task SetTransferArchiveErrorAsync(DeviceId destination, uint registrationId, bool relink,
        CancellationToken cancellationToken = default) =>
        SetTransferArchiveAsync(destination, registrationId,
            new { error = relink ? "RELINK_REQUESTED" : "CONTINUE_WITHOUT_UPLOAD" }, cancellationToken);

    /// <summary>Waits for the primary device to publish a transfer archive result.</summary>
    public Task<TransferArchiveResponse> WaitForPrimaryDeviceAsync(int timeoutSeconds = 30,
        CancellationToken cancellationToken = default) =>
        authenticated.PollJsonAsync<TransferArchiveResponse>(HttpMethod.Get,
            FormattableString.Invariant($"/v1/devices/transfer_archive?timeout={timeoutSeconds}"),
            SignalWebSocket.LongPollingTimeout(timeoutSeconds), cancellationToken);

    private Task SetTransferArchiveAsync(DeviceId destination, uint registrationId, object transferArchive, CancellationToken token) =>
        authenticated.SendJsonAsync(HttpMethod.Put, "/v1/devices/transfer_archive", new
        {
            destinationDeviceId = destination.Value,
            destinationDeviceRegistrationId = registrationId,
            transferArchive
        }, token);
}
