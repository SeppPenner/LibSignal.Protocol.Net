// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/network/src/main/java/org/signal/network/api/ProvisioningApi.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Service.Crypto;
using LibSignal.Service.Proto.Registration;
using LibSignal.Service.Registration;
using LibSignal.Service.WebSocket;

namespace LibSignal.Service.Provisioning;

/// <summary>Exchanges legacy re-registration provisioning data and restore selections.</summary>
public sealed class ProvisioningApi(SignalWebSocket authenticated, SignalWebSocket unauthenticated)
{
    /// <summary>Encrypts and sends the re-registration provisioning message to the new device.</summary>
    public Task SendReregistrationMessageAsync(string deviceIdentifier, ReadOnlyMemory<byte> publicKey,
        RegistrationProvisionMessage message, CancellationToken cancellationToken = default)
    {
        byte[] ciphertext = PrimaryProvisioningCipher.Encrypt(publicKey.Span, message);
        return authenticated.SendJsonAsync(HttpMethod.Put, "/v1/provisioning/" + PushServiceSocket.FormEncode(deviceIdentifier),
            new ProvisioningMessage(Convert.ToBase64String(ciphertext)), cancellationToken);
    }

    /// <summary>Waits anonymously for the new device's restore selection.</summary>
    public async Task<RestoreMethod> WaitForRestoreMethodAsync(string token, int timeoutSeconds = 30,
        CancellationToken cancellationToken = default)
    {
        string path = FormattableString.Invariant($"/v1/devices/restore_account/{PushServiceSocket.FormEncode(token)}?timeout={timeoutSeconds}");
        var response = await unauthenticated.PollJsonAsync<RestoreMethodBody>(HttpMethod.Get, path,
            SignalWebSocket.LongPollingTimeout(timeoutSeconds), cancellationToken).ConfigureAwait(false);
        return response.Method switch
        {
            "REMOTE_BACKUP" => RestoreMethod.RemoteBackup,
            "LOCAL_BACKUP" => RestoreMethod.LocalBackup,
            "DEVICE_TRANSFER" => RestoreMethod.DeviceTransfer,
            "DECLINE" or null => RestoreMethod.Decline,
            _ => throw new MalformedServiceResponseException("The response contained an unknown restore method.")
        };
    }

    private sealed record RestoreMethodBody(string? Method);
}
