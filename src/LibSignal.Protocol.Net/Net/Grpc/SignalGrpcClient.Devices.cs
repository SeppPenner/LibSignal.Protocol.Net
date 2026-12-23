// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc/devices.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Protocol;
using Device = LibSignal.Net.Grpc.Device;
using DeviceCapability = LibSignal.Net.Grpc.Common.DeviceCapability;

namespace LibSignal.Net;

/// <summary>A device attached to the authenticated account.</summary>
/// <param name="Id">The identifier of the device on the account.</param>
/// <param name="EncryptedName">The encrypted human-readable device name.</param>
/// <param name="LastSeen">The approximate time the device last connected.</param>
/// <param name="RegistrationId">The device's registration ID.</param>
/// <param name="CreatedAtCiphertext">The encrypted time the device was attached to the account.</param>
public sealed record LinkedDevice(DeviceId Id, ByteString EncryptedName, Timestamp LastSeen, ushort RegistrationId,
    ByteString CreatedAtCiphertext);

/// <summary>The authenticated account has no device with the requested identifier.</summary>
public sealed class DeviceNotFoundException : IOException
{
    internal DeviceNotFoundException(DeviceId id) : base("No device with the requested ID was found on the account.") => Id = id;

    /// <summary>The requested device ID.</summary>
    public DeviceId Id { get; }
}

public sealed partial class SignalGrpcClient
{
    /// <summary>Lists linked devices and validates their protocol identifiers.</summary>
    public async Task<IReadOnlyList<LinkedDevice>> GetDevicesAsync(CancellationToken cancellationToken = default)
    {
        var response = await GetDevicesAsync(new Device.GetDevicesRequest(), cancellationToken).ConfigureAwait(false);
        return Array.AsReadOnly(response.Devices.Select(device => new LinkedDevice(
            device.Id is >= 1 and <= 127 ? new DeviceId((int)device.Id) : throw new InvalidDataException("Invalid device ID."),
            device.Name, new Timestamp(device.LastSeen),
            device.RegistrationId <= ushort.MaxValue ? (ushort)device.RegistrationId : throw new InvalidDataException("Invalid registration ID."),
            device.CreatedAtCiphertext)).ToArray());
    }

    /// <summary>Sets the encrypted name for a device on the authenticated account.</summary>
    public async Task SetDeviceNameAsync(DeviceId id, ReadOnlyMemory<byte> encryptedName, CancellationToken cancellationToken = default)
    {
        var response = await SetDeviceNameAsync(new Device.SetDeviceNameRequest
        {
            Id = id.Value,
            Name = ByteString.CopyFrom(encryptedName.Span),
        }, cancellationToken).ConfigureAwait(false);
        if (response.Success is not null)
            return;
        if (response.TargetDeviceNotFound is not null)
            throw new DeviceNotFoundException(id);
        throw new InvalidDataException("Missing set-device-name response.");
    }

    /// <summary>Removes the specified linked device.</summary>
    public Task RemoveDeviceAsync(DeviceId id, CancellationToken cancellationToken = default) =>
        RemoveDeviceAsync(new Device.RemoveDeviceRequest { Id = id.Value }, cancellationToken);

    /// <summary>Changes the password for the authenticated device.</summary>
    public Task ChangeDevicePasswordAsync(string newPassword, CancellationToken cancellationToken = default) =>
        ChangeDevicePasswordAsync(new Device.ChangeDevicePasswordRequest { NewPassword = newPassword }, cancellationToken);

    /// <summary>Sets the APNs push token for the authenticated device.</summary>
    public Task SetApnsPushTokenAsync(string token, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(token);
        return SetPushTokenAsync(new Device.SetPushTokenRequest { ApnsTokenRequest = new() { ApnsToken = token } }, cancellationToken);
    }

    /// <summary>Sets the FCM push token for the authenticated device.</summary>
    public Task SetFcmPushTokenAsync(string token, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(token);
        return SetPushTokenAsync(new Device.SetPushTokenRequest { FcmTokenRequest = new() { FcmToken = token } }, cancellationToken);
    }

    /// <summary>Clears push tokens for the authenticated device.</summary>
    public Task ClearPushTokenAsync(CancellationToken cancellationToken = default) =>
        ClearPushTokenAsync(new Device.ClearPushTokenRequest(), cancellationToken);

    /// <summary>Replaces the device's declared capabilities with the supplied set.</summary>
    public Task SetCapabilitiesAsync(IEnumerable<DeviceCapability> capabilities, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(capabilities);
        var request = new Device.SetCapabilitiesRequest();
        foreach (DeviceCapability capability in capabilities.Distinct().Order())
        {
            if (capability == DeviceCapability.Unspecified || !Enum.IsDefined(capability))
                throw new ArgumentOutOfRangeException(nameof(capabilities), "Expected a known device capability.");
            request.Capabilities.Add(capability);
        }
        return SetCapabilitiesAsync(request, cancellationToken);
    }
}
