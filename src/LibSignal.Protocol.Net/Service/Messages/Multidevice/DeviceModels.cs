// Copyright 2025 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/messages/multidevice/DeviceInfo.kt
// and RegisterAsSecondaryDeviceResponse.kt (Signal-Android v8.40.2).

#nullable enable

using LibSignal.Core;
using LibSignal.Net;

namespace LibSignal.Service.Messages.Multidevice;

/// <summary>A JSON device list entry returned by the service.</summary>
/// <param name="Id">The linked device's ID.</param>
/// <param name="Name">The encoded encrypted device name.</param>
/// <param name="LastSeen">The latest connection time in Unix epoch milliseconds.</param>
/// <param name="RegistrationId">The device's registration ID.</param>
/// <param name="CreatedAtCiphertext">The encoded encrypted linking time.</param>
public sealed record DeviceInfo(int Id = 0, string? Name = null, ulong LastSeen = 0, uint RegistrationId = 0,
    string? CreatedAtCiphertext = null)
{
    /// <summary>Converts a device returned by the libsignal-net device service.</summary>
    public static DeviceInfo FromLinkedDevice(LinkedDevice value) => new(value.Id.Value,
        value.EncryptedName.IsEmpty ? null : value.EncryptedName.ToBase64(), value.LastSeen.EpochMilliseconds,
        value.RegistrationId, value.CreatedAtCiphertext.IsEmpty ? null : value.CreatedAtCiphertext.ToBase64());
}

/// <summary>The account and allocated device identifiers returned when linking succeeds.</summary>
/// <param name="Account">The account identifier.</param>
/// <param name="PhoneNumberIdentity">The phone number identity.</param>
/// <param name="DeviceId">The allocated device identifier.</param>
public sealed record RegisterAsSecondaryDeviceResponse(Aci Account, Pni PhoneNumberIdentity, DeviceId DeviceId);
