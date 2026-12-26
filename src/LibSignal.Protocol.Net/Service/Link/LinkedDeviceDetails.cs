// SPDX-License-Identifier: AGPL-3.0-only
// Port of app/src/main/java/org/thoughtcrime/securesms/linkdevice/LinkDeviceRepository.kt (Signal-Android v8.40.2)
// and rust/crypto/src/hpke.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using LibSignal.Core;
using LibSignal.Crypto;
using LibSignal.Net;
using LibSignal.Protocol;
using LibSignal.Service.Crypto;

namespace LibSignal.Service.Link;

/// <summary>Device metadata decoded with the primary account's private identity key.</summary>
/// <param name="Id">The device number.</param>
/// <param name="Name">The decrypted name or the saved name when the service supplied legacy data.</param>
/// <param name="LastSeen">The timestamp of the last device activity.</param>
/// <param name="RegistrationId">The registration identifier of the device.</param>
/// <param name="CreatedAtMilliseconds">The authenticated creation time as Unix milliseconds, when present.</param>
public sealed record LinkedDeviceDetails(DeviceId Id, string? Name, Timestamp LastSeen, int RegistrationId,
    long? CreatedAtMilliseconds)
{
    /// <summary>Decrypts the device name and creation time from the current device list.</summary>
    public static LinkedDeviceDetails Decode(LinkedDevice device, PrivateKey identity)
    {
        var plaintext = DeviceNameCipher.Decrypt(device.EncryptedName.Span, identity);
        string name = plaintext is null ? device.EncryptedName.ToBase64() : Encoding.UTF8.GetString(plaintext);
        return new(device.Id, name, device.LastSeen, device.RegistrationId,
            OpenCreatedAt(device.Id, device.RegistrationId, device.CreatedAtCiphertext.Span, identity));
    }

    /// <summary>Decrypts the legacy name and creation time in a linked-device confirmation.</summary>
    public static LinkedDeviceDetails Decode(WaitForLinkedDeviceResponse device, PrivateKey identity)
    {
        var id = new DeviceId(device.Id);
        string? name = device.Name;
        if (DecodeBase64(name) is { } encoded && DeviceNameCipher.Decrypt(encoded, identity) is { } plaintext)
            name = Encoding.UTF8.GetString(plaintext);
        long? created = DecodeBase64(device.CreatedAtCiphertext) is { } ciphertext
            ? OpenCreatedAt(id, device.RegistrationId, ciphertext, identity) : null;
        return new(id, name, new Timestamp(checked((ulong)device.LastSeen)), device.RegistrationId, created);
    }

    private static byte[]? DecodeBase64(string? value)
    {
        if (value is null)
            return null;
        try { return ServiceResponseMapper.DecodeBase64(value); }
        catch (FormatException) { return null; }
    }

    private static long? OpenCreatedAt(DeviceId id, int registration, ReadOnlySpan<byte> ciphertext, PrivateKey identity)
    {
        if (ciphertext.Length != SignalHpke.CiphertextOverhead + sizeof(long))
            return null;

        Span<byte> aad = stackalloc byte[1 + sizeof(int)];
        aad[0] = id.Value;
        BinaryPrimitives.WriteInt32BigEndian(aad[1..], registration);
        try
        {
            byte[] plaintext = identity.HpkeOpen(ciphertext, "deviceCreatedAt"u8, aad);
            return BinaryPrimitives.ReadInt64BigEndian(plaintext);
        }
        catch (CryptographicException)
        {
            return null;
        }
    }
}
