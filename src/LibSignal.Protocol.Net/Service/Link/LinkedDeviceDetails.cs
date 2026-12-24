// SPDX-License-Identifier: AGPL-3.0-only
// Port of app/src/main/java/org/thoughtcrime/securesms/linkdevice/LinkDeviceRepository.kt (Signal-Android v8.40.2)
// and rust/crypto/src/hpke.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using LibSignal.Core;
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
        const int EncapsulatedSize = 32;
        const int TagSize = 16;
        const int HeaderSize = 1 + EncapsulatedSize;
        if (ciphertext.Length != HeaderSize + sizeof(long) + TagSize || ciphertext[0] != 1)
            return null;

        Span<byte> aad = stackalloc byte[1 + sizeof(int)];
        aad[0] = id.Value;
        BinaryPrimitives.WriteInt32BigEndian(aad[1..], registration);
        Span<byte> plaintext = stackalloc byte[sizeof(long)];
        var encapsulated = ciphertext.Slice(1, EncapsulatedSize);
        ReadOnlySpan<byte> kemSuite = "KEM\x00\x20"u8;
        ReadOnlySpan<byte> suite = "HPKE\x00\x20\x00\x01\x00\x02"u8;
        Span<byte> extractKey = stackalloc byte[32];
        Span<byte> shared = stackalloc byte[32];
        Span<byte> key = stackalloc byte[32];
        Span<byte> nonce = stackalloc byte[12];
        Span<byte> context = stackalloc byte[65];
        context[0] = 0;
        byte[]? dh = null;
        try
        {
            dh = identity.CalculateAgreement(PublicKey.FromDjbPublicKeyBytes(encapsulated));
            Extract(kemSuite, "eae_prk"u8, dh, [], extractKey);
            Expand(kemSuite, "shared_secret"u8, [.. encapsulated, .. identity.GetPublicKey().GetPublicKeyBytes()], extractKey, shared);
            Extract(suite, "psk_id_hash"u8, [], [], context.Slice(1, 32));
            Extract(suite, "info_hash"u8, "deviceCreatedAt"u8, [], context[33..]);
            Extract(suite, "secret"u8, [], shared, extractKey);
            Expand(suite, "key"u8, context, extractKey, key);
            Expand(suite, "base_nonce"u8, context, extractKey, nonce);
            using var aes = new AesGcm(key, TagSize);
            aes.Decrypt(nonce, ciphertext.Slice(HeaderSize, sizeof(long)), ciphertext[^TagSize..], plaintext, aad);
            return BinaryPrimitives.ReadInt64BigEndian(plaintext);
        }
        catch (CryptographicException)
        {
            return null;
        }
        finally
        {
            if (dh is not null)
                CryptographicOperations.ZeroMemory(dh);
            CryptographicOperations.ZeroMemory(extractKey);
            CryptographicOperations.ZeroMemory(shared);
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static void Extract(ReadOnlySpan<byte> suite, ReadOnlySpan<byte> label, ReadOnlySpan<byte> input,
        ReadOnlySpan<byte> salt, Span<byte> output)
    {
        Span<byte> encoded = [.. "HPKE-v1"u8, .. suite, .. label, .. input];
        HKDF.Extract(HashAlgorithmName.SHA256, encoded, salt, output);
        CryptographicOperations.ZeroMemory(encoded);
    }

    private static void Expand(ReadOnlySpan<byte> suite, ReadOnlySpan<byte> label, ReadOnlySpan<byte> context,
        ReadOnlySpan<byte> key, Span<byte> output)
    {
        byte length = checked((byte)output.Length);
        ReadOnlySpan<byte> info = [0, length, .. "HPKE-v1"u8, .. suite, .. label, .. context];
        HKDF.Expand(HashAlgorithmName.SHA256, key, output, info);
    }
}
