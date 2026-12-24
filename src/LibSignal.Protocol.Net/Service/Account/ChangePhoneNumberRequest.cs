// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/account/ChangePhoneNumberRequest.kt
// and internal/push/OutgoingPushMessage.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Protocol;

namespace LibSignal.Service.Account;

/// <summary>The verification and device update data required to change a phone number.</summary>
/// <param name="Number">The new phone number.</param>
/// <param name="PniIdentityKey">The new phone-number identity key.</param>
/// <param name="DeviceMessages">The encrypted updates for linked devices.</param>
/// <param name="DevicePniSignedPreKeys">The signed prekeys to register for the new PNI, keyed by device ID.</param>
/// <param name="DevicePniLastResortKeys">The last-resort KEM prekeys for the new PNI, keyed by device ID.</param>
/// <param name="PniRegistrationIds">The new PNI registration identifiers, keyed by device ID.</param>
/// <param name="SessionId">The optional verification session identifier.</param>
/// <param name="RecoveryPassword">The optional registration recovery password.</param>
/// <param name="RegistrationLock">The optional registration lock secret.</param>
public sealed record ChangePhoneNumberRequest(E164 Number, IdentityKey PniIdentityKey,
    IReadOnlyList<ChatDeviceMessage> DeviceMessages, IReadOnlyDictionary<string, SignedPreKeyRecord> DevicePniSignedPreKeys,
    IReadOnlyDictionary<string, KyberPreKeyRecord> DevicePniLastResortKeys, IReadOnlyDictionary<string, uint> PniRegistrationIds,
    string? SessionId = null, string? RecoveryPassword = null, string? RegistrationLock = null)
{
    internal object ToWire() => new
    {
        sessionId = SessionId,
        recoveryPassword = RecoveryPassword,
        number = Number.ToString(),
        reglock = RegistrationLock,
        pniIdentityKey = Encode(PniIdentityKey.Serialize()),
        deviceMessages = DeviceMessages.Select(message => new
        {
            type = (int)message.Type,
            destinationDeviceId = message.DeviceId.Value,
            destinationRegistrationId = message.RegistrationId,
            content = Convert.ToBase64String(message.Content.Span)
        }),
        devicePniSignedPrekeys = DevicePniSignedPreKeys.ToDictionary(pair => pair.Key,
            pair => ToPreKey(pair.Value.Id, pair.Value.PublicKey.Serialize(), pair.Value.Signature.Span)),
        devicePniPqLastResortPrekeys = DevicePniLastResortKeys.ToDictionary(pair => pair.Key,
            pair => ToPreKey(pair.Value.Id, pair.Value.PublicKey.Serialize(), pair.Value.Signature.Span)),
        pniRegistrationIds = PniRegistrationIds
    };

    private static object ToPreKey(uint id, ReadOnlySpan<byte> key, ReadOnlySpan<byte> signature) =>
        new { keyId = id, publicKey = Encode(key), signature = Encode(signature) };

    private static string Encode(ReadOnlySpan<byte> bytes) => Convert.ToBase64String(bytes).TrimEnd('=');

    /// <summary>Returns a description without registration credentials.</summary>
    public override string ToString() => nameof(ChangePhoneNumberRequest);
}
