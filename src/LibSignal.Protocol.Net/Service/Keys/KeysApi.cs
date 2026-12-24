// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/keys/KeysApi.kt,
// api/account/PreKeyUpload.kt and internal/push/PreKeyState.kt, PreKeyResponse.kt, PreKeyResponseItem.kt,
// PreKeyEntity.kt, KyberPreKeyEntity.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Protocol;
using SignalWebSocket = LibSignal.Service.WebSocket.SignalWebSocket;

namespace LibSignal.Service.Keys;

/// <summary>The prekeys to update for a single account identity.</summary>
/// <param name="Identity">The ACI or PNI identity whose keys will be updated.</param>
/// <param name="SignedPreKey">The optional signed Curve25519 prekey.</param>
/// <param name="OneTimeEcPreKeys">The optional set of one-time Curve25519 prekeys.</param>
/// <param name="LastResortKyberPreKey">The optional last-resort KEM prekey.</param>
/// <param name="OneTimeKyberPreKeys">The optional set of one-time KEM prekeys.</param>
public sealed record PreKeyUpload(ServiceIdKind Identity, SignedPreKeyRecord? SignedPreKey = null,
    IReadOnlyList<PreKeyRecord>? OneTimeEcPreKeys = null, KyberPreKeyRecord? LastResortKyberPreKey = null,
    IReadOnlyList<KyberPreKeyRecord>? OneTimeKyberPreKeys = null);

/// <summary>Counts of available one-time prekeys for one identity.</summary>
/// <param name="Count">The available Curve25519 prekeys.</param>
/// <param name="PqCount">The available post-quantum prekeys.</param>
public sealed record PreKeyCounts(uint Count, uint PqCount);

/// <summary>Uploads prekeys and fetches available bundles for remote devices.</summary>
public sealed class KeysApi(SignalWebSocket authenticated, SignalWebSocket unauthenticated)
{
    /// <summary>Updates any supplied prekey sets and leaves omitted sets untouched.</summary>
    public Task SetPreKeysAsync(PreKeyUpload upload, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(upload);
        var body = new
        {
            signedPreKey = upload.SignedPreKey is { } signed
                ? new KeyEntity(signed.Id, Encode(signed.PublicKey.Serialize()), Encode(signed.Signature.Span)) : null,
            preKeys = upload.OneTimeEcPreKeys?.Select(key => new KeyEntity(key.Id, Encode(key.PublicKey.Serialize()), null)).ToArray(),
            pqLastResortPreKey = upload.LastResortKyberPreKey is { } last ? EncodeKem(last) : null,
            pqPreKeys = upload.OneTimeKyberPreKeys?.Select(EncodeKem).ToArray()
        };
        return authenticated.SendJsonAsync(HttpMethod.Put, "/v2/keys?identity=" + IdentityQuery(upload.Identity),
            body, cancellationToken);
    }

    /// <summary>Gets the server's one-time prekey counts for an account identity.</summary>
    public Task<PreKeyCounts> GetPreKeyCountsAsync(ServiceIdKind identity, CancellationToken cancellationToken = default) =>
        authenticated.RequestJsonAsync<PreKeyCounts>(HttpMethod.Get, "/v2/keys?identity=" + IdentityQuery(identity),
            cancellationToken: cancellationToken);

    /// <summary>Fetches a bundle for each device when the primary device is requested, or one bundle for a linked device.</summary>
    public Task<IReadOnlyList<PreKeyBundle>> GetPreKeysAsync(ServiceId destination, DeviceId device,
        SealedSendAuthorization? authorization = null, CancellationToken cancellationToken = default) =>
        FetchAsync(destination, device.Value == 1 ? "*" : DeviceSpecifier(device), authorization, cancellationToken);

    /// <summary>Fetches the bundle for a specific device.</summary>
    public async Task<PreKeyBundle> GetPreKeyAsync(ServiceId destination, DeviceId device,
        CancellationToken cancellationToken = default)
    {
        var bundles = await FetchAsync(destination, DeviceSpecifier(device), null, cancellationToken).ConfigureAwait(false);
        return bundles.FirstOrDefault(bundle => bundle.DeviceId == device) ??
            throw new MalformedServiceResponseException("The response did not contain a valid prekey bundle for the device.");
    }

    private async Task<IReadOnlyList<PreKeyBundle>> FetchAsync(ServiceId destination, string device,
        SealedSendAuthorization? authorization, CancellationToken token)
    {
        SignalWebSocket socket = authorization is null ? authenticated : unauthenticated;
        KeyResponse response = await socket.RequestJsonAsync<KeyResponse>(HttpMethod.Get,
            $"/v2/keys/{destination}/{device}", authorization: authorization, cancellationToken: token).ConfigureAwait(false);
        try
        {
            var identity = IdentityKey.Deserialize(Decode(response.IdentityKey));
            var bundles = new List<PreKeyBundle>();
            foreach (DeviceKeys entry in response.Devices ?? [])
            {
                if (entry.SignedPreKey is not { KeyId: >= 0 and <= int.MaxValue } signed ||
                    entry.PqPreKey is not { KeyId: >= 0 and <= int.MaxValue } kem ||
                    entry.PreKey is { KeyId: < 0 or > int.MaxValue })
                    continue;

                (uint, PublicKey)? oneTime = entry.PreKey is { } ec
                    ? ((uint)ec.KeyId, PublicKey.Deserialize(Decode(ec.PublicKey))) : null;
                bundles.Add(new PreKeyBundle(entry.RegistrationId, new DeviceId(entry.DeviceId), oneTime,
                    (uint)signed.KeyId, PublicKey.Deserialize(Decode(signed.PublicKey)), Decode(signed.Signature),
                    (uint)kem.KeyId, KemPublicKey.Deserialize(Decode(kem.PublicKey)), Decode(kem.Signature), identity));
            }
            return bundles.AsReadOnly();
        }
        catch (Exception error) when (error is FormatException or ArgumentException or SignalProtocolException or CurveException)
        {
            throw new MalformedServiceResponseException("The service returned invalid prekey data.", error);
        }
    }

    private static string DeviceSpecifier(DeviceId device) => device.Value == 0
        ? throw new ArgumentOutOfRangeException(nameof(device)) : device.Value.ToString(CultureInfo.InvariantCulture);

    private static string IdentityQuery(ServiceIdKind identity) => identity switch
    {
        ServiceIdKind.Aci => "aci",
        ServiceIdKind.Pni => "pni",
        _ => throw new ArgumentOutOfRangeException(nameof(identity))
    };

    private static KeyEntity EncodeKem(KyberPreKeyRecord key) =>
        new(key.Id, Encode(key.PublicKey.Serialize()), Encode(key.Signature.Span));

    private static string Encode(ReadOnlySpan<byte> bytes) => Convert.ToBase64String(bytes).TrimEnd('=');

    internal static byte[] Decode(string? text)
    {
        if (text is null)
            throw new FormatException("Missing base64 data.");
        return Convert.FromBase64String(text.PadRight(text.Length + ((4 - text.Length % 4) % 4), '='));
    }

    private sealed record KeyEntity(long KeyId, string PublicKey, string? Signature);
    private sealed record DeviceKeys(int DeviceId, uint RegistrationId, KeyEntity? PreKey, KeyEntity? SignedPreKey, KeyEntity? PqPreKey);
    private sealed record KeyResponse(string? IdentityKey, IReadOnlyList<DeviceKeys>? Devices);
}
