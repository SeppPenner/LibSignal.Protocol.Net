// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/keys/KeysApi.kt,
// lib/network/src/main/java/org/signal/network/api/KeysApiV2.kt, api/account/PreKeyUpload.kt
// and internal/push/PreKeyState.kt, PreKeyResponse.kt, PreKeyResponseItem.kt,
// PreKeyEntity.kt, KyberPreKeyEntity.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net.Http;
using System.Security.Cryptography;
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

/// <summary>Provides prekey bundles to the service message sender.</summary>
public interface IServicePreKeySource
{
    /// <summary>Fetches a bundle for each device when the primary device is requested, or one bundle for a linked device.</summary>
    Task<IReadOnlyList<PreKeyBundle>> GetPreKeysAsync(ServiceId destination, DeviceId device,
        SealedSendAuthorization? authorization = null, CancellationToken cancellationToken = default);

    /// <summary>Fetches the bundle for a specific device.</summary>
    Task<PreKeyBundle> GetPreKeyAsync(ServiceId destination, DeviceId device, CancellationToken cancellationToken = default);
}

/// <summary>Provides the server operations used to maintain device prekeys.</summary>
public interface IServicePreKeyUpload
{
    /// <summary>Uploads the supplied sets for a single identity.</summary>
    Task SetPreKeysAsync(PreKeyUpload upload, CancellationToken cancellationToken = default);

    /// <summary>Reads available one-time key counts for a single identity.</summary>
    Task<PreKeyCounts> GetPreKeyCountsAsync(ServiceIdKind identity, CancellationToken cancellationToken = default);

    /// <summary>Reads the available one-time key counts for the account's registered identities.</summary>
    async Task<(PreKeyCounts Aci, PreKeyCounts? Pni)> GetAccountPreKeyCountsAsync(bool hasPni,
        CancellationToken cancellationToken = default)
    {
        var aci = await GetPreKeyCountsAsync(ServiceIdKind.Aci, cancellationToken).ConfigureAwait(false);
        var pni = hasPni ? await GetPreKeyCountsAsync(ServiceIdKind.Pni, cancellationToken).ConfigureAwait(false) : null;
        return (aci, pni);
    }

    /// <summary>Checks that both server-side repeated-use keys match the supplied keys.</summary>
    Task CheckRepeatedUseKeysConsistencyAsync(ServiceIdKind identityType, IdentityKey identity,
        SignedPreKeyRecord signedPreKey, KyberPreKeyRecord lastResortPreKey, CancellationToken cancellationToken = default);
}

/// <summary>Uploads prekeys and fetches available bundles for remote devices.</summary>
public sealed class KeysApi(SignalWebSocket authenticated, SignalWebSocket unauthenticated) : IServicePreKeySource, IServicePreKeyUpload
{
    private readonly SignalGrpcClient? grpc;

    /// <summary>Uses the existing gRPC key endpoints for one-time key counts and uploads.</summary>
    public KeysApi(SignalWebSocket authenticated, SignalWebSocket unauthenticated, SignalGrpcClient grpc)
        : this(authenticated, unauthenticated) => this.grpc = grpc ?? throw new ArgumentNullException(nameof(grpc));

    /// <inheritdoc/>
    public Task SetPreKeysAsync(PreKeyUpload upload, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(upload);
        if (grpc is not null)
            return SetGrpcPreKeysAsync(upload, cancellationToken);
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

    /// <inheritdoc/>
    public Task<PreKeyCounts> GetPreKeyCountsAsync(ServiceIdKind identity, CancellationToken cancellationToken = default) =>
        authenticated.RequestJsonAsync<PreKeyCounts>(HttpMethod.Get, "/v2/keys?identity=" + IdentityQuery(identity),
            cancellationToken: cancellationToken);

    /// <inheritdoc/>
    async Task<(PreKeyCounts Aci, PreKeyCounts? Pni)> IServicePreKeyUpload.GetAccountPreKeyCountsAsync(bool hasPni,
        CancellationToken cancellationToken)
    {
        if (grpc is not null)
        {
            var counts = await grpc.GetPreKeyCountAsync(cancellationToken).ConfigureAwait(false);
            return (new(counts.AciEcPreKeyCount, counts.AciKemPreKeyCount),
                hasPni ? new(counts.PniEcPreKeyCount, counts.PniKemPreKeyCount) : null);
        }

        var aci = await GetPreKeyCountsAsync(ServiceIdKind.Aci, cancellationToken).ConfigureAwait(false);
        var pni = hasPni ? await GetPreKeyCountsAsync(ServiceIdKind.Pni, cancellationToken).ConfigureAwait(false) : null;
        return (aci, pni);
    }

    private async Task SetGrpcPreKeysAsync(PreKeyUpload upload, CancellationToken cancellationToken)
    {
        if (upload.OneTimeEcPreKeys is { Count: > 0 } ec)
            await grpc!.SetOneTimeEcPreKeysAsync(upload.Identity, ec.Select(key => (key.Id, key.PublicKey)), cancellationToken)
                .ConfigureAwait(false);
        if (upload.OneTimeKyberPreKeys is { Count: > 0 } kem)
            await grpc!.SetOneTimeKemPreKeysAsync(upload.Identity, kem, cancellationToken).ConfigureAwait(false);
        if (upload.SignedPreKey is { } signed)
            await grpc!.SetSignedEcPreKeyAsync(upload.Identity, signed, cancellationToken).ConfigureAwait(false);
        if (upload.LastResortKyberPreKey is { } last)
            await grpc!.SetLastResortKemPreKeyAsync(upload.Identity, last, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc/>
    public Task<IReadOnlyList<PreKeyBundle>> GetPreKeysAsync(ServiceId destination, DeviceId device,
        SealedSendAuthorization? authorization = null, CancellationToken cancellationToken = default) =>
        FetchAsync(destination, device.Value == 1 ? "*" : DeviceSpecifier(device), authorization, cancellationToken);

    /// <inheritdoc/>
    public async Task<PreKeyBundle> GetPreKeyAsync(ServiceId destination, DeviceId device,
        CancellationToken cancellationToken = default)
    {
        var bundles = await FetchAsync(destination, DeviceSpecifier(device), null, cancellationToken).ConfigureAwait(false);
        return bundles.FirstOrDefault(bundle => bundle.DeviceId == device) ??
            throw new MalformedServiceResponseException("The response did not contain a valid prekey bundle for the device.");
    }

    /// <inheritdoc/>
    public async Task CheckRepeatedUseKeysConsistencyAsync(ServiceIdKind identityType, IdentityKey identity,
        SignedPreKeyRecord signedPreKey, KyberPreKeyRecord lastResortPreKey, CancellationToken cancellationToken = default)
    {
        string identityName = IdentityQuery(identityType).ToUpperInvariant();
        using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        digest.AppendData(identity.Serialize());
        Span<byte> id = stackalloc byte[sizeof(long)];
        BinaryPrimitives.WriteInt64BigEndian(id, unchecked((int)signedPreKey.Id));
        digest.AppendData(id);
        digest.AppendData(signedPreKey.PublicKey.Serialize());
        BinaryPrimitives.WriteInt64BigEndian(id, unchecked((int)lastResortPreKey.Id));
        digest.AppendData(id);
        digest.AppendData(lastResortPreKey.PublicKey.Serialize());

        ChatResponse response = await authenticated.SendJsonAsync(HttpMethod.Post, "/v2/keys/check",
            new { identityType = identityName, digest = Encode(digest.GetHashAndReset()) }, null, cancellationToken)
            .ConfigureAwait(false);
        if (response.StatusCode == 409)
            throw new RepeatedUseKeysMismatchException(response);
        if (response.StatusCode is < 200 or >= 300)
            ServiceResponseMapper.EnsureStatus(response, 200);
    }

    private async Task<IReadOnlyList<PreKeyBundle>> FetchAsync(ServiceId destination, string device,
        SealedSendAuthorization? authorization, CancellationToken token)
    {
        SignalWebSocket socket = authorization is null ? authenticated : unauthenticated;
        ChatResponse result = await socket.SendJsonAsync(HttpMethod.Get,
            $"/v2/keys/{destination}/{device}", null, authorization, token).ConfigureAwait(false);
        if (result.StatusCode != 200)
            throw PreKeyStatusException.Create(result);
        KeyResponse response = ServiceResponseMapper.ReadJson<KeyResponse>(result.Body);
        try
        {
            var identity = IdentityKey.Deserialize(ServiceResponseMapper.DecodeBase64(response.IdentityKey));
            var bundles = new List<PreKeyBundle>();
            foreach (DeviceKeys entry in response.Devices ?? [])
            {
                if (entry.SignedPreKey is not { KeyId: >= 0 and <= int.MaxValue } signed ||
                    entry.PqPreKey is not { KeyId: >= 0 and <= int.MaxValue } kem ||
                    entry.PreKey is { KeyId: < 0 or > int.MaxValue })
                    continue;

                (uint, PublicKey)? oneTime = entry.PreKey is { } ec
                    ? ((uint)ec.KeyId, PublicKey.Deserialize(ServiceResponseMapper.DecodeBase64(ec.PublicKey))) : null;
                bundles.Add(new PreKeyBundle(entry.RegistrationId, new DeviceId(entry.DeviceId), oneTime,
                    (uint)signed.KeyId, PublicKey.Deserialize(ServiceResponseMapper.DecodeBase64(signed.PublicKey)),
                    ServiceResponseMapper.DecodeBase64(signed.Signature),
                    (uint)kem.KeyId, KemPublicKey.Deserialize(ServiceResponseMapper.DecodeBase64(kem.PublicKey)),
                    ServiceResponseMapper.DecodeBase64(kem.Signature), identity));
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

    private sealed record KeyEntity(long KeyId, string PublicKey, string? Signature);
    private sealed record DeviceKeys(int DeviceId, uint RegistrationId, KeyEntity? PreKey, KeyEntity? SignedPreKey, KeyEntity? PqPreKey);
    private sealed record KeyResponse(string? IdentityKey, IReadOnlyList<DeviceKeys>? Devices);
}
