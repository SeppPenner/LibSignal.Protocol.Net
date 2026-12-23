// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc/keys.rs (libsignal v0.110.0).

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
using Common = LibSignal.Net.Grpc.Common;
using Keys = LibSignal.Net.Grpc.Keys;

namespace LibSignal.Net;

/// <summary>Device prekey bundles and sealed sender metadata for an account.</summary>
/// <param name="IdentityKey">The account's public identity key.</param>
/// <param name="Bundles">Prekey bundles in device ID order.</param>
/// <param name="UnidentifiedAccessKeyFingerprint">The account's unidentified access key fingerprint, if reported.</param>
/// <param name="UnrestrictedUnidentifiedAccess">Whether the account permits sealed sender messages without an access key.</param>
public sealed record AccountPreKeys(IdentityKey IdentityKey, IReadOnlyList<PreKeyBundle> Bundles,
    ByteString? UnidentifiedAccessKeyFingerprint, bool UnrestrictedUnidentifiedAccess);

/// <summary>Identifies a service rejection for a prekey fetch.</summary>
public enum PreKeyFetchError
{
    /// <summary>The account or requested device was not found.</summary>
    NotFound,
    /// <summary>The anonymous authorization was rejected.</summary>
    Unauthorized,
}

public sealed partial class SignalGrpcClient
{
    /// <summary>Gets the approximate counts of one-time prekeys stored for the current device.</summary>
    public Task<Keys.GetPreKeyCountResponse> GetPreKeyCountAsync(CancellationToken cancellationToken = default) =>
        GetPreKeyCountAsync(new Keys.GetPreKeyCountRequest(), cancellationToken);

    /// <summary>Fetches a validated account prekey response over authenticated gRPC.</summary>
    public async Task<AccountPreKeys> FetchPreKeysAsync(ServiceId target, DeviceId? device = null,
        CancellationToken cancellationToken = default)
    {
        var response = await GetPreKeysAsync(PreKeyRequest(target, device), cancellationToken).ConfigureAwait(false);
        if (response.PreKeys is { } keys)
            return ParseAccountPreKeys(keys);
        if (response.TargetNotFound is not null)
            throw new SignalServiceException<PreKeyFetchError>(PreKeyFetchError.NotFound);
        throw new InvalidDataException("Missing prekey response.");
    }

    /// <summary>Fetches a validated account prekey response using sealed sender authorization.</summary>
    public async Task<AccountPreKeys> FetchAnonymousPreKeysAsync(ServiceId target, SealedSendAuthorization authorization,
        DeviceId? device = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(authorization);
        var request = new Keys.GetPreKeysAnonymousRequest { Request = PreKeyRequest(target, device) };
        if (ReferenceEquals(authorization, SealedSendAuthorization.Unrestricted))
            request.UnrestrictedAccess = new();
        else if (authorization.Header == "unidentified-access-key")
            request.UnidentifiedAccessKey = ByteString.FromBase64(authorization.Value);
        else if (authorization.Header == "group-send-token")
            request.GroupSendToken = ByteString.FromBase64(authorization.Value);
        else
            throw new ArgumentException("Expected sealed sender authorization for a prekey fetch.", nameof(authorization));

        var response = await GetAnonymousPreKeysAsync(request, cancellationToken).ConfigureAwait(false);
        if (response.PreKeys is { } keys)
            return ParseAccountPreKeys(keys);
        if (response.TargetNotFound is not null)
            throw new SignalServiceException<PreKeyFetchError>(PreKeyFetchError.NotFound);
        if (response.FailedUnidentifiedAuthorization is not null)
            throw new SignalServiceException<PreKeyFetchError>(PreKeyFetchError.Unauthorized);
        throw new InvalidDataException("Missing anonymous prekey response.");
    }

    /// <summary>Replaces the one-time elliptic-curve prekeys for the specified identity.</summary>
    public Task SetOneTimeEcPreKeysAsync(ServiceIdKind identity, IEnumerable<(uint Id, PublicKey Key)> preKeys,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(preKeys);
        var request = new Keys.SetOneTimeEcPreKeysRequest { IdentityType = IdentityType(identity) };
        request.PreKeys.AddRange(preKeys.Select(key => new Common.EcPreKey
        {
            KeyId = checked((int)key.Id), PublicKey = ByteString.CopyFrom(key.Key.Serialize()),
        }));
        if (request.PreKeys.Count == 0)
            throw new ArgumentException("At least one prekey is required.", nameof(preKeys));
        return SetOneTimeEcPreKeysAsync(request, cancellationToken);
    }

    /// <summary>Replaces the one-time signed KEM prekeys for the specified identity.</summary>
    public Task SetOneTimeKemPreKeysAsync(ServiceIdKind identity, IEnumerable<KyberPreKeyRecord> preKeys,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(preKeys);
        var request = new Keys.SetOneTimeKemSignedPreKeysRequest { IdentityType = IdentityType(identity) };
        request.PreKeys.AddRange(preKeys.Select(EncodeKemPreKey));
        if (request.PreKeys.Count == 0)
            throw new ArgumentException("At least one prekey is required.", nameof(preKeys));
        return SetOneTimeKemSignedPreKeysAsync(request, cancellationToken);
    }

    /// <summary>Replaces the signed elliptic-curve prekey for the specified identity.</summary>
    public Task SetSignedEcPreKeyAsync(ServiceIdKind identity, SignedPreKeyRecord preKey,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(preKey);
        return SetEcSignedPreKeyAsync(new Keys.SetEcSignedPreKeyRequest
        {
            IdentityType = IdentityType(identity),
            SignedPreKey = new Common.EcSignedPreKey
            {
                KeyId = checked((int)preKey.Id), PublicKey = ByteString.CopyFrom(preKey.PublicKey.Serialize()),
                Signature = ByteString.CopyFrom(preKey.Signature.Span),
            },
        }, cancellationToken);
    }

    /// <summary>Replaces the last-resort signed KEM prekey for the specified identity.</summary>
    public Task SetLastResortKemPreKeyAsync(ServiceIdKind identity, KyberPreKeyRecord preKey,
        CancellationToken cancellationToken = default) =>
        SetKemLastResortPreKeyAsync(new Keys.SetKemLastResortPreKeyRequest
        {
            IdentityType = IdentityType(identity), SignedPreKey = EncodeKemPreKey(preKey),
        }, cancellationToken);

    private static Keys.GetPreKeysRequest PreKeyRequest(ServiceId target, DeviceId? device)
    {
        var request = new Keys.GetPreKeysRequest { TargetIdentifier = ChatConnection.ToGrpcServiceId(target) };
        if (device is { } requested)
            request.DeviceId = requested.Value;
        return request;
    }

    private static Common.IdentityType IdentityType(ServiceIdKind identity) => identity switch
    {
        ServiceIdKind.Aci => Common.IdentityType.Aci,
        ServiceIdKind.Pni => Common.IdentityType.Pni,
        _ => throw new ArgumentOutOfRangeException(nameof(identity)),
    };

    private static Common.KemSignedPreKey EncodeKemPreKey(KyberPreKeyRecord key)
    {
        ArgumentNullException.ThrowIfNull(key);
        return new Common.KemSignedPreKey
        {
            KeyId = checked((int)key.Id), PublicKey = ByteString.CopyFrom(key.PublicKey.Serialize()),
            Signature = ByteString.CopyFrom(key.Signature.Span),
        };
    }

    private static AccountPreKeys ParseAccountPreKeys(Keys.AccountPreKeyBundles keys)
    {
        var identity = ParsePreKey("identityKey", () => IdentityKey.Deserialize(keys.IdentityKey.Span));
        var bundles = keys.DevicePreKeys.OrderBy(pair => pair.Key).Select(pair => ParseDeviceBundle(identity, pair.Key, pair.Value)).ToArray();
        var fingerprint = keys.UnidentifiedAccessKeyFingerprint;
        if (fingerprint.Length is not (0 or 32))
            throw new InvalidDataException("Invalid unidentified access key fingerprint.");
        return new AccountPreKeys(identity, Array.AsReadOnly(bundles), fingerprint.IsEmpty ? null : fingerprint,
            keys.UnrestrictedUnidentifiedAccess);
    }

    private static PreKeyBundle ParseDeviceBundle(IdentityKey identity, uint device, Keys.DevicePreKeyBundle bundle)
    {
        if (device is < 1 or > 127)
            throw new InvalidDataException("Invalid device ID.");
        var signed = bundle.EcSignedPreKey ?? throw new InvalidDataException("Missing ecSignedPreKey.");
        if (signed.Signature.IsEmpty)
            throw new InvalidDataException("Empty ecSignedPreKey signature.");
        PublicKey signedKey = ParsePreKey("ecSignedPreKey", () => PublicKey.Deserialize(signed.PublicKey.Span));
        (uint, PublicKey)? oneTime = bundle.EcOneTimePreKey is { } optional
            ? (ParseKeyId(optional.KeyId), ParsePreKey("ecOneTimePreKey", () => PublicKey.Deserialize(optional.PublicKey.Span)))
            : null;
        var kem = bundle.KemPreKey ?? throw new InvalidDataException("Missing kemPreKey.");
        if (kem.Signature.IsEmpty)
            throw new InvalidDataException("Empty kemPreKey signature.");
        KemPublicKey kemKey = ParsePreKey("kemPreKey", () => KemPublicKey.Deserialize(kem.PublicKey.Span));
        return new PreKeyBundle(bundle.RegistrationId, new DeviceId((int)device), oneTime, ParseKeyId(signed.KeyId), signedKey,
            signed.Signature.Span, ParseKeyId(kem.KeyId), kemKey, kem.Signature.Span, identity);
    }

    private static uint ParseKeyId(int id) => id >= 0 ? (uint)id : throw new InvalidDataException("Invalid prekey ID.");

    internal static T ParsePreKey<T>(string field, Func<T> parse)
    {
        try
        {
            return parse();
        }
        catch (Exception error) when (error is CurveException or ArgumentException or FormatException or SignalProtocolException)
        {
            throw new InvalidDataException($"Invalid public key in {field}.", error);
        }
    }
}
