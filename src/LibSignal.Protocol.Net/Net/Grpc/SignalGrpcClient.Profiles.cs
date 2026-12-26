// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc/profiles.rs and rust/core/src/uri.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Protocol;
using LibSignal.ZkGroup;
using Account = LibSignal.Net.Grpc.Account;
using Common = LibSignal.Net.Grpc.Common;
using Profile = LibSignal.Net.Grpc.Profile;

namespace LibSignal.Net;

/// <summary>Validates avatar URLs against the caller's Signal CDN prefixes.</summary>
public sealed class AvatarCdnUrlValidation
{
    private readonly string[] prefixes;

    /// <summary>Accepts HTTP or HTTPS prefixes ending in a slash.</summary>
    public AvatarCdnUrlValidation(IEnumerable<string> prefixes)
    {
        ArgumentNullException.ThrowIfNull(prefixes);
        this.prefixes = prefixes.ToArray();
        if (this.prefixes.Any(prefix => prefix is null || !prefix.EndsWith('/') ||
            (!prefix.StartsWith("http://", StringComparison.Ordinal) && !prefix.StartsWith("https://", StringComparison.Ordinal))))
            throw new ArgumentException("Each avatar CDN prefix must start with http:// or https:// and end with /.", nameof(prefixes));
    }

    /// <summary>Checks an absolute URL against the configured prefixes and rejects parent paths.</summary>
    public bool IsValid(string url)
    {
        ArgumentNullException.ThrowIfNull(url);
        if (url.Any(character => character <= ' ' || character >= '\x7f' || character == '\\') ||
            !prefixes.Any(prefix => url.StartsWith(prefix, StringComparison.Ordinal)))
            return false;
        string decoded = Uri.UnescapeDataString(url);
        return !decoded.Contains("../", StringComparison.Ordinal) && !decoded.Contains("/..", StringComparison.Ordinal) &&
            Uri.TryCreate(url, UriKind.Absolute, out var address) && address.Host.Length != 0;
    }
}

/// <summary>The decrypted data and cleartext metadata in a Signal profile.</summary>
/// <param name="GivenName">The profile's given name.</param>
/// <param name="FamilyName">The profile's family name.</param>
/// <param name="About">The profile's description.</param>
/// <param name="AboutEmoji">The emoji accompanying the description.</param>
/// <param name="AvatarUrl">The absolute avatar CDN URL, when present.</param>
/// <param name="PhoneNumberSharing">Whether the account shares its phone number, if specified.</param>
/// <param name="PaymentAddress">The decrypted payment address, when present.</param>
/// <param name="BadgeIds">The associated badge IDs.</param>
public sealed record SignalProfile(string GivenName = "", string FamilyName = "", string About = "", string AboutEmoji = "",
    string? AvatarUrl = null, bool? PhoneNumberSharing = false, ByteString? PaymentAddress = null, IReadOnlyList<string>? BadgeIds = null);

/// <summary>A fetched profile and account information necessary to verify or update it.</summary>
/// <param name="Profile">The decrypted, validated profile.</param>
/// <param name="Etag">The verified entity tag for conditional retrieval, when available.</param>
/// <param name="V2DataHash">The ciphertext hash for optimistic concurrency on a version 2 profile.</param>
/// <param name="IdentityKey">The account identity key returned by the service.</param>
/// <param name="UnidentifiedAccessKeyFingerprint">The optional 32-byte unidentified access key fingerprint.</param>
/// <param name="UnrestrictedUnidentifiedAccess">Whether the account permits unrestricted anonymous access.</param>
public sealed record FetchedSignalProfile(SignalProfile Profile, ByteString? Etag, ByteString? V2DataHash, IdentityKey IdentityKey,
    ByteString? UnidentifiedAccessKeyFingerprint, bool UnrestrictedUnidentifiedAccess);

/// <summary>Errors returned by profile and avatar service operations.</summary>
public enum ProfileServiceError
{
    /// <summary>The requested account or profile could not be found.</summary>
    NotFound,
    /// <summary>The provided anonymous authorization was rejected.</summary>
    FailedUnidentifiedAuthorization,
    /// <summary>Registering a credential key is required before requesting an avatar credential.</summary>
    MissingZkCredentialKey,
    /// <summary>The supplied avatar credential presentation was rejected.</summary>
    InvalidAvatarCredentialPresentation,
    /// <summary>The expected profile data hash no longer matches.</summary>
    ExpectedDataWriteConflict,
    /// <summary>The account region cannot publish a payment address.</summary>
    PaymentsForbiddenInRegion,
}

/// <summary>The expected profile key version did not match the service's current version.</summary>
public sealed class ProfileVersionConflictException : IOException
{
    internal ProfileVersionConflictException(ProfileKeyVersion? version) : base("The expected profile key version no longer matches.") =>
        CurrentVersion = version;

    /// <summary>The current profile key version when the service has one.</summary>
    public ProfileKeyVersion? CurrentVersion { get; }
}

/// <summary>A profile's encrypted fields could not be authenticated or decoded.</summary>
public sealed class SignalProfileDecodeException : IOException
{
    internal SignalProfileDecodeException(string message, Exception? inner = null) : base(message, inner) { }
}

public sealed partial class SignalGrpcClient
{
    /// <summary>Checks anonymously whether the ACI or PNI belongs to a registered account.</summary>
    public async Task<bool> CheckAccountExistenceAsync(ServiceId id, CancellationToken cancellationToken = default)
    {
        var response = await CheckAccountExistenceAsync(new Account.CheckAccountExistenceRequest
        {
            ServiceIdentifier = ChatConnection.ToGrpcServiceId(id),
        }, cancellationToken).ConfigureAwait(false);
        return response.AccountExists;
    }

    /// <summary>Fetches a profile over an authenticated connection. Returns null when the entity tag matches.</summary>
    public async Task<FetchedSignalProfile?> GetProfileAsync(Aci aci, ProfileKey key, AvatarCdnUrlValidation avatarUrls,
        ByteString? etag = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(avatarUrls);
        var response = await GetProfileAsync(BuildGetProfileRequest(aci, key, etag), cancellationToken).ConfigureAwait(false);
        return response.ResponseCase switch
        {
            Profile.GetProfileResponse.ResponseOneofCase.Profile => SignalProfileData.Decode(aci, key, response.Profile, avatarUrls),
            Profile.GetProfileResponse.ResponseOneofCase.LegacyProfile => SignalProfileData.Decode(key, response.LegacyProfile, avatarUrls),
            Profile.GetProfileResponse.ResponseOneofCase.EtagMatched => null,
            Profile.GetProfileResponse.ResponseOneofCase.NotFound => throw new SignalServiceException<ProfileServiceError>(ProfileServiceError.NotFound),
            _ => throw new InvalidDataException("Missing profile response."),
        };
    }

    /// <summary>Fetches a profile with an access key or a group send token. Returns null when the entity tag matches.</summary>
    public async Task<FetchedSignalProfile?> GetAnonymousProfileAsync(Aci aci, ProfileKey key, SealedSendAuthorization authorization,
        AvatarCdnUrlValidation avatarUrls, ByteString? etag = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(avatarUrls);
        var request = new Profile.GetProfileAnonymousRequest { Request = BuildGetProfileRequest(aci, key, etag) };
        SetProfileAuthorization(authorization, accessKey => request.UnidentifiedAccessKey = accessKey, token => request.GroupSendToken = token);
        var response = await GetAnonymousProfileAsync(request, cancellationToken).ConfigureAwait(false);
        return response.ResponseCase switch
        {
            Profile.GetProfileAnonymousResponse.ResponseOneofCase.Profile => SignalProfileData.Decode(aci, key, response.Profile, avatarUrls),
            Profile.GetProfileAnonymousResponse.ResponseOneofCase.ProfileV1 => SignalProfileData.Decode(key, response.ProfileV1, avatarUrls),
            Profile.GetProfileAnonymousResponse.ResponseOneofCase.EtagMatched => null,
            Profile.GetProfileAnonymousResponse.ResponseOneofCase.NotFound =>
                throw new SignalServiceException<ProfileServiceError>(ProfileServiceError.NotFound),
            Profile.GetProfileAnonymousResponse.ResponseOneofCase.FailedUnidentifiedAuthorization =>
                throw new SignalServiceException<ProfileServiceError>(ProfileServiceError.FailedUnidentifiedAuthorization),
            _ => throw new InvalidDataException("Missing anonymous profile response."),
        };
    }

    /// <summary>Sets the authenticated account's profile and returns the new ciphertext hash for a subsequent update.</summary>
    public Task<ByteString> SetProfileAsync(Aci aci, ProfileKey key, SignalProfile profile, AvatarCdnUrlValidation avatarUrls,
        ByteString? expectedDataHash = null, ProfileKeyVersion? expectedVersion = null, CancellationToken cancellationToken = default) =>
        SetProfileAsync(aci, key, profile, avatarUrls, expectedDataHash, expectedVersion, null, cancellationToken);

    internal async Task<ByteString> SetProfileAsync(Aci aci, ProfileKey key, SignalProfile profile, AvatarCdnUrlValidation avatarUrls,
        ByteString? expectedDataHash, ProfileKeyVersion? expectedVersion, RandomNumberGenerator? random, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(profile);
        ArgumentNullException.ThrowIfNull(avatarUrls);
        if (expectedDataHash is not null && expectedDataHash.Length != 32)
            throw new ArgumentException("Expected a 32-byte profile data hash.", nameof(expectedDataHash));
        SignalProfileData.Validate(profile, avatarUrls, sanitize: false);
        if (profile.PhoneNumberSharing is null)
            throw new ArgumentException("An outgoing profile requires a phone number sharing flag.", nameof(profile));
        var (request, hash) = SignalProfileData.Encode(aci, key, profile, expectedDataHash, expectedVersion, random);
        var response = await SetProfileAsync(request, cancellationToken).ConfigureAwait(false);
        if (response.Result is not null)
            return hash;
        if (response.ExpectedDataWriteConflict is not null)
            throw new SignalServiceException<ProfileServiceError>(ProfileServiceError.ExpectedDataWriteConflict);
        if (response.PaymentsForbiddenInRegion is not null)
            throw new SignalServiceException<ProfileServiceError>(ProfileServiceError.PaymentsForbiddenInRegion);
        if (response.ExpectedVersionWriteConflict is { } conflict)
        {
            var version = conflict.CurrentProfileVersion;
            if (version.Length is not (0 or 32))
                throw new InvalidDataException("Invalid current profile version length.");
            throw new ProfileVersionConflictException(version.IsEmpty ? null : new ProfileKeyVersion(version.ToByteArray()));
        }
        throw new InvalidDataException("Missing set-profile response.");
    }

    /// <summary>Fetches publicly visible capabilities using an access key or a group send token.</summary>
    public async Task<IReadOnlySet<Common.DeviceCapability>> GetAnonymousAccountCapabilitiesAsync(Aci aci,
        SealedSendAuthorization authorization, CancellationToken cancellationToken = default)
    {
        var request = new Account.GetCapabilitiesAnonymousRequest { AccountIdentifier = ChatConnection.ToGrpcServiceId(aci.ToServiceId()) };
        SetProfileAuthorization(authorization, accessKey => request.UnidentifiedAccessKey = accessKey, token => request.GroupSendToken = token);
        var response = await GetAnonymousAccountCapabilitiesAsync(request, cancellationToken).ConfigureAwait(false);
        if (response.NotFound is not null)
            throw new SignalServiceException<ProfileServiceError>(ProfileServiceError.NotFound);
        if (response.FailedUnidentifiedAuthorization is not null)
            throw new SignalServiceException<ProfileServiceError>(ProfileServiceError.FailedUnidentifiedAuthorization);
        return ParseAccountCapabilities(response.Capabilities);
    }

    /// <summary>Obtains and verifies an anonymous avatar upload credential for the account.</summary>
    public Task<AvatarUploadCredential> GetAvatarCredentialAsync(Aci aci, ZkCredentialKeyPair key, long rotationId,
        GenericServerPublicParams server, ulong currentTime, CancellationToken cancellationToken = default) =>
        GetAvatarCredentialAsync(aci, key, rotationId, server, currentTime, RandomNumberGenerator.GetBytes(32), cancellationToken);

    internal async Task<AvatarUploadCredential> GetAvatarCredentialAsync(Aci aci, ZkCredentialKeyPair key, long rotationId,
        GenericServerPublicParams server, ulong currentTime, ReadOnlyMemory<byte> randomness, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(server);
        ArgumentOutOfRangeException.ThrowIfNegative(rotationId);
        var context = AvatarUploadCredentialRequestContext.Create(aci, key, (ulong)rotationId, randomness.Span);
        var response = await GetAvatarCredentialAsync(new Profile.GetAvatarCredentialRequest
        {
            AvatarCredentialRequest = ByteString.CopyFrom(context.Request.Serialize()),
        }, cancellationToken).ConfigureAwait(false);
        if (response.MissingZkCredentialKey is not null)
            throw new SignalServiceException<ProfileServiceError>(ProfileServiceError.MissingZkCredentialKey);
        if (!response.HasAvatarCredential)
            throw new InvalidDataException("Missing avatar credential response.");
        try
        {
            var issued = AvatarUploadCredentialResponse.Deserialize(response.AvatarCredential.Span);
            return context.Receive(issued, server, currentTime);
        }
        catch (Exception error) when (error is CryptographicException or FormatException or ArgumentException or IOException)
        {
            throw new InvalidDataException("The avatar credential response could not be verified.", error);
        }
    }

    /// <summary>Gets the S3 form for creating a legacy avatar with the given profile key.</summary>
    public async Task<Common.S3UploadForm> GetLegacyAvatarUploadFormAsync(Aci aci, ProfileKey key, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        var response = await SetV1AvatarAsync(new Profile.SetV1AvatarRequest
        {
            Version = key.GetVersion(aci).ToString(), Commitment = ByteString.CopyFrom(key.GetCommitment(aci).Serialize()),
        }, cancellationToken).ConfigureAwait(false);
        return response.Form ?? throw new InvalidDataException("Missing legacy avatar upload form.");
    }

    /// <summary>Gets an S3 upload form using an anonymous avatar credential presentation.</summary>
    public async Task<Common.S3UploadForm> GetAvatarUploadFormAsync(AvatarUploadCredentialPresentation credential, uint length,
        CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfZero(length);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(length, 10485760u);
        var response = await GetAvatarUploadFormAsync(new Profile.GetAvatarUploadFormRequest
        {
            AvatarCredentialPresentation = SerializeAvatarPresentation(credential), UploadLength = length,
        }, cancellationToken).ConfigureAwait(false);
        CheckAvatarCredentialRejection(response.InvalidCredentialPresentation);
        return response.AvatarUploadForm ?? throw new InvalidDataException("Missing avatar upload form.");
    }

    /// <summary>Extends the avatar's lifetime and returns its URL, when present.</summary>
    public async Task<string?> ExtendAvatarTtlAsync(AvatarUploadCredentialPresentation credential, CancellationToken cancellationToken = default)
    {
        var response = await ExtendAvatarTTLAsync(new Profile.ExtendAvatarTTLRequest
        {
            AvatarCredentialPresentation = SerializeAvatarPresentation(credential),
        }, cancellationToken).ConfigureAwait(false);
        CheckAvatarCredentialRejection(response.InvalidCredentialPresentation);
        if (response.HasUrl)
            return response.Url;
        if (response.NotFound is not null)
            return null;
        throw new InvalidDataException("Missing avatar expiration response.");
    }

    /// <summary>Deletes an avatar from the CDN. Update the profile separately to remove its URL.</summary>
    public async Task DeleteAvatarAsync(AvatarUploadCredentialPresentation credential, CancellationToken cancellationToken = default)
    {
        var response = await DeleteAvatarAsync(new Profile.DeleteAvatarRequest
        {
            AvatarCredentialPresentation = SerializeAvatarPresentation(credential),
        }, cancellationToken).ConfigureAwait(false);
        CheckAvatarCredentialRejection(response.InvalidCredentialPresentation);
        if (response.Success is null)
            throw new InvalidDataException("Missing avatar deletion response.");
    }

    private static ByteString SerializeAvatarPresentation(AvatarUploadCredentialPresentation credential)
    {
        ArgumentNullException.ThrowIfNull(credential);
        return ByteString.CopyFrom(credential.Serialize());
    }

    private static void CheckAvatarCredentialRejection(Grpc.Errors.FailedZkAuthentication? rejection)
    {
        if (rejection is not null)
            throw new SignalServiceException<ProfileServiceError>(ProfileServiceError.InvalidAvatarCredentialPresentation);
    }

    private static Profile.GetProfileRequest BuildGetProfileRequest(Aci aci, ProfileKey key, ByteString? etag)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (etag is not null && etag.Length != 10)
            throw new ArgumentException("Expected a 10-byte profile entity tag.", nameof(etag));
        return new Profile.GetProfileRequest
        {
            AccountIdentifier = ChatConnection.ToGrpcServiceId(aci.ToServiceId()),
            Version = ByteString.CopyFrom(key.GetVersion(aci).Bytes),
            Etag = etag ?? ByteString.Empty,
        };
    }

    private static void SetProfileAuthorization(SealedSendAuthorization authorization, Action<ByteString> setAccessKey,
        Action<ByteString> setGroupToken)
    {
        ArgumentNullException.ThrowIfNull(authorization);
        if (authorization.Value is not { } value)
            throw new ArgumentException("Expected an unidentified access key or a group send token.", nameof(authorization));
        if (authorization.Header == "unidentified-access-key")
            setAccessKey(ByteString.FromBase64(value));
        else
            setGroupToken(ByteString.FromBase64(value));
    }
}
