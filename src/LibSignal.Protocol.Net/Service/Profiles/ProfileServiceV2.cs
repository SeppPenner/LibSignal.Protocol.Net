// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/network/src/main/java/org/signal/network/service/ProfileServiceV2.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Service.Proto.Groups;
using LibSignal.ZkGroup;
using Badge = LibSignal.Net.Grpc.Common.Badge;

namespace LibSignal.Service.Profiles;

/// <summary>Chooses the disposition of the avatar when setting a profile.</summary>
public abstract record ProfileAvatarChange
{
    private ProfileAvatarChange() { }

    /// <summary>Retains the current avatar URL.</summary>
    public sealed record Keep : ProfileAvatarChange;

    /// <summary>Clears the current avatar URL.</summary>
    public sealed record Clear : ProfileAvatarChange;

    /// <summary>Uploads the supplied plaintext avatar.</summary>
    /// <param name="Stream">The caller-owned plaintext stream.</param>
    /// <param name="ContentType">The content type for the upload request.</param>
    public sealed record Upload(Stream Stream, string ContentType) : ProfileAvatarChange;
}

/// <summary>The avatar and data hash returned by a successful profile write.</summary>
/// <param name="AvatarUrl">The published avatar URL.</param>
/// <param name="DataHash">The new ciphertext hash.</param>
public sealed record ProfileWriteResult(string? AvatarUrl, ByteString DataHash);

/// <summary>The server rejected an update because the current profile could not be decoded and supplied as the write guard.</summary>
public sealed class UnreadableProfileException : IOException
{
    internal UnreadableProfileException(Exception inner) : base("The current profile could not be read for the write guard.", inner) { }
}

/// <summary>Fetches and updates encrypted profiles over gRPC and caches the badge catalog.</summary>
public sealed class ProfileServiceV2(SignalGrpcClient authenticated, SignalGrpcClient anonymous,
    AvatarCdnUrlValidation avatarUrls, CdnUploads uploads, string avatarUrlPrefix, TimeProvider? timeProvider = null)
{
    private readonly SemaphoreSlim badgeLock = new(1);
    private readonly TimeProvider clock = timeProvider ?? TimeProvider.System;
    private TaggedConfiguration<Badge>? badges;
    private DateTimeOffset badgesFetchedAt;

    /// <summary>Fetches a decrypted profile, falling back to identified access on anonymous authorization rejection.</summary>
    public async Task<FetchedSignalProfile?> GetProfileAsync(Aci aci, ProfileKey key, ByteString? etag = null,
        SealedSendAuthorization? authorization = null, CancellationToken cancellationToken = default)
    {
        if (authorization is not null)
        {
            try
            {
                return await anonymous.GetAnonymousProfileAsync(aci, key, authorization, avatarUrls, etag, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (SignalServiceException<ProfileServiceError> error)
                when (error.Error == ProfileServiceError.FailedUnidentifiedAuthorization)
            {
            }
        }

        return await authenticated.GetProfileAsync(aci, key, avatarUrls, etag, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Reads the current profile, applies the avatar action, and writes the new profile with an optimistic guard.</summary>
    public async Task<ProfileWriteResult> SetProfileAsync(Aci aci, ProfileKey key, SignalProfile profile,
        Func<string?, ProfileAvatarChange> resolveAvatar, bool overrideVersionConflict = false,
        CancellationToken cancellationToken = default)
    {
        FetchedSignalProfile? current;
        bool unreadable = false;
        try
        {
            current = await GetProfileAsync(aci, key, cancellationToken: cancellationToken).ConfigureAwait(false);
        }
        catch (SignalServiceException<ProfileServiceError> error) when (error.Error == ProfileServiceError.NotFound)
        {
            current = null;
        }
        catch (SignalProfileDecodeException)
        {
            current = null;
            unreadable = true;
        }

        var currentUrl = current?.Profile.AvatarUrl;
        var avatarUrl = resolveAvatar(currentUrl) switch
        {
            ProfileAvatarChange.Keep => currentUrl,
            ProfileAvatarChange.Clear => null,
            ProfileAvatarChange.Upload avatar => await UploadAvatarAsync(aci, key, avatar, cancellationToken).ConfigureAwait(false),
            _ => throw new ArgumentException("Expected an avatar action.", nameof(resolveAvatar))
        };
        profile = profile with { AvatarUrl = avatarUrl };
        ByteString hash;
        try
        {
            hash = await authenticated.SetProfileAsync(aci, key, profile, avatarUrls, current?.V2DataHash,
                key.GetVersion(aci), cancellationToken).ConfigureAwait(false);
        }
        catch (SignalServiceException<ProfileServiceError> error)
            when (unreadable && error.Error == ProfileServiceError.ExpectedDataWriteConflict)
        {
            throw new UnreadableProfileException(error);
        }
        catch (ProfileVersionConflictException error) when (overrideVersionConflict)
        {
            hash = await authenticated.SetProfileAsync(aci, key, profile, avatarUrls, expectedVersion: error.CurrentVersion,
                cancellationToken: cancellationToken).ConfigureAwait(false);
        }
        return new(avatarUrl, hash);
    }

    /// <summary>Reads badges and conditionally revalidates the last successful catalog.</summary>
    public async Task<IReadOnlyDictionary<string, Badge>> GetBadgesAsync(bool forceRefresh = false,
        CancellationToken cancellationToken = default)
    {
        await badgeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            DateTimeOffset now = clock.GetUtcNow();
            var maxAge = forceRefresh ? TimeSpan.FromMinutes(10) : TimeSpan.FromDays(1);
            if (badges is not null && now - badgesFetchedAt < maxAge)
                return badges.Entries;
            try
            {
                var response = await authenticated.GetBadgesAsync(badges?.ETag.Memory ?? default, cancellationToken)
                    .ConfigureAwait(false);
                badges = response ?? badges ?? throw new InvalidDataException("A badge request without an ETag returned no catalog.");
                badgesFetchedAt = now;
            }
            catch (Exception error) when (badges is not null && error is IOException or HttpRequestException or TimeoutException)
            {
                return badges.Entries;
            }
            return badges.Entries;
        }
        finally
        {
            badgeLock.Release();
        }
    }

    private async Task<string> UploadAvatarAsync(Aci aci, ProfileKey key, ProfileAvatarChange.Upload avatar, CancellationToken token)
    {
        var form = await authenticated.GetLegacyAvatarUploadFormAsync(aci, key, token).ConfigureAwait(false);
        var attributes = new AvatarUploadAttributes
        {
            Key = form.Key,
            Credential = form.Credential,
            Acl = form.Acl,
            Algorithm = form.Algorithm,
            Date = form.Date,
            Policy = form.Policy,
            Signature = form.Signature
        };
        string path = await ProfileService.UploadAvatarCoreAsync(uploads, attributes, key, avatar.Stream, avatar.ContentType, token)
            .ConfigureAwait(false);
        return avatarUrlPrefix + path;
    }
}
