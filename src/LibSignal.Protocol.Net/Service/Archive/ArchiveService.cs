// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/network/src/main/java/org/signal/network/service/ArchiveService.kt and ArchiveCacheStore.kt
// (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.AccountKeys;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.ZkGroup;

namespace LibSignal.Service.Archive;

/// <summary>Time-limited headers for reading the specified archive CDN.</summary>
/// <param name="Cdn">The CDN for which the headers were issued.</param>
/// <param name="FetchedAt">When the headers were received.</param>
/// <param name="Headers">The required read credentials.</param>
public sealed record ArchiveReadCredentials(uint Cdn, DateTimeOffset FetchedAt, IReadOnlyDictionary<string, string> Headers)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(ArchiveReadCredentials);
}

/// <summary>Persistable initialization and credential state for one backup type.</summary>
/// <param name="Initialized">Whether the backup ID and public key have been registered.</param>
/// <param name="Credentials">The available credentials keyed by their redemption day.</param>
/// <param name="ReadCredentials">The most recent CDN read credentials for this backup type.</param>
public sealed record ArchiveCredentialCache(bool Initialized, IReadOnlyList<ArchiveServiceCredential> Credentials,
    ArchiveReadCredentials? ReadCredentials = null);

/// <summary>Persistable credential state for the message and media archives.</summary>
/// <param name="Messages">The message archive state.</param>
/// <param name="Media">The media archive state.</param>
/// <param name="MediaCdnPath">The latest media CDN directory, if resolved.</param>
public sealed record ArchiveCacheState(ArchiveCredentialCache Messages, ArchiveCredentialCache Media, string? MediaCdnPath = null)
{
    /// <summary>Creates an uninitialized cache for a new account.</summary>
    public static ArchiveCacheState Empty { get; } = new(new(false, []), new(false, []));
}

/// <summary>Provides the account keys and persists archive credential state.</summary>
public interface IArchiveCacheStore
{
    /// <summary>The account owning the backup IDs.</summary>
    Aci Account { get; }

    /// <summary>The key used to access the message backup.</summary>
    BackupKey MessageKey { get; }

    /// <summary>The key used to access the media backup.</summary>
    BackupKey MediaKey { get; }

    /// <summary>Whether this is a linked device.</summary>
    bool IsLinkedDevice { get; }

    /// <summary>Whether registration is still waiting for the account's backup keys.</summary>
    bool IsBeforeRestore { get; }

    /// <summary>Loads the current archive cache.</summary>
    Task<ArchiveCacheState> ReadAsync(CancellationToken cancellationToken);

    /// <summary>Atomically persists updated archive state.</summary>
    Task SaveAsync(ArchiveCacheState state, CancellationToken cancellationToken);

    /// <summary>Records a media entitlement rejection.</summary>
    Task OnNotEntitledAsync(CancellationToken cancellationToken);
}

/// <summary>The credentials and keys used to access the two archives.</summary>
/// <param name="Messages">The message archive access.</param>
/// <param name="Media">The media archive access.</param>
public sealed record ArchiveAccessPair(ArchiveServiceAccess Messages, ArchiveServiceAccess Media);

/// <summary>The location and read credentials for a message backup.</summary>
/// <param name="Location">The location on the CDN.</param>
/// <param name="ReadCredentials">The headers required to read the location.</param>
public sealed record ArchiveFileLocation(MessageBackupInfo Location, ArchiveReadCredentials ReadCredentials);

/// <summary>Coordinates initialization, prefetch and anonymous access for the account's archives.</summary>
public sealed class ArchiveService(ArchiveApi api, IArchiveCacheStore store, GenericServerPublicParams server,
    TimeProvider? timeProvider = null)
{
    private static readonly ConditionalWeakTable<IArchiveCacheStore, SemaphoreSlim> Locks = new();
    private readonly SemaphoreSlim mutex = Locks.GetValue(store, _ => new(1));
    private readonly TimeProvider clock = timeProvider ?? TimeProvider.System;

    /// <summary>Gets today's access pair, initializing the account's pending archives when applicable.</summary>
    public Task<ArchiveAccessPair> GetArchiveServiceAccessAsync(CancellationToken cancellationToken = default) =>
        WithCacheAsync(async (state, token) => (await InitializeAsync(state, token).ConfigureAwait(false)).Access, cancellationToken);

    /// <summary>Reserves the requested backup identifiers and invalidates their cached credentials.</summary>
    public Task ReserveBackupIdsAsync(bool includeMedia = true, CancellationToken cancellationToken = default) =>
        WithCacheAsync(async (state, token) =>
        {
            await api.ReserveBackupIdsAsync(store.Account, store.MessageKey, includeMedia ? store.MediaKey : null, token)
                .ConfigureAwait(false);
            await store.SaveAsync(state with
            {
                Messages = ClearCredentials(state.Messages),
                Media = includeMedia ? ClearCredentials(state.Media) : state.Media
            }, token).ConfigureAwait(false);
            return true;
        }, cancellationToken);

    /// <summary>Fetches a new batch when either cache lacks credentials for today or three days from today.</summary>
    public Task RefreshServiceCredentialsIfNecessaryAsync(CancellationToken cancellationToken = default) =>
        WithCacheAsync(async (state, token) =>
        {
            if (store.IsBeforeRestore || (!store.IsLinkedDevice && !(state.Messages.Initialized && state.Media.Initialized)))
                return false;
            var now = clock.GetUtcNow();
            var future = RedemptionDay(now.AddDays(3));
            if (FindAccess(state, RedemptionDay(now)) is null || FindAccess(state, future) is null)
                await FetchCredentialsAsync(state, now, token).ConfigureAwait(false);
            return true;
        }, cancellationToken);

    /// <summary>Reads the authenticated archive tier, optionally without initialization or cache repair.</summary>
    public Task<BackupLevel> GetBackupLevelAsync(bool initialize = true, CancellationToken cancellationToken = default) =>
        WithCacheAsync(async (state, token) =>
        {
            var resolved = initialize ? await InitializeAsync(state, token).ConfigureAwait(false) :
                await GetAccessAsync(state, token, selfHeal: false).ConfigureAwait(false);
            var auth = await AuthenticateAsync(resolved.State, resolved.Access.Messages, initialize, token).ConfigureAwait(false);
            return auth.Level;
        }, cancellationToken);

    /// <summary>Renews the message backup and, for paid accounts, the media backup.</summary>
    public Task RefreshBackupAsync(CancellationToken cancellationToken = default) => WithCacheAsync(async (state, token) =>
    {
        var resolved = await InitializeAsync(state, token).ConfigureAwait(false);
        var messages = await AuthenticateAsync(resolved.State, resolved.Access.Messages, true, token).ConfigureAwait(false);
        await api.RefreshAsync(messages, token).ConfigureAwait(false);
        if (messages.Level == BackupLevel.Paid)
        {
            var media = await AuthenticateAsync(resolved.State, resolved.Access.Media, true, token).ConfigureAwait(false);
            await api.RefreshAsync(media, token).ConfigureAwait(false);
        }
        return true;
    }, cancellationToken);

    /// <summary>Obtains the authenticated location and cached CDN read credentials for the message backup.</summary>
    public Task<ArchiveFileLocation> GetMessageBackupFileLocationAsync(CancellationToken cancellationToken = default) =>
        WithCacheAsync(async (state, token) =>
        {
            var resolved = await InitializeAsync(state, token).ConfigureAwait(false);
            var auth = await AuthenticateAsync(resolved.State, resolved.Access.Messages, true, token).ConfigureAwait(false);
            var location = await api.GetMessageBackupInfoAsync(auth, token).ConfigureAwait(false);
            var credentials = await GetReadCredentialsAsync(resolved.State, BackupCredentialType.Messages, auth, location.Cdn, token)
                .ConfigureAwait(false);
            return new ArchiveFileLocation(location, credentials);
        }, cancellationToken);

    /// <summary>Checks an externally supplied message backup key with fresh credentials.</summary>
    public async Task<ArchiveFileLocation> GetMessageBackupFileLocationForKeyAsync(Aci account, BackupKey key,
        CancellationToken cancellationToken = default)
    {
        var auth = await GetFreshMessageAuthenticationAsync(account, key, cancellationToken).ConfigureAwait(false);
        var location = await api.GetMessageBackupInfoAsync(auth, cancellationToken).ConfigureAwait(false);
        var headers = await api.GetCdnCredentialsAsync(auth, location.Cdn, cancellationToken).ConfigureAwait(false);
        return new(location, new(location.Cdn, clock.GetUtcNow(), headers));
    }

    /// <summary>Checks an externally supplied message backup key and reads its backup metadata.</summary>
    public async Task<MessageBackupInfo> GetMessageBackupInfoForKeyAsync(Aci account, BackupKey key,
        CancellationToken cancellationToken = default)
    {
        var auth = await GetFreshMessageAuthenticationAsync(account, key, cancellationToken).ConfigureAwait(false);
        return await api.GetMessageBackupInfoAsync(auth, cancellationToken).ConfigureAwait(false);
    }

    private async Task<BackupAuthentication> GetFreshMessageAuthenticationAsync(Aci account, BackupKey key, CancellationToken token)
    {
        var now = clock.GetUtcNow();
        var credentials = await api.GetCredentialsAsync(now, token).ConfigureAwait(false);
        var credential = credentials.Messages.FirstOrDefault(entry => entry.RedemptionTime == RedemptionDay(now))
            ?? throw new InvalidDataException("The response did not contain today's message archive credential.");
        return new ArchiveServiceAccess(credential, key, BackupCredentialType.Messages).Authenticate(account, server);
    }

    /// <summary>Reads and caches the media archive's directory.</summary>
    public Task<string> GetArchivedMediaCdnPathAsync(CancellationToken cancellationToken = default) =>
        WithCacheAsync(async (state, token) =>
        {
            if (state.MediaCdnPath is { } path)
                return path;
            var resolved = await InitializeAsync(state, token).ConfigureAwait(false);
            var auth = await AuthenticateAsync(resolved.State, resolved.Access.Media, true, token).ConfigureAwait(false);
            var info = await api.GetMediaBackupInfoAsync(auth, token).ConfigureAwait(false);
            string mediaPath = info.BackupDirectory + "/" + info.MediaDirectory;
            await store.SaveAsync(resolved.State with { MediaCdnPath = mediaPath }, token).ConfigureAwait(false);
            return mediaPath;
        }, cancellationToken);

    /// <summary>Reads the CDN credentials for the requested archive type.</summary>
    public Task<ArchiveReadCredentials> GetCdnReadCredentialsAsync(BackupCredentialType type, uint cdn,
        CancellationToken cancellationToken = default) => WithCacheAsync(async (state, token) =>
    {
        var resolved = await InitializeAsync(state, token).ConfigureAwait(false);
        var auth = await AuthenticateAsync(resolved.State, AccessFor(resolved.Access, type), true, token).ConfigureAwait(false);
        return await GetReadCredentialsAsync(resolved.State, type, auth, cdn, token).ConfigureAwait(false);
    }, cancellationToken);

    /// <summary>Runs a request with fresh signed archive access and clears rejected credentials for that archive type.</summary>
    public Task<T> RunArchiveRequestAsync<T>(BackupCredentialType type, Func<BackupAuthentication, CancellationToken, Task<T>> request,
        CancellationToken cancellationToken = default) => WithCacheAsync(async (state, token) =>
    {
        var resolved = await InitializeAsync(state, token).ConfigureAwait(false);
        var auth = await AuthenticateAsync(resolved.State, AccessFor(resolved.Access, type), true, token).ConfigureAwait(false);
        try
        {
            return await request(auth, token).ConfigureAwait(false);
        }
        catch (Exception error) when (IsUnauthorized(error))
        {
            await ResetAsync(resolved.State, type, token).ConfigureAwait(false);
            throw;
        }
        catch (ArchiveStatusException error) when (type == BackupCredentialType.Media && error.Failure == ArchiveFailure.Forbidden)
        {
            await store.OnNotEntitledAsync(token).ConfigureAwait(false);
            throw;
        }
    }, cancellationToken);

    private async Task<(ArchiveCacheState State, ArchiveAccessPair Access)> InitializeAsync(ArchiveCacheState state, CancellationToken token)
    {
        bool messages = !state.Messages.Initialized && !store.IsLinkedDevice && !store.IsBeforeRestore;
        bool media = !state.Media.Initialized && !store.IsLinkedDevice && !store.IsBeforeRestore;
        if (messages || media)
        {
            try
            {
                await api.ReserveBackupIdsAsync(store.Account, messages ? store.MessageKey : null, media ? store.MediaKey : null, token)
                    .ConfigureAwait(false);
            }
            catch (Exception error) when (IsUnauthorized(error))
            {
                await ResetAsync(state, null, token).ConfigureAwait(false);
                throw;
            }

            state = state with
            {
                Messages = messages ? ClearCredentials(state.Messages) : state.Messages,
                Media = media ? ClearCredentials(state.Media) : state.Media
            };
            await store.SaveAsync(state, token).ConfigureAwait(false);
        }

        var resolved = await GetAccessAsync(state, token, !store.IsBeforeRestore).ConfigureAwait(false);
        state = resolved.State;
        if (messages)
            state = await RegisterAsync(state, resolved.Access.Messages, token).ConfigureAwait(false);
        if (media)
            state = await RegisterAsync(state, resolved.Access.Media, token).ConfigureAwait(false);
        return (state, resolved.Access);
    }

    private async Task<ArchiveCacheState> RegisterAsync(ArchiveCacheState state, ArchiveServiceAccess access, CancellationToken token)
    {
        var auth = await AuthenticateAsync(state, access, true, token).ConfigureAwait(false);
        try
        {
            await api.SetPublicKeyAsync(auth, token).ConfigureAwait(false);
        }
        catch (Exception error) when (IsUnauthorized(error))
        {
            await ResetAsync(state, access.Type, token).ConfigureAwait(false);
            throw;
        }
        state = UpdateCache(state, access.Type, CacheFor(state, access.Type) with { Initialized = true });
        await store.SaveAsync(state, token).ConfigureAwait(false);
        return state;
    }

    private async Task<(ArchiveCacheState State, ArchiveAccessPair Access)> GetAccessAsync(ArchiveCacheState state,
        CancellationToken token, bool selfHeal)
    {
        var now = clock.GetUtcNow();
        ulong day = RedemptionDay(now);
        if (FindAccess(state, day) is { } access)
            return (state, access);
        state = await FetchCredentialsAsync(state, now, token, selfHeal).ConfigureAwait(false);
        return (state, FindAccess(state, day) ?? throw new InvalidDataException("The response did not contain both credentials for today."));
    }

    private async Task<ArchiveCacheState> FetchCredentialsAsync(ArchiveCacheState state, DateTimeOffset now,
        CancellationToken token, bool selfHeal = true)
    {
        ArchiveCredentials credentials;
        try
        {
            credentials = await api.GetCredentialsAsync(now, token).ConfigureAwait(false);
        }
        catch (Exception error) when (selfHeal && IsUnauthorized(error))
        {
            await ResetAsync(state, null, token).ConfigureAwait(false);
            throw;
        }
        ulong day = RedemptionDay(now);
        var updated = state with
        {
            Messages = Merge(state.Messages, credentials.Messages, day),
            Media = Merge(state.Media, credentials.Media, day)
        };
        await store.SaveAsync(updated, token).ConfigureAwait(false);
        return updated;
    }

    private async Task<BackupAuthentication> AuthenticateAsync(ArchiveCacheState state, ArchiveServiceAccess access, bool selfHeal,
        CancellationToken token)
    {
        try
        {
            return access.Authenticate(store.Account, server);
        }
        catch (CryptographicException) when (selfHeal && !store.IsBeforeRestore)
        {
            await ResetAsync(state, access.Type, token).ConfigureAwait(false);
            throw;
        }
    }

    private async Task<ArchiveReadCredentials> GetReadCredentialsAsync(ArchiveCacheState state, BackupCredentialType type,
        BackupAuthentication auth, uint cdn, CancellationToken token)
    {
        var cache = CacheFor(state, type);
        var now = clock.GetUtcNow();
        if (cache.ReadCredentials is { } cached && cached.Cdn == cdn && now >= cached.FetchedAt &&
            now - cached.FetchedAt < TimeSpan.FromHours(12))
            return cached;
        var headers = await api.GetCdnCredentialsAsync(auth, cdn, token).ConfigureAwait(false);
        var credentials = new ArchiveReadCredentials(cdn, now, headers);
        await store.SaveAsync(UpdateCache(state, type, cache with { ReadCredentials = credentials }), token).ConfigureAwait(false);
        return credentials;
    }

    private Task ResetAsync(ArchiveCacheState state, BackupCredentialType? type, CancellationToken token) =>
        store.SaveAsync(state with
        {
            Messages = type is null or BackupCredentialType.Messages ? ArchiveCacheState.Empty.Messages : state.Messages,
            Media = type is null or BackupCredentialType.Media ? ArchiveCacheState.Empty.Media : state.Media,
            MediaCdnPath = type is null or BackupCredentialType.Media ? null : state.MediaCdnPath
        }, token);

    private ArchiveAccessPair? FindAccess(ArchiveCacheState state, ulong day)
    {
        var messages = state.Messages.Credentials.FirstOrDefault(entry => entry.RedemptionTime == day);
        var media = state.Media.Credentials.FirstOrDefault(entry => entry.RedemptionTime == day);
        return messages is null || media is null ? null : new(new(messages, store.MessageKey, BackupCredentialType.Messages),
            new(media, store.MediaKey, BackupCredentialType.Media));
    }

    private async Task<T> WithCacheAsync<T>(Func<ArchiveCacheState, CancellationToken, Task<T>> use, CancellationToken token)
    {
        await mutex.WaitAsync(token).ConfigureAwait(false);
        try
        {
            return await use(await store.ReadAsync(token).ConfigureAwait(false), token).ConfigureAwait(false);
        }
        finally
        {
            mutex.Release();
        }
    }

    private static ArchiveCredentialCache Merge(ArchiveCredentialCache cache, IReadOnlyList<ArchiveServiceCredential> fresh, ulong day) =>
        cache with { Credentials = fresh.Concat(cache.Credentials).Where(entry => entry.RedemptionTime >= day)
            .DistinctBy(entry => entry.RedemptionTime).ToArray() };

    private static ArchiveCredentialCache ClearCredentials(ArchiveCredentialCache cache) =>
        cache with { Credentials = [], ReadCredentials = null };

    private static ArchiveCredentialCache CacheFor(ArchiveCacheState state, BackupCredentialType type) => type switch
    {
        BackupCredentialType.Messages => state.Messages,
        BackupCredentialType.Media => state.Media,
        _ => throw new ArgumentOutOfRangeException(nameof(type))
    };

    private static ArchiveServiceAccess AccessFor(ArchiveAccessPair access, BackupCredentialType type) => type switch
    {
        BackupCredentialType.Messages => access.Messages,
        BackupCredentialType.Media => access.Media,
        _ => throw new ArgumentOutOfRangeException(nameof(type))
    };

    private static ArchiveCacheState UpdateCache(ArchiveCacheState state, BackupCredentialType type, ArchiveCredentialCache cache) =>
        type == BackupCredentialType.Messages ? state with { Messages = cache } : state with { Media = cache };

    private static ulong RedemptionDay(DateTimeOffset now) =>
        checked((ulong)new DateTimeOffset(now.UtcDateTime.Date).ToUnixTimeSeconds());

    private static bool IsUnauthorized(Exception error) => error is BackupAuthenticationException or
        ArchiveStatusException { Failure: ArchiveFailure.Unauthorized };
}
