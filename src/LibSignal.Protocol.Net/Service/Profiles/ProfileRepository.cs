// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/network/src/main/java/org/signal/network/api/ProfileRepository.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Net.WebSockets;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.ZkGroup;

namespace LibSignal.Service.Profiles;

/// <summary>A profile lookup and the caller's identifier for matching its result.</summary>
/// <param name="Id">The caller's identifier.</param>
/// <param name="ServiceId">The address to look up.</param>
/// <param name="ProfileKey">The key for versioned ACI profile requests, if available.</param>
/// <param name="Authorization">The optional anonymous authorization.</param>
/// <param name="FetchCredential">Whether to request an expiring profile credential.</param>
public sealed record ProfileFetchRequest<T>(T Id, ServiceId ServiceId, ProfileKey? ProfileKey = null,
    SealedSendAuthorization? Authorization = null, bool FetchCredential = false) where T : notnull;

/// <summary>Completed and outstanding profile lookups from a batch.</summary>
/// <param name="Successes">The profiles received and their optional credentials.</param>
/// <param name="Unregistered">Identifiers whose profile lookup returned HTTP 404.</param>
/// <param name="RetryableFailures">Identifiers to retry, including work interrupted by rate limiting.</param>
/// <param name="RetryAfterSeconds">The retry delay from the rate-limit response.</param>
/// <param name="Error">The status or application error that stopped the batch, when present.</param>
public sealed record ProfileFetchResult<T>(IReadOnlyDictionary<T, ProfileAndCredential> Successes,
    IReadOnlySet<T> Unregistered, IReadOnlySet<T> RetryableFailures, long? RetryAfterSeconds, Exception? Error)
    where T : notnull;

/// <summary>Fetches a batch of legacy profiles using bounded concurrent requests.</summary>
public sealed class ProfileRepository(ProfileService profiles)
{
    private const int MaximumParallelFetches = 32;

    /// <summary>Fetches the configured profiles and records any work that should be retried.</summary>
    public async Task<ProfileFetchResult<T>> FetchProfilesAsync<T>(IReadOnlyCollection<ProfileFetchRequest<T>> requests,
        CancellationToken cancellationToken = default) where T : notnull
    {
        var successes = new ConcurrentDictionary<T, ProfileAndCredential>();
        var unregistered = new ConcurrentDictionary<T, byte>();
        var retry = new ConcurrentDictionary<T, byte>(requests.Select(request => request.Id).Distinct()
            .Select(id => KeyValuePair.Create(id, (byte)0)));
        Exception? batchError = null;
        ServiceStatusException? limit = null;
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var options = new ParallelOptions { CancellationToken = stop.Token, MaxDegreeOfParallelism = MaximumParallelFetches };
        try
        {
            await Parallel.ForEachAsync(requests, options, async (request, token) =>
            {
                try
                {
                    var key = request.ServiceId.Kind == ServiceIdKind.Aci ? request.ProfileKey : null;
                    var profile = await profiles.GetProfileAsync(request.ServiceId, key, key is not null && request.FetchCredential,
                        request.Authorization, cancellationToken: token).ConfigureAwait(false);
                    successes[request.Id] = profile;
                    retry.TryRemove(request.Id, out _);
                }
                catch (ServiceStatusException error) when (error.StatusCode == 404)
                {
                    unregistered.TryAdd(request.Id, 0);
                    retry.TryRemove(request.Id, out _);
                }
                catch (ServiceStatusException error) when (error.StatusCode == 429)
                {
                    Interlocked.CompareExchange(ref limit, error, null);
                    await stop.CancelAsync().ConfigureAwait(false);
                }
                catch (Exception error) when (error is not (ServiceStatusException or MalformedServiceResponseException) &&
                    error is IOException or HttpRequestException or WebSocketException or TimeoutException)
                {
                }
                catch (Exception error) when (error is not OperationCanceledException)
                {
                    if (error is not ServiceStatusException)
                        retry.TryRemove(request.Id, out _);
                    Interlocked.CompareExchange(ref batchError, error, null);
                    await stop.CancelAsync().ConfigureAwait(false);
                }
            }).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && stop.IsCancellationRequested)
        {
        }

        return new(successes, unregistered.Keys.ToHashSet(), retry.Keys.ToHashSet(), limit?.RetryAfterSeconds, batchError ?? limit);
    }
}
