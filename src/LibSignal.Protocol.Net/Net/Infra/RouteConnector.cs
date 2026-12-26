// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/route/{connect,schedule,resolve}.rs and rust/net/infra/src/tcp_ssl.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Runtime.ExceptionServices;
using System.Security.Authentication;
using System.Threading;
using System.Threading.Tasks;

namespace LibSignal.Net;

internal static class RouteConnector
{
    private static readonly TimeSpan AddressDelay = TimeSpan.FromMilliseconds(300);
    private static readonly TimeSpan PendingConnectionDelay = TimeSpan.FromMilliseconds(500);
    private static readonly TimeSpan ResolutionDebounce = TimeSpan.FromSeconds(5);

    internal static TimeSpan TlsTimeout(TimeSpan transportDuration) =>
        TlsTimeout(transportDuration, TimeSpan.FromSeconds(3));

    internal static TimeSpan TlsTimeout(TimeSpan transportDuration, TimeSpan minimum) =>
        TimeSpan.FromSeconds(Math.Max(minimum.TotalSeconds, transportDuration.TotalSeconds * 5));

    internal readonly record struct Candidate<T>(RouteHistory.RouteKey Key, Func<CancellationToken, Task<T>> Connect);

    private readonly record struct InProgress<T>(Candidate<T> Candidate, TimeSpan Started, Task<T> Connection);

    internal static IEnumerable<IPAddress> Interleave(IEnumerable<IPAddress> candidates, bool useIpv6)
    {
        using var ipv4 = candidates.Where(ip => ip.AddressFamily == AddressFamily.InterNetwork).Distinct().GetEnumerator();
        using var ipv6 = candidates.Where(ip => ip.AddressFamily == AddressFamily.InterNetworkV6).Distinct().GetEnumerator();
        bool has4 = ipv4.MoveNext();
        bool has6 = useIpv6 && ipv6.MoveNext();
        while (has4 || has6)
        {
            if (has6)
            {
                yield return ipv6.Current;
                has6 = ipv6.MoveNext();
            }
            if (has4)
            {
                yield return ipv4.Current;
                has4 = ipv4.MoveNext();
            }
        }
    }

    internal static async Task<T> RaceAsync<T>(
        IReadOnlyList<Func<CancellationToken, Task<Candidate<T>[]>>> providers, TimeProvider clock, RouteHistory history,
        CancellationToken cancellationToken, Func<Exception, bool>? isFatal = null,
        RouteHistory.RouteKey service = default, RouteHistory? serviceHistory = null,
        Func<Exception, bool>? coolDownService = null, bool preconnecting = false,
        bool diagnoseUntrustedCertificate = false, bool continueOnInterfaceChange = false) where T : IAsyncDisposable
    {
        using var attemptCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        CancellationToken token = attemptCancellation.Token;
        var unresolved = providers.Select((resolve, index) => (Index: index, Routes: resolve(token))).ToList();
        var queue = new PriorityQueue<Candidate<T>, (TimeSpan Due, int Group, int Index)>();
        var pending = new List<InProgress<T>>();
        var outcomes = new List<RouteHistory.Outcome>();
        Task changed = history.Changed;
        TimeSpan lastStart = TimeSpan.Zero;
        TimeSpan? debounceUntil = null;
        TimeSpan failureStart = TimeSpan.MaxValue;
        TimeSpan certificateFailureStart = TimeSpan.MaxValue;
        ExceptionDispatchInfo? failure = null;
        ExceptionDispatchInfo? certificateFailure = null;
        bool? serviceSucceeded = null;
        history.RemoveExpired();
        serviceHistory?.RemoveExpired();
        TimeSpan started = history.Now;
        TimeSpan earliest = started + (serviceHistory?.Delay(service, serviceHistory.Now) ?? TimeSpan.Zero);
        TimeSpan serviceStarted = serviceHistory?.Now ?? TimeSpan.Zero;
        try
        {
            while (unresolved.Count != 0 || queue.Count != 0 || pending.Count != 0)
            {
                cancellationToken.ThrowIfCancellationRequested();
                TimeSpan now = history.Now;
                if (changed.IsCompleted)
                {
                    changed = history.Changed;
                    var queued = queue.UnorderedItems.ToArray();
                    queue.Clear();
                    foreach (var item in queued)
                        Enqueue(item.Element, now, item.Priority.Group, item.Priority.Index);
                }

                int finished = pending.FindIndex(attempt => attempt.Connection.IsCompleted);
                if (finished >= 0)
                {
                    InProgress<T> attempt = pending[finished];
                    pending.RemoveAt(finished);
                    try
                    {
                        T connection = await attempt.Connection.ConfigureAwait(false);
                        outcomes.Add(new RouteHistory.Outcome(attempt.Candidate.Key, attempt.Started, true));
                        serviceSucceeded = true;
                        return connection;
                    }
                    catch (Exception error) when (IsRouteFailure(error) && (continueOnInterfaceChange || error is not RouteInterfaceChangedException) &&
                        isFatal?.Invoke(error) != true)
                    {
                        if (diagnoseUntrustedCertificate && attempt.Started < certificateFailureStart &&
                            SignalUntrustedCertificateException.Find(error) is { } untrustedCertificate)
                        {
                            certificateFailureStart = attempt.Started;
                            certificateFailure = ExceptionDispatchInfo.Capture(untrustedCertificate);
                        }
                        if (attempt.Started < failureStart)
                        {
                            failureStart = attempt.Started;
                            failure = ExceptionDispatchInfo.Capture(error);
                        }
                        outcomes.Add(new RouteHistory.Outcome(attempt.Candidate.Key, attempt.Started, false));
                    }
                    catch (Exception error) when (coolDownService?.Invoke(error) == true)
                    {
                        serviceSucceeded = false;
                        throw;
                    }
                    continue;
                }

                // Keep a resolution that completes while deciding what to wait for in the wait set.
                Task[] resolutionWaits = unresolved.Where(group => !group.Routes.IsCompleted)
                    .Select(group => (Task)group.Routes).ToArray();
                if (unresolved.Count != 0)
                {
                    int resolved = unresolved.FindIndex(group => group.Routes.IsCompleted);
                    if (resolved > 0)
                        debounceUntil ??= now + ResolutionDebounce;
                    if (resolved == 0 || resolved > 0 &&
                        (now >= debounceUntil || unresolved.All(group => group.Routes.IsCompleted)))
                    {
                        var group = unresolved[resolved];
                        unresolved.RemoveAt(resolved);
                        debounceUntil = null;
                        Candidate<T>[] routes = await group.Routes.ConfigureAwait(false);
                        for (int i = 0; i < routes.Length; i++)
                            Enqueue(routes[i], now, group.Index, i);
                        continue;
                    }
                }

                TimeSpan? wakeAt = debounceUntil;
                if (queue.TryPeek(out Candidate<T> candidate, out var schedule))
                {
                    TimeSpan nextStart = lastStart + PendingConnectionDelay * pending.Count;
                    TimeSpan due = schedule.Due > nextStart ? schedule.Due : nextStart;
                    if (due <= now)
                    {
                        queue.Dequeue();
                        lastStart = now;
                        pending.Add(new InProgress<T>(candidate, now, ConnectCandidateAsync(candidate, token)));
                        continue;
                    }
                    if (wakeAt is null || due < wakeAt)
                        wakeAt = due;
                }

                using var wake = CancellationTokenSource.CreateLinkedTokenSource(token);
                TimeSpan wait = wakeAt is { } time ? time - history.Now : Timeout.InfiniteTimeSpan;
                Task timer = Task.Delay(wakeAt is not null && wait < TimeSpan.Zero ? TimeSpan.Zero : wait, clock, wake.Token);
                await Task.WhenAny(pending.Select(attempt => (Task)attempt.Connection)
                    .Concat(resolutionWaits)
                    .Append(changed).Append(timer)).ConfigureAwait(false);
                await wake.CancelAsync().ConfigureAwait(false);
            }
        }
        finally
        {
            if (!cancellationToken.IsCancellationRequested)
            {
                history.Record(preconnecting ? outcomes : ClassifyOutcomes(outcomes));
                if (!preconnecting && serviceSucceeded is { } succeeded && serviceHistory is not null)
                {
                    var serviceOutcome = new RouteHistory.Outcome(service, serviceStarted, succeeded);
                    serviceHistory.Record([serviceOutcome, serviceOutcome]);
                }
            }
            await attemptCancellation.CancelAsync().ConfigureAwait(false);
            foreach (InProgress<T> attempt in pending)
            {
                try
                {
                    await using T unused = await attempt.Connection.ConfigureAwait(false);
                }
                catch (Exception error) when (IsRouteFailure(error) || error is OperationCanceledException)
                {
                    // Another address won, or the overall connection was canceled.
                }
            }
            foreach (var group in unresolved)
            {
                try
                {
                    await group.Routes.ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested)
                {
                    // This route was still resolving when a connection completed.
                }
            }
        }
        (certificateFailure ?? failure)?.Throw();
        throw new IOException("No route connected.");

        void Enqueue(Candidate<T> route, TimeSpan now, int group, int index)
        {
            TimeSpan afterRouteCooldown = now + history.Delay(route.Key, now);
            TimeSpan available = afterRouteCooldown > earliest ? afterRouteCooldown : earliest;
            queue.Enqueue(route, (available + AddressDelay * index, group, index));
        }
    }

    internal static IReadOnlyList<RouteHistory.Outcome> ClassifyOutcomes(List<RouteHistory.Outcome> outcomes)
    {
        bool directSucceeded = outcomes.Exists(outcome => outcome.Succeeded && outcome.Key.Proxy is null);
        bool proxySucceeded = outcomes.Exists(outcome => outcome.Succeeded && outcome.Key.Proxy is not null);
        return directSucceeded && !proxySucceeded
            ? outcomes.ConvertAll(outcome => outcome with { LongTerm = !outcome.Succeeded && outcome.Key.Proxy is not null })
            : outcomes;
    }

    private static bool IsRouteFailure(Exception error) => error is IOException or SocketException or
        AuthenticationException or System.Net.Http.HttpRequestException or System.Net.WebSockets.WebSocketException or TimeoutException;

    private static async Task<T> ConnectCandidateAsync<T>(Candidate<T> candidate, CancellationToken token) =>
        await candidate.Connect(token).ConfigureAwait(false);

    internal static Task<Stream> RaceTcpAsync(IEnumerable<IPAddress> addresses, string host, int port,
        TimeProvider clock, RouteHistory history, CancellationToken token, bool noDelay = false,
        Func<Socket, IPEndPoint, CancellationToken, ValueTask>? dial = null)
    {
        return RaceAsync<Stream>([_ => Task.FromResult(addresses.Select(address => new Candidate<Stream>(
            new RouteHistory.RouteKey(host, port, address.ToString()), stop => ConnectTcpAsync(address, port, clock, stop, noDelay, dial)))
            .ToArray())], clock, history, token);
    }

    internal static async Task<Stream> ConnectTcpAsync(IPAddress address, int port, TimeProvider clock, CancellationToken token,
        bool noDelay = false, Func<Socket, IPEndPoint, CancellationToken, ValueTask>? dial = null)
    {
        var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = noDelay };
        try
        {
            ValueTask<Stream> connecting = ConnectWithDeadlineAsync<Stream>(async stop =>
            {
                var endpoint = new IPEndPoint(address, port);
                if (dial is null)
                    await socket.ConnectAsync(endpoint, stop).ConfigureAwait(false);
                else
                    await dial(socket, endpoint, stop).ConfigureAwait(false);
                return new NetworkStream(socket, ownsSocket: true);
            }, TimeSpan.FromSeconds(15), clock, token, "The TCP connection timed out.");
            return await ObserveConnectAsync(connecting, TimeSpan.FromSeconds(3), clock, "TCP").ConfigureAwait(false);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    internal static async ValueTask<T> ObserveConnectAsync<T>(ValueTask<T> connection, TimeSpan threshold, TimeProvider clock, string label)
    {
        Task<T> pending = connection.AsTask();
        try
        {
            return await pending.WaitAsync(threshold, clock).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            if (!pending.IsCompleted)
                Trace.TraceWarning("{0} connection is taking longer than expected (>{1}).", label, threshold);
            return await pending.ConfigureAwait(false);
        }
    }

    internal static async ValueTask<T> ConnectWithDeadlineAsync<T>(Func<CancellationToken, ValueTask<T>> connect,
        TimeSpan timeout, TimeProvider clock, CancellationToken token, string timeoutMessage)
    {
        using var deadline = new CancellationTokenSource(timeout, clock);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(token, deadline.Token);
        try
        {
            return await connect(stop.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException error) when (!token.IsCancellationRequested && deadline.IsCancellationRequested)
        {
            throw new TimeoutException(timeoutMessage, error);
        }
    }
}
