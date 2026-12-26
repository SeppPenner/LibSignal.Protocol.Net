// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/route/schedule.rs and rust/net/src/connect_state.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading.Tasks;

namespace LibSignal.Net;

internal sealed class RouteHistory(TimeProvider clock, bool dns = false)
{
    private static readonly TimeSpan ShortTermCutoff = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan LongTermCutoff = TimeSpan.FromHours(6);
    private readonly Dictionary<RouteKey, Failure> failures = [];
    private readonly long origin = clock.GetTimestamp();
    private TaskCompletionSource changed = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private TimeSpan lastReset = TimeSpan.MinValue;

    internal readonly record struct RouteKey(string Host, int Port, string Address, string? Proxy = null,
        IPAddress? ProxyTarget = null, string? TlsName = null);

    internal readonly record struct Outcome(RouteKey Key, TimeSpan Started, bool Succeeded, bool LongTerm = false);

    private readonly record struct Failure(TimeSpan Started, DateTimeOffset Recorded, int Count, bool LongTerm);

    private TimeSpan Cutoff(Failure failure) => failure.LongTerm && !dns ? LongTermCutoff : ShortTermCutoff;

    internal TimeSpan Now => clock.GetElapsedTime(origin);

    internal Task Changed
    {
        get
        {
            lock (failures)
                return changed.Task;
        }
    }

    internal TimeSpan Delay(RouteKey key, TimeSpan now)
    {
        lock (failures)
        {
            if (!failures.TryGetValue(key, out Failure failure))
                return TimeSpan.Zero;
            float age = (float)Math.Clamp((now - failure.Started) / Cutoff(failure), 0, 1);
            float ageFactor = (10 - MathF.Pow(10, age)) / 9;
            float countFactor = (MathF.Pow(10, failure.Count / 5f) - 1) / 9;
            return TimeSpan.FromSeconds(30 * ageFactor * countFactor);
        }
    }

    internal void Record(IReadOnlyList<Outcome> outcomes)
    {
        lock (failures)
        {
            TimeSpan now = Now;
            DateTimeOffset wallTime = clock.GetUtcNow();
            RemoveExpired(now, wallTime);
            foreach (Outcome outcome in outcomes)
            {
                if (outcome.Started < lastReset)
                    continue;
                if (outcome.Succeeded)
                {
                    failures.Remove(outcome.Key);
                    continue;
                }

                failures.TryGetValue(outcome.Key, out Failure previous);
                failures[outcome.Key] = new Failure(outcome.Started, wallTime, Math.Min(previous.Count + 1, 5),
                    outcome.LongTerm || previous.LongTerm);
            }
        }
    }

    internal void RemoveExpired()
    {
        lock (failures)
            RemoveExpired(Now, clock.GetUtcNow());
    }

    private void RemoveExpired(TimeSpan now, DateTimeOffset wallTime)
    {
        foreach (RouteKey key in failures.Where(p => now - p.Value.Started >= Cutoff(p.Value) ||
            wallTime - p.Value.Recorded >= (dns ? ShortTermCutoff : LongTermCutoff)).Select(p => p.Key).ToArray())
            failures.Remove(key);
    }

    internal void Reset() => Reset(Now);

    internal void Reset(TimeSpan cutoff)
    {
        lock (failures)
        {
            if (cutoff > lastReset)
                lastReset = cutoff;
            foreach (RouteKey key in failures.Where(entry => entry.Value.Started <= cutoff).Select(entry => entry.Key).ToArray())
                failures.Remove(key);
            changed.SetResult();
            changed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        }
    }
}
