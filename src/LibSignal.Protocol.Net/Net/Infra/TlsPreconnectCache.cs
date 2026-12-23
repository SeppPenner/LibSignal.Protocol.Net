// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/route/connect/preconnect.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Threading;
using System.Threading.Tasks;

namespace LibSignal.Net;

internal sealed class TlsPreconnectCache<TRoute, TConnection>(TimeProvider clock)
    where TRoute : IEquatable<TRoute>
    where TConnection : class, IDisposable
{
    private static readonly TimeSpan Lifetime = TimeSpan.FromMilliseconds(1500);
    private readonly object gate = new();
    private Entry? saved;

    private sealed record Entry(TRoute Route, TConnection Connection, long Established);

    internal void Save(TRoute route, TConnection connection, long established)
    {
        TConnection? discard;
        lock (gate)
        {
            if (saved is { } existing && existing.Established > established)
                discard = connection;
            else
            {
                discard = saved?.Connection;
                saved = new Entry(route, connection, established);
            }
        }
        discard?.Dispose();
    }

    internal async ValueTask<TConnection> ConnectAsync(TRoute route, bool usePreconnect,
        Func<CancellationToken, ValueTask<TConnection>> connect, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (!usePreconnect)
            return await connect(token).ConfigureAwait(false);

        TConnection? expired = null;
        lock (gate)
        {
            if (saved is { } entry)
            {
                if (clock.GetElapsedTime(entry.Established) >= Lifetime)
                {
                    expired = entry.Connection;
                    saved = null;
                }
                else if (entry.Route.Equals(route))
                {
                    saved = null;
                    return entry.Connection;
                }
            }
        }
        expired?.Dispose();

        TConnection connection = await connect(token).ConfigureAwait(false);
        Clear();
        return connection;
    }

    internal void Clear()
    {
        TConnection? discard;
        lock (gate)
        {
            discard = saved?.Connection;
            saved = null;
        }
        discard?.Dispose();
    }
}
