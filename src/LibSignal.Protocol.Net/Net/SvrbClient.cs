// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/src/svrb/traits.rs and rust/net/src/svrb/ppss_ops.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.ExceptionServices;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Svrb;

namespace LibSignal.Net;

/// <summary>One SVRB participant and the factory for its attested connection.</summary>
/// <param name="Id">The participant identifier used in authorization key derivation.</param>
/// <param name="Connect">Creates a fresh attested connection.</param>
public sealed record SvrbServer(ulong Id, Func<CancellationToken, Task<EnclaveConnection>> Connect);

/// <summary>The operations needed by a secure backup chain.</summary>
public interface ISvrbBackend
{
    /// <summary>Prepares a backup for the configured backend using the given password.</summary>
    Backup4 Prepare(ReadOnlySpan<byte> password);
    /// <summary>Submits the prepared backup requests.</summary>
    Task FinalizeAsync(Backup4 backup, CancellationToken cancellationToken = default);
    /// <summary>Recovers the backup secret from the backend using the given password.</summary>
    Task<byte[]> RestoreAsync(ReadOnlyMemory<byte> password, CancellationToken cancellationToken = default);
    /// <summary>Removes the stored backup from the backend.</summary>
    Task RemoveAsync(CancellationToken cancellationToken = default);
}

/// <summary>Coordinates secure backup recovery with one or more attested SVRB participants.</summary>
public sealed class SvrbClient : ISvrbBackend
{
    private readonly SvrbServer[] servers;
    private readonly ulong[] ids;

    /// <summary>Configures a backend with an ordered list of SVRB participants.</summary>
    public SvrbClient(IReadOnlyList<SvrbServer> servers)
    {
        ArgumentOutOfRangeException.ThrowIfZero(servers.Count);
        this.servers = servers.ToArray();
        ids = this.servers.Select(server => server.Id).ToArray();
    }

    /// <inheritdoc/>
    public Backup4 Prepare(ReadOnlySpan<byte> password) => Backup4.Create(ids, password, 255);

    /// <inheritdoc/>
    public Task FinalizeAsync(Backup4 backup, CancellationToken cancellationToken = default)
    {
        if (backup.Requests.Count != ids.Length)
            throw new SvrbException(SvrbError.NumServers);
        return WithConnections(async (connections, token) =>
        {
            await Exchange(connections, backup.Requests, token).ConfigureAwait(false);
            return true;
        }, false, cancellationToken);
    }

    /// <inheritdoc/>
    public Task<byte[]> RestoreAsync(ReadOnlyMemory<byte> password, CancellationToken cancellationToken = default) =>
        WithConnections(async (connections, token) =>
        {
            using var restore = new Restore1(ids, password.Span);
            ReadOnlyMemory<byte>[] first = await Exchange(connections, restore.Requests, token).ConfigureAwait(false);
            ReadOnlyMemory<byte>[] hashes = connections.Select(c => (ReadOnlyMemory<byte>)c.GetHandshakeHash()).ToArray();
            using Restore2 continuation = restore.Continue(first, hashes);
            ReadOnlyMemory<byte>[] second = await Exchange(connections, continuation.Requests, token).ConfigureAwait(false);
            return continuation.Finish(second);
        }, false, cancellationToken);

    /// <summary>Retrieves the minimum remaining attempt count from all participants.</summary>
    public Task<uint> QueryAsync(CancellationToken cancellationToken = default) =>
        WithConnections(async (connections, token) =>
        {
            var requests = Enumerable.Repeat<ReadOnlyMemory<byte>>(SvrbProtocol.QueryRequest(), connections.Length).ToArray();
            return SvrbProtocol.FinishQuery(await Exchange(connections, requests, token).ConfigureAwait(false));
        }, false, cancellationToken);

    /// <inheritdoc/>
    public Task RemoveAsync(CancellationToken cancellationToken = default) =>
        WithConnections(async (connections, token) =>
        {
            var requests = Enumerable.Repeat<ReadOnlyMemory<byte>>(SvrbProtocol.RemoveRequest(), connections.Length).ToArray();
            await Exchange(connections, requests, token).ConfigureAwait(false);
            return true;
        }, true, cancellationToken);

    private async Task<T> WithConnections<T>(Func<EnclaveConnection[], CancellationToken, Task<T>> action,
        bool allowPartial, CancellationToken cancellationToken)
    {
        var results = await Task.WhenAll(servers.Select(async server =>
        {
            try
            {
                return (Connection: await server.Connect(cancellationToken).ConfigureAwait(false), Error: (Exception?)null);
            }
            catch (Exception error)
            {
                return (Connection: (EnclaveConnection?)null, Error: error);
            }
        })).ConfigureAwait(false);
        EnclaveConnection[] connected = results.Select(r => r.Connection).OfType<EnclaveConnection>().ToArray();
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!allowPartial || connected.Length == 0)
            {
                Exception? first = results.FirstOrDefault(r => r.Error is not null).Error;
                if (first is not null)
                    ExceptionDispatchInfo.Throw(first);
            }
            return await action(connected, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            await Task.WhenAll(connected.Select(connection => connection.DisposeAsync().AsTask())).ConfigureAwait(false);
        }
    }

    private static Task<ReadOnlyMemory<byte>[]> Exchange(EnclaveConnection[] connections,
        IReadOnlyList<ReadOnlyMemory<byte>> requests, CancellationToken cancellationToken) =>
        Task.WhenAll(connections.Select((connection, i) => connection.ExchangeAsync(requests[i], cancellationToken)));
}
